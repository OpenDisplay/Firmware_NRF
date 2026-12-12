#include "button_control.h"
#include "app_util_platform.h"
#include "EPD_driver.h"  // For digitalRead, pinMode macros
#include "constants.h"
#include "main.h"        // For timestamp()
#include "nrf_drv_gpiote.h"
#include "nrf_gpio.h"
#include "structs.h"

extern struct GlobalConfig globalConfig;
extern uint8_t dynamicreturndata[11];  // Defined in main.c

static ButtonState buttonStates[MAX_BUTTONS] = {0};
static uint8_t buttonStateCount = 0;
static volatile uint8_t lastChangedButtonIndex = BUTTON_INVALID_INDEX;
static bool pendingPress;
static uint32_t releasedAt[sizeof(dynamicreturndata)];
static uint8_t releasedValues[sizeof(dynamicreturndata)];
static uint16_t releasedSlots;

/* The released count needs time to go out at the normal one-second advertising interval.
 * Retire it before the next press group so even a short tap with count 1 changes the payload. */
#define BUTTON_RELEASE_ADVERTISE_SEC 3

static void handle_button_isr(uint8_t buttonIndex);

static void record_advertised_button(uint8_t slot, uint8_t data, uint32_t now) {
    dynamicreturndata[slot] = data;
    if (data & (1u << BUTTON_STATE_SHIFT)) {
        releasedSlots &= ~(1u << slot);
    } else {
        releasedAt[slot] = now;
        releasedValues[slot] = data;
        releasedSlots |= 1u << slot;
    }
}

static void gpiote_event_handler(nrf_drv_gpiote_pin_t pin, nrf_gpiote_polarity_t action) {
    for (uint8_t i = 0; i < buttonStateCount; i++) {
        if (buttonStates[i].initialized && buttonStates[i].pin == pin) {
            handle_button_isr(i);
            break;
        }
    }
}

static void handle_button_isr(uint8_t buttonIndex) {
    if (buttonIndex >= MAX_BUTTONS || !buttonStates[buttonIndex].initialized) {
        return;
    }
    
    ButtonState* btn = &buttonStates[buttonIndex];
    bool pinState = digitalRead(btn->pin);
    bool pressed = btn->inverted ? !pinState : pinState;
    uint8_t newState = pressed ? 1 : 0;
    
    if (newState == btn->current_state) {
        return;
    }

    if (lastChangedButtonIndex != buttonIndex) {
        pendingPress = false;
    }
    if (pressed) {
        if (btn->press_count < BUTTON_MAX_PRESS_COUNT) {
            btn->press_count++;
        }
        pendingPress = true;
    }
    btn->current_state = newState;
    lastChangedButtonIndex = buttonIndex;
}

static void record_press_time(ButtonState* btn, uint32_t now) {
    bool resetCount = btn->last_press_time == 0 ||
                      (now - btn->last_press_time) > BUTTON_PRESS_TIMEOUT_SEC;
    for (uint8_t i = 0; !resetCount && i < buttonStateCount; i++) {
        uint32_t otherPress = buttonStates[i].last_press_time;
        resetCount = otherPress > btn->last_press_time &&
                     (now - otherPress) < BUTTON_PRESS_TIMEOUT_SEC;
    }
    if (resetCount) {
        for (uint8_t i = 0; i < buttonStateCount; i++) {
            buttonStates[i].press_count = 0;
        }
        btn->press_count = 1;
    }
    btn->last_press_time = now;
}

void button_init(void) {
    if (!nrf_drv_gpiote_is_init()) {
        ret_code_t err_code = nrf_drv_gpiote_init();
        if (err_code != NRF_SUCCESS) {
            return;
        }
    }
    
    const uint32_t woke = NRF_P0->LATCH;   /* pins whose SENSE hit, e.g. the System OFF wake */
    NRF_P0->LATCH = woke;                   /* write 1 to clear */
    buttonStateCount = 0;
    releasedSlots = 0;
    lastChangedButtonIndex = BUTTON_INVALID_INDEX;
    
    for (uint8_t i = 0; i < MAX_BUTTONS; i++) {
        buttonStates[i].initialized = false;
        buttonStates[i].button_id = 0;
        buttonStates[i].press_count = 0;
        buttonStates[i].last_press_time = 0;
        buttonStates[i].current_state = 0;
        buttonStates[i].byte_index = BUTTON_INVALID_INDEX;
        buttonStates[i].pin = GPIO_PIN_UNUSED;
        buttonStates[i].instance_index = BUTTON_INVALID_INDEX;
    }
    
    if (globalConfig.binary_input_count == 0) {
        return;
    }
    
    for (uint8_t instanceIdx = 0; instanceIdx < globalConfig.binary_input_count; instanceIdx++) {
        struct BinaryInputs* input = &globalConfig.binary_inputs[instanceIdx];
        
        if (input->input_type != 1) {  // 1 = button type
            continue;
        }
        
        if (input->button_data_byte_index >= 11) {
            continue;
        }
        
        uint8_t* instancePins[8] = {
            &input->input_pin_1,
            &input->input_pin_2,
            &input->input_pin_3,
            &input->input_pin_4,
            &input->input_pin_5,
            &input->input_pin_6,
            &input->input_pin_7,
            &input->input_pin_8
        };
        
        for (uint8_t pinIdx = 0; pinIdx < 8; pinIdx++) {
            uint8_t pin = *instancePins[pinIdx];
            
            if (pin == GPIO_PIN_UNUSED) {
                continue;
            }
            
            if (buttonStateCount >= MAX_BUTTONS) {
                break;
            }
            
            ButtonState* btn = &buttonStates[buttonStateCount];
            
            btn->button_id = ((input->instance_number * 8) + pinIdx) % 8;
            
            btn->byte_index = input->button_data_byte_index;
            btn->pin = pin;
            btn->instance_index = instanceIdx;
            btn->press_count = 0;
            btn->last_press_time = 0;
            btn->pin_offset = pinIdx;
            btn->inverted = (input->invert & (1 << pinIdx)) != 0;
            
            bool hasPullup = (input->pullups & (1 << pinIdx)) != 0;
            bool hasPulldown = (input->pulldowns & (1 << pinIdx)) != 0;
            
            if (hasPullup) {
                pinMode(pin, INPUT_PULLUP);
            } else if (hasPulldown) {
                pinMode(pin, INPUT_PULLDOWN);
            } else {
                pinMode(pin, INPUT);
            }
            
            nrf_delay_ms(BUTTON_PIN_SETTLE_MS);
            
            bool initialPinState = digitalRead(pin);
            bool initialPressed = btn->inverted ? !initialPinState : initialPinState;
            btn->current_state = initialPressed ? 1 : 0;
            
            /* PORT event (SENSE), not an IN channel: an IN channel keeps the GPIOTE clocked and
             * costs idle current for as long as the tag is awake. The handler reads the pin, so
             * the lower edge accuracy does not matter. */
            nrf_drv_gpiote_in_config_t in_config = GPIOTE_CONFIG_IN_SENSE_TOGGLE(false);
            if (hasPullup) {
                in_config.pull = NRF_GPIO_PIN_PULLUP;
            } else if (hasPulldown) {
                in_config.pull = NRF_GPIO_PIN_PULLDOWN;
            } else {
                in_config.pull = NRF_GPIO_PIN_NOPULL;
            }
            
            ret_code_t err_code = nrf_drv_gpiote_in_init(pin, &in_config, gpiote_event_handler);
            if (err_code != NRF_SUCCESS) {
                continue;
            }
            
            nrf_drv_gpiote_in_event_enable(pin, true);
            
            btn->initialized = true;
            btn->pull = hasPullup ? NRF_GPIO_PIN_PULLUP
                      : hasPulldown ? NRF_GPIO_PIN_PULLDOWN : NRF_GPIO_PIN_NOPULL;
            buttonStateCount++;
            /* Held at start-up, or latched as the pin that woke the tag from System OFF (LATCH
             * keeps the SENSE hit through the wake): advertise it as the first press, so the
             * host sees which button woke the tag. */
            if (btn->current_state == 1u || (woke & (1uL << pin)) != 0u) {
                btn->press_count = 1;
                btn->last_press_time = timestamp();
                uint8_t data = btn->button_id | (1u << PRESS_COUNT_SHIFT) |
                               (btn->current_state << BUTTON_STATE_SHIFT);
                record_advertised_button(btn->byte_index, data, btn->last_press_time);
            }
        }
    }
}

bool process_button_events(void) {
    if (lastChangedButtonIndex == BUTTON_INVALID_INDEX && !releasedSlots) {
        return false;
    }

    uint32_t now = timestamp();
    bool changed = false;
    if (lastChangedButtonIndex != BUTTON_INVALID_INDEX) {
        /* A tap can finish before the main loop runs. Take a consistent snapshot of
         * the ISR's final level and count, including any press that already ended. */
        uint8_t slot, buttonData;
        CRITICAL_REGION_ENTER();
        ButtonState* btn = &buttonStates[lastChangedButtonIndex];
        lastChangedButtonIndex = BUTTON_INVALID_INDEX;
        if (pendingPress) {
            record_press_time(btn, now);
        }
        slot = btn->byte_index;
        buttonData = btn->button_id | (btn->press_count << PRESS_COUNT_SHIFT) |
                     (btn->current_state << BUTTON_STATE_SHIFT);
        CRITICAL_REGION_EXIT();

        record_advertised_button(slot, buttonData, now);
        changed = true;
    }
    for (uint8_t slot = 0; releasedSlots >> slot; slot++) {
        uint16_t bit = 1u << slot;
        if ((releasedSlots & bit) && (now - releasedAt[slot]) >= BUTTON_RELEASE_ADVERTISE_SEC) {
            /* Keep the button ID. A count decrease on a released slot is not a tap. */
            if (dynamicreturndata[slot] == releasedValues[slot]) {
                dynamicreturndata[slot] &= BUTTON_ID_MASK;
                changed = true;
            }
            releasedSlots &= ~bit;
        }
    }
    return changed;
}

void button_sleep_arm(void) {
    for (uint8_t i = 0; i < buttonStateCount; i++) {
        ButtonState* btn = &buttonStates[i];
        if (!btn->initialized) {
            continue;
        }
        /* The GPIOTE driver does not run in System OFF; the pin's own SENSE does. */
        nrf_drv_gpiote_in_uninit(btn->pin);
        btn->initialized = false;
        nrf_gpio_cfg_sense_input(btn->pin, (nrf_gpio_pin_pull_t)btn->pull,
                                 btn->inverted ? NRF_GPIO_PIN_SENSE_LOW : NRF_GPIO_PIN_SENSE_HIGH);
    }
}
