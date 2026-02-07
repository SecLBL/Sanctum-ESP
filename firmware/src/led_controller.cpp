#include "led_controller.h"
#include <Arduino.h>

LedController ledController;

LedController::LedController()
    : ledPin(2), enabled(true), ledState(false),
      currentLevel(AlertSeverity::SEV_LOW), lastToggle(0) {}

void LedController::begin(uint8_t pin) {
    ledPin = pin;
    pinMode(ledPin, OUTPUT);
    digitalWrite(ledPin, LOW);
    ledState = false;
    lastToggle = millis();
}

void LedController::update() {
    if (!enabled) {
        if (ledState) {
            digitalWrite(ledPin, LOW);
            ledState = false;
        }
        return;
    }

    uint32_t interval = getBlinkInterval();

    // interval == 0 means LED off (no threats)
    if (interval == 0) {
        if (ledState) {
            digitalWrite(ledPin, LOW);
            ledState = false;
        }
        return;
    }

    uint32_t now = millis();
    if (now - lastToggle >= interval) {
        ledState = !ledState;
        digitalWrite(ledPin, ledState ? HIGH : LOW);
        lastToggle = now;
    }
}

void LedController::setThreatLevel(AlertSeverity level) {
    currentLevel = level;
}

void LedController::setEnabled(bool en) {
    enabled = en;
    if (!enabled) {
        digitalWrite(ledPin, LOW);
        ledState = false;
    }
}

uint32_t LedController::getBlinkInterval() const {
    switch (currentLevel) {
        case AlertSeverity::SEV_CRITICAL:
            return 50;    // 10Hz (50ms on, 50ms off)
        case AlertSeverity::SEV_HIGH:
            return 167;   // 3Hz
        case AlertSeverity::SEV_MEDIUM:
            return 500;   // 1Hz
        case AlertSeverity::SEV_LOW:
        default:
            return 0;     // LED off - no threats or low only
    }
}
