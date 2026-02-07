#ifndef LED_CONTROLLER_H
#define LED_CONTROLLER_H

#include <cstdint>
#include "config.h"

// LED blink patterns (single blue LED on most ESP32 DevKits)
// No threats:   LED off
// Low/Medium:   Slow blink (1Hz)
// High:         Fast blink (3Hz)
// Critical:     Very fast blink (10Hz)

class LedController {
public:
    LedController();

    void begin(uint8_t pin = 2);  // GPIO 2 = built-in LED on most ESP32 DevKits
    void update();

    // Set the highest active threat level
    void setThreatLevel(AlertSeverity level);

    // Enable/disable LED
    void setEnabled(bool enabled);
    bool isEnabled() const { return enabled; }

private:
    uint8_t ledPin;
    bool enabled;
    bool ledState;
    AlertSeverity currentLevel;
    uint32_t lastToggle;

    uint32_t getBlinkInterval() const;
};

extern LedController ledController;

#endif // LED_CONTROLLER_H
