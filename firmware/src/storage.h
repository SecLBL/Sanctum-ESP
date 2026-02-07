#ifndef STORAGE_H
#define STORAGE_H

#include <cstdint>
#include "config.h"

class Storage {
public:
    Storage();

    // Initialize NVS
    bool begin();

    // Configuration persistence
    bool saveConfig(const DetectionConfig& config);
    bool loadConfig(DetectionConfig& config);

    // Whitelist persistence
    bool saveWhitelist(const uint8_t whitelist[][6], size_t count);
    bool loadWhitelist(uint8_t whitelist[][6], size_t maxCount, size_t& count);

    // Known APs persistence (for Rogue AP detection)
    bool saveKnownAP(const char* ssid, const uint8_t* bssid);
    bool loadKnownAPs(void (*callback)(const char* ssid, const uint8_t* bssid));
    bool clearKnownAPs();

    // Statistics persistence
    bool saveStats(uint32_t packetsAnalyzed, uint32_t totalAlerts);
    bool loadStats(uint32_t& packetsAnalyzed, uint32_t& totalAlerts);

    // Factory reset
    void factoryReset();

private:
    bool initialized;
};

// Global storage instance
extern Storage storage;

#endif // STORAGE_H
