#include "storage.h"
#include <Preferences.h>
#include <cstring>

// Global instance
Storage storage;

// Preferences namespace
static Preferences prefs;
static const char* NAMESPACE = "sanctum";

Storage::Storage() : initialized(false) {}

bool Storage::begin() {
    initialized = prefs.begin(NAMESPACE, false);
    return initialized;
}

bool Storage::saveConfig(const DetectionConfig& config) {
    if (!initialized) return false;

    prefs.putUShort("deauthThr", config.deauthThreshold);
    prefs.putUShort("disassocThr", config.disassocThreshold);
    prefs.putUShort("beaconThr", config.beaconFloodThreshold);
    prefs.putUShort("probeThr", config.probeFloodThreshold);
    prefs.putChar("rssiDelta", config.rssiAnomalyDelta);
    prefs.putUShort("karmaThr", config.karmaResponseThreshold);
    prefs.putULong("detectWin", config.detectionWindowMs);
    prefs.putUShort("seqJump", config.seqNumJumpThreshold);
    prefs.putUShort("eapolThr", config.eapolFloodThreshold);

    return true;
}

bool Storage::loadConfig(DetectionConfig& config) {
    if (!initialized) return false;

    // Check if config exists
    if (!prefs.isKey("deauthThr")) {
        return false;
    }

    config.deauthThreshold = prefs.getUShort("deauthThr", 10);
    config.disassocThreshold = prefs.getUShort("disassocThr", 10);
    config.beaconFloodThreshold = prefs.getUShort("beaconThr", 100);
    config.probeFloodThreshold = prefs.getUShort("probeThr", 50);
    config.rssiAnomalyDelta = prefs.getChar("rssiDelta", 30);
    config.karmaResponseThreshold = prefs.getUShort("karmaThr", 5);
    config.detectionWindowMs = prefs.getULong("detectWin", 1000);
    config.seqNumJumpThreshold = prefs.getUShort("seqJump", 1000);
    config.eapolFloodThreshold = prefs.getUShort("eapolThr", 10);

    return true;
}

bool Storage::saveWhitelist(const uint8_t whitelist[][6], size_t count) {
    if (!initialized) return false;

    prefs.putUChar("wlCount", count);

    for (size_t i = 0; i < count && i < MAX_WHITELIST_ENTRIES; i++) {
        char key[8];
        snprintf(key, sizeof(key), "wl%zu", i);
        prefs.putBytes(key, whitelist[i], 6);
    }

    return true;
}

bool Storage::loadWhitelist(uint8_t whitelist[][6], size_t maxCount, size_t& count) {
    if (!initialized) return false;

    count = prefs.getUChar("wlCount", 0);
    if (count > maxCount) count = maxCount;

    for (size_t i = 0; i < count; i++) {
        char key[8];
        snprintf(key, sizeof(key), "wl%zu", i);
        prefs.getBytes(key, whitelist[i], 6);
    }

    return true;
}

bool Storage::saveKnownAP(const char* ssid, const uint8_t* bssid) {
    if (!initialized) return false;

    // Get current count
    size_t count = prefs.getUChar("kapCount", 0);
    if (count >= 32) return false;  // Limit

    // Save SSID and BSSID
    char ssidKey[12], bssidKey[12];
    snprintf(ssidKey, sizeof(ssidKey), "kapS%zu", count);
    snprintf(bssidKey, sizeof(bssidKey), "kapB%zu", count);

    prefs.putString(ssidKey, ssid);
    prefs.putBytes(bssidKey, bssid, 6);
    prefs.putUChar("kapCount", count + 1);

    return true;
}

bool Storage::loadKnownAPs(void (*callback)(const char* ssid, const uint8_t* bssid)) {
    if (!initialized || !callback) return false;

    size_t count = prefs.getUChar("kapCount", 0);

    for (size_t i = 0; i < count; i++) {
        char ssidKey[12], bssidKey[12];
        snprintf(ssidKey, sizeof(ssidKey), "kapS%zu", i);
        snprintf(bssidKey, sizeof(bssidKey), "kapB%zu", i);

        char ssid[MAX_SSID_LENGTH + 1];
        uint8_t bssid[6];

        prefs.getString(ssidKey, ssid, sizeof(ssid));
        prefs.getBytes(bssidKey, bssid, 6);

        callback(ssid, bssid);
    }

    return true;
}

bool Storage::clearKnownAPs() {
    if (!initialized) return false;

    size_t count = prefs.getUChar("kapCount", 0);

    for (size_t i = 0; i < count; i++) {
        char ssidKey[12], bssidKey[12];
        snprintf(ssidKey, sizeof(ssidKey), "kapS%zu", i);
        snprintf(bssidKey, sizeof(bssidKey), "kapB%zu", i);

        prefs.remove(ssidKey);
        prefs.remove(bssidKey);
    }

    prefs.putUChar("kapCount", 0);
    return true;
}

bool Storage::saveStats(uint32_t packetsAnalyzed, uint32_t totalAlerts) {
    if (!initialized) return false;

    prefs.putULong("packets", packetsAnalyzed);
    prefs.putULong("alerts", totalAlerts);

    return true;
}

bool Storage::loadStats(uint32_t& packetsAnalyzed, uint32_t& totalAlerts) {
    if (!initialized) return false;

    packetsAnalyzed = prefs.getULong("packets", 0);
    totalAlerts = prefs.getULong("alerts", 0);

    return true;
}

void Storage::factoryReset() {
    if (!initialized) return;

    prefs.clear();
}
