#ifndef DETECTOR_H
#define DETECTOR_H

#include <cstdint>
#include "config.h"
#include "frame_types.h"

// Forward declarations
class WifiScanner;
class AlertManager;
struct AccessPoint;
struct ScanClient;

// Deauth tracking entry
struct DeauthEntry {
    uint8_t sourceMac[6];
    uint8_t targetMac[6];
    uint32_t count;
    uint32_t firstSeen;
    uint32_t lastSeen;
};

// Beacon tracking for flood detection
struct BeaconTracker {
    uint8_t bssid[6];
    uint32_t count;
    uint32_t windowStart;
};

// Probe response tracking for Karma detection
struct ProbeResponseTracker {
    uint8_t bssid[6];
    char ssids[10][MAX_SSID_LENGTH + 1];
    uint8_t ssidCount;
    uint32_t windowStart;
};

// EAPOL tracking for handshake/PMKID detection
struct EAPOLTracker {
    uint8_t clientMac[6];
    uint8_t apMac[6];
    uint32_t count;
    uint32_t windowStart;
    bool hasPMKID;
};

// Probe request tracking for flood detection
struct ProbeRequestTracker {
    uint8_t sourceMac[6];
    uint32_t count;
    uint32_t windowStart;
};

// Channel activity tracking
struct ChannelActivity {
    uint8_t channel;
    uint32_t packetCount;
    uint32_t lastActivity;
};

class Detector {
public:
    Detector();

    // Initialize with references
    void begin(WifiScanner* scanner, AlertManager* alerts);

    // Configuration
    void setConfig(const DetectionConfig& cfg);
    DetectionConfig& getConfig() { return config; }

    // Detection methods called by scanner
    void onDeauth(const uint8_t* source, const uint8_t* target, uint16_t reason, int8_t rssi);
    void onDisassoc(const uint8_t* source, const uint8_t* target, uint16_t reason, int8_t rssi);
    void onBeacon(const uint8_t* bssid, const char* ssid, uint8_t channel, int8_t rssi,
                  EncryptionType enc, bool hidden, bool isNewAP);
    void onProbeRequest(const uint8_t* source, const char* ssid, int8_t rssi);
    void onProbeResponse(const uint8_t* bssid, const char* ssid, int8_t rssi);
    void onEAPOL(const uint8_t* source, const uint8_t* dest, const uint8_t* data, uint16_t len, int8_t rssi);
    void onDataFrame(const uint8_t* source, const uint8_t* dest, const uint8_t* bssid,
                     uint16_t seqNum, int8_t rssi);

    // Periodic analysis (call from main loop)
    void update();

    // Manual checks
    void checkForEvilTwins();
    void checkForRogueAPs();
    void analyzeChannelActivity();

    // Clear tracking data
    void reset();

    // Detection helpers (public for WifiScanner access)
    void detectBeaconFlood(const uint8_t* bssid);
    void detectKarmaAttack(const uint8_t* bssid, const char* ssid);
    void detectPMKIDAttack(const uint8_t* clientMac, const uint8_t* apMac, const uint8_t* data, uint16_t len);
    void detectHandshakeCapture(const uint8_t* clientMac, const uint8_t* apMac);
    void detectMacSpoofing(const uint8_t* mac, uint16_t seqNum, bool isAP);
    void detectSignalAnomaly(const uint8_t* mac, int8_t currentRssi, int8_t lastRssi, bool isAP);

    // Check if a BSSID is currently beacon flooding
    bool isBeaconFlooding(const uint8_t* bssid);

    // Channel activity data access (for stats reporting)
    const ChannelActivity* getChannelActivity() const { return channelActivity; }
    void resetChannelActivity();

private:
    // Probe flood detection
    void detectProbeFlood(const uint8_t* source);
    ProbeRequestTracker* findOrCreateProbeReqTracker(const uint8_t* source);

    // Tracking entry management
    DeauthEntry* findOrCreateDeauthEntry(const uint8_t* source, const uint8_t* target);
    BeaconTracker* findOrCreateBeaconTracker(const uint8_t* bssid);
    ProbeResponseTracker* findOrCreateProbeResponseTracker(const uint8_t* bssid);
    EAPOLTracker* findOrCreateEAPOLTracker(const uint8_t* client, const uint8_t* ap);

    // Cleanup old entries
    void cleanupTrackers();

    // References
    WifiScanner* scanner;
    AlertManager* alertManager;

    // Configuration
    DetectionConfig config;

    // Tracking arrays
    static constexpr size_t MAX_DEAUTH_ENTRIES = 32;
    static constexpr size_t MAX_BEACON_TRACKERS = 32;
    static constexpr size_t MAX_PROBE_RESP_TRACKERS = 16;
    static constexpr size_t MAX_EAPOL_TRACKERS = 16;
    static constexpr size_t MAX_PROBE_REQ_TRACKERS = 32;

    DeauthEntry deauthEntries[MAX_DEAUTH_ENTRIES];
    size_t deauthEntryCount;

    BeaconTracker beaconTrackers[MAX_BEACON_TRACKERS];
    size_t beaconTrackerCount;

    ProbeResponseTracker probeRespTrackers[MAX_PROBE_RESP_TRACKERS];
    size_t probeRespTrackerCount;

    EAPOLTracker eapolTrackers[MAX_EAPOL_TRACKERS];
    size_t eapolTrackerCount;

    ProbeRequestTracker probeReqTrackers[MAX_PROBE_REQ_TRACKERS];
    size_t probeReqTrackerCount;

    ChannelActivity channelActivity[14];

    // AP spam detection (many new BSSIDs appearing rapidly)
    uint32_t newAPCount;
    uint32_t newAPWindowStart;

    // Timing
    uint32_t lastCleanup;
    uint32_t lastEvilTwinCheck;
    uint32_t lastRogueAPCheck;
    uint32_t lastChannelAnalysis;
    static constexpr uint32_t CLEANUP_INTERVAL_MS = 5000;
    static constexpr uint32_t EVIL_TWIN_CHECK_INTERVAL_MS = 2000;
    static constexpr uint32_t ROGUE_AP_CHECK_INTERVAL_MS = 5000;
    static constexpr uint32_t CHANNEL_ANALYSIS_INTERVAL_MS = 5000;
};

// Global detector instance
extern Detector detector;

#endif // DETECTOR_H
