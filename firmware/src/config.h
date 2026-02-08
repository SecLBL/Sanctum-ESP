#ifndef CONFIG_H
#define CONFIG_H

#include <cstdint>
#include <cstddef>

// Firmware Identity
constexpr const char* FIRMWARE_ID = "sanctum-esp";
constexpr const char* FIRMWARE_VERSION = "1.0";

// Serial Configuration
constexpr uint32_t SERIAL_BAUD_RATE = 115200;
constexpr size_t SERIAL_BUFFER_SIZE = 2048;

// WiFi Scanner Configuration
constexpr uint8_t WIFI_CHANNEL_MIN = 1;
constexpr uint8_t WIFI_CHANNEL_MAX = 13;
constexpr uint32_t CHANNEL_HOP_INTERVAL_MS = 200;

// Detection Thresholds (defaults, configurable via commands)
struct DetectionConfig {
    uint16_t deauthThreshold = 10;        // Deauths per interval to trigger alert
    uint16_t disassocThreshold = 10;      // Disassocs per interval
    uint16_t beaconFloodThreshold = 50;   // Beacons per second threshold
    uint16_t probeFloodThreshold = 30;    // Probe requests per second
    int8_t rssiAnomalyDelta = 30;         // RSSI change to flag as anomaly
    uint16_t karmaResponseThreshold = 5;  // Probe responses from same AP to different SSIDs
    uint32_t detectionWindowMs = 1000;    // Time window for threshold calculations
    uint16_t seqNumJumpThreshold = 1000;  // Sequence number jump for MAC spoofing detection
    uint16_t eapolFloodThreshold = 10;    // EAPOL frames per second (handshake capture detection)
    uint16_t apSpamThreshold = 5;         // New APs in window to trigger AP spam alert
    uint32_t apSpamWindowMs = 3000;       // Time window for AP spam detection
    uint8_t channelDominancePercent = 80; // Channel traffic % to flag as anomaly
};

// Data Structure Limits
constexpr size_t MAX_ACCESS_POINTS = 64;
constexpr size_t MAX_CLIENTS = 128;
constexpr size_t MAX_WHITELIST_ENTRIES = 32;
constexpr size_t MAX_ALERTS_BUFFER = 50;
constexpr size_t MAX_SSID_LENGTH = 32;
constexpr size_t MAX_PROBES_PER_CLIENT = 10;

// Stale network cleanup
constexpr uint32_t AP_STALE_TIMEOUT_MS = 30000;      // Remove APs not seen in 30s
constexpr uint32_t CLIENT_STALE_TIMEOUT_MS = 60000;   // Remove clients not seen in 60s
constexpr uint32_t STALE_CLEANUP_INTERVAL_MS = 10000; // Check every 10s

// Alert Severity Levels
// Note: Prefixed to avoid Arduino HIGH/LOW macro conflicts
enum class AlertSeverity : uint8_t {
    SEV_LOW = 0,
    SEV_MEDIUM = 1,
    SEV_HIGH = 2,
    SEV_CRITICAL = 3
};

// Alert Types
enum class AlertType : uint8_t {
    DEAUTH_ATTACK,
    DISASSOC_ATTACK,
    BEACON_FLOOD,
    ROGUE_AP,
    EVIL_TWIN,
    KARMA_ATTACK,
    PMKID_ATTACK,
    HIDDEN_SSID,
    PROBE_FLOOD,
    SIGNAL_ANOMALY,
    MAC_SPOOFING,
    HANDSHAKE_CAPTURE,
    CHANNEL_ANOMALY,
    AP_SPAM
};

// Get alert type name
inline const char* getAlertTypeName(AlertType type) {
    switch (type) {
        case AlertType::DEAUTH_ATTACK: return "deauth";
        case AlertType::DISASSOC_ATTACK: return "disassoc";
        case AlertType::BEACON_FLOOD: return "beacon_flood";
        case AlertType::ROGUE_AP: return "rogue_ap";
        case AlertType::EVIL_TWIN: return "evil_twin";
        case AlertType::KARMA_ATTACK: return "karma";
        case AlertType::PMKID_ATTACK: return "pmkid";
        case AlertType::HIDDEN_SSID: return "hidden_ssid";
        case AlertType::PROBE_FLOOD: return "probe_flood";
        case AlertType::SIGNAL_ANOMALY: return "signal_anomaly";
        case AlertType::MAC_SPOOFING: return "mac_spoofing";
        case AlertType::HANDSHAKE_CAPTURE: return "handshake_capture";
        case AlertType::CHANNEL_ANOMALY: return "channel_anomaly";
        case AlertType::AP_SPAM: return "ap_spam";
        default: return "unknown";
    }
}

// Get severity name
inline const char* getSeverityName(AlertSeverity severity) {
    switch (severity) {
        case AlertSeverity::SEV_LOW: return "low";
        case AlertSeverity::SEV_MEDIUM: return "medium";
        case AlertSeverity::SEV_HIGH: return "high";
        case AlertSeverity::SEV_CRITICAL: return "critical";
        default: return "unknown";
    }
}

#endif // CONFIG_H
