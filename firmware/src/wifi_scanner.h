#ifndef WIFI_SCANNER_H
#define WIFI_SCANNER_H

#include <cstdint>
#include <functional>
#include <esp_wifi_types.h>
#include "config.h"
#include "frame_types.h"

// Forward declarations
class Detector;
class CommandHandler;

// Access Point Information
struct AccessPoint {
    uint8_t bssid[6];
    char ssid[MAX_SSID_LENGTH + 1];
    uint8_t channel;
    int8_t rssi;
    int8_t lastRssi;
    EncryptionType encryption;
    uint32_t beaconCount;
    uint32_t lastSeen;
    uint16_t lastSeqNum;
    bool hidden;
    bool isWhitelisted;
};

// Client Information
struct ScanClient {
    uint8_t mac[6];
    uint8_t associatedBssid[6];
    int8_t rssi;
    int8_t lastRssi;
    uint32_t lastSeen;
    uint16_t lastSeqNum;
    char probes[MAX_PROBES_PER_CLIENT][MAX_SSID_LENGTH + 1];
    uint8_t probeCount;
    bool isWhitelisted;
};

// Packet callback function type
using PacketCallback = std::function<void(const uint8_t* data, uint16_t len, int8_t rssi, uint8_t channel)>;

class WifiScanner {
public:
    WifiScanner();

    // Initialization
    bool begin();
    void stop();

    // Scanning control
    void startScan();
    void stopScan();
    bool isScanning() const { return scanning; }

    // Channel control
    void setChannel(uint8_t channel);
    uint8_t getCurrentChannel() const { return currentChannel; }
    void enableChannelHopping(bool enable);
    void setChannelHopInterval(uint32_t intervalMs);

    // Update loop (call from main loop)
    void update();

    // Data access
    AccessPoint* getAccessPoints() { return accessPoints; }
    size_t getAPCount() const { return apCount; }
    ScanClient* getClients() { return clients; }
    size_t getClientCount() const { return clientCount; }

    // Find specific entries
    AccessPoint* findAP(const uint8_t* bssid);
    AccessPoint* findAPBySSID(const char* ssid);
    ScanClient* findClient(const uint8_t* mac);

    // Whitelist management
    bool addToWhitelist(const uint8_t* mac);
    bool removeFromWhitelist(const uint8_t* mac);
    bool isWhitelisted(const uint8_t* mac);
    size_t getWhitelistCount() const { return whitelistCount; }
    const uint8_t (*getWhitelist() const)[6] { return whitelist; }
    void clearWhitelist();

    // Statistics
    uint32_t getPacketsAnalyzed() const { return packetsAnalyzed; }
    uint32_t getBeaconsReceived() const { return beaconsReceived; }
    uint32_t getProbesReceived() const { return probesReceived; }
    uint32_t getDeauthsReceived() const { return deauthsReceived; }
    void resetStats();

    // Set detector and command handler for callbacks
    void setDetector(Detector* det) { detector = det; }
    void setCommandHandler(CommandHandler* cmd) { cmdHandler = cmd; }

    // Process received packet (called from promiscuous callback)
    void processPacket(const uint8_t* data, uint16_t len, int8_t rssi);

    // Stale entry cleanup (public so command handler can force cleanup on refresh)
    void cleanupStaleEntries();

private:
    // Promiscuous mode callback
    static void promiscuousCallback(void* buf, wifi_promiscuous_pkt_type_t type);

    // Frame parsing
    void parseManagementFrame(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseDataFrame(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseBeacon(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseProbeRequest(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseProbeResponse(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseDeauth(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseDisassoc(const uint8_t* data, uint16_t len, int8_t rssi);
    void parseEAPOL(const uint8_t* data, uint16_t len, int8_t rssi, const uint8_t* srcMac, const uint8_t* dstMac);

    // IE parsing helpers
    EncryptionType parseEncryption(const uint8_t* data, uint16_t len, uint16_t capabilityInfo);
    bool parseSSID(const uint8_t* data, uint16_t len, char* ssidOut, uint8_t* ssidLenOut);

    // AP/Client management
    AccessPoint* addOrUpdateAP(const uint8_t* bssid, const char* ssid, uint8_t channel,
                                int8_t rssi, EncryptionType enc, bool hidden = false);
    ScanClient* addOrUpdateClient(const uint8_t* mac, const uint8_t* bssid, int8_t rssi);
    void addProbeToClient(ScanClient* client, const char* ssid);

    // Channel hopping
    void hopChannel();

    // State
    bool scanning;
    uint8_t currentChannel;
    bool channelHopping;
    uint32_t channelHopInterval;
    uint32_t lastChannelHop;
    uint32_t lastStaleCleanup;

    // Data storage
    AccessPoint accessPoints[MAX_ACCESS_POINTS];
    size_t apCount;
    ScanClient clients[MAX_CLIENTS];
    size_t clientCount;

    // Whitelist
    uint8_t whitelist[MAX_WHITELIST_ENTRIES][6];
    size_t whitelistCount;

    // Statistics
    uint32_t packetsAnalyzed;
    uint32_t beaconsReceived;
    uint32_t probesReceived;
    uint32_t deauthsReceived;

    // Detector and command handler references
    Detector* detector;
    CommandHandler* cmdHandler;
};

// Global scanner instance
extern WifiScanner wifiScanner;

#endif // WIFI_SCANNER_H
