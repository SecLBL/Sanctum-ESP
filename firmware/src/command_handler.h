#ifndef COMMAND_HANDLER_H
#define COMMAND_HANDLER_H

#include <cstdint>
#include <ArduinoJson.h>
#include "config.h"

// Forward declarations
class WifiScanner;
class Detector;
class AlertManager;

class CommandHandler {
public:
    CommandHandler();

    // Initialize with references
    void begin(WifiScanner* scanner, Detector* detector, AlertManager* alerts);

    // Process incoming serial data (call from main loop)
    void update();

    // Send events to UI
    void sendAlert(const struct Alert& alert);
    void sendAPUpdate(const struct AccessPoint& ap);
    void sendClientUpdate(const struct ScanClient& client);
    void sendPacket(uint8_t type, uint8_t subtype, const uint8_t* src,
                    const uint8_t* dst, const uint8_t* bssid,
                    int8_t rssi, uint8_t channel, uint16_t size);
    void sendStats();
    void sendStatus();

    // Packet logging control
    bool isPacketLogging() const { return packetLogging; }
    void setPacketLogging(bool enabled) { packetLogging = enabled; }

private:
    // Command processing
    void processCommand(const char* json);
    void handleMethod(const char* method, JsonDocument& params, int id);

    // Response helpers
    void sendResponse(int id, JsonDocument& result);
    void sendError(int id, int code, const char* message);
    void sendEvent(const char* event, JsonDocument& data);

    // Command handlers
    void handleGetStatus(int id);
    void handleGetConfig(int id);
    void handleSetConfig(JsonDocument& params, int id);
    void handleStartScan(int id);
    void handleStopScan(int id);
    void handleSetChannel(JsonDocument& params, int id);
    void handleGetAPs(int id);
    void handleGetClients(int id);
    void handleGetAlerts(int id);
    void handleClearAlerts(int id);
    void handleAddWhitelist(JsonDocument& params, int id);
    void handleRemoveWhitelist(JsonDocument& params, int id);
    void handleGetWhitelist(int id);
    void handleClearWhitelist(int id);
    void handleGetStats(int id);
    void handleResetStats(int id);
    void handleSaveConfig(int id);
    void handleLoadConfig(int id);
    void handleGetInfo(int id);
    void handleEnablePacketLog(int id);
    void handleDisablePacketLog(int id);
    void handleSetLed(JsonDocument& params, int id);

    // MAC address helpers
    bool parseMac(const char* str, uint8_t* mac);
    void macToString(const uint8_t* mac, char* str);

    // References
    WifiScanner* scanner;
    Detector* detector;
    AlertManager* alertManager;

    // Serial buffer
    char buffer[SERIAL_BUFFER_SIZE];
    size_t bufferPos;

    // Event timing
    uint32_t lastStatsUpdate;
    static constexpr uint32_t STATS_UPDATE_INTERVAL_MS = 1000;

    // Packet logging
    bool packetLogging;
    uint32_t packetsSentThisSecond;
    uint32_t lastPacketRateReset;
    static constexpr uint32_t MAX_PACKETS_PER_SECOND = 50;
};

// Global command handler instance
extern CommandHandler commandHandler;

#endif // COMMAND_HANDLER_H
