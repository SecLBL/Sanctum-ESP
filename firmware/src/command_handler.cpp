#include "command_handler.h"
#include "wifi_scanner.h"
#include "detector.h"
#include "alert_manager.h"
#include "storage.h"
#include "led_controller.h"
#include <Arduino.h>
#include <ArduinoJson.h>

// Global instance
CommandHandler commandHandler;

CommandHandler::CommandHandler()
    : scanner(nullptr)
    , detector(nullptr)
    , alertManager(nullptr)
    , bufferPos(0)
    , lastStatsUpdate(0)
    , packetLogging(false)
    , packetsSentThisSecond(0)
    , lastPacketRateReset(0)
{
    memset(buffer, 0, sizeof(buffer));
}

void CommandHandler::begin(WifiScanner* scan, Detector* det, AlertManager* alerts) {
    scanner = scan;
    detector = det;
    alertManager = alerts;
}

void CommandHandler::update() {
    // Read serial data
    while (Serial.available()) {
        char c = Serial.read();

        if (c == '\n' || c == '\r') {
            if (bufferPos > 0) {
                buffer[bufferPos] = '\0';
                processCommand(buffer);
                bufferPos = 0;
            }
        } else if (bufferPos < sizeof(buffer) - 1) {
            buffer[bufferPos++] = c;
        }
    }

    // Periodic stats update
    uint32_t now = millis();
    if (now - lastStatsUpdate >= STATS_UPDATE_INTERVAL_MS) {
        sendStats();
        lastStatsUpdate = now;

        // Send unsent alerts
        if (alertManager) {
            size_t unsentCount;
            Alert* alerts = alertManager->getUnsentAlerts(unsentCount);
            for (size_t i = 0; i < alertManager->getAlertCount(); i++) {
                if (!alerts[i].sent) {
                    sendAlert(alerts[i]);
                }
            }
            alertManager->markAlertsSent();
        }
    }
}

void CommandHandler::processCommand(const char* json) {
    JsonDocument doc;
    DeserializationError error = deserializeJson(doc, json);

    if (error) {
        sendError(-1, -32700, "Parse error");
        return;
    }

    const char* jsonrpc = doc["jsonrpc"];
    if (!jsonrpc || strcmp(jsonrpc, "2.0") != 0) {
        sendError(-1, -32600, "Invalid Request");
        return;
    }

    const char* method = doc["method"];
    if (!method) {
        sendError(-1, -32600, "Missing method");
        return;
    }

    int id = doc["id"] | -1;
    JsonDocument params;
    if (doc["params"].is<JsonObject>()) {
        params = doc["params"];
    }

    handleMethod(method, params, id);
}

void CommandHandler::handleMethod(const char* method, JsonDocument& params, int id) {
    if (strcmp(method, "getStatus") == 0) {
        handleGetStatus(id);
    } else if (strcmp(method, "getConfig") == 0) {
        handleGetConfig(id);
    } else if (strcmp(method, "setConfig") == 0) {
        handleSetConfig(params, id);
    } else if (strcmp(method, "startScan") == 0) {
        handleStartScan(id);
    } else if (strcmp(method, "stopScan") == 0) {
        handleStopScan(id);
    } else if (strcmp(method, "setChannel") == 0) {
        handleSetChannel(params, id);
    } else if (strcmp(method, "getAPs") == 0) {
        handleGetAPs(id);
    } else if (strcmp(method, "getClients") == 0) {
        handleGetClients(id);
    } else if (strcmp(method, "getAlerts") == 0) {
        handleGetAlerts(id);
    } else if (strcmp(method, "clearAlerts") == 0) {
        handleClearAlerts(id);
    } else if (strcmp(method, "addWhitelist") == 0) {
        handleAddWhitelist(params, id);
    } else if (strcmp(method, "removeWhitelist") == 0) {
        handleRemoveWhitelist(params, id);
    } else if (strcmp(method, "getWhitelist") == 0) {
        handleGetWhitelist(id);
    } else if (strcmp(method, "clearWhitelist") == 0) {
        handleClearWhitelist(id);
    } else if (strcmp(method, "getStats") == 0) {
        handleGetStats(id);
    } else if (strcmp(method, "resetStats") == 0) {
        handleResetStats(id);
    } else if (strcmp(method, "saveConfig") == 0) {
        handleSaveConfig(id);
    } else if (strcmp(method, "loadConfig") == 0) {
        handleLoadConfig(id);
    } else if (strcmp(method, "getInfo") == 0) {
        handleGetInfo(id);
    } else if (strcmp(method, "enablePacketLog") == 0) {
        handleEnablePacketLog(id);
    } else if (strcmp(method, "disablePacketLog") == 0) {
        handleDisablePacketLog(id);
    } else if (strcmp(method, "setLed") == 0) {
        handleSetLed(params, id);
    } else {
        sendError(id, -32601, "Method not found");
    }
}

void CommandHandler::handleGetStatus(int id) {
    JsonDocument result;
    result["scanning"] = scanner ? scanner->isScanning() : false;
    result["channel"] = scanner ? scanner->getCurrentChannel() : 0;
    result["apCount"] = scanner ? scanner->getAPCount() : 0;
    result["clientCount"] = scanner ? scanner->getClientCount() : 0;
    result["alertCount"] = alertManager ? alertManager->getAlertCount() : 0;
    result["uptime"] = millis() / 1000;
    result["freeHeap"] = ESP.getFreeHeap();
    sendResponse(id, result);
}

void CommandHandler::handleGetConfig(int id) {
    JsonDocument result;
    if (detector) {
        DetectionConfig& cfg = detector->getConfig();
        result["deauthThreshold"] = cfg.deauthThreshold;
        result["disassocThreshold"] = cfg.disassocThreshold;
        result["beaconFloodThreshold"] = cfg.beaconFloodThreshold;
        result["probeFloodThreshold"] = cfg.probeFloodThreshold;
        result["rssiAnomalyDelta"] = cfg.rssiAnomalyDelta;
        result["karmaResponseThreshold"] = cfg.karmaResponseThreshold;
        result["detectionWindowMs"] = cfg.detectionWindowMs;
        result["seqNumJumpThreshold"] = cfg.seqNumJumpThreshold;
        result["eapolFloodThreshold"] = cfg.eapolFloodThreshold;
        result["apSpamThreshold"] = cfg.apSpamThreshold;
        result["apSpamWindowMs"] = cfg.apSpamWindowMs;
        result["channelDominancePercent"] = cfg.channelDominancePercent;
    }
    sendResponse(id, result);
}

void CommandHandler::handleSetConfig(JsonDocument& params, int id) {
    if (!detector) {
        sendError(id, -32000, "Detector not initialized");
        return;
    }

    DetectionConfig& cfg = detector->getConfig();

    if (params["deauthThreshold"].is<uint16_t>()) {
        cfg.deauthThreshold = params["deauthThreshold"];
    }
    if (params["disassocThreshold"].is<uint16_t>()) {
        cfg.disassocThreshold = params["disassocThreshold"];
    }
    if (params["beaconFloodThreshold"].is<uint16_t>()) {
        cfg.beaconFloodThreshold = params["beaconFloodThreshold"];
    }
    if (params["probeFloodThreshold"].is<uint16_t>()) {
        cfg.probeFloodThreshold = params["probeFloodThreshold"];
    }
    if (params["rssiAnomalyDelta"].is<int8_t>()) {
        cfg.rssiAnomalyDelta = params["rssiAnomalyDelta"];
    }
    if (params["karmaResponseThreshold"].is<uint16_t>()) {
        cfg.karmaResponseThreshold = params["karmaResponseThreshold"];
    }
    if (params["detectionWindowMs"].is<uint32_t>()) {
        cfg.detectionWindowMs = params["detectionWindowMs"];
    }
    if (params["seqNumJumpThreshold"].is<uint16_t>()) {
        cfg.seqNumJumpThreshold = params["seqNumJumpThreshold"];
    }
    if (params["eapolFloodThreshold"].is<uint16_t>()) {
        cfg.eapolFloodThreshold = params["eapolFloodThreshold"];
    }
    if (params["apSpamThreshold"].is<uint16_t>()) {
        cfg.apSpamThreshold = params["apSpamThreshold"];
    }
    if (params["apSpamWindowMs"].is<uint32_t>()) {
        cfg.apSpamWindowMs = params["apSpamWindowMs"];
    }
    if (params["channelDominancePercent"].is<uint8_t>()) {
        cfg.channelDominancePercent = params["channelDominancePercent"];
    }

    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
}

void CommandHandler::handleStartScan(int id) {
    if (scanner) {
        scanner->startScan();
    }
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
    sendStatus();
}

void CommandHandler::handleStopScan(int id) {
    if (scanner) {
        scanner->stopScan();
    }
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
    sendStatus();
}

void CommandHandler::handleSetChannel(JsonDocument& params, int id) {
    if (!scanner) {
        sendError(id, -32000, "Scanner not initialized");
        return;
    }

    int channel = params["channel"] | -1;
    if (channel < 1 || channel > 14) {
        sendError(id, -32602, "Invalid channel (1-14)");
        return;
    }

    scanner->setChannel(channel);
    scanner->enableChannelHopping(false);

    JsonDocument result;
    result["success"] = true;
    result["channel"] = channel;
    sendResponse(id, result);
}

void CommandHandler::handleGetAPs(int id) {
    // Force cleanup of stale entries before returning data
    if (scanner) scanner->cleanupStaleEntries();

    JsonDocument result;
    JsonArray aps = result["aps"].to<JsonArray>();

    if (scanner) {
        AccessPoint* apList = scanner->getAccessPoints();
        size_t count = scanner->getAPCount();

        for (size_t i = 0; i < count && i < 32; i++) {  // Limit to prevent memory issues
            JsonObject ap = aps.add<JsonObject>();

            char macStr[18];
            macToString(apList[i].bssid, macStr);

            ap["bssid"] = macStr;
            ap["ssid"] = apList[i].ssid;
            ap["channel"] = apList[i].channel;
            ap["rssi"] = apList[i].rssi;
            ap["encryption"] = getEncryptionName(apList[i].encryption);
            ap["beaconCount"] = apList[i].beaconCount;
            ap["hidden"] = apList[i].hidden;
            ap["whitelisted"] = apList[i].isWhitelisted;
        }
    }

    result["total"] = scanner ? scanner->getAPCount() : 0;
    sendResponse(id, result);
}

void CommandHandler::handleGetClients(int id) {
    // Force cleanup of stale entries before returning data
    if (scanner) scanner->cleanupStaleEntries();

    JsonDocument result;
    JsonArray clients = result["clients"].to<JsonArray>();

    if (scanner) {
        ScanClient* clientList = scanner->getClients();
        size_t count = scanner->getClientCount();

        for (size_t i = 0; i < count && i < 32; i++) {
            JsonObject client = clients.add<JsonObject>();

            char macStr[18];
            macToString(clientList[i].mac, macStr);

            char bssidStr[18];
            macToString(clientList[i].associatedBssid, bssidStr);

            client["mac"] = macStr;
            client["bssid"] = bssidStr;
            client["rssi"] = clientList[i].rssi;
            client["whitelisted"] = clientList[i].isWhitelisted;

            JsonArray probes = client["probes"].to<JsonArray>();
            for (uint8_t j = 0; j < clientList[i].probeCount; j++) {
                probes.add(clientList[i].probes[j]);
            }
        }
    }

    result["total"] = scanner ? scanner->getClientCount() : 0;
    sendResponse(id, result);
}

void CommandHandler::handleGetAlerts(int id) {
    JsonDocument result;
    JsonArray alertsArr = result["alerts"].to<JsonArray>();

    if (alertManager) {
        Alert* alertList = alertManager->getAlerts();
        size_t count = alertManager->getAlertCount();

        for (size_t i = 0; i < count && i < 20; i++) {
            JsonObject alert = alertsArr.add<JsonObject>();

            char srcStr[18], tgtStr[18];
            macToString(alertList[i].sourceMac, srcStr);
            macToString(alertList[i].targetMac, tgtStr);

            alert["type"] = getAlertTypeName(alertList[i].type);
            alert["severity"] = getSeverityName(alertList[i].severity);
            alert["source"] = srcStr;
            alert["target"] = tgtStr;
            alert["details"] = alertList[i].details;
            alert["count"] = alertList[i].count;
            alert["timestamp"] = alertList[i].timestamp;
        }
    }

    result["total"] = alertManager ? alertManager->getTotalAlerts() : 0;
    sendResponse(id, result);
}

void CommandHandler::handleClearAlerts(int id) {
    if (alertManager) {
        alertManager->clearAlerts();
    }
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
}

void CommandHandler::handleAddWhitelist(JsonDocument& params, int id) {
    const char* macStr = params["mac"];
    if (!macStr) {
        sendError(id, -32602, "Missing mac parameter");
        return;
    }

    uint8_t mac[6];
    if (!parseMac(macStr, mac)) {
        sendError(id, -32602, "Invalid MAC address format");
        return;
    }

    bool success = scanner ? scanner->addToWhitelist(mac) : false;

    JsonDocument result;
    result["success"] = success;
    sendResponse(id, result);
}

void CommandHandler::handleRemoveWhitelist(JsonDocument& params, int id) {
    const char* macStr = params["mac"];
    if (!macStr) {
        sendError(id, -32602, "Missing mac parameter");
        return;
    }

    uint8_t mac[6];
    if (!parseMac(macStr, mac)) {
        sendError(id, -32602, "Invalid MAC address format");
        return;
    }

    bool success = scanner ? scanner->removeFromWhitelist(mac) : false;

    JsonDocument result;
    result["success"] = success;
    sendResponse(id, result);
}

void CommandHandler::handleGetWhitelist(int id) {
    JsonDocument result;
    JsonArray arr = result["whitelist"].to<JsonArray>();

    if (scanner) {
        const uint8_t (*wl)[6] = scanner->getWhitelist();
        size_t count = scanner->getWhitelistCount();
        for (size_t i = 0; i < count; i++) {
            char macStr[18];
            snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X",
                     wl[i][0], wl[i][1], wl[i][2], wl[i][3], wl[i][4], wl[i][5]);
            arr.add(macStr);
        }
    }

    sendResponse(id, result);
}

void CommandHandler::handleClearWhitelist(int id) {
    if (scanner) {
        scanner->clearWhitelist();
    }
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
}

void CommandHandler::handleGetStats(int id) {
    JsonDocument result;

    if (scanner) {
        result["packetsAnalyzed"] = scanner->getPacketsAnalyzed();
        result["beaconsReceived"] = scanner->getBeaconsReceived();
        result["probesReceived"] = scanner->getProbesReceived();
        result["deauthsReceived"] = scanner->getDeauthsReceived();
        result["apCount"] = scanner->getAPCount();
        result["clientCount"] = scanner->getClientCount();
    }

    if (alertManager) {
        result["totalAlerts"] = alertManager->getTotalAlerts();
        result["activeAlerts"] = alertManager->getAlertCount();
    }

    result["uptime"] = millis() / 1000;
    result["freeHeap"] = ESP.getFreeHeap();

    sendResponse(id, result);
}

void CommandHandler::handleResetStats(int id) {
    if (scanner) {
        scanner->resetStats();
    }
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
}

void CommandHandler::handleSaveConfig(int id) {
    bool success = false;
    if (detector) {
        success = storage.saveConfig(detector->getConfig());
    }
    JsonDocument result;
    result["success"] = success;
    sendResponse(id, result);
}

void CommandHandler::handleLoadConfig(int id) {
    DetectionConfig cfg;
    bool success = storage.loadConfig(cfg);
    if (success && detector) {
        detector->setConfig(cfg);
    }
    JsonDocument result;
    result["success"] = success;
    sendResponse(id, result);
}

void CommandHandler::sendResponse(int id, JsonDocument& result) {
    JsonDocument response;
    response["jsonrpc"] = "2.0";
    response["id"] = id;
    response["result"] = result;

    serializeJson(response, Serial);
    Serial.println();
}

void CommandHandler::sendError(int id, int code, const char* message) {
    JsonDocument response;
    response["jsonrpc"] = "2.0";
    response["id"] = id;
    response["error"]["code"] = code;
    response["error"]["message"] = message;

    serializeJson(response, Serial);
    Serial.println();
}

void CommandHandler::sendEvent(const char* event, JsonDocument& data) {
    JsonDocument response;
    response["event"] = event;
    response["data"] = data;

    serializeJson(response, Serial);
    Serial.println();
}

void CommandHandler::sendAlert(const Alert& alert) {
    JsonDocument data;

    char srcStr[18], tgtStr[18];
    macToString(alert.sourceMac, srcStr);
    macToString(alert.targetMac, tgtStr);

    data["type"] = getAlertTypeName(alert.type);
    data["severity"] = getSeverityName(alert.severity);
    data["source"] = srcStr;
    data["target"] = tgtStr;
    data["details"] = alert.details;
    data["count"] = alert.count;
    data["timestamp"] = alert.timestamp;

    sendEvent("alert", data);
}

void CommandHandler::sendAPUpdate(const AccessPoint& ap) {
    JsonDocument data;

    char macStr[18];
    macToString(ap.bssid, macStr);

    data["bssid"] = macStr;
    data["ssid"] = ap.ssid;
    data["channel"] = ap.channel;
    data["rssi"] = ap.rssi;
    data["encryption"] = getEncryptionName(ap.encryption);
    data["hidden"] = ap.hidden;

    sendEvent("ap", data);
}

void CommandHandler::sendClientUpdate(const ScanClient& client) {
    JsonDocument data;

    char macStr[18], bssidStr[18];
    macToString(client.mac, macStr);
    macToString(client.associatedBssid, bssidStr);

    data["mac"] = macStr;
    data["bssid"] = bssidStr;
    data["rssi"] = client.rssi;

    JsonArray probes = data["probes"].to<JsonArray>();
    for (uint8_t i = 0; i < client.probeCount; i++) {
        probes.add(client.probes[i]);
    }

    sendEvent("client", data);
}

void CommandHandler::sendStats() {
    JsonDocument data;

    if (scanner) {
        data["packetsAnalyzed"] = scanner->getPacketsAnalyzed();
        data["apCount"] = scanner->getAPCount();
        data["clientCount"] = scanner->getClientCount();
    }

    if (alertManager) {
        data["alertsTotal"] = alertManager->getTotalAlerts();
    }

    data["uptime"] = millis() / 1000;
    data["freeHeap"] = ESP.getFreeHeap();

    // Channel activity data
    const ChannelActivity* channels = detector->getChannelActivity();
    JsonArray chArray = data["channels"].to<JsonArray>();
    for (int i = 0; i < 14; i++) {
        if (channels[i].packetCount > 0) {
            JsonObject ch = chArray.add<JsonObject>();
            ch["ch"] = channels[i].channel;
            ch["packets"] = channels[i].packetCount;
        }
    }
    // Reset counters so next stats cycle shows fresh activity
    detector->resetChannelActivity();

    sendEvent("stats", data);

    // Also send status (scanning state + current channel) with each stats cycle
    sendStatus();
}

void CommandHandler::sendStatus() {
    JsonDocument data;
    data["scanning"] = scanner ? scanner->isScanning() : false;
    data["channel"] = scanner ? scanner->getCurrentChannel() : 0;
    sendEvent("status", data);
}

void CommandHandler::handleGetInfo(int id) {
    JsonDocument result;
    result["firmware"] = FIRMWARE_ID;
    result["version"] = FIRMWARE_VERSION;

    JsonArray features = result["features"].to<JsonArray>();
    features.add("deauth");
    features.add("disassoc");
    features.add("beacon_flood");
    features.add("evil_twin");
    features.add("karma");
    features.add("pmkid");
    features.add("hidden_ssid");
    features.add("signal_anomaly");
    features.add("mac_spoofing");
    features.add("handshake_capture");

    sendResponse(id, result);
}

bool CommandHandler::parseMac(const char* str, uint8_t* mac) {
    if (strlen(str) != 17) return false;

    int values[6];
    if (sscanf(str, "%x:%x:%x:%x:%x:%x",
               &values[0], &values[1], &values[2],
               &values[3], &values[4], &values[5]) != 6) {
        return false;
    }

    for (int i = 0; i < 6; i++) {
        if (values[i] < 0 || values[i] > 255) return false;
        mac[i] = (uint8_t)values[i];
    }

    return true;
}

void CommandHandler::macToString(const uint8_t* mac, char* str) {
    sprintf(str, "%02X:%02X:%02X:%02X:%02X:%02X",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void CommandHandler::handleEnablePacketLog(int id) {
    packetLogging = true;
    packetsSentThisSecond = 0;
    lastPacketRateReset = millis();
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
}

void CommandHandler::handleDisablePacketLog(int id) {
    packetLogging = false;
    JsonDocument result;
    result["success"] = true;
    sendResponse(id, result);
}

void CommandHandler::handleSetLed(JsonDocument& params, int id) {
    if (params.containsKey("enabled")) {
        ledController.setEnabled(params["enabled"].as<bool>());
    }
    JsonDocument result;
    result["success"] = true;
    result["enabled"] = ledController.isEnabled();
    sendResponse(id, result);
}

static const char* getFrameTypeName(uint8_t type) {
    switch (type) {
        case 0: return "MGMT";
        case 1: return "CTRL";
        case 2: return "DATA";
        default: return "?";
    }
}

static const char* getSubtypeName(uint8_t type, uint8_t subtype) {
    if (type == 0) { // Management
        switch (subtype) {
            case 0: return "ASSOC_REQ";
            case 1: return "ASSOC_RESP";
            case 4: return "PROBE_REQ";
            case 5: return "PROBE_RESP";
            case 8: return "BEACON";
            case 10: return "DISASSOC";
            case 11: return "AUTH";
            case 12: return "DEAUTH";
            case 13: return "ACTION";
            default: return "OTHER";
        }
    }
    if (type == 2) { // Data
        switch (subtype) {
            case 0: return "DATA";
            case 4: return "NULL";
            case 8: return "QOS";
            default: return "OTHER";
        }
    }
    return "OTHER";
}

void CommandHandler::sendPacket(uint8_t type, uint8_t subtype, const uint8_t* src,
                                const uint8_t* dst, const uint8_t* bssid,
                                int8_t rssi, uint8_t channel, uint16_t size) {
    if (!packetLogging) return;

    // Rate limiting
    uint32_t now = millis();
    if (now - lastPacketRateReset >= 1000) {
        packetsSentThisSecond = 0;
        lastPacketRateReset = now;
    }
    if (packetsSentThisSecond >= MAX_PACKETS_PER_SECOND) return;
    packetsSentThisSecond++;

    JsonDocument data;
    data["timestamp"] = now;
    data["type"] = getFrameTypeName(type);
    data["subtype"] = getSubtypeName(type, subtype);

    char macStr[18];
    if (src) {
        macToString(src, macStr);
        data["src"] = macStr;
    }
    if (dst) {
        macToString(dst, macStr);
        data["dst"] = macStr;
    }
    if (bssid) {
        macToString(bssid, macStr);
        data["bssid"] = macStr;
    }

    data["rssi"] = rssi;
    data["channel"] = channel;
    data["size"] = size;

    sendEvent("packet", data);
}
