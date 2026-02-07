#include <Arduino.h>
#include "config.h"
#include "wifi_scanner.h"
#include "detector.h"
#include "alert_manager.h"
#include "command_handler.h"
#include "storage.h"
#include "led_controller.h"

void setup() {
    // Initialize serial communication
    Serial.begin(SERIAL_BAUD_RATE);
    while (!Serial && millis() < 3000) {
        delay(10);
    }

    Serial.println();
    Serial.println(F("================================="));
    Serial.println(F("  Sanctum ESP - WiFi Security"));
    Serial.println(F("  Monitor v1.0"));
    Serial.println(F("================================="));
    Serial.println();

    // Initialize storage
    Serial.print(F("[*] Initializing storage... "));
    if (storage.begin()) {
        Serial.println(F("OK"));
    } else {
        Serial.println(F("FAILED"));
    }

    // Load saved configuration
    DetectionConfig savedConfig;
    if (storage.loadConfig(savedConfig)) {
        Serial.println(F("[*] Loaded saved configuration"));
        detector.setConfig(savedConfig);
    } else {
        Serial.println(F("[*] Using default configuration"));
    }

    // Initialize WiFi scanner
    Serial.print(F("[*] Initializing WiFi scanner... "));
    if (wifiScanner.begin()) {
        Serial.println(F("OK"));
    } else {
        Serial.println(F("FAILED"));
        while (1) delay(1000);
    }

    // Initialize LED controller
    ledController.begin();

    // Connect components
    wifiScanner.setDetector(&detector);
    wifiScanner.setCommandHandler(&commandHandler);
    detector.begin(&wifiScanner, &alertManager);
    commandHandler.begin(&wifiScanner, &detector, &alertManager);

    // Print initial status
    Serial.println();
    Serial.println(F("[*] System ready"));
    Serial.print(F("[*] Free heap: "));
    Serial.print(ESP.getFreeHeap());
    Serial.println(F(" bytes"));
    Serial.println();
    Serial.println(F("[*] Waiting for commands via Serial (JSON-RPC 2.0)"));
    Serial.println(F("[*] Send {\"jsonrpc\":\"2.0\",\"method\":\"startScan\",\"id\":1} to start"));
    Serial.println();

    // Send ready event
    JsonDocument readyData;
    readyData["event"] = "ready";
    readyData["data"]["firmware"] = FIRMWARE_ID;
    readyData["data"]["version"] = FIRMWARE_VERSION;
    JsonArray features = readyData["data"]["features"].to<JsonArray>();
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
    serializeJson(readyData, Serial);
    Serial.println();
}

void loop() {
    // Process serial commands
    commandHandler.update();

    // Update WiFi scanner (channel hopping, etc.)
    wifiScanner.update();

    // Update detector (periodic checks, cleanup)
    detector.update();

    // Update LED based on highest active threat severity
    AlertSeverity highestSeverity = AlertSeverity::SEV_LOW;
    size_t alertCount = alertManager.getAlertCount();
    if (alertCount > 0) {
        Alert* alerts = alertManager.getAlerts();
        for (size_t i = 0; i < alertCount; i++) {
            if (alerts[i].severity > highestSeverity) {
                highestSeverity = alerts[i].severity;
            }
        }
    }
    ledController.setThreatLevel(highestSeverity);
    ledController.update();

    // Small delay to prevent watchdog issues
    delay(1);
}
