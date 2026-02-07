#include "alert_manager.h"
#include <cstring>
#include <Arduino.h>

// Global instance
AlertManager alertManager;

AlertManager::AlertManager()
    : alertCount(0)
    , alertHead(0)
    , totalAlerts(0)
    , minSeverity(AlertSeverity::SEV_LOW)
{
    memset(alerts, 0, sizeof(alerts));
    memset(alertsByType, 0, sizeof(alertsByType));
    memset(alertsBySeverity, 0, sizeof(alertsBySeverity));
}

void AlertManager::createAlert(AlertType type, AlertSeverity severity,
                                const uint8_t* source, const uint8_t* target,
                                const char* details, uint32_t count) {
    // Check severity filter
    if (severity < minSeverity) return;

    // Check for similar recent alert (deduplication)
    Alert* existing = findSimilarAlert(type, source, target);
    if (existing) {
        existing->count += count;
        existing->timestamp = millis();
        existing->sent = false;  // Re-send updated alert
        return;
    }

    // Create new alert
    Alert* alert = &alerts[alertHead];
    alert->type = type;
    alert->severity = severity;

    if (source) {
        memcpy(alert->sourceMac, source, 6);
    } else {
        memset(alert->sourceMac, 0, 6);
    }

    if (target) {
        memcpy(alert->targetMac, target, 6);
    } else {
        memset(alert->targetMac, 0, 6);
    }

    if (details) {
        strncpy(alert->details, details, sizeof(alert->details) - 1);
        alert->details[sizeof(alert->details) - 1] = '\0';
    } else {
        alert->details[0] = '\0';
    }

    alert->timestamp = millis();
    alert->count = count;
    alert->sent = false;

    // Update ring buffer
    alertHead = (alertHead + 1) % MAX_ALERTS_BUFFER;
    if (alertCount < MAX_ALERTS_BUFFER) {
        alertCount++;
    }

    // Update statistics
    totalAlerts++;
    if ((uint8_t)type < 13) {
        alertsByType[(uint8_t)type]++;
    }
    if ((uint8_t)severity < 4) {
        alertsBySeverity[(uint8_t)severity]++;
    }
}

Alert* AlertManager::findSimilarAlert(AlertType type, const uint8_t* source, const uint8_t* target) {
    uint32_t now = millis();

    for (size_t i = 0; i < alertCount; i++) {
        Alert* alert = &alerts[i];

        // Check if within dedup window
        if (now - alert->timestamp > DEDUP_WINDOW_MS) continue;

        // Check if same type
        if (alert->type != type) continue;

        // Check if same source
        if (source) {
            if (memcmp(alert->sourceMac, source, 6) != 0) continue;
        }

        // Check if same target
        if (target) {
            if (memcmp(alert->targetMac, target, 6) != 0) continue;
        }

        return alert;
    }

    return nullptr;
}

Alert* AlertManager::getUnsentAlerts(size_t& count) {
    count = 0;

    // Count unsent alerts
    for (size_t i = 0; i < alertCount; i++) {
        if (!alerts[i].sent) {
            count++;
        }
    }

    // Return pointer to alerts array (caller will iterate)
    return alerts;
}

void AlertManager::markAlertsSent() {
    for (size_t i = 0; i < alertCount; i++) {
        alerts[i].sent = true;
    }
}

uint32_t AlertManager::getAlertsByType(AlertType type) const {
    if ((uint8_t)type < 13) {
        return alertsByType[(uint8_t)type];
    }
    return 0;
}

uint32_t AlertManager::getAlertsBySeverity(AlertSeverity severity) const {
    if ((uint8_t)severity < 4) {
        return alertsBySeverity[(uint8_t)severity];
    }
    return 0;
}

void AlertManager::clearAlerts() {
    alertCount = 0;
    alertHead = 0;
    memset(alerts, 0, sizeof(alerts));
}

void AlertManager::clearOldAlerts(uint32_t maxAgeMs) {
    uint32_t now = millis();

    size_t writeIdx = 0;
    for (size_t readIdx = 0; readIdx < alertCount; readIdx++) {
        if (now - alerts[readIdx].timestamp <= maxAgeMs) {
            if (writeIdx != readIdx) {
                alerts[writeIdx] = alerts[readIdx];
            }
            writeIdx++;
        }
    }

    alertCount = writeIdx;
    alertHead = alertCount % MAX_ALERTS_BUFFER;
}

void AlertManager::setSeverityFilter(AlertSeverity minSev) {
    minSeverity = minSev;
}
