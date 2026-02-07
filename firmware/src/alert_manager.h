#ifndef ALERT_MANAGER_H
#define ALERT_MANAGER_H

#include <cstdint>
#include "config.h"

// Alert structure
struct Alert {
    AlertType type;
    AlertSeverity severity;
    uint8_t sourceMac[6];
    uint8_t targetMac[6];
    char details[64];
    uint32_t timestamp;
    uint32_t count;
    bool sent;  // Whether this alert has been sent to the UI
};

class AlertManager {
public:
    AlertManager();

    // Create alerts
    void createAlert(AlertType type, AlertSeverity severity,
                     const uint8_t* source, const uint8_t* target,
                     const char* details, uint32_t count = 1);

    // Get alerts for sending
    Alert* getUnsentAlerts(size_t& count);
    void markAlertsSent();

    // Get all alerts
    Alert* getAlerts() { return alerts; }
    size_t getAlertCount() const { return alertCount; }

    // Statistics
    uint32_t getTotalAlerts() const { return totalAlerts; }
    uint32_t getAlertsByType(AlertType type) const;
    uint32_t getAlertsBySeverity(AlertSeverity severity) const;

    // Clear alerts
    void clearAlerts();
    void clearOldAlerts(uint32_t maxAgeMs);

    // Configuration
    void setSeverityFilter(AlertSeverity minSeverity);
    AlertSeverity getSeverityFilter() const { return minSeverity; }

private:
    // Check if similar alert exists recently (to avoid spam)
    Alert* findSimilarAlert(AlertType type, const uint8_t* source, const uint8_t* target);

    // Alert storage
    Alert alerts[MAX_ALERTS_BUFFER];
    size_t alertCount;
    size_t alertHead;  // Ring buffer head

    // Statistics
    uint32_t totalAlerts;
    uint32_t alertsByType[13];   // One for each AlertType
    uint32_t alertsBySeverity[4]; // One for each AlertSeverity

    // Configuration
    AlertSeverity minSeverity;

    // Deduplication window
    static constexpr uint32_t DEDUP_WINDOW_MS = 3000;
};

// Global alert manager instance
extern AlertManager alertManager;

#endif // ALERT_MANAGER_H
