#include "detector.h"
#include "wifi_scanner.h"
#include "alert_manager.h"
#include <cstring>
#include <lwip/def.h>
#include <Arduino.h>

// Global instance
Detector detector;

Detector::Detector()
    : scanner(nullptr)
    , alertManager(nullptr)
    , deauthEntryCount(0)
    , beaconTrackerCount(0)
    , probeRespTrackerCount(0)
    , eapolTrackerCount(0)
    , probeReqTrackerCount(0)
    , newAPCount(0)
    , newAPWindowStart(0)
    , lastCleanup(0)
    , lastEvilTwinCheck(0)
    , lastRogueAPCheck(0)
    , lastChannelAnalysis(0)
{
    memset(deauthEntries, 0, sizeof(deauthEntries));
    memset(beaconTrackers, 0, sizeof(beaconTrackers));
    memset(probeRespTrackers, 0, sizeof(probeRespTrackers));
    memset(eapolTrackers, 0, sizeof(eapolTrackers));
    memset(probeReqTrackers, 0, sizeof(probeReqTrackers));
    memset(channelActivity, 0, sizeof(channelActivity));

    // Initialize channel activity
    for (int i = 0; i < 14; i++) {
        channelActivity[i].channel = i + 1;
    }
}

void Detector::begin(WifiScanner* scan, AlertManager* alerts) {
    scanner = scan;
    alertManager = alerts;
}

void Detector::setConfig(const DetectionConfig& cfg) {
    config = cfg;
}

void Detector::update() {
    uint32_t now = millis();

    // Periodic cleanup
    if (now - lastCleanup >= CLEANUP_INTERVAL_MS) {
        cleanupTrackers();
        lastCleanup = now;
    }

    // Periodic evil twin check
    if (now - lastEvilTwinCheck >= EVIL_TWIN_CHECK_INTERVAL_MS) {
        checkForEvilTwins();
        lastEvilTwinCheck = now;
    }

    // Periodic rogue AP check
    if (now - lastRogueAPCheck >= ROGUE_AP_CHECK_INTERVAL_MS) {
        checkForRogueAPs();
        lastRogueAPCheck = now;
    }

    // Periodic channel analysis
    if (now - lastChannelAnalysis >= CHANNEL_ANALYSIS_INTERVAL_MS) {
        analyzeChannelActivity();
        lastChannelAnalysis = now;
    }
}

void Detector::onDeauth(const uint8_t* source, const uint8_t* target, uint16_t reason, int8_t rssi) {
    // Skip if source is whitelisted
    if (scanner && scanner->isWhitelisted(source)) return;

    DeauthEntry* entry = findOrCreateDeauthEntry(source, target);
    if (!entry) return;

    entry->count++;
    entry->lastSeen = millis();

    // Check threshold
    uint32_t elapsed = entry->lastSeen - entry->firstSeen;
    if (elapsed == 0) elapsed = 1;

    float rate = (float)entry->count / ((float)elapsed / 1000.0f);

    if (entry->count >= config.deauthThreshold) {
        char details[64];
        snprintf(details, sizeof(details), "reason=%d rate=%.1f/s", reason, rate);

        alertManager->createAlert(
            AlertType::DEAUTH_ATTACK,
            AlertSeverity::SEV_HIGH,
            source, target, details, entry->count
        );
    }
}

void Detector::onDisassoc(const uint8_t* source, const uint8_t* target, uint16_t reason, int8_t rssi) {
    // Skip if source is whitelisted
    if (scanner && scanner->isWhitelisted(source)) return;

    DeauthEntry* entry = findOrCreateDeauthEntry(source, target);
    if (!entry) return;

    entry->count++;
    entry->lastSeen = millis();

    if (entry->count >= config.disassocThreshold) {
        char details[64];
        snprintf(details, sizeof(details), "reason=%d", reason);

        alertManager->createAlert(
            AlertType::DISASSOC_ATTACK,
            AlertSeverity::SEV_HIGH,
            source, target, details, entry->count
        );
    }
}

void Detector::onBeacon(const uint8_t* bssid, const char* ssid, uint8_t channel,
                        int8_t rssi, EncryptionType enc, bool hidden) {
    // Track channel activity
    if (channel >= 1 && channel <= 14) {
        channelActivity[channel - 1].packetCount++;
        channelActivity[channel - 1].lastActivity = millis();
    }

    // AP spam detection: track rate of new BSSIDs appearing
    if (scanner) {
        // Check if this BSSID is new (not yet in AP list means it's newly discovered)
        AccessPoint* existing = scanner->findAP(bssid);
        if (!existing) {
            uint32_t now = millis();
            // Reset window if expired
            if (now - newAPWindowStart > config.detectionWindowMs) {
                newAPCount = 0;
                newAPWindowStart = now;
            }
            newAPCount++;

            // If many new APs appear in one window, it's likely AP spam (mdk4 etc.)
            if (newAPCount >= 10 && alertManager) {
                uint32_t elapsed = now - newAPWindowStart;
                if (elapsed == 0) elapsed = 1;
                float rate = (float)newAPCount / ((float)elapsed / 1000.0f);

                char details[64];
                snprintf(details, sizeof(details), "AP spam: %lu new APs (%.1f/s)",
                         (unsigned long)newAPCount, rate);

                alertManager->createAlert(
                    AlertType::BEACON_FLOOD,
                    AlertSeverity::SEV_HIGH,
                    bssid, nullptr, details, newAPCount
                );
            }
        }
    }

    // Hidden SSID detection
    if (hidden && alertManager) {
        alertManager->createAlert(
            AlertType::HIDDEN_SSID,
            AlertSeverity::SEV_LOW,
            bssid, nullptr, "Hidden SSID detected", 1
        );
    }

    // Beacon flood detection (per-BSSID)
    detectBeaconFlood(bssid);
}

void Detector::onProbeRequest(const uint8_t* source, const char* ssid, int8_t rssi) {
    if (scanner && scanner->isWhitelisted(source)) return;
    detectProbeFlood(source);
}

void Detector::onProbeResponse(const uint8_t* bssid, const char* ssid, int8_t rssi) {
    // Karma attack detection - AP responding to many different SSIDs
    detectKarmaAttack(bssid, ssid);
}

void Detector::onEAPOL(const uint8_t* source, const uint8_t* dest,
                       const uint8_t* data, uint16_t len, int8_t rssi) {
    // Determine which is client and which is AP based on frame content
    // First message of 4-way handshake comes from AP
    if (len < sizeof(EAPOLHeader) + sizeof(EAPOLKey)) return;

    const EAPOLKey* key = (const EAPOLKey*)(data + sizeof(EAPOLHeader));
    uint16_t keyInfo = ntohs(key->keyInfo);

    // Check for PMKID in first message (key info indicates M1)
    bool isM1 = (keyInfo & 0x0008) != 0;  // Pairwise bit set
    bool hasKeyData = ntohs(key->keyDataLength) > 0;

    if (isM1 && hasKeyData) {
        // First message with key data - could contain PMKID
        detectPMKIDAttack(dest, source, data, len);
    }

    // Track EAPOL frames for handshake capture detection
    detectHandshakeCapture(source, dest);
}

void Detector::onDataFrame(const uint8_t* source, const uint8_t* dest,
                           const uint8_t* bssid, uint16_t seqNum, int8_t rssi) {
    // Update client information
    if (scanner) {
        ScanClient* client = scanner->findClient(source);
        if (client) {
            // MAC spoofing detection via sequence number analysis
            if (client->lastSeqNum != 0) {
                detectMacSpoofing(source, seqNum, false);
            }
            client->lastSeqNum = seqNum;

            // Signal strength anomaly
            if (client->lastRssi != 0) {
                detectSignalAnomaly(source, rssi, client->lastRssi, false);
            }
            client->lastRssi = rssi;
        }
    }
}

void Detector::detectBeaconFlood(const uint8_t* bssid) {
    BeaconTracker* tracker = findOrCreateBeaconTracker(bssid);
    if (!tracker) return;

    uint32_t now = millis();
    tracker->count++;

    // Calculate rate over the window
    uint32_t elapsed = now - tracker->windowStart;
    if (elapsed >= config.detectionWindowMs) {
        float rate = (float)tracker->count / ((float)elapsed / 1000.0f);

        if (rate >= config.beaconFloodThreshold) {
            alertManager->createAlert(
                AlertType::BEACON_FLOOD,
                AlertSeverity::SEV_MEDIUM,
                bssid, nullptr, "Excessive beacon rate", tracker->count
            );
        }

        // Reset window
        tracker->count = 0;
        tracker->windowStart = now;
    }
}

void Detector::detectKarmaAttack(const uint8_t* bssid, const char* ssid) {
    if (!ssid || ssid[0] == '\0') return;

    ProbeResponseTracker* tracker = findOrCreateProbeResponseTracker(bssid);
    if (!tracker) return;

    uint32_t now = millis();

    // Check if window expired
    if (now - tracker->windowStart > config.detectionWindowMs * 5) {
        tracker->ssidCount = 0;
        tracker->windowStart = now;
    }

    // Check if this SSID is already tracked
    for (uint8_t i = 0; i < tracker->ssidCount; i++) {
        if (strcmp(tracker->ssids[i], ssid) == 0) {
            return;  // Already tracked
        }
    }

    // Add new SSID
    if (tracker->ssidCount < 10) {
        strncpy(tracker->ssids[tracker->ssidCount], ssid, MAX_SSID_LENGTH);
        tracker->ssidCount++;
    }

    // Check for Karma attack (AP responding to many different SSIDs)
    if (tracker->ssidCount >= config.karmaResponseThreshold) {
        char details[64];
        snprintf(details, sizeof(details), "Responded to %d different SSIDs", tracker->ssidCount);

        alertManager->createAlert(
            AlertType::KARMA_ATTACK,
            AlertSeverity::SEV_CRITICAL,
            bssid, nullptr, details, tracker->ssidCount
        );
    }
}

void Detector::detectPMKIDAttack(const uint8_t* clientMac, const uint8_t* apMac,
                                  const uint8_t* data, uint16_t len) {
    // Look for PMKID in RSN PMKID-List in key data
    // This is a simplified check - real implementation would parse the full key data

    EAPOLTracker* tracker = findOrCreateEAPOLTracker(clientMac, apMac);
    if (!tracker) return;

    // Mark that we saw potential PMKID
    tracker->hasPMKID = true;

    alertManager->createAlert(
        AlertType::PMKID_ATTACK,
        AlertSeverity::SEV_HIGH,
        apMac, clientMac, "PMKID capture attempt detected", 1
    );
}

void Detector::detectHandshakeCapture(const uint8_t* clientMac, const uint8_t* apMac) {
    EAPOLTracker* tracker = findOrCreateEAPOLTracker(clientMac, apMac);
    if (!tracker) return;

    uint32_t now = millis();
    tracker->count++;

    // Check for excessive EAPOL frames (could indicate capture attempt)
    uint32_t elapsed = now - tracker->windowStart;
    if (elapsed >= config.detectionWindowMs) {
        float rate = (float)tracker->count / ((float)elapsed / 1000.0f);

        if (rate >= config.eapolFloodThreshold) {
            alertManager->createAlert(
                AlertType::HANDSHAKE_CAPTURE,
                AlertSeverity::SEV_HIGH,
                apMac, clientMac, "Possible handshake capture", tracker->count
            );
        }

        // Reset window
        tracker->count = 0;
        tracker->windowStart = now;
    }
}

void Detector::detectMacSpoofing(const uint8_t* mac, uint16_t seqNum, bool isAP) {
    uint16_t lastSeqNum = 0;

    if (isAP && scanner) {
        AccessPoint* ap = scanner->findAP(mac);
        if (ap) lastSeqNum = ap->lastSeqNum;
    } else if (scanner) {
        ScanClient* client = scanner->findClient(mac);
        if (client) lastSeqNum = client->lastSeqNum;
    }

    if (lastSeqNum == 0) return;

    // Calculate sequence number difference
    int32_t seqDiff = seqNum - lastSeqNum;
    if (seqDiff < 0) seqDiff += 4096;  // Handle 12-bit wrap-around

    // Large jumps might indicate multiple devices using same MAC
    if (seqDiff > config.seqNumJumpThreshold && seqDiff < 4000) {
        char details[64];
        snprintf(details, sizeof(details), "SeqNum jump: %d -> %d", lastSeqNum, seqNum);

        alertManager->createAlert(
            AlertType::MAC_SPOOFING,
            AlertSeverity::SEV_MEDIUM,
            mac, nullptr, details, 1
        );
    }
}

void Detector::detectSignalAnomaly(const uint8_t* mac, int8_t currentRssi,
                                    int8_t lastRssi, bool isAP) {
    int8_t delta = currentRssi - lastRssi;
    if (delta < 0) delta = -delta;

    if (delta >= config.rssiAnomalyDelta) {
        char details[64];
        snprintf(details, sizeof(details), "RSSI change: %ddBm -> %ddBm", lastRssi, currentRssi);

        alertManager->createAlert(
            AlertType::SIGNAL_ANOMALY,
            AlertSeverity::SEV_LOW,
            mac, nullptr, details, 1
        );
    }
}

bool Detector::isBeaconFlooding(const uint8_t* bssid) {
    for (size_t i = 0; i < beaconTrackerCount; i++) {
        if (memcmp(beaconTrackers[i].bssid, bssid, 6) == 0) {
            uint32_t elapsed = millis() - beaconTrackers[i].windowStart;
            if (elapsed == 0) elapsed = 1;
            float rate = (float)beaconTrackers[i].count / ((float)elapsed / 1000.0f);
            return rate >= config.beaconFloodThreshold;
        }
    }
    return false;
}

void Detector::checkForEvilTwins() {
    if (!scanner || !alertManager) return;

    AccessPoint* aps = scanner->getAccessPoints();
    size_t apCount = scanner->getAPCount();

    // Compare all APs with same SSID
    for (size_t i = 0; i < apCount; i++) {
        if (aps[i].ssid[0] == '\0') continue;
        if (aps[i].isWhitelisted) continue;
        // Skip APs with too few beacons (likely from beacon flood)
        if (aps[i].beaconCount < 2) continue;
        // Skip APs that are actively beacon flooding
        if (isBeaconFlooding(aps[i].bssid)) continue;

        for (size_t j = i + 1; j < apCount; j++) {
            if (aps[j].ssid[0] == '\0') continue;
            if (aps[j].isWhitelisted) continue;
            if (aps[j].beaconCount < 3) continue;
            if (isBeaconFlooding(aps[j].bssid)) continue;

            // Same SSID, different BSSID = potential Evil Twin
            if (strcmp(aps[i].ssid, aps[j].ssid) == 0) {
                // Check if encryption differs (stronger indicator)
                bool encryptionDiffers = (aps[i].encryption != aps[j].encryption);

                char details[64];
                snprintf(details, sizeof(details), "SSID='%s' enc=%s/%s",
                        aps[i].ssid,
                        getEncryptionName(aps[i].encryption),
                        getEncryptionName(aps[j].encryption));

                alertManager->createAlert(
                    AlertType::EVIL_TWIN,
                    encryptionDiffers ? AlertSeverity::SEV_CRITICAL : AlertSeverity::SEV_HIGH,
                    aps[i].bssid, aps[j].bssid, details, 1
                );
            }
        }
    }
}

void Detector::detectProbeFlood(const uint8_t* source) {
    ProbeRequestTracker* tracker = findOrCreateProbeReqTracker(source);
    if (!tracker) return;

    uint32_t now = millis();
    tracker->count++;

    uint32_t elapsed = now - tracker->windowStart;
    if (elapsed >= config.detectionWindowMs) {
        float rate = (float)tracker->count / ((float)elapsed / 1000.0f);

        if (rate >= config.probeFloodThreshold) {
            char details[64];
            snprintf(details, sizeof(details), "%.1f probes/s", rate);

            alertManager->createAlert(
                AlertType::PROBE_FLOOD,
                AlertSeverity::SEV_MEDIUM,
                source, nullptr, details, tracker->count
            );
        }

        tracker->count = 0;
        tracker->windowStart = now;
    }
}

ProbeRequestTracker* Detector::findOrCreateProbeReqTracker(const uint8_t* source) {
    for (size_t i = 0; i < probeReqTrackerCount; i++) {
        if (memcmp(probeReqTrackers[i].sourceMac, source, 6) == 0) {
            return &probeReqTrackers[i];
        }
    }

    if (probeReqTrackerCount < MAX_PROBE_REQ_TRACKERS) {
        ProbeRequestTracker* tracker = &probeReqTrackers[probeReqTrackerCount++];
        memcpy(tracker->sourceMac, source, 6);
        tracker->count = 0;
        tracker->windowStart = millis();
        return tracker;
    }

    return nullptr;
}

void Detector::checkForRogueAPs() {
    if (!scanner || !alertManager) return;

    // Only check if whitelist has entries (otherwise everything would be rogue)
    if (scanner->getWhitelistCount() == 0) return;

    AccessPoint* aps = scanner->getAccessPoints();
    size_t apCount = scanner->getAPCount();

    for (size_t i = 0; i < apCount; i++) {
        if (aps[i].isWhitelisted) continue;
        if (aps[i].ssid[0] == '\0') continue;
        // Require a few beacons to avoid alerting on transient frames
        if (aps[i].beaconCount < 2) continue;

        char details[64];
        snprintf(details, sizeof(details), "SSID='%s' ch=%d", aps[i].ssid, aps[i].channel);

        alertManager->createAlert(
            AlertType::ROGUE_AP,
            AlertSeverity::SEV_MEDIUM,
            aps[i].bssid, nullptr, details, 1
        );
    }
}

void Detector::analyzeChannelActivity() {
    if (!alertManager) return;

    uint32_t totalActivity = 0;
    uint8_t activeChannels = 0;
    uint8_t dominantChannel = 0;
    uint32_t maxActivity = 0;

    for (int i = 0; i < 14; i++) {
        if (channelActivity[i].packetCount > 0) {
            totalActivity += channelActivity[i].packetCount;
            activeChannels++;
            if (channelActivity[i].packetCount > maxActivity) {
                maxActivity = channelActivity[i].packetCount;
                dominantChannel = channelActivity[i].channel;
            }
        }
    }

    // Need at least 2 active channels and meaningful activity to detect anomaly
    if (activeChannels >= 2 && totalActivity >= 50) {
        float dominance = (float)maxActivity / (float)totalActivity;
        if (dominance > 0.80f) {
            char details[64];
            snprintf(details, sizeof(details), "Ch %d: %.0f%% of traffic (%lu pkts)",
                     dominantChannel, dominance * 100.0f, (unsigned long)maxActivity);

            uint8_t chMac[6] = {0, 0, 0, 0, 0, dominantChannel};
            alertManager->createAlert(
                AlertType::CHANNEL_ANOMALY,
                AlertSeverity::SEV_LOW,
                chMac, nullptr, details, maxActivity
            );
        }
    }
}

void Detector::resetChannelActivity() {
    for (int i = 0; i < 14; i++) {
        channelActivity[i].packetCount = 0;
    }
}

DeauthEntry* Detector::findOrCreateDeauthEntry(const uint8_t* source, const uint8_t* target) {
    // Find existing
    for (size_t i = 0; i < deauthEntryCount; i++) {
        if (memcmp(deauthEntries[i].sourceMac, source, 6) == 0 &&
            memcmp(deauthEntries[i].targetMac, target, 6) == 0) {
            return &deauthEntries[i];
        }
    }

    // Create new
    if (deauthEntryCount < MAX_DEAUTH_ENTRIES) {
        DeauthEntry* entry = &deauthEntries[deauthEntryCount++];
        memcpy(entry->sourceMac, source, 6);
        memcpy(entry->targetMac, target, 6);
        entry->count = 0;
        entry->firstSeen = millis();
        entry->lastSeen = entry->firstSeen;
        return entry;
    }

    // Reuse oldest entry
    uint32_t oldestTime = UINT32_MAX;
    DeauthEntry* oldest = nullptr;
    for (size_t i = 0; i < deauthEntryCount; i++) {
        if (deauthEntries[i].lastSeen < oldestTime) {
            oldestTime = deauthEntries[i].lastSeen;
            oldest = &deauthEntries[i];
        }
    }

    if (oldest) {
        memcpy(oldest->sourceMac, source, 6);
        memcpy(oldest->targetMac, target, 6);
        oldest->count = 0;
        oldest->firstSeen = millis();
        oldest->lastSeen = oldest->firstSeen;
    }

    return oldest;
}

BeaconTracker* Detector::findOrCreateBeaconTracker(const uint8_t* bssid) {
    for (size_t i = 0; i < beaconTrackerCount; i++) {
        if (memcmp(beaconTrackers[i].bssid, bssid, 6) == 0) {
            return &beaconTrackers[i];
        }
    }

    if (beaconTrackerCount < MAX_BEACON_TRACKERS) {
        BeaconTracker* tracker = &beaconTrackers[beaconTrackerCount++];
        memcpy(tracker->bssid, bssid, 6);
        tracker->count = 0;
        tracker->windowStart = millis();
        return tracker;
    }

    return nullptr;
}

ProbeResponseTracker* Detector::findOrCreateProbeResponseTracker(const uint8_t* bssid) {
    for (size_t i = 0; i < probeRespTrackerCount; i++) {
        if (memcmp(probeRespTrackers[i].bssid, bssid, 6) == 0) {
            return &probeRespTrackers[i];
        }
    }

    if (probeRespTrackerCount < MAX_PROBE_RESP_TRACKERS) {
        ProbeResponseTracker* tracker = &probeRespTrackers[probeRespTrackerCount++];
        memcpy(tracker->bssid, bssid, 6);
        tracker->ssidCount = 0;
        tracker->windowStart = millis();
        return tracker;
    }

    return nullptr;
}

EAPOLTracker* Detector::findOrCreateEAPOLTracker(const uint8_t* client, const uint8_t* ap) {
    for (size_t i = 0; i < eapolTrackerCount; i++) {
        if (memcmp(eapolTrackers[i].clientMac, client, 6) == 0 &&
            memcmp(eapolTrackers[i].apMac, ap, 6) == 0) {
            return &eapolTrackers[i];
        }
    }

    if (eapolTrackerCount < MAX_EAPOL_TRACKERS) {
        EAPOLTracker* tracker = &eapolTrackers[eapolTrackerCount++];
        memcpy(tracker->clientMac, client, 6);
        memcpy(tracker->apMac, ap, 6);
        tracker->count = 0;
        tracker->windowStart = millis();
        tracker->hasPMKID = false;
        return tracker;
    }

    return nullptr;
}

void Detector::cleanupTrackers() {
    uint32_t now = millis();
    uint32_t expireTime = config.detectionWindowMs * 10;

    // Cleanup deauth entries
    for (size_t i = 0; i < deauthEntryCount; ) {
        if (now - deauthEntries[i].lastSeen > expireTime) {
            deauthEntries[i] = deauthEntries[--deauthEntryCount];
        } else {
            i++;
        }
    }

    // Cleanup beacon trackers
    for (size_t i = 0; i < beaconTrackerCount; ) {
        if (now - beaconTrackers[i].windowStart > expireTime) {
            beaconTrackers[i] = beaconTrackers[--beaconTrackerCount];
        } else {
            i++;
        }
    }

    // Cleanup probe response trackers
    for (size_t i = 0; i < probeRespTrackerCount; ) {
        if (now - probeRespTrackers[i].windowStart > expireTime) {
            probeRespTrackers[i] = probeRespTrackers[--probeRespTrackerCount];
        } else {
            i++;
        }
    }

    // Cleanup EAPOL trackers
    for (size_t i = 0; i < eapolTrackerCount; ) {
        if (now - eapolTrackers[i].windowStart > expireTime) {
            eapolTrackers[i] = eapolTrackers[--eapolTrackerCount];
        } else {
            i++;
        }
    }

    // Cleanup probe request trackers
    for (size_t i = 0; i < probeReqTrackerCount; ) {
        if (now - probeReqTrackers[i].windowStart > expireTime) {
            probeReqTrackers[i] = probeReqTrackers[--probeReqTrackerCount];
        } else {
            i++;
        }
    }
}

void Detector::reset() {
    deauthEntryCount = 0;
    beaconTrackerCount = 0;
    probeRespTrackerCount = 0;
    eapolTrackerCount = 0;
    probeReqTrackerCount = 0;
    newAPCount = 0;
    newAPWindowStart = 0;
    memset(channelActivity, 0, sizeof(channelActivity));
    for (int i = 0; i < 14; i++) {
        channelActivity[i].channel = i + 1;
    }
}
