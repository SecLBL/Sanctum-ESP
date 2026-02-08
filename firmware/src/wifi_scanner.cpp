#include "wifi_scanner.h"
#include "detector.h"
#include "command_handler.h"
#include <esp_wifi.h>
#include <esp_wifi_types.h>
#include <WiFi.h>
#include <lwip/def.h>
#include <cstring>
#include <Arduino.h>

// Global instance
WifiScanner wifiScanner;

// Static instance pointer for callback
static WifiScanner* scannerInstance = nullptr;

WifiScanner::WifiScanner()
    : scanning(false)
    , currentChannel(1)
    , channelHopping(true)
    , channelHopInterval(CHANNEL_HOP_INTERVAL_MS)
    , lastChannelHop(0)
    , lastStaleCleanup(0)
    , apCount(0)
    , clientCount(0)
    , whitelistCount(0)
    , packetsAnalyzed(0)
    , beaconsReceived(0)
    , probesReceived(0)
    , deauthsReceived(0)
    , detector(nullptr)
    , cmdHandler(nullptr)
{
    memset(accessPoints, 0, sizeof(accessPoints));
    memset(clients, 0, sizeof(clients));
    memset(whitelist, 0, sizeof(whitelist));
}

bool WifiScanner::begin() {
    scannerInstance = this;

    // Initialize WiFi in station mode first
    WiFi.mode(WIFI_STA);
    WiFi.disconnect();

    // Get WiFi interface
    esp_wifi_set_promiscuous(false);
    esp_wifi_stop();
    esp_wifi_deinit();

    // Reinitialize with custom config
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_wifi_set_mode(WIFI_MODE_NULL);
    esp_wifi_start();

    // Set country for proper channel range
    wifi_country_t country = {
        .cc = "EU",
        .schan = 1,
        .nchan = 13,
        .policy = WIFI_COUNTRY_POLICY_MANUAL
    };
    esp_wifi_set_country(&country);

    return true;
}

void WifiScanner::stop() {
    stopScan();
    esp_wifi_stop();
}

void WifiScanner::startScan() {
    if (scanning) return;

    // Set promiscuous mode filter to capture all packets
    wifi_promiscuous_filter_t filter = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT |
                       WIFI_PROMIS_FILTER_MASK_DATA |
                       WIFI_PROMIS_FILTER_MASK_CTRL
    };
    esp_wifi_set_promiscuous_filter(&filter);

    // Enable promiscuous mode
    esp_wifi_set_promiscuous_rx_cb(&WifiScanner::promiscuousCallback);
    esp_wifi_set_promiscuous(true);

    // Set initial channel
    esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);

    scanning = true;
    lastChannelHop = millis();
}

void WifiScanner::stopScan() {
    if (!scanning) return;

    esp_wifi_set_promiscuous(false);
    scanning = false;
}

void WifiScanner::setChannel(uint8_t channel) {
    if (channel < WIFI_CHANNEL_MIN || channel > WIFI_CHANNEL_MAX) return;

    currentChannel = channel;
    if (scanning) {
        esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
    }
}

void WifiScanner::enableChannelHopping(bool enable) {
    channelHopping = enable;
}

void WifiScanner::setChannelHopInterval(uint32_t intervalMs) {
    channelHopInterval = intervalMs;
}

void WifiScanner::update() {
    if (!scanning) return;

    uint32_t now = millis();

    // Channel hopping
    if (channelHopping) {
        if (now - lastChannelHop >= channelHopInterval) {
            hopChannel();
            lastChannelHop = now;
        }
    }

    // Periodic stale entry cleanup
    if (now - lastStaleCleanup >= STALE_CLEANUP_INTERVAL_MS) {
        cleanupStaleEntries();
        lastStaleCleanup = now;
    }
}

void WifiScanner::hopChannel() {
    currentChannel++;
    if (currentChannel > WIFI_CHANNEL_MAX) {
        currentChannel = WIFI_CHANNEL_MIN;
    }
    esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
}

void WifiScanner::promiscuousCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (!scannerInstance || !scannerInstance->scanning) return;

    const wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t* data = pkt->payload;
    uint16_t len = pkt->rx_ctrl.sig_len;
    int8_t rssi = pkt->rx_ctrl.rssi;

    scannerInstance->processPacket(data, len, rssi);
}

void WifiScanner::processPacket(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader)) return;

    packetsAnalyzed++;

    const MacHeader* header = (const MacHeader*)data;
    const FrameControl* fc = &header->frameControl;

    // Send packet to command handler for logging (if enabled)
    if (cmdHandler && cmdHandler->isPacketLogging()) {
        cmdHandler->sendPacket(fc->type, fc->subtype,
                               header->addr2, header->addr1, header->addr3,
                               rssi, currentChannel, len);
    }

    switch (fc->type) {
        case FRAME_TYPE_MGMT:
            parseManagementFrame(data, len, rssi);
            break;
        case FRAME_TYPE_DATA:
            parseDataFrame(data, len, rssi);
            break;
        case FRAME_TYPE_CTRL:
            // Control frames (ACK, RTS, CTS) - less relevant for security monitoring
            break;
    }
}

void WifiScanner::parseManagementFrame(const uint8_t* data, uint16_t len, int8_t rssi) {
    const FrameControl* fc = (const FrameControl*)data;

    switch (fc->subtype) {
        case MGMT_BEACON:
            parseBeacon(data, len, rssi);
            break;
        case MGMT_PROBE_REQ:
            parseProbeRequest(data, len, rssi);
            break;
        case MGMT_PROBE_RESP:
            parseProbeResponse(data, len, rssi);
            break;
        case MGMT_DEAUTH:
            parseDeauth(data, len, rssi);
            break;
        case MGMT_DISASSOC:
            parseDisassoc(data, len, rssi);
            break;
        case MGMT_AUTH:
            // Authentication frames - could be tracked for additional detection
            break;
        case MGMT_ASSOC_REQ:
        case MGMT_ASSOC_RESP:
        case MGMT_REASSOC_REQ:
        case MGMT_REASSOC_RESP:
            // Association frames
            break;
    }
}

void WifiScanner::parseBeacon(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader) + sizeof(BeaconFixedParams)) return;

    beaconsReceived++;

    const MacHeader* header = (const MacHeader*)data;
    const uint8_t* bssid = header->addr3;
    const uint8_t* frameBody = data + sizeof(MacHeader);
    uint16_t bodyLen = len - sizeof(MacHeader);

    // Skip fixed parameters
    if (bodyLen < sizeof(BeaconFixedParams)) return;
    const uint8_t* ies = frameBody + sizeof(BeaconFixedParams);
    uint16_t ieLen = bodyLen - sizeof(BeaconFixedParams);

    // Parse SSID
    char ssid[MAX_SSID_LENGTH + 1] = {0};
    uint8_t ssidLen = 0;
    bool hidden = !parseSSID(ies, ieLen, ssid, &ssidLen);

    // Parse encryption (pass capability info for WEP detection)
    const BeaconFixedParams* fixedParams = (const BeaconFixedParams*)frameBody;
    EncryptionType enc = parseEncryption(ies, ieLen, fixedParams->capabilityInfo);

    // Parse channel from IE (more reliable than rx_ctrl)
    uint8_t channel = currentChannel;
    const uint8_t* ie = ies;
    while (ie + 2 <= ies + ieLen) {
        uint8_t ieId = ie[0];
        uint8_t ieLength = ie[1];
        if (ie + 2 + ieLength > ies + ieLen) break;

        if (ieId == IE_CHANNEL && ieLength == 1) {
            channel = ie[2];
            break;
        }
        ie += 2 + ieLength;
    }

    // Check if AP is new before adding (for spam detection)
    bool isNewAP = (findAP(bssid) == nullptr);

    // Update or add AP
    AccessPoint* ap = addOrUpdateAP(bssid, ssid, channel, rssi, enc, hidden);

    // Sequence number tracking for MAC spoofing detection
    if (ap && detector) {
        uint16_t seqNum = getSequenceNumber(header->seqCtrl);
        detector->onBeacon(bssid, ssid, channel, rssi, enc, hidden, isNewAP);

        // Check for sequence number anomaly
        if (ap->lastSeqNum != 0) {
            int16_t seqDiff = seqNum - ap->lastSeqNum;
            if (seqDiff < 0) seqDiff += 4096;  // Handle wrap-around

            // Large jumps might indicate MAC spoofing
            detector->detectMacSpoofing(bssid, seqNum, true);
        }
        ap->lastSeqNum = seqNum;

        // Signal strength anomaly detection
        if (ap->lastRssi != 0) {
            detector->detectSignalAnomaly(bssid, rssi, ap->lastRssi, true);
        }
        ap->lastRssi = rssi;
    }
}

void WifiScanner::parseProbeRequest(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader)) return;

    probesReceived++;

    const MacHeader* header = (const MacHeader*)data;
    const uint8_t* srcMac = header->addr2;
    const uint8_t* frameBody = data + sizeof(MacHeader);
    uint16_t bodyLen = len - sizeof(MacHeader);

    // Parse SSID from probe request
    char ssid[MAX_SSID_LENGTH + 1] = {0};
    uint8_t ssidLen = 0;
    parseSSID(frameBody, bodyLen, ssid, &ssidLen);

    // Update client
    ScanClient* client = addOrUpdateClient(srcMac, nullptr, rssi);
    if (client && ssidLen > 0) {
        addProbeToClient(client, ssid);
    }

    // Notify detector
    if (detector) {
        detector->onProbeRequest(srcMac, ssid, rssi);
    }
}

void WifiScanner::parseProbeResponse(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader) + sizeof(BeaconFixedParams)) return;

    const MacHeader* header = (const MacHeader*)data;
    const uint8_t* bssid = header->addr3;
    const uint8_t* frameBody = data + sizeof(MacHeader);
    uint16_t bodyLen = len - sizeof(MacHeader);

    // Skip fixed parameters
    if (bodyLen < sizeof(BeaconFixedParams)) return;
    const uint8_t* ies = frameBody + sizeof(BeaconFixedParams);
    uint16_t ieLen = bodyLen - sizeof(BeaconFixedParams);

    // Parse SSID
    char ssid[MAX_SSID_LENGTH + 1] = {0};
    uint8_t ssidLen = 0;
    parseSSID(ies, ieLen, ssid, &ssidLen);

    // Notify detector for Karma attack detection
    if (detector) {
        detector->onProbeResponse(bssid, ssid, rssi);
    }
}

void WifiScanner::parseDeauth(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader) + 2) return;

    deauthsReceived++;

    const MacHeader* header = (const MacHeader*)data;
    const uint8_t* srcMac = header->addr2;
    const uint8_t* dstMac = header->addr1;
    uint16_t reason = *(uint16_t*)(data + sizeof(MacHeader));

    // Notify detector
    if (detector) {
        detector->onDeauth(srcMac, dstMac, reason, rssi);
    }
}

void WifiScanner::parseDisassoc(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader) + 2) return;

    const MacHeader* header = (const MacHeader*)data;
    const uint8_t* srcMac = header->addr2;
    const uint8_t* dstMac = header->addr1;
    uint16_t reason = *(uint16_t*)(data + sizeof(MacHeader));

    // Notify detector
    if (detector) {
        detector->onDisassoc(srcMac, dstMac, reason, rssi);
    }
}

void WifiScanner::parseDataFrame(const uint8_t* data, uint16_t len, int8_t rssi) {
    if (len < sizeof(MacHeader)) return;

    const MacHeader* header = (const MacHeader*)data;
    const FrameControl* fc = &header->frameControl;

    // Determine addresses based on To DS / From DS flags
    const uint8_t* bssid = nullptr;
    const uint8_t* srcMac = nullptr;
    const uint8_t* dstMac = nullptr;

    if (!fc->toDS && !fc->fromDS) {
        // IBSS (ad-hoc)
        dstMac = header->addr1;
        srcMac = header->addr2;
        bssid = header->addr3;
    } else if (!fc->toDS && fc->fromDS) {
        // From AP to client
        dstMac = header->addr1;
        bssid = header->addr2;
        srcMac = header->addr3;
    } else if (fc->toDS && !fc->fromDS) {
        // From client to AP
        bssid = header->addr1;
        srcMac = header->addr2;
        dstMac = header->addr3;
    } else {
        // WDS (wireless distribution system)
        return;  // Skip for now
    }

    // Check for EAPOL frames (for PMKID/handshake detection)
    size_t headerLen = sizeof(MacHeader);
    if (fc->subtype == DATA_QOS) {
        headerLen += 2;  // QoS control field
    }

    if (len > headerLen + sizeof(LLCHeader)) {
        const LLCHeader* llc = (const LLCHeader*)(data + headerLen);
        if (llc->dsap == 0xAA && llc->ssap == 0xAA && ntohs(llc->etherType) == ETHERTYPE_EAPOL) {
            parseEAPOL(data + headerLen + sizeof(LLCHeader),
                      len - headerLen - sizeof(LLCHeader),
                      rssi, srcMac, dstMac);
        }
    }

    // Notify detector for sequence number / signal tracking
    if (detector && srcMac && dstMac && bssid) {
        uint16_t seqNum = getSequenceNumber(header->seqCtrl);
        detector->onDataFrame(srcMac, dstMac, bssid, seqNum, rssi);
    }
}

void WifiScanner::parseEAPOL(const uint8_t* data, uint16_t len, int8_t rssi,
                             const uint8_t* srcMac, const uint8_t* dstMac) {
    if (len < sizeof(EAPOLHeader)) return;

    const EAPOLHeader* eapol = (const EAPOLHeader*)data;

    if (eapol->type == EAPOL_TYPE_KEY && detector) {
        detector->onEAPOL(srcMac, dstMac, data, len, rssi);
    }
}

bool WifiScanner::parseSSID(const uint8_t* data, uint16_t len, char* ssidOut, uint8_t* ssidLenOut) {
    const uint8_t* ie = data;
    while (ie + 2 <= data + len) {
        uint8_t ieId = ie[0];
        uint8_t ieLength = ie[1];
        if (ie + 2 + ieLength > data + len) break;

        if (ieId == IE_SSID) {
            if (ieLength == 0) {
                // Hidden SSID
                *ssidLenOut = 0;
                return false;
            }
            uint8_t copyLen = ieLength > MAX_SSID_LENGTH ? MAX_SSID_LENGTH : ieLength;
            memcpy(ssidOut, ie + 2, copyLen);
            ssidOut[copyLen] = '\0';
            *ssidLenOut = copyLen;

            // Check if SSID is all zeros (another form of hidden)
            bool allZeros = true;
            for (uint8_t i = 0; i < copyLen; i++) {
                if (ssidOut[i] != '\0') {
                    allZeros = false;
                    break;
                }
            }
            return !allZeros;
        }
        ie += 2 + ieLength;
    }
    *ssidLenOut = 0;
    return false;
}

EncryptionType WifiScanner::parseEncryption(const uint8_t* data, uint16_t len, uint16_t capabilityInfo) {
    bool hasRSN = false;
    bool hasWPA = false;
    bool privacyBit = (capabilityInfo & 0x0010) != 0;

    // AKM suite types found in RSN IE
    bool hasAKM_PSK = false;
    bool hasAKM_8021X = false;
    bool hasAKM_SAE = false;
    bool hasAKM_SUITEB = false;

    const uint8_t* ie = data;
    while (ie + 2 <= data + len) {
        uint8_t ieId = ie[0];
        uint8_t ieLength = ie[1];
        if (ie + 2 + ieLength > data + len) break;

        if (ieId == IE_RSN && ieLength >= 2) {
            hasRSN = true;

            // Parse RSN IE to extract AKM suites
            const uint8_t* rsn = ie + 2;
            uint16_t rsnLen = ieLength;
            uint16_t pos = 2; // skip version

            // Skip group cipher suite (4 bytes)
            if (pos + 4 > rsnLen) goto next_ie;
            pos += 4;

            // Pairwise cipher suite count + suites
            if (pos + 2 > rsnLen) goto next_ie;
            uint16_t pairwiseCount = rsn[pos] | (rsn[pos + 1] << 8);
            pos += 2;
            if (pos + 4 * pairwiseCount > rsnLen) goto next_ie;
            pos += 4 * pairwiseCount;

            // AKM suite count
            if (pos + 2 > rsnLen) goto next_ie;
            uint16_t akmCount = rsn[pos] | (rsn[pos + 1] << 8);
            pos += 2;

            // Parse AKM suites (OUI 00:0F:AC + type)
            for (uint16_t i = 0; i < akmCount && pos + 4 <= rsnLen; i++) {
                if (rsn[pos] == 0x00 && rsn[pos + 1] == 0x0F && rsn[pos + 2] == 0xAC) {
                    uint8_t akmType = rsn[pos + 3];
                    switch (akmType) {
                        case 1: hasAKM_8021X = true; break;  // 802.1X (Enterprise)
                        case 2: hasAKM_PSK = true; break;    // PSK
                        case 6:
                        case 8: hasAKM_SAE = true; break;    // SAE (WPA3 Personal)
                        case 12:
                        case 13: hasAKM_SUITEB = true; break; // SUITE-B (WPA3 Enterprise)
                    }
                }
                pos += 4;
            }
        } else if (ieId == IE_VENDOR && ieLength >= 4) {
            // Check for WPA OUI (00:50:F2:01)
            if (ie[2] == 0x00 && ie[3] == 0x50 && ie[4] == 0xF2 && ie[5] == 0x01) {
                hasWPA = true;
            }
        }
        next_ie:
        ie += 2 + ieLength;
    }

    // Decision tree: most specific first
    if (hasRSN) {
        if (hasAKM_SUITEB) return EncryptionType::WPA3_ENT;
        if (hasAKM_SAE) return EncryptionType::WPA3_SAE;  // includes transitional (SAE+PSK)
        if (hasAKM_8021X) return EncryptionType::WPA2_ENT;
        if (hasAKM_PSK) return EncryptionType::WPA2_PSK;
        return EncryptionType::WPA2;  // RSN present but AKM not parseable
    }
    if (hasWPA) return EncryptionType::WPA;
    if (privacyBit) return EncryptionType::WEP;

    return EncryptionType::OPEN;
}

AccessPoint* WifiScanner::findAP(const uint8_t* bssid) {
    for (size_t i = 0; i < apCount; i++) {
        if (memcmp(accessPoints[i].bssid, bssid, 6) == 0) {
            return &accessPoints[i];
        }
    }
    return nullptr;
}

AccessPoint* WifiScanner::findAPBySSID(const char* ssid) {
    for (size_t i = 0; i < apCount; i++) {
        if (strcmp(accessPoints[i].ssid, ssid) == 0) {
            return &accessPoints[i];
        }
    }
    return nullptr;
}

ScanClient* WifiScanner::findClient(const uint8_t* mac) {
    for (size_t i = 0; i < clientCount; i++) {
        if (memcmp(clients[i].mac, mac, 6) == 0) {
            return &clients[i];
        }
    }
    return nullptr;
}

AccessPoint* WifiScanner::addOrUpdateAP(const uint8_t* bssid, const char* ssid,
                                         uint8_t channel, int8_t rssi,
                                         EncryptionType enc, bool hidden) {
    AccessPoint* ap = findAP(bssid);

    if (ap) {
        // Update existing
        if (ssid[0] != '\0') {
            strncpy(ap->ssid, ssid, MAX_SSID_LENGTH);
        }
        ap->channel = channel;
        ap->rssi = rssi;
        ap->encryption = enc;
        ap->beaconCount++;
        ap->lastSeen = millis();
        if (!hidden && ap->hidden) {
            ap->hidden = false;  // SSID revealed
        }
    } else if (apCount < MAX_ACCESS_POINTS) {
        // Add new
        ap = &accessPoints[apCount++];
        memcpy(ap->bssid, bssid, 6);
        strncpy(ap->ssid, ssid, MAX_SSID_LENGTH);
        ap->channel = channel;
        ap->rssi = rssi;
        ap->lastRssi = rssi;
        ap->encryption = enc;
        ap->beaconCount = 1;
        ap->lastSeen = millis();
        ap->lastSeqNum = 0;
        ap->hidden = hidden;
        ap->isWhitelisted = isWhitelisted(bssid);
    }

    return ap;
}

ScanClient* WifiScanner::addOrUpdateClient(const uint8_t* mac, const uint8_t* bssid, int8_t rssi) {
    ScanClient* client = findClient(mac);

    if (client) {
        // Update existing
        if (bssid) {
            memcpy(client->associatedBssid, bssid, 6);
        }
        client->rssi = rssi;
        client->lastSeen = millis();
    } else if (clientCount < MAX_CLIENTS) {
        // Add new
        client = &clients[clientCount++];
        memcpy(client->mac, mac, 6);
        if (bssid) {
            memcpy(client->associatedBssid, bssid, 6);
        } else {
            memset(client->associatedBssid, 0, 6);
        }
        client->rssi = rssi;
        client->lastRssi = rssi;
        client->lastSeen = millis();
        client->lastSeqNum = 0;
        client->probeCount = 0;
        client->isWhitelisted = isWhitelisted(mac);
    }

    return client;
}

void WifiScanner::addProbeToClient(ScanClient* client, const char* ssid) {
    if (!client || !ssid || ssid[0] == '\0') return;

    // Check if already exists
    for (uint8_t i = 0; i < client->probeCount; i++) {
        if (strcmp(client->probes[i], ssid) == 0) {
            return;
        }
    }

    // Add if space available
    if (client->probeCount < MAX_PROBES_PER_CLIENT) {
        strncpy(client->probes[client->probeCount], ssid, MAX_SSID_LENGTH);
        client->probeCount++;
    }
}

bool WifiScanner::addToWhitelist(const uint8_t* mac) {
    if (isWhitelisted(mac)) return true;
    if (whitelistCount >= MAX_WHITELIST_ENTRIES) return false;

    memcpy(whitelist[whitelistCount++], mac, 6);

    // Update AP/client whitelist status
    AccessPoint* ap = findAP(mac);
    if (ap) ap->isWhitelisted = true;

    ScanClient* client = findClient(mac);
    if (client) client->isWhitelisted = true;

    return true;
}

bool WifiScanner::removeFromWhitelist(const uint8_t* mac) {
    for (size_t i = 0; i < whitelistCount; i++) {
        if (memcmp(whitelist[i], mac, 6) == 0) {
            // Shift remaining entries
            for (size_t j = i; j < whitelistCount - 1; j++) {
                memcpy(whitelist[j], whitelist[j + 1], 6);
            }
            whitelistCount--;

            // Update AP/client whitelist status
            AccessPoint* ap = findAP(mac);
            if (ap) ap->isWhitelisted = false;

            ScanClient* client = findClient(mac);
            if (client) client->isWhitelisted = false;

            return true;
        }
    }
    return false;
}

bool WifiScanner::isWhitelisted(const uint8_t* mac) {
    for (size_t i = 0; i < whitelistCount; i++) {
        if (memcmp(whitelist[i], mac, 6) == 0) {
            return true;
        }
    }
    return false;
}

void WifiScanner::clearWhitelist() {
    whitelistCount = 0;

    // Update all AP/client whitelist status
    for (size_t i = 0; i < apCount; i++) {
        accessPoints[i].isWhitelisted = false;
    }
    for (size_t i = 0; i < clientCount; i++) {
        clients[i].isWhitelisted = false;
    }
}

void WifiScanner::cleanupStaleEntries() {
    uint32_t now = millis();

    // Remove stale APs
    for (size_t i = 0; i < apCount; ) {
        if (now - accessPoints[i].lastSeen > AP_STALE_TIMEOUT_MS) {
            // Shift remaining entries
            for (size_t j = i; j < apCount - 1; j++) {
                accessPoints[j] = accessPoints[j + 1];
            }
            apCount--;
        } else {
            i++;
        }
    }

    // Remove stale clients
    for (size_t i = 0; i < clientCount; ) {
        if (now - clients[i].lastSeen > CLIENT_STALE_TIMEOUT_MS) {
            for (size_t j = i; j < clientCount - 1; j++) {
                clients[j] = clients[j + 1];
            }
            clientCount--;
        } else {
            i++;
        }
    }
}

void WifiScanner::resetStats() {
    packetsAnalyzed = 0;
    beaconsReceived = 0;
    probesReceived = 0;
    deauthsReceived = 0;
}
