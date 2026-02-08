#ifndef FRAME_TYPES_H
#define FRAME_TYPES_H

#include <cstdint>

// IEEE 802.11 Frame Control Field
struct FrameControl {
    uint8_t protocol : 2;
    uint8_t type : 2;
    uint8_t subtype : 4;
    uint8_t toDS : 1;
    uint8_t fromDS : 1;
    uint8_t moreFragments : 1;
    uint8_t retry : 1;
    uint8_t powerManagement : 1;
    uint8_t moreData : 1;
    uint8_t protectedFrame : 1;
    uint8_t order : 1;
} __attribute__((packed));

// Frame Types
constexpr uint8_t FRAME_TYPE_MGMT = 0;
constexpr uint8_t FRAME_TYPE_CTRL = 1;
constexpr uint8_t FRAME_TYPE_DATA = 2;

// Management Frame Subtypes
constexpr uint8_t MGMT_ASSOC_REQ = 0;
constexpr uint8_t MGMT_ASSOC_RESP = 1;
constexpr uint8_t MGMT_REASSOC_REQ = 2;
constexpr uint8_t MGMT_REASSOC_RESP = 3;
constexpr uint8_t MGMT_PROBE_REQ = 4;
constexpr uint8_t MGMT_PROBE_RESP = 5;
constexpr uint8_t MGMT_BEACON = 8;
constexpr uint8_t MGMT_ATIM = 9;
constexpr uint8_t MGMT_DISASSOC = 10;
constexpr uint8_t MGMT_AUTH = 11;
constexpr uint8_t MGMT_DEAUTH = 12;
constexpr uint8_t MGMT_ACTION = 13;

// Data Frame Subtypes
constexpr uint8_t DATA_DATA = 0;
constexpr uint8_t DATA_QOS = 8;

// MAC Header (24 bytes for most management frames)
struct MacHeader {
    FrameControl frameControl;
    uint16_t duration;
    uint8_t addr1[6];  // Destination/Receiver
    uint8_t addr2[6];  // Source/Transmitter
    uint8_t addr3[6];  // BSSID
    uint16_t seqCtrl;
} __attribute__((packed));

// Beacon Frame Fixed Parameters
struct BeaconFixedParams {
    uint64_t timestamp;
    uint16_t beaconInterval;
    uint16_t capabilityInfo;
} __attribute__((packed));

// Information Element Header
struct IEHeader {
    uint8_t id;
    uint8_t length;
} __attribute__((packed));

// Common IE IDs
constexpr uint8_t IE_SSID = 0;
constexpr uint8_t IE_SUPPORTED_RATES = 1;
constexpr uint8_t IE_CHANNEL = 3;
constexpr uint8_t IE_RSN = 48;        // WPA2
constexpr uint8_t IE_VENDOR = 221;    // Vendor Specific (includes WPA1)

// RSN (WPA2) Capabilities
struct RSNInfo {
    uint16_t version;
    uint8_t groupCipher[4];
    uint16_t pairwiseCipherCount;
    // Followed by pairwise cipher suites, AKM suites, etc.
} __attribute__((packed));

// EAPOL Frame (for PMKID detection)
struct EAPOLHeader {
    uint8_t version;
    uint8_t type;
    uint16_t length;
} __attribute__((packed));

constexpr uint8_t EAPOL_TYPE_KEY = 3;

// EAPOL-Key Frame
struct EAPOLKey {
    uint8_t descriptorType;
    uint16_t keyInfo;
    uint16_t keyLength;
    uint64_t replayCounter;
    uint8_t keyNonce[32];
    uint8_t keyIV[16];
    uint64_t keyRSC;
    uint8_t reserved[8];
    uint8_t keyMIC[16];
    uint16_t keyDataLength;
    // Followed by key data
} __attribute__((packed));

// LLC/SNAP Header for data frames
struct LLCHeader {
    uint8_t dsap;
    uint8_t ssap;
    uint8_t control;
    uint8_t oui[3];
    uint16_t etherType;
} __attribute__((packed));

constexpr uint16_t ETHERTYPE_EAPOL = 0x888E;

// Deauth/Disassoc Reason Codes
constexpr uint16_t REASON_UNSPECIFIED = 1;
constexpr uint16_t REASON_PREV_AUTH_INVALID = 2;
constexpr uint16_t REASON_LEAVING = 3;
constexpr uint16_t REASON_INACTIVITY = 4;
constexpr uint16_t REASON_AP_OVERLOAD = 5;
constexpr uint16_t REASON_CLASS2_FROM_NONAUTH = 6;
constexpr uint16_t REASON_CLASS3_FROM_NONASSOC = 7;
constexpr uint16_t REASON_LEAVING_BSS = 8;

// Helper to extract sequence number from seqCtrl
inline uint16_t getSequenceNumber(uint16_t seqCtrl) {
    return seqCtrl >> 4;
}

// Helper to extract fragment number from seqCtrl
inline uint8_t getFragmentNumber(uint16_t seqCtrl) {
    return seqCtrl & 0x0F;
}

// Encryption types
enum class EncryptionType : uint8_t {
    OPEN = 0,
    WEP = 1,
    WPA = 2,
    WPA2 = 3,
    WPA3 = 4,
    WPA2_PSK = 10,
    WPA2_ENT = 11,
    WPA3_SAE = 20,
    WPA3_ENT = 21,
    UNKNOWN = 255
};

inline const char* getEncryptionName(EncryptionType enc) {
    switch (enc) {
        case EncryptionType::OPEN: return "OPEN";
        case EncryptionType::WEP: return "WEP";
        case EncryptionType::WPA: return "WPA";
        case EncryptionType::WPA2: return "WPA2";
        case EncryptionType::WPA2_PSK: return "WPA2-PSK";
        case EncryptionType::WPA2_ENT: return "WPA2-ENT";
        case EncryptionType::WPA3: return "WPA3";
        case EncryptionType::WPA3_SAE: return "WPA3-SAE";
        case EncryptionType::WPA3_ENT: return "WPA3-ENT";
        default: return "UNKNOWN";
    }
}

#endif // FRAME_TYPES_H
