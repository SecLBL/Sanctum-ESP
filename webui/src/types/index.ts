// Alert types matching firmware
export type AlertType =
  | 'deauth'
  | 'disassoc'
  | 'beacon_flood'
  | 'rogue_ap'
  | 'evil_twin'
  | 'karma'
  | 'pmkid'
  | 'hidden_ssid'
  | 'probe_flood'
  | 'signal_anomaly'
  | 'mac_spoofing'
  | 'handshake_capture'
  | 'channel_anomaly'
  | 'ap_spam';

export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';

export type EncryptionType =
  | 'OPEN' | 'WEP' | 'WPA'
  | 'WPA2' | 'WPA2-PSK' | 'WPA2-ENT'
  | 'WPA3' | 'WPA3-SAE' | 'WPA3-ENT'
  | 'UNKNOWN';

// Data structures
export interface Alert {
  type: AlertType;
  severity: AlertSeverity;
  source: string;
  target: string;
  details: string;
  count: number;
  timestamp: number;
}

export interface AccessPoint {
  bssid: string;
  ssid: string;
  channel: number;
  rssi: number;
  encryption: EncryptionType;
  beaconCount: number;
  hidden: boolean;
  whitelisted: boolean;
}

export interface Client {
  mac: string;
  bssid: string;
  rssi: number;
  whitelisted: boolean;
  probes: string[];
}

export interface ChannelActivity {
  ch: number;
  packets: number;
}

export interface Stats {
  packetsAnalyzed: number;
  beaconsReceived?: number;
  probesReceived?: number;
  deauthsReceived?: number;
  apCount: number;
  clientCount: number;
  alertsTotal: number;
  activeAlerts?: number;
  uptime: number;
  freeHeap: number;
  channels?: ChannelActivity[];
}

export interface Status {
  scanning: boolean;
  channel: number;
  apCount?: number;
  clientCount?: number;
  alertCount?: number;
  uptime?: number;
  freeHeap?: number;
}

export interface DetectionConfig {
  deauthThreshold: number;
  disassocThreshold: number;
  beaconFloodThreshold: number;
  probeFloodThreshold: number;
  rssiAnomalyDelta: number;
  karmaResponseThreshold: number;
  detectionWindowMs: number;
  seqNumJumpThreshold: number;
  eapolFloodThreshold: number;
  apSpamThreshold: number;
  apSpamWindowMs: number;
  channelDominancePercent: number;
}

// Aggregated threat (grouped alerts)
export interface Threat {
  id: string; // composite key: type:source:target
  type: AlertType;
  severity: AlertSeverity;
  source: string;
  target: string;
  details: string;
  count: number;
  firstSeen: number;
  lastSeen: number;
  acknowledged: boolean;
}

// Notification configuration (stored in localStorage)
export interface NotificationConfig {
  enabled: boolean;
  severities: {
    critical: boolean;
    high: boolean;
    medium: boolean;
    low: boolean;
  };
}

// Threat dismiss configuration per severity (stored in localStorage)
export interface ThreatDismissConfig {
  timeoutMinutes: number; // 0 = never auto-dismiss
  requireAcknowledge: boolean;
}

export interface ThreatConfig {
  critical: ThreatDismissConfig;
  high: ThreatDismissConfig;
  medium: ThreatDismissConfig;
  low: ThreatDismissConfig;
}

// Packet info (for packet monitor)
export interface PacketInfo {
  timestamp: number;
  type: string;
  subtype: string;
  src: string;
  dst: string;
  bssid: string;
  rssi: number;
  channel: number;
  size: number;
}

// JSON-RPC types
export interface JsonRpcRequest {
  jsonrpc: '2.0';
  method: string;
  params?: Record<string, unknown>;
  id: number;
}

export interface JsonRpcResponse<T = unknown> {
  jsonrpc: '2.0';
  id: number;
  result?: T;
  error?: {
    code: number;
    message: string;
  };
}

export interface JsonRpcEvent<T = unknown> {
  event: string;
  data: T;
}

// Connection state
export type ConnectionState = 'disconnected' | 'connecting' | 'connected' | 'error';

// Event handlers
export interface EventHandlers {
  onAlert?: (alert: Alert) => void;
  onAP?: (ap: AccessPoint) => void;
  onClient?: (client: Client) => void;
  onStats?: (stats: Stats) => void;
  onStatus?: (status: Status) => void;
  onPacket?: (packet: PacketInfo) => void;
  onReady?: (data: { firmware?: string; version: string; features: string[] }) => void;
  onDisconnect?: () => void;
  onError?: (error: Error) => void;
}
