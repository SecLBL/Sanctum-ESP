import { signal, computed } from '@preact/signals';
import type { Alert, AlertSeverity, Threat, ThreatConfig } from '../types';

const MAX_ALERTS = 200;

// Raw alert log (chronological)
export const alerts = signal<Alert[]>([]);
export const alertsTotal = signal(0);

// Aggregated threats (grouped by type+source+target)
export const threats = signal<Threat[]>([]);

// Severity overrides (persisted in localStorage)
// Key formats: "type:source:target" (specific), "type:*:*" (all of type),
// "*:source:*" (all from source), "type:source:*" (type+source)
export type OverrideValue = AlertSeverity | 'ignore';

function loadOverrides(): Record<string, OverrideValue> {
  try {
    const stored = localStorage.getItem('sanctum-severity-overrides');
    if (stored) return JSON.parse(stored);
  } catch { /* use defaults */ }
  return {};
}

export const severityOverrides = signal<Record<string, OverrideValue>>(loadOverrides());

export function setSeverityOverride(key: string, value: OverrideValue): void {
  severityOverrides.value = { ...severityOverrides.value, [key]: value };
  localStorage.setItem('sanctum-severity-overrides', JSON.stringify(severityOverrides.value));
}

export function removeSeverityOverride(key: string): void {
  const copy = { ...severityOverrides.value };
  delete copy[key];
  severityOverrides.value = copy;
  localStorage.setItem('sanctum-severity-overrides', JSON.stringify(severityOverrides.value));
}

export function markAPCritical(bssid: string): void {
  const updated = { ...severityOverrides.value };
  updated[`*:${bssid}:*`] = 'critical';
  updated[`*:*:${bssid}`] = 'critical';
  severityOverrides.value = updated;
  localStorage.setItem('sanctum-severity-overrides', JSON.stringify(updated));
}

export function unmarkAPCritical(bssid: string): void {
  const updated = { ...severityOverrides.value };
  delete updated[`*:${bssid}:*`];
  delete updated[`*:*:${bssid}`];
  severityOverrides.value = updated;
  localStorage.setItem('sanctum-severity-overrides', JSON.stringify(updated));
}

export function isAPCritical(bssid: string): boolean {
  return severityOverrides.value[`*:${bssid}:*`] === 'critical';
}

export function clearAllOverrides(): void {
  severityOverrides.value = {};
  localStorage.setItem('sanctum-severity-overrides', JSON.stringify({}));
}

export function formatOverrideKey(key: string): string {
  // Key format: "type:source:target" where * means wildcard
  // Need to handle MAC addresses which contain colons
  // Pattern: first segment is type (no colons in type names), rest splits on known patterns
  const parts = key.split(':');

  // Reconstruct: type is first part (or *), then source MAC (6 octets or *), then target MAC (6 octets or *)
  let type: string;
  let source: string;
  let target: string;

  if (parts[0] === '*') {
    type = '*';
    // source starts at index 1
    if (parts[1] === '*') {
      source = '*';
      // target starts at index 3
      target = parts.slice(3).join(':');
    } else {
      source = parts.slice(1, 7).join(':');
      target = parts.slice(8).join(':') || parts[7] || '*';
    }
  } else {
    type = parts[0];
    if (parts[1] === '*') {
      source = '*';
      target = parts[3] || '*';
    } else {
      source = parts.slice(1, 7).join(':');
      target = parts.slice(8).join(':') || parts[7] || '*';
    }
  }

  const typeName = type === '*' ? 'All threats' : type.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  const shortMAC = (mac: string) => mac.length > 11 ? mac.slice(0, 11) + '...' : mac;

  if (source === '*' && target === '*') {
    return typeName;
  }
  if (source !== '*' && target === '*') {
    return type === '*' ? `All threats from ${shortMAC(source)}` : `${typeName} from ${shortMAC(source)}`;
  }
  if (source === '*' && target !== '*') {
    return type === '*' ? `All threats targeting ${shortMAC(target)}` : `${typeName} targeting ${shortMAC(target)}`;
  }
  return `${typeName} from ${shortMAC(source)} → ${shortMAC(target)}`;
}

export function getEffectiveSeverity(threat: Threat): OverrideValue {
  const overrides = severityOverrides.value;
  // Check from most specific to least specific
  const specific = `${threat.type}:${threat.source}:${threat.target}`;
  if (specific in overrides) return overrides[specific];

  const typeSource = `${threat.type}:${threat.source}:*`;
  if (typeSource in overrides) return overrides[typeSource];

  const typeAll = `${threat.type}:*:*`;
  if (typeAll in overrides) return overrides[typeAll];

  const sourceAll = `*:${threat.source}:*`;
  if (sourceAll in overrides) return overrides[sourceAll];

  const targetAll = `*:*:${threat.target}`;
  if (targetAll in overrides) return overrides[targetAll];

  return threat.severity;
}

// Threat dismiss configuration (persisted in localStorage)
const DEFAULT_THREAT_CONFIG: ThreatConfig = {
  critical: { timeoutMinutes: 0, requireAcknowledge: true },
  high: { timeoutMinutes: 30, requireAcknowledge: true },
  medium: { timeoutMinutes: 15, requireAcknowledge: false },
  low: { timeoutMinutes: 5, requireAcknowledge: false },
};

function loadThreatConfig(): ThreatConfig {
  try {
    const stored = localStorage.getItem('sanctum-threat-config');
    if (stored) return JSON.parse(stored);
  } catch { /* use defaults */ }
  return DEFAULT_THREAT_CONFIG;
}

export const threatConfig = signal<ThreatConfig>(loadThreatConfig());

export function saveThreatConfig(config: ThreatConfig): void {
  threatConfig.value = config;
  localStorage.setItem('sanctum-threat-config', JSON.stringify(config));
}

// Computed active threats with severity overrides applied
export const activeThreats = computed(() =>
  threats.value
    .filter((t) => !shouldDismiss(t))
    .filter((t) => getEffectiveSeverity(t) !== 'ignore')
    .map((t) => {
      const effective = getEffectiveSeverity(t);
      if (effective !== t.severity && effective !== 'ignore') {
        return { ...t, severity: effective };
      }
      return t;
    })
);

export const criticalCount = computed(() =>
  activeThreats.value.filter((t) => t.severity === 'critical').length
);

export const highCount = computed(() =>
  activeThreats.value.filter((t) => t.severity === 'high').length
);

export const mediumCount = computed(() =>
  activeThreats.value.filter((t) => t.severity === 'medium').length
);

export const lowCount = computed(() =>
  activeThreats.value.filter((t) => t.severity === 'low').length
);

function makeThreatId(type: string, source: string, target: string): string {
  return `${type}:${source}:${target}`;
}

function shouldDismiss(threat: Threat): boolean {
  const cfg = threatConfig.value[threat.severity as keyof ThreatConfig];
  if (!cfg) return false;

  if (cfg.requireAcknowledge && !threat.acknowledged) return false;

  if (cfg.timeoutMinutes > 0) {
    const elapsed = Date.now() - threat.lastSeen;
    return elapsed > cfg.timeoutMinutes * 60 * 1000;
  }

  // timeoutMinutes = 0 and acknowledged (since requireAcknowledge check passed)
  return threat.acknowledged;
}

export function addAlert(alert: Alert): void {
  // Add to raw log
  alerts.value = [alert, ...alerts.value].slice(0, MAX_ALERTS);
  alertsTotal.value++;

  // Update or create aggregated threat
  const id = makeThreatId(alert.type, alert.source, alert.target);
  const existing = threats.value.find((t) => t.id === id);

  if (existing) {
    threats.value = threats.value.map((t) =>
      t.id === id
        ? {
            ...t,
            count: t.count + alert.count,
            lastSeen: Date.now(),
            details: alert.details,
            severity: compareSeverity(alert.severity, t.severity) > 0 ? alert.severity : t.severity,
          }
        : t
    );
  } else {
    const newThreat: Threat = {
      id,
      type: alert.type,
      severity: alert.severity,
      source: alert.source,
      target: alert.target,
      details: alert.details,
      count: alert.count,
      firstSeen: Date.now(),
      lastSeen: Date.now(),
      acknowledged: false,
    };
    threats.value = [newThreat, ...threats.value];
  }
}

export function acknowledgeThreat(threatId: string): void {
  threats.value = threats.value.map((t) =>
    t.id === threatId ? { ...t, acknowledged: true } : t
  );
}

export function setAlerts(newAlerts: Alert[]): void {
  alerts.value = newAlerts;
}

export function clearAlerts(): void {
  alerts.value = [];
  threats.value = [];
  alertsTotal.value = 0;
}

// Periodically clean up dismissed threats
export function cleanupDismissedThreats(): void {
  threats.value = threats.value.filter((t) => !shouldDismiss(t));
}

function compareSeverity(a: AlertSeverity, b: AlertSeverity): number {
  const order: Record<AlertSeverity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
  return order[a] - order[b];
}

export function getSeverityColor(severity: AlertSeverity): string {
  switch (severity) {
    case 'critical':
      return '#ff4444';
    case 'high':
      return '#ff8800';
    case 'medium':
      return '#ffcc00';
    case 'low':
      return '#44aaff';
    default:
      return '#888888';
  }
}

export function getAlertTypeIcon(type: string): string {
  switch (type) {
    case 'deauth':
    case 'disassoc':
      return '⚡';
    case 'beacon_flood':
      return '📡';
    case 'evil_twin':
    case 'rogue_ap':
      return '👿';
    case 'karma':
      return '🎭';
    case 'pmkid':
    case 'handshake_capture':
      return '🔑';
    case 'hidden_ssid':
      return '👻';
    case 'signal_anomaly':
      return '📶';
    case 'mac_spoofing':
      return '🎭';
    case 'ap_spam':
      return '🌊';
    default:
      return '⚠️';
  }
}
