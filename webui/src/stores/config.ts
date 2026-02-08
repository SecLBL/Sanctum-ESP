import { signal } from '@preact/signals';
import type { DetectionConfig, ConnectionState, Stats, Status, ChannelActivity } from '../types';

// Connection state
export const connectionState = signal<ConnectionState>('disconnected');

// Device status
export const status = signal<Status>({
  scanning: false,
  channel: 1,
});

// Statistics
export const stats = signal<Stats>({
  packetsAnalyzed: 0,
  apCount: 0,
  clientCount: 0,
  alertsTotal: 0,
  uptime: 0,
  freeHeap: 0,
});

// Detection configuration
export const config = signal<DetectionConfig>({
  deauthThreshold: 10,
  disassocThreshold: 10,
  beaconFloodThreshold: 100,
  probeFloodThreshold: 50,
  rssiAnomalyDelta: 30,
  karmaResponseThreshold: 5,
  detectionWindowMs: 1000,
  seqNumJumpThreshold: 1000,
  eapolFloodThreshold: 10,
  apSpamThreshold: 5,
  apSpamWindowMs: 3000,
  channelDominancePercent: 80,
});

// Ready state
export const isReady = signal(false);
export const deviceVersion = signal('');
export const deviceFeatures = signal<string[]>([]);

export function updateStatus(newStatus: Partial<Status>): void {
  status.value = { ...status.value, ...newStatus };
}

// Channel activity (accumulated over 30s for stable display)
export const channelData = signal<ChannelActivity[]>([]);
const CHANNEL_HISTORY_SIZE = 30; // 30 stats cycles (1s each) = 30s window
const channelHistory: ChannelActivity[][] = [];

function sumChannelHistory(history: ChannelActivity[][]): ChannelActivity[] {
  const sums = new Map<number, number>();
  for (const cycle of history) {
    for (const entry of cycle) {
      sums.set(entry.ch, (sums.get(entry.ch) || 0) + entry.packets);
    }
  }
  const result: ChannelActivity[] = [];
  for (const [ch, packets] of sums) {
    result.push({ ch, packets });
  }
  return result;
}

export function updateStats(newStats: Partial<Stats>): void {
  if (newStats.channels) {
    channelHistory.push(newStats.channels);
    if (channelHistory.length > CHANNEL_HISTORY_SIZE) channelHistory.shift();
    channelData.value = sumChannelHistory(channelHistory);
  }
  stats.value = { ...stats.value, ...newStats };
}

export function updateConfig(newConfig: Partial<DetectionConfig>): void {
  config.value = { ...config.value, ...newConfig };
}

export function setReady(version: string, features: string[]): void {
  isReady.value = true;
  deviceVersion.value = version;
  deviceFeatures.value = features;
}

export function formatUptime(seconds: number): string {
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;

  if (hours > 0) {
    return `${hours}h ${minutes}m ${secs}s`;
  }
  if (minutes > 0) {
    return `${minutes}m ${secs}s`;
  }
  return `${secs}s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
