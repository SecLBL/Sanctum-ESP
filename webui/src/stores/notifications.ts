import { signal } from '@preact/signals';
import type { Alert, NotificationConfig } from '../types';

const DEFAULT_CONFIG: NotificationConfig = {
  enabled: false,
  severities: {
    critical: true,
    high: true,
    medium: false,
    low: false,
  },
};

function loadConfig(): NotificationConfig {
  try {
    const stored = localStorage.getItem('sanctum-notification-config');
    if (stored) return JSON.parse(stored);
  } catch { /* use defaults */ }
  return DEFAULT_CONFIG;
}

export const notificationConfig = signal<NotificationConfig>(loadConfig());

export function saveNotificationConfig(config: NotificationConfig): void {
  notificationConfig.value = config;
  localStorage.setItem('sanctum-notification-config', JSON.stringify(config));
}

export async function requestNotificationPermission(): Promise<boolean> {
  if (!('Notification' in window)) return false;
  if (Notification.permission === 'granted') return true;
  if (Notification.permission === 'denied') return false;
  const result = await Notification.requestPermission();
  return result === 'granted';
}

export function shouldNotify(alert: Alert): boolean {
  const cfg = notificationConfig.value;
  if (!cfg.enabled) return false;
  if (!('Notification' in window) || Notification.permission !== 'granted') return false;
  return cfg.severities[alert.severity] ?? false;
}

export function sendNotification(alert: Alert): void {
  if (!shouldNotify(alert)) return;

  const title = `${alert.severity.toUpperCase()}: ${alert.type.replace(/_/g, ' ').toUpperCase()}`;
  const body = `${alert.details}\nSource: ${alert.source}`;

  try {
    new Notification(title, {
      body,
      icon: '/favicon.ico',
      tag: `${alert.type}-${alert.source}`,
      requireInteraction: alert.severity === 'critical',
    });
  } catch {
    // Notification API may not be available
  }
}
