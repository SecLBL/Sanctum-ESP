import { signal, computed } from '@preact/signals';
import type { AccessPoint, Client } from '../types';

export const accessPoints = signal<AccessPoint[]>([]);
export const clients = signal<Client[]>([]);

export const apCount = computed(() => accessPoints.value.length);
export const clientCount = computed(() => clients.value.length);

export const openNetworks = computed(() =>
  accessPoints.value.filter((ap) => ap.encryption === 'OPEN')
);

export const hiddenNetworks = computed(() =>
  accessPoints.value.filter((ap) => ap.hidden)
);

export function updateAP(ap: AccessPoint): void {
  const existing = accessPoints.value.findIndex((a) => a.bssid === ap.bssid);
  if (existing >= 0) {
    const newAPs = [...accessPoints.value];
    newAPs[existing] = ap;
    accessPoints.value = newAPs;
  } else {
    accessPoints.value = [...accessPoints.value, ap];
  }
}

export function setAccessPoints(aps: AccessPoint[]): void {
  accessPoints.value = aps;
}

export function updateClient(client: Client): void {
  const existing = clients.value.findIndex((c) => c.mac === client.mac);
  if (existing >= 0) {
    const newClients = [...clients.value];
    newClients[existing] = client;
    clients.value = newClients;
  } else {
    clients.value = [...clients.value, client];
  }
}

export function setClients(newClients: Client[]): void {
  clients.value = newClients;
}

export function clearNetworks(): void {
  accessPoints.value = [];
  clients.value = [];
}

export function getRssiStrength(rssi: number): { label: string; color: string } {
  if (rssi >= -50) return { label: 'Excellent', color: '#44ff44' };
  if (rssi >= -60) return { label: 'Good', color: '#88ff44' };
  if (rssi >= -70) return { label: 'Fair', color: '#ffcc00' };
  if (rssi >= -80) return { label: 'Weak', color: '#ff8800' };
  return { label: 'Poor', color: '#ff4444' };
}

export function getEncryptionColor(enc: string): string {
  switch (enc) {
    case 'WPA3-SAE':
    case 'WPA3-ENT':
    case 'WPA3':
      return '#44ff44';
    case 'WPA2-ENT':
      return '#66dd44';
    case 'WPA2-PSK':
    case 'WPA2':
      return '#88ff44';
    case 'WPA':
      return '#ffcc00';
    case 'WEP':
      return '#ff8800';
    case 'OPEN':
      return '#ff4444';
    default:
      return '#888888';
  }
}
