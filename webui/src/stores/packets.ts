import { signal } from '@preact/signals';
import type { PacketInfo } from '../types';

const MAX_PACKETS = 500;

export const packets = signal<PacketInfo[]>([]);
export const packetLogging = signal(false);
export const paused = signal(false);

export function addPacket(packet: PacketInfo): void {
  if (paused.value) return;
  packets.value = [packet, ...packets.value].slice(0, MAX_PACKETS);
}

export function clearPackets(): void {
  packets.value = [];
}

export function setPaused(p: boolean): void {
  paused.value = p;
}

export function setPacketLogging(enabled: boolean): void {
  packetLogging.value = enabled;
}
