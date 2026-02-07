import { serialConnection } from './connection';
import type {
  JsonRpcRequest,
  JsonRpcResponse,
  Status,
  DetectionConfig,
  AccessPoint,
  Client,
  Alert,
  Stats,
} from '../types';

class Protocol {
  private requestId = 0;
  private pendingRequests = new Map<number, {
    resolve: (value: unknown) => void;
    reject: (error: Error) => void;
    timeout: ReturnType<typeof setTimeout>;
  }>();

  constructor() {
    // Listen for responses
    window.addEventListener('serial-message', ((event: CustomEvent) => {
      const data = event.detail;
      if ('id' in data && 'jsonrpc' in data) {
        this.handleResponse(data as JsonRpcResponse);
      }
    }) as EventListener);
  }

  private handleResponse(response: JsonRpcResponse): void {
    const pending = this.pendingRequests.get(response.id);
    if (!pending) return;

    clearTimeout(pending.timeout);
    this.pendingRequests.delete(response.id);

    if (response.error) {
      pending.reject(new Error(response.error.message));
    } else {
      pending.resolve(response.result);
    }
  }

  private async call<T>(method: string, params?: Record<string, unknown>): Promise<T> {
    const id = ++this.requestId;

    const request: JsonRpcRequest = {
      jsonrpc: '2.0',
      method,
      id,
    };

    if (params) {
      request.params = params;
    }

    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pendingRequests.delete(id);
        reject(new Error(`Request timeout: ${method}`));
      }, 5000);

      this.pendingRequests.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
        timeout,
      });

      serialConnection.send(JSON.stringify(request)).catch(reject);
    });
  }

  // Firmware info
  async getInfo(): Promise<{ firmware: string; version: string; features: string[] }> {
    return this.call('getInfo');
  }

  // Status & Control
  async getStatus(): Promise<Status> {
    return this.call<Status>('getStatus');
  }

  async startScan(): Promise<{ success: boolean }> {
    return this.call('startScan');
  }

  async stopScan(): Promise<{ success: boolean }> {
    return this.call('stopScan');
  }

  async setChannel(channel: number): Promise<{ success: boolean; channel: number }> {
    return this.call('setChannel', { channel });
  }

  // Configuration
  async getConfig(): Promise<DetectionConfig> {
    return this.call<DetectionConfig>('getConfig');
  }

  async setConfig(config: Partial<DetectionConfig>): Promise<{ success: boolean }> {
    return this.call('setConfig', config);
  }

  async saveConfig(): Promise<{ success: boolean }> {
    return this.call('saveConfig');
  }

  async loadConfig(): Promise<{ success: boolean }> {
    return this.call('loadConfig');
  }

  // Data retrieval
  async getAPs(): Promise<{ aps: AccessPoint[]; total: number }> {
    return this.call('getAPs');
  }

  async getClients(): Promise<{ clients: Client[]; total: number }> {
    return this.call('getClients');
  }

  async getAlerts(): Promise<{ alerts: Alert[]; total: number }> {
    return this.call('getAlerts');
  }

  async clearAlerts(): Promise<{ success: boolean }> {
    return this.call('clearAlerts');
  }

  async getStats(): Promise<Stats> {
    return this.call<Stats>('getStats');
  }

  async resetStats(): Promise<{ success: boolean }> {
    return this.call('resetStats');
  }

  // Whitelist
  async addWhitelist(mac: string): Promise<{ success: boolean }> {
    return this.call('addWhitelist', { mac });
  }

  async removeWhitelist(mac: string): Promise<{ success: boolean }> {
    return this.call('removeWhitelist', { mac });
  }

  async getWhitelist(): Promise<{ whitelist: string[] }> {
    return this.call('getWhitelist');
  }

  async clearWhitelist(): Promise<{ success: boolean }> {
    return this.call('clearWhitelist');
  }

  // Packet logging
  async enablePacketLog(): Promise<{ success: boolean }> {
    return this.call('enablePacketLog');
  }

  async disablePacketLog(): Promise<{ success: boolean }> {
    return this.call('disablePacketLog');
  }

  // LED control
  async setLed(enabled: boolean): Promise<{ success: boolean; enabled: boolean }> {
    return this.call('setLed', { enabled });
  }
}

// Singleton instance
export const protocol = new Protocol();
