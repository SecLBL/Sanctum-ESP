import type { ConnectionState, EventHandlers } from '../types';

export class SerialConnection {
  private port: SerialPort | null = null;
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
  private readBuffer = '';
  private state: ConnectionState = 'disconnected';
  private handlers: EventHandlers = {};
  private onStateChange?: (state: ConnectionState) => void;

  constructor() {
    this.handleLine = this.handleLine.bind(this);
  }

  get connectionState(): ConnectionState {
    return this.state;
  }

  setStateChangeHandler(handler: (state: ConnectionState) => void): void {
    this.onStateChange = handler;
  }

  setEventHandlers(handlers: EventHandlers): void {
    this.handlers = handlers;
  }

  private setState(state: ConnectionState): void {
    this.state = state;
    this.onStateChange?.(state);
  }

  async connect(): Promise<boolean> {
    if (!('serial' in navigator)) {
      console.error('Web Serial API not supported');
      this.handlers.onError?.(new Error('Web Serial API not supported'));
      return false;
    }

    try {
      this.setState('connecting');

      // Request port from user
      this.port = await navigator.serial.requestPort();

      // Open port with ESP32 baud rate
      await this.port.open({ baudRate: 115200 });

      // Get reader and writer
      if (this.port.readable && this.port.writable) {
        this.reader = this.port.readable.getReader();
        this.writer = this.port.writable.getWriter();

        this.setState('connected');

        // Start reading
        this.readLoop();

        return true;
      }

      throw new Error('Port not readable/writable');
    } catch (error) {
      console.error('Connection failed:', error);
      this.setState('error');
      this.handlers.onError?.(error as Error);
      return false;
    }
  }

  async disconnect(): Promise<void> {
    try {
      if (this.reader) {
        await this.reader.cancel();
        this.reader.releaseLock();
        this.reader = null;
      }

      if (this.writer) {
        await this.writer.close();
        this.writer = null;
      }

      if (this.port) {
        await this.port.close();
        this.port = null;
      }
    } catch (error) {
      console.error('Disconnect error:', error);
    } finally {
      this.setState('disconnected');
      this.handlers.onDisconnect?.();
    }
  }

  async send(data: string): Promise<void> {
    if (!this.writer) {
      throw new Error('Not connected');
    }

    const encoder = new TextEncoder();
    await this.writer.write(encoder.encode(data + '\n'));
  }

  private async readLoop(): Promise<void> {
    if (!this.reader) return;

    const decoder = new TextDecoder();

    try {
      while (true) {
        const { value, done } = await this.reader.read();

        if (done) {
          break;
        }

        if (value) {
          this.readBuffer += decoder.decode(value, { stream: true });

          // Process complete lines
          let newlineIndex: number;
          while ((newlineIndex = this.readBuffer.indexOf('\n')) !== -1) {
            const line = this.readBuffer.slice(0, newlineIndex).trim();
            this.readBuffer = this.readBuffer.slice(newlineIndex + 1);

            if (line) {
              this.handleLine(line);
            }
          }
        }
      }
    } catch (error) {
      if ((error as Error).name !== 'AbortError') {
        console.error('Read error:', error);
        this.setState('error');
        this.handlers.onError?.(error as Error);
      }
    }

    // Connection closed
    this.disconnect();
  }

  private handleLine(line: string): void {
    // Skip non-JSON lines (debug output)
    if (!line.startsWith('{')) {
      console.log('[ESP32]', line);
      return;
    }

    try {
      const data = JSON.parse(line);

      // Handle events
      if ('event' in data) {
        this.handleEvent(data.event, data.data);
      }

      // Handle responses (handled by protocol.ts)
      // Emit raw message for protocol handler
      window.dispatchEvent(new CustomEvent('serial-message', { detail: data }));
    } catch (error) {
      console.warn('Failed to parse JSON:', line);
    }
  }

  private handleEvent(event: string, data: unknown): void {
    switch (event) {
      case 'alert':
        this.handlers.onAlert?.(data as Parameters<NonNullable<EventHandlers['onAlert']>>[0]);
        break;
      case 'ap':
        this.handlers.onAP?.(data as Parameters<NonNullable<EventHandlers['onAP']>>[0]);
        break;
      case 'client':
        this.handlers.onClient?.(data as Parameters<NonNullable<EventHandlers['onClient']>>[0]);
        break;
      case 'stats':
        this.handlers.onStats?.(data as Parameters<NonNullable<EventHandlers['onStats']>>[0]);
        break;
      case 'status':
        this.handlers.onStatus?.(data as Parameters<NonNullable<EventHandlers['onStatus']>>[0]);
        break;
      case 'ready':
        this.handlers.onReady?.(data as Parameters<NonNullable<EventHandlers['onReady']>>[0]);
        break;
      case 'packet':
        this.handlers.onPacket?.(data as Parameters<NonNullable<EventHandlers['onPacket']>>[0]);
        break;
      default:
        console.log('Unknown event:', event, data);
    }
  }
}

// Singleton instance
export const serialConnection = new SerialConnection();
