import { useState, useEffect } from 'preact/hooks';
import { useComputed } from '@preact/signals';
import { serialConnection } from './serial/connection';
import { protocol } from './serial/protocol';
import { connectionState, status, updateStatus, updateStats, updateConfig, setReady } from './stores/config';
import { addAlert } from './stores/alerts';
import { sendNotification } from './stores/notifications';
import { updateAP, updateClient, setAccessPoints, setClients } from './stores/networks';
import { addPacket } from './stores/packets';
import { Dashboard } from './components/Dashboard';
import { ThreatMonitor } from './components/ThreatMonitor';
import { NetworkList } from './components/NetworkList';
import { PacketMonitor } from './components/PacketMonitor';
import { ChannelMonitor } from './components/ChannelMonitor';
import { Configuration } from './components/Configuration';
import { Logs } from './components/Logs';
import type { ConnectionState } from './types';

type Tab = 'dashboard' | 'threats' | 'networks' | 'channels' | 'packets' | 'config' | 'logs';

const EXPECTED_FIRMWARE_ID = 'sanctum-esp';

export function App() {
  const [activeTab, setActiveTab] = useState<Tab>('dashboard');
  const [firmwareError, setFirmwareError] = useState<string | null>(null);
  const connState = useComputed(() => connectionState.value);
  const deviceStatus = useComputed(() => status.value);

  useEffect(() => {
    // Set up serial event handlers
    serialConnection.setStateChangeHandler((state: ConnectionState) => {
      connectionState.value = state;
    });

    serialConnection.setEventHandlers({
      onAlert: (alert) => {
        addAlert(alert);
        sendNotification(alert);
      },
      onAP: (ap) => updateAP(ap),
      onClient: (client) => updateClient(client),
      onStats: (newStats) => updateStats(newStats),
      onStatus: (newStatus) => updateStatus(newStatus),
      onPacket: (packet) => addPacket(packet),
      onReady: (data) => {
        if (data.firmware && data.firmware !== EXPECTED_FIRMWARE_ID) {
          setFirmwareError(`Unknown firmware: "${data.firmware}". Expected Sanctum ESP firmware.`);
          serialConnection.disconnect();
          return;
        }
        setFirmwareError(null);
        setReady(data.version, data.features);
        protocol.getStatus().then(updateStatus).catch(console.error);
        protocol.getConfig().then(updateConfig).catch(console.error);
        protocol.getAPs().then((r) => setAccessPoints(r.aps)).catch(console.error);
        protocol.getClients().then((r) => setClients(r.clients)).catch(console.error);
      },
      onError: (error) => console.error('Serial error:', error),
      onDisconnect: () => {
        connectionState.value = 'disconnected';
      },
    });
  }, []);

  // Poll AP/client data while scanning
  useEffect(() => {
    if (connState.value !== 'connected' || !deviceStatus.value.scanning) return;

    const interval = setInterval(() => {
      protocol.getAPs().then((r) => setAccessPoints(r.aps)).catch(() => {});
      protocol.getClients().then((r) => setClients(r.clients)).catch(() => {});
    }, 3000);

    return () => clearInterval(interval);
  }, [connState.value, deviceStatus.value.scanning]);

  const handleConnect = async () => {
    setFirmwareError(null);
    const connected = await serialConnection.connect();
    if (!connected) return;

    // Try getInfo with retries (ESP32 may reboot on serial connect)
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const info = await protocol.getInfo();
        if (info.firmware !== EXPECTED_FIRMWARE_ID) {
          setFirmwareError(`Unknown firmware: "${info.firmware}". Expected Sanctum ESP firmware.`);
          await serialConnection.disconnect();
          return;
        }
        setReady(info.version, info.features);
        protocol.getStatus().then(updateStatus).catch(console.error);
        protocol.getConfig().then(updateConfig).catch(console.error);
        protocol.getAPs().then((r) => setAccessPoints(r.aps)).catch(console.error);
        protocol.getClients().then((r) => setClients(r.clients)).catch(console.error);
        return;
      } catch {
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 2000));
        }
      }
    }

    setFirmwareError('No response from device. Make sure Sanctum ESP firmware is flashed.');
    await serialConnection.disconnect();
  };

  const handleDisconnect = async () => {
    await serialConnection.disconnect();
  };

  const handleStartScan = async () => {
    try {
      await protocol.startScan();
      const newStatus = await protocol.getStatus();
      updateStatus(newStatus);
    } catch (error) {
      console.error('Failed to start scan:', error);
    }
  };

  const handleStopScan = async () => {
    try {
      await protocol.stopScan();
      const newStatus = await protocol.getStatus();
      updateStatus(newStatus);
    } catch (error) {
      console.error('Failed to stop scan:', error);
    }
  };

  // Show connect screen when disconnected
  if (connState.value === 'disconnected' || connState.value === 'error') {
    return (
      <div class="connect-screen">
        <div class="connect-icon">🛡</div>
        <div class="connect-title">Sanctum ESP</div>
        <div class="connect-description">
          WiFi Security Monitor - Connect your ESP32 via USB to start monitoring.
        </div>
        {connState.value === 'error' && !firmwareError && (
          <div class="connect-error">Connection failed. Make sure the device is connected and try again.</div>
        )}
        {firmwareError && (
          <div class="connect-error">{firmwareError}</div>
        )}
        <button class="btn btn-primary" onClick={handleConnect}>
          Connect Device
        </button>
        {!('serial' in navigator) && (
          <div class="connect-error">
            Web Serial API not supported. Use Chrome or Edge.
          </div>
        )}
      </div>
    );
  }

  if (connState.value === 'connecting') {
    return (
      <div class="connect-screen">
        <div class="connect-icon">🔄</div>
        <div class="connect-title">Connecting...</div>
        <div class="connect-description">Establishing serial connection to ESP32.</div>
      </div>
    );
  }

  return (
    <>
      <header class="header">
        <div class="header-title">
          <span class="icon">🛡</span>
          <h1>Sanctum ESP</h1>
        </div>
        <div class="header-status">
          <div class="status-indicator">
            <div class={`status-dot ${deviceStatus.value.scanning ? 'scanning' : 'connected'}`} />
            <span>{deviceStatus.value.scanning ? 'Scanning' : 'Connected'}</span>
            {deviceStatus.value.channel > 0 && (
              <span style={{ color: 'var(--text-muted)' }}>CH {deviceStatus.value.channel}</span>
            )}
          </div>
          {deviceStatus.value.scanning ? (
            <button class="btn" onClick={handleStopScan}>Stop</button>
          ) : (
            <button class="btn btn-success" onClick={handleStartScan}>Start Scan</button>
          )}
          <button class="btn" onClick={handleDisconnect}>Disconnect</button>
        </div>
      </header>

      <nav class="tabs" style={{ background: 'var(--bg-secondary)', paddingLeft: '1rem' }}>
        <div class={`tab ${activeTab === 'dashboard' ? 'active' : ''}`} onClick={() => setActiveTab('dashboard')}>
          Dashboard
        </div>
        <div class={`tab ${activeTab === 'threats' ? 'active' : ''}`} onClick={() => setActiveTab('threats')}>
          Threats
        </div>
        <div class={`tab ${activeTab === 'networks' ? 'active' : ''}`} onClick={() => setActiveTab('networks')}>
          Networks
        </div>
        <div class={`tab ${activeTab === 'channels' ? 'active' : ''}`} onClick={() => setActiveTab('channels')}>
          Channels
        </div>
        <div class={`tab ${activeTab === 'packets' ? 'active' : ''}`} onClick={() => setActiveTab('packets')}>
          Packets
        </div>
        <div class={`tab ${activeTab === 'config' ? 'active' : ''}`} onClick={() => setActiveTab('config')}>
          Configuration
        </div>
        <div class={`tab ${activeTab === 'logs' ? 'active' : ''}`} onClick={() => setActiveTab('logs')}>
          Logs
        </div>
      </nav>

      <main class="main-content">
        {activeTab === 'dashboard' && (
          <>
            <Dashboard />
            <ThreatMonitor />
          </>
        )}
        {activeTab === 'threats' && <ThreatMonitor />}
        {activeTab === 'networks' && <NetworkList />}
        {activeTab === 'channels' && <ChannelMonitor />}
        {activeTab === 'packets' && <PacketMonitor />}
        {activeTab === 'config' && <Configuration />}
        {activeTab === 'logs' && <Logs />}
      </main>
    </>
  );
}
