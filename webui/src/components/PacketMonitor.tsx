import { useState } from 'preact/hooks';
import { useComputed } from '@preact/signals';
import { packets, packetLogging, paused, clearPackets, setPaused, setPacketLogging } from '../stores/packets';
import { protocol } from '../serial/protocol';
import { getVendor } from '../data/oui';

export function PacketMonitor() {
  const packetList = useComputed(() => packets.value);
  const isLogging = useComputed(() => packetLogging.value);
  const isPaused = useComputed(() => paused.value);
  const [typeFilter, setTypeFilter] = useState('');
  const [macFilter, setMacFilter] = useState('');

  const filteredPackets = useComputed(() => {
    let list = packetList.value;
    if (typeFilter) {
      list = list.filter((p) => p.type === typeFilter || p.subtype === typeFilter);
    }
    if (macFilter) {
      const f = macFilter.toUpperCase();
      list = list.filter((p) => p.src?.includes(f) || p.dst?.includes(f) || p.bssid?.includes(f));
    }
    return list;
  });

  const handleToggleLogging = async () => {
    try {
      if (isLogging.value) {
        await protocol.disablePacketLog();
        setPacketLogging(false);
      } else {
        await protocol.enablePacketLog();
        setPacketLogging(true);
      }
    } catch (error) {
      console.error('Failed to toggle packet logging:', error);
    }
  };

  return (
    <div class="card" style={{ gridColumn: '1 / -1' }}>
      <div class="card-header">
        <span class="card-title">Packet Monitor ({filteredPackets.value.length} packets)</span>
        <div class="packet-controls">
          <input
            type="text"
            class="packet-filter"
            placeholder="Filter MAC..."
            value={macFilter}
            onInput={(e) => setMacFilter((e.target as HTMLInputElement).value)}
          />
          <select
            class="packet-filter"
            value={typeFilter}
            onChange={(e) => setTypeFilter((e.target as HTMLSelectElement).value)}
          >
            <option value="">All Types</option>
            <option value="MGMT">Management</option>
            <option value="DATA">Data</option>
            <option value="CTRL">Control</option>
            <option value="BEACON">Beacon</option>
            <option value="PROBE_REQ">Probe Req</option>
            <option value="PROBE_RESP">Probe Resp</option>
            <option value="DEAUTH">Deauth</option>
            <option value="DISASSOC">Disassoc</option>
            <option value="AUTH">Auth</option>
          </select>
          <button class="btn" onClick={() => setPaused(!isPaused.value)}>
            {isPaused.value ? 'Resume' : 'Pause'}
          </button>
          <button class="btn" onClick={clearPackets}>Clear</button>
          <button
            class={`btn ${isLogging.value ? 'btn-danger' : 'btn-success'}`}
            onClick={handleToggleLogging}
          >
            {isLogging.value ? 'Stop Capture' : 'Start Capture'}
          </button>
        </div>
      </div>
      <div class="card-body no-padding">
        <div class="packet-container">
          {!isLogging.value && filteredPackets.value.length === 0 ? (
            <div class="empty-state">
              <div class="empty-icon">📡</div>
              <div>Click "Start Capture" to begin packet logging</div>
            </div>
          ) : (
            <table class="packet-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Type</th>
                  <th>Subtype</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>BSSID</th>
                  <th>RSSI</th>
                  <th>CH</th>
                  <th>Size</th>
                </tr>
              </thead>
              <tbody>
                {filteredPackets.value.map((pkt, i) => (
                  <tr key={i}>
                    <td>{new Date(pkt.timestamp).toLocaleTimeString()}</td>
                    <td>{pkt.type}</td>
                    <td>{pkt.subtype}</td>
                    <td>{pkt.src ? <>{pkt.src}{getVendor(pkt.src) && <span class="vendor-name">{getVendor(pkt.src)}</span>}</> : '-'}</td>
                    <td>{pkt.dst ? <>{pkt.dst}{getVendor(pkt.dst) && <span class="vendor-name">{getVendor(pkt.dst)}</span>}</> : '-'}</td>
                    <td>{pkt.bssid ? <>{pkt.bssid}{getVendor(pkt.bssid) && <span class="vendor-name">{getVendor(pkt.bssid)}</span>}</> : '-'}</td>
                    <td>{pkt.rssi}</td>
                    <td>{pkt.channel}</td>
                    <td>{pkt.size}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
