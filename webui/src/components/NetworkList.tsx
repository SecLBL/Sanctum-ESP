import { useState } from 'preact/hooks';
import { useComputed } from '@preact/signals';
import { accessPoints, clients, setAccessPoints, setClients, getRssiStrength, getEncryptionColor } from '../stores/networks';
import { severityOverrides, markAPCritical, unmarkAPCritical } from '../stores/alerts';
import { protocol } from '../serial/protocol';
import { getVendor } from '../data/oui';

type Tab = 'aps' | 'clients';

export function NetworkList() {
  const [activeTab, setActiveTab] = useState<Tab>('aps');
  const apList = useComputed(() => accessPoints.value);
  const clientList = useComputed(() => clients.value);
  const criticalBSSIDs = useComputed(() => {
    const overrides = severityOverrides.value;
    const set = new Set<string>();
    for (const key of Object.keys(overrides)) {
      const match = key.match(/^\*:(.+):\*$/);
      if (match && overrides[key] === 'critical') {
        set.add(match[1]);
      }
    }
    return set;
  });

  const handleRefresh = async () => {
    try {
      if (activeTab === 'aps') {
        const result = await protocol.getAPs();
        setAccessPoints(result.aps);
      } else {
        const result = await protocol.getClients();
        setClients(result.clients);
      }
    } catch (error) {
      console.error('Failed to refresh:', error);
    }
  };

  const handleWhitelistAll = async () => {
    try {
      for (const ap of apList.value) {
        if (!ap.whitelisted) {
          await protocol.addWhitelist(ap.bssid);
        }
      }
      // Refresh to show updated whitelist status
      const result = await protocol.getAPs();
      setAccessPoints(result.aps);
    } catch (error) {
      console.error('Failed to whitelist all:', error);
    }
  };

  return (
    <div class="card">
      <div class="card-header">
        <div class="tabs" style={{ borderBottom: 'none', flex: 1 }}>
          <div
            class={`tab ${activeTab === 'aps' ? 'active' : ''}`}
            onClick={() => setActiveTab('aps')}
          >
            Access Points ({apList.value.length})
          </div>
          <div
            class={`tab ${activeTab === 'clients' ? 'active' : ''}`}
            onClick={() => setActiveTab('clients')}
          >
            Clients ({clientList.value.length})
          </div>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          {activeTab === 'aps' && apList.value.some((ap) => !ap.whitelisted) && (
            <button class="btn" onClick={handleWhitelistAll}>
              Whitelist All
            </button>
          )}
          <button class="btn" onClick={handleRefresh}>
            Refresh
          </button>
        </div>
      </div>
      <div class="card-body no-padding">
        {activeTab === 'aps' ? (
          <div class="network-list">
            {apList.value.length === 0 ? (
              <div class="empty-state">
                <div class="empty-icon">📡</div>
                <div>No access points detected</div>
              </div>
            ) : (
              [...apList.value]
                .sort((a, b) => b.rssi - a.rssi)
                .map((ap) => {
                  const rssi = getRssiStrength(ap.rssi);
                  const isCritical = criticalBSSIDs.value.has(ap.bssid);
                  return (
                    <div class={`network-item ${isCritical ? 'critical-ap' : ''}`} key={ap.bssid}>
                      <div class="network-info">
                        <div class={`network-ssid ${ap.hidden ? 'hidden' : ''}`}>
                          {ap.hidden ? '[Hidden Network]' : ap.ssid || '[No SSID]'}
                          {ap.whitelisted && ' ✓'}
                        </div>
                        <div class="network-meta">
                          <span>{ap.bssid}</span>
                          {getVendor(ap.bssid) && <span class="vendor-name">{getVendor(ap.bssid)}</span>}
                          <span>CH {ap.channel}</span>
                          <span style={{ color: rssi.color }}>{ap.rssi} dBm</span>
                        </div>
                      </div>
                      <button
                        class={`btn-critical-toggle ${isCritical ? 'active' : ''}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (isCritical) {
                            unmarkAPCritical(ap.bssid);
                          } else {
                            markAPCritical(ap.bssid);
                          }
                        }}
                        title={isCritical ? 'Remove critical mark' : 'Mark all threats involving this AP as critical'}
                      >
                        {isCritical ? '!! CRITICAL' : '!! Critical'}
                      </button>
                      <span
                        class="network-enc"
                        style={{ background: getEncryptionColor(ap.encryption), color: '#fff' }}
                      >
                        {ap.encryption}
                      </span>
                    </div>
                  );
                })
            )}
          </div>
        ) : (
          <div class="network-list">
            {clientList.value.length === 0 ? (
              <div class="empty-state">
                <div class="empty-icon">📱</div>
                <div>No clients detected</div>
              </div>
            ) : (
              [...clientList.value]
                .sort((a, b) => b.rssi - a.rssi)
                .map((client) => {
                  const rssi = getRssiStrength(client.rssi);
                  return (
                    <div class="client-item" key={client.mac}>
                      <div class="client-mac">
                        {client.mac}
                        {getVendor(client.mac) && <span class="vendor-name">{getVendor(client.mac)}</span>}
                        {client.whitelisted && ' ✓'}
                        <span style={{ marginLeft: '0.5rem', color: rssi.color, fontSize: '0.8rem' }}>
                          {client.rssi} dBm
                        </span>
                      </div>
                      {client.bssid !== '00:00:00:00:00:00' && (
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                          Associated: {client.bssid}
                        </div>
                      )}
                      {client.probes.length > 0 && (
                        <div class="client-probes">
                          Probes:{' '}
                          {client.probes.map((probe) => (
                            <span class="probe-tag" key={probe}>
                              {probe}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })
            )}
          </div>
        )}
      </div>
    </div>
  );
}
