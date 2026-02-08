import { useEffect, useState, useRef } from 'preact/hooks';
import { useComputed } from '@preact/signals';
import {
  activeThreats,
  alertsTotal,
  clearAlerts,
  acknowledgeThreat,
  cleanupDismissedThreats,
  getAlertTypeIcon,
  setSeverityOverride,
  removeSeverityOverride,
  severityOverrides,
  getEffectiveSeverity,
} from '../stores/alerts';
import type { OverrideValue } from '../stores/alerts';
import { threats as rawThreats } from '../stores/alerts';
import { accessPoints, clients } from '../stores/networks';
import { protocol } from '../serial/protocol';
import { getVendor } from '../data/oui';
import type { Threat } from '../types';

function resolveMAC(mac: string): { label: string; name: string; vendor: string | null } {
  if (mac === '00:00:00:00:00:00') return { label: '', name: '', vendor: null };

  const vendor = getVendor(mac);

  // Check if MAC belongs to a known AP
  const ap = accessPoints.value.find((a) => a.bssid === mac);
  if (ap) {
    return {
      label: 'AP',
      name: ap.ssid || ap.bssid,
      vendor,
    };
  }

  // Check if MAC belongs to a known client
  const client = clients.value.find((c) => c.mac === mac);
  if (client) {
    return {
      label: 'Client',
      name: mac,
      vendor,
    };
  }

  return { label: '', name: mac, vendor };
}

function timeSince(timestamp: number): string {
  const seconds = Math.floor((Date.now() - timestamp) / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m ago`;
}

const SEVERITIES: { value: OverrideValue; label: string; color: string }[] = [
  { value: 'critical', label: 'Critical', color: 'var(--accent-red)' },
  { value: 'high', label: 'High', color: 'var(--accent-orange)' },
  { value: 'medium', label: 'Medium', color: 'var(--accent-yellow)' },
  { value: 'low', label: 'Low', color: 'var(--accent-blue)' },
  { value: 'ignore', label: 'Ignore', color: 'var(--text-muted)' },
];

type OverrideScope = 'type' | 'source' | 'type_source';

function getKeyForScope(scope: OverrideScope, threat: Threat): string {
  switch (scope) {
    case 'type': return `${threat.type}:*:*`;
    case 'source': return `*:${threat.source}:*`;
    case 'type_source': return `${threat.type}:${threat.source}:*`;
  }
}

function SeverityOverrideMenu({ threat, onClose }: { threat: Threat; onClose: () => void }) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [openUpward, setOpenUpward] = useState(false);

  // Check which scopes already have overrides
  const overrides = severityOverrides.value;
  const scopeKeys: Record<OverrideScope, string> = {
    type_source: `${threat.type}:${threat.source}:*`,
    type: `${threat.type}:*:*`,
    source: `*:${threat.source}:*`,
  };
  const activeScopes: Partial<Record<OverrideScope, OverrideValue>> = {};
  for (const [s, key] of Object.entries(scopeKeys) as [OverrideScope, string][]) {
    if (key in overrides) activeScopes[s] = overrides[key];
  }

  // Default to most specific existing override, or type_source if none
  const defaultScope = activeScopes.type_source !== undefined ? 'type_source'
    : activeScopes.type !== undefined ? 'type'
    : activeScopes.source !== undefined ? 'source'
    : 'type_source';
  const [scope, setScope] = useState<OverrideScope>(defaultScope);

  useEffect(() => {
    if (menuRef.current) {
      const rect = menuRef.current.getBoundingClientRect();
      if (rect.bottom > window.innerHeight) {
        setOpenUpward(true);
      }
    }
  }, []);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, [onClose]);

  const handleSet = (severity: OverrideValue) => {
    setSeverityOverride(getKeyForScope(scope, threat), severity);
    onClose();
  };

  const handleRemove = () => {
    removeSeverityOverride(getKeyForScope(scope, threat));
    onClose();
  };

  const current = getEffectiveSeverity(threat);
  const selectedScopeActive = scope in activeScopes;

  const scopeLabel = (s: OverrideScope, label: string) => {
    const active = activeScopes[s];
    return (
      <span>
        {label}
        {active !== undefined && (
          <span style={{ color: 'var(--accent-yellow)', marginLeft: '0.25rem', fontSize: '0.65rem' }}>
            ({active})
          </span>
        )}
      </span>
    );
  };

  return (
    <div
      ref={menuRef}
      style={{
        position: 'absolute',
        right: 0,
        ...(openUpward ? { bottom: '100%' } : { top: '100%' }),
        zIndex: 100,
        background: 'var(--bg-secondary)',
        border: '1px solid var(--border-color)',
        borderRadius: '6px',
        padding: '0.5rem',
        minWidth: '240px',
        boxShadow: '0 4px 12px rgba(0,0,0,0.4)',
      }}
    >
      <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginBottom: '0.5rem', fontWeight: 600 }}>
        OVERRIDE SCOPE
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginBottom: '0.5rem' }}>
        <label style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.375rem', cursor: 'pointer' }}>
          <input type="radio" name="scope" checked={scope === 'type'} onChange={() => setScope('type')} />
          {scopeLabel('type', `All ${threat.type.replace(/_/g, ' ')} threats`)}
        </label>
        <label style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.375rem', cursor: 'pointer' }}>
          <input type="radio" name="scope" checked={scope === 'source'} onChange={() => setScope('source')} />
          {scopeLabel('source', `All threats from ${threat.source.slice(0, 11)}...`)}
        </label>
        <label style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.375rem', cursor: 'pointer' }}>
          <input type="radio" name="scope" checked={scope === 'type_source'} onChange={() => setScope('type_source')} />
          {scopeLabel('type_source', `${threat.type.replace(/_/g, ' ')} from ${threat.source.slice(0, 11)}...`)}
        </label>
      </div>
      <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.375rem' }}>
        <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginBottom: '0.25rem', fontWeight: 600 }}>
          SET SEVERITY
        </div>
        {SEVERITIES.map((s) => (
          <button
            key={s.value}
            onClick={() => handleSet(s.value)}
            style={{
              display: 'block',
              width: '100%',
              textAlign: 'left',
              padding: '0.25rem 0.5rem',
              background: current === s.value ? 'var(--bg-hover)' : 'transparent',
              border: 'none',
              color: s.color,
              fontSize: '0.8rem',
              cursor: 'pointer',
              borderRadius: '3px',
              fontWeight: current === s.value ? 600 : 400,
            }}
          >
            {s.label} {current === s.value && '(current)'}
          </button>
        ))}
        {selectedScopeActive && (
          <button
            onClick={handleRemove}
            style={{
              display: 'block',
              width: '100%',
              textAlign: 'left',
              padding: '0.25rem 0.5rem',
              marginTop: '0.25rem',
              background: 'transparent',
              border: 'none',
              color: 'var(--accent-red)',
              fontSize: '0.8rem',
              cursor: 'pointer',
              borderRadius: '3px',
              borderTop: '1px solid var(--border-color)',
              paddingTop: '0.375rem',
            }}
          >
            Remove override
          </button>
        )}
      </div>
    </div>
  );
}

export function ThreatMonitor() {
  const threatList = useComputed(() => activeThreats.value);
  const [openMenu, setOpenMenu] = useState<string | null>(null);

  // Periodically clean up dismissed threats
  useEffect(() => {
    const interval = setInterval(cleanupDismissedThreats, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleClear = async () => {
    try {
      await protocol.clearAlerts();
      clearAlerts();
    } catch (error) {
      console.error('Failed to clear alerts:', error);
    }
  };

  return (
    <div class="card">
      <div class="card-header">
        <span class="card-title">Threat Monitor ({alertsTotal.value} total)</span>
        <button class="btn" onClick={handleClear} disabled={threatList.value.length === 0}>
          Clear
        </button>
      </div>
      <div class="card-body no-padding">
        <div class="alert-list">
          {threatList.value.length === 0 ? (
            <div class="empty-state">
              <div class="empty-icon">✓</div>
              <div>No threats detected</div>
            </div>
          ) : (
            threatList.value.map((threat) => {
              const source = resolveMAC(threat.source);
              const target = resolveMAC(threat.target);
              const isRecent = Date.now() - threat.lastSeen < 10000;
              const original = rawThreats.value.find((t) => t.id === threat.id);
              const isOverridden = original && original.severity !== threat.severity;

              return (
                <div class={`alert-item ${isRecent ? 'alert-new' : ''}`} key={threat.id}>
                  <span class="alert-icon">{getAlertTypeIcon(threat.type)}</span>
                  <div class="alert-content">
                    <div class="alert-type">
                      {threat.type.replace(/_/g, ' ').toUpperCase()}
                      <span class={`severity-badge ${threat.severity}`} style={{ marginLeft: '0.5rem' }}>
                        {threat.severity}{isOverridden ? ` (was ${original.severity})` : ''}
                      </span>
                      {isRecent && (
                        <span class="severity-badge" style={{ marginLeft: '0.25rem', background: 'var(--accent-green)', color: '#fff' }}>
                          NEW
                        </span>
                      )}
                    </div>
                    <div class="alert-details">{threat.details}</div>
                    <div class="alert-meta">
                      <span>
                        Source: {source.label && <span class="meta-label">{source.label}</span>}
                        {source.name}
                        {source.vendor && <span class="vendor-name">{source.vendor}</span>}
                      </span>
                      {target.label !== '' && (
                        <span>
                          Target: {target.label && <span class="meta-label">{target.label}</span>}
                          {target.name}
                          {target.vendor && <span class="vendor-name">{target.vendor}</span>}
                        </span>
                      )}
                      <span>x{threat.count}</span>
                      <span>{timeSince(threat.lastSeen)}</span>
                    </div>
                  </div>
                  <div class="alert-actions" style={{ position: 'relative' }}>
                    {!threat.acknowledged && (
                      <button
                        class="btn btn-sm"
                        onClick={() => acknowledgeThreat(threat.id)}
                        title="Acknowledge"
                      >
                        ✓
                      </button>
                    )}
                    <button
                      class="btn btn-sm"
                      onClick={() => setOpenMenu(openMenu === threat.id ? null : threat.id)}
                      title="Override severity"
                    >
                      ⚙
                    </button>
                    {openMenu === threat.id && (
                      <SeverityOverrideMenu threat={threat} onClose={() => setOpenMenu(null)} />
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
