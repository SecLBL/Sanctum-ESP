import { useState, useEffect, useCallback } from 'preact/hooks';
import { useComputed } from '@preact/signals';
import { config, updateConfig, connectionState } from '../stores/config';
import { notificationConfig, saveNotificationConfig, requestNotificationPermission } from '../stores/notifications';
import { threatConfig, saveThreatConfig, severityOverrides, removeSeverityOverride, clearAllOverrides, formatOverrideKey } from '../stores/alerts';
import { protocol } from '../serial/protocol';
import type { DetectionConfig, NotificationConfig, ThreatConfig, AlertSeverity } from '../types';

export function Configuration() {
  const currentConfig = useComputed(() => config.value);
  const [localConfig, setLocalConfig] = useState<DetectionConfig>(currentConfig.value);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState('');

  // Whitelist state
  const [whitelistEntries, setWhitelistEntries] = useState<string[]>([]);
  const [whitelistLoading, setWhitelistLoading] = useState(false);
  const [whitelistInput, setWhitelistInput] = useState('');
  const [whitelistMsg, setWhitelistMsg] = useState('');

  const isConnected = useComputed(() => connectionState.value === 'connected');

  const loadWhitelist = useCallback(async () => {
    if (connectionState.value !== 'connected') return;
    setWhitelistLoading(true);
    try {
      const result = await protocol.getWhitelist();
      setWhitelistEntries(result.whitelist || []);
      setWhitelistMsg('');
    } catch (e) {
      setWhitelistMsg('Failed to load whitelist');
    } finally {
      setWhitelistLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isConnected.value) loadWhitelist();
  }, [isConnected.value]);

  const localNotifConfig = useComputed(() => notificationConfig.value);
  const localThreatConfig = useComputed(() => threatConfig.value);
  const overrides = useComputed(() => severityOverrides.value);

  useEffect(() => {
    setLocalConfig(currentConfig.value);
  }, [currentConfig.value]);

  const handleChange = (key: keyof DetectionConfig, value: number) => {
    setLocalConfig((prev) => ({ ...prev, [key]: value }));
  };

  const handleSave = async () => {
    setSaving(true);
    setMessage('');
    try {
      await protocol.setConfig(localConfig);
      await protocol.saveConfig();
      updateConfig(localConfig);
      setMessage('Configuration saved!');
    } catch (error) {
      setMessage('Failed to save: ' + (error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleLoad = async () => {
    try {
      const cfg = await protocol.getConfig();
      setLocalConfig(cfg);
      updateConfig(cfg);
      setMessage('Configuration loaded!');
    } catch (error) {
      setMessage('Failed to load: ' + (error as Error).message);
    }
  };

  const handleNotifToggle = async (enabled: boolean) => {
    if (enabled) {
      const granted = await requestNotificationPermission();
      if (!granted) return;
    }
    saveNotificationConfig({ ...localNotifConfig.value, enabled });
  };

  const handleNotifSeverity = (severity: keyof NotificationConfig['severities'], checked: boolean) => {
    const updated = {
      ...localNotifConfig.value,
      severities: { ...localNotifConfig.value.severities, [severity]: checked },
    };
    saveNotificationConfig(updated);
  };

  const handleNotifAll = (checked: boolean) => {
    const updated = {
      ...localNotifConfig.value,
      severities: { critical: checked, high: checked, medium: checked, low: checked },
    };
    saveNotificationConfig(updated);
  };

  const handleThreatConfigChange = (severity: AlertSeverity, field: string, value: number | boolean) => {
    const updated = {
      ...localThreatConfig.value,
      [severity]: { ...localThreatConfig.value[severity], [field]: value },
    } as ThreatConfig;
    saveThreatConfig(updated);
  };

  const allNotifChecked = localNotifConfig.value.severities.critical &&
    localNotifConfig.value.severities.high &&
    localNotifConfig.value.severities.medium &&
    localNotifConfig.value.severities.low;

  return (
    <>
      <div class="card">
        <div class="card-header">
          <span class="card-title">Detection Configuration</span>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button class="btn" onClick={handleLoad}>
              Load
            </button>
            <button class="btn btn-primary" onClick={handleSave} disabled={saving}>
              {saving ? 'Saving...' : 'Save'}
            </button>
          </div>
        </div>
        <div class="card-body">
          <div class="config-form">
            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Deauth Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.deauthThreshold}
                  onChange={(e) => handleChange('deauthThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
              <div class="form-group">
                <label class="form-label">Disassoc Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.disassocThreshold}
                  onChange={(e) => handleChange('disassocThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Beacon Flood Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.beaconFloodThreshold}
                  onChange={(e) => handleChange('beaconFloodThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
              <div class="form-group">
                <label class="form-label">Probe Flood Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.probeFloodThreshold}
                  onChange={(e) => handleChange('probeFloodThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label class="form-label">RSSI Anomaly Delta (dB)</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.rssiAnomalyDelta}
                  onChange={(e) => handleChange('rssiAnomalyDelta', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
              <div class="form-group">
                <label class="form-label">Karma Response Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.karmaResponseThreshold}
                  onChange={(e) => handleChange('karmaResponseThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Detection Window (ms)</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.detectionWindowMs}
                  onChange={(e) => handleChange('detectionWindowMs', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
              <div class="form-group">
                <label class="form-label">Seq Num Jump Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.seqNumJumpThreshold}
                  onChange={(e) => handleChange('seqNumJumpThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label class="form-label">EAPOL Flood Threshold</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.eapolFloodThreshold}
                  onChange={(e) => handleChange('eapolFloodThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
              <div class="form-group">
                <label class="form-label">AP Spam Threshold (new APs)</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.apSpamThreshold}
                  onChange={(e) => handleChange('apSpamThreshold', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label class="form-label">AP Spam Window (ms)</label>
                <input
                  type="number"
                  class="form-input"
                  value={localConfig.apSpamWindowMs}
                  onChange={(e) => handleChange('apSpamWindowMs', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
              <div class="form-group">
                <label class="form-label">Channel Dominance % (anomaly)</label>
                <input
                  type="number"
                  class="form-input"
                  min="50"
                  max="100"
                  value={localConfig.channelDominancePercent}
                  onChange={(e) => handleChange('channelDominancePercent', parseInt((e.target as HTMLInputElement).value))}
                />
              </div>
            </div>

            {message && (
              <div style={{ fontSize: '0.875rem', color: message.includes('Failed') ? 'var(--accent-red)' : 'var(--accent-green)' }}>
                {message}
              </div>
            )}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <span class="card-title">Desktop Notifications</span>
        </div>
        <div class="card-body">
          <div class="config-section">
            <label class="checkbox-label">
              <input
                type="checkbox"
                checked={localNotifConfig.value.enabled}
                onChange={(e) => handleNotifToggle((e.target as HTMLInputElement).checked)}
              />
              Enable Desktop Notifications
            </label>
            {!('Notification' in window) && (
              <div style={{ fontSize: '0.8rem', color: 'var(--accent-red)', marginTop: '0.5rem' }}>
                Notifications not supported in this browser.
              </div>
            )}
          </div>
          <div class="config-section" style={{ marginTop: '0.75rem' }}>
            <div class="config-section-title">Notify on severity:</div>
            <div class="checkbox-group">
              <label class="checkbox-label">
                <input type="checkbox" checked={allNotifChecked} onChange={(e) => handleNotifAll((e.target as HTMLInputElement).checked)} />
                All
              </label>
              <label class="checkbox-label">
                <input type="checkbox" checked={localNotifConfig.value.severities.critical} onChange={(e) => handleNotifSeverity('critical', (e.target as HTMLInputElement).checked)} />
                Critical
              </label>
              <label class="checkbox-label">
                <input type="checkbox" checked={localNotifConfig.value.severities.high} onChange={(e) => handleNotifSeverity('high', (e.target as HTMLInputElement).checked)} />
                High
              </label>
              <label class="checkbox-label">
                <input type="checkbox" checked={localNotifConfig.value.severities.medium} onChange={(e) => handleNotifSeverity('medium', (e.target as HTMLInputElement).checked)} />
                Medium
              </label>
              <label class="checkbox-label">
                <input type="checkbox" checked={localNotifConfig.value.severities.low} onChange={(e) => handleNotifSeverity('low', (e.target as HTMLInputElement).checked)} />
                Low
              </label>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <span class="card-title">Threat Dismiss Rules</span>
        </div>
        <div class="card-body">
          {(['critical', 'high', 'medium', 'low'] as AlertSeverity[]).map((sev) => (
            <div class="config-section" key={sev} style={{ marginBottom: '0.75rem' }}>
              <div class="config-section-title">
                <span class={`severity-badge ${sev}`}>{sev}</span>
              </div>
              <div class="form-row" style={{ marginTop: '0.5rem' }}>
                <div class="form-group">
                  <label class="form-label">Auto-dismiss after (minutes, 0=on acknowledge)</label>
                  <input
                    type="number"
                    class="form-input"
                    min="0"
                    value={localThreatConfig.value[sev].timeoutMinutes}
                    onChange={(e) => handleThreatConfigChange(sev, 'timeoutMinutes', parseInt((e.target as HTMLInputElement).value) || 0)}
                  />
                </div>
                <div class="form-group" style={{ justifyContent: 'center' }}>
                  <label class="checkbox-label">
                    <input
                      type="checkbox"
                      checked={localThreatConfig.value[sev].requireAcknowledge}
                      onChange={(e) => handleThreatConfigChange(sev, 'requireAcknowledge', (e.target as HTMLInputElement).checked)}
                    />
                    Require acknowledge first
                  </label>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <span class="card-title">Whitelist ({whitelistEntries.length})</span>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button class="btn" onClick={loadWhitelist} disabled={whitelistLoading || !isConnected.value}>
              Refresh
            </button>
            {whitelistEntries.length > 0 && (
              <button class="btn" onClick={async () => {
                try {
                  await protocol.clearWhitelist();
                  setWhitelistEntries([]);
                  setWhitelistMsg('Whitelist cleared');
                } catch { setWhitelistMsg('Failed to clear'); }
              }} disabled={!isConnected.value}>
                Clear All
              </button>
            )}
          </div>
        </div>
        <div class="card-body">
          <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.75rem' }}>
            <input
              type="text"
              class="form-input"
              placeholder="AA:BB:CC:DD:EE:FF"
              value={whitelistInput}
              onInput={(e) => setWhitelistInput((e.target as HTMLInputElement).value)}
              style={{ flex: 1, fontFamily: 'monospace' }}
            />
            <button class="btn btn-primary" disabled={!whitelistInput.trim() || !isConnected.value} onClick={async () => {
              const mac = whitelistInput.trim().toUpperCase();
              if (!/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(mac)) {
                setWhitelistMsg('Invalid MAC format');
                return;
              }
              try {
                await protocol.addWhitelist(mac);
                setWhitelistInput('');
                await loadWhitelist();
                setWhitelistMsg('');
              } catch { setWhitelistMsg('Failed to add'); }
            }}>
              Add
            </button>
          </div>

          {!isConnected.value ? (
            <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem' }}>
              Connect to the ESP32 to manage the whitelist.
            </div>
          ) : whitelistLoading ? (
            <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem' }}>Loading...</div>
          ) : whitelistEntries.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem' }}>
              No whitelisted MACs. Add your trusted APs to enable evil twin detection for impersonation.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.375rem' }}>
              {whitelistEntries.map((mac) => (
                <div
                  key={mac}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.75rem',
                    padding: '0.375rem 0.5rem',
                    background: 'var(--bg-tertiary)',
                    borderRadius: '4px',
                    fontSize: '0.8rem',
                    fontFamily: 'monospace',
                  }}
                >
                  <span style={{ flex: 1 }}>{mac}</span>
                  <button
                    class="btn btn-sm"
                    onClick={async () => {
                      try {
                        await protocol.removeWhitelist(mac);
                        await loadWhitelist();
                      } catch { setWhitelistMsg('Failed to remove'); }
                    }}
                    title="Remove from whitelist"
                    style={{ flexShrink: 0 }}
                  >
                    ✕
                  </button>
                </div>
              ))}
            </div>
          )}

          {whitelistMsg && (
            <div style={{ fontSize: '0.8rem', color: whitelistMsg.includes('Failed') ? 'var(--accent-red)' : 'var(--accent-green)', marginTop: '0.5rem' }}>
              {whitelistMsg}
            </div>
          )}
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <span class="card-title">Severity Overrides ({Object.keys(overrides.value).length})</span>
          {Object.keys(overrides.value).length > 0 && (
            <button class="btn" onClick={clearAllOverrides}>
              Clear All
            </button>
          )}
        </div>
        <div class="card-body">
          {Object.keys(overrides.value).length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem' }}>
              No overrides configured. Use the override menu on threats or the critical toggle on APs.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              {Object.entries(overrides.value).map(([key, value]) => {
                const severityColors: Record<string, string> = {
                  critical: 'var(--accent-red)',
                  high: 'var(--accent-orange)',
                  medium: 'var(--accent-yellow)',
                  low: 'var(--accent-blue)',
                  ignore: 'var(--text-muted)',
                };
                return (
                  <div
                    key={key}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.75rem',
                      padding: '0.375rem 0.5rem',
                      background: 'var(--bg-tertiary)',
                      borderRadius: '4px',
                      fontSize: '0.8rem',
                    }}
                  >
                    <span style={{ flex: 1, minWidth: 0 }}>{formatOverrideKey(key)}</span>
                    <span
                      class={`severity-badge ${value}`}
                      style={{ color: severityColors[value] || 'var(--text-secondary)', flexShrink: 0 }}
                    >
                      {value}
                    </span>
                    <button
                      class="btn btn-sm"
                      onClick={() => removeSeverityOverride(key)}
                      title="Remove override"
                      style={{ flexShrink: 0 }}
                    >
                      ✕
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
