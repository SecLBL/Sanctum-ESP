import { useState, useEffect } from 'preact/hooks';
import { useComputed } from '@preact/signals';
import { config, updateConfig } from '../stores/config';
import { notificationConfig, saveNotificationConfig, requestNotificationPermission } from '../stores/notifications';
import { threatConfig, saveThreatConfig } from '../stores/alerts';
import { protocol } from '../serial/protocol';
import type { DetectionConfig, NotificationConfig, ThreatConfig, AlertSeverity } from '../types';

export function Configuration() {
  const currentConfig = useComputed(() => config.value);
  const [localConfig, setLocalConfig] = useState<DetectionConfig>(currentConfig.value);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState('');

  const localNotifConfig = useComputed(() => notificationConfig.value);
  const localThreatConfig = useComputed(() => threatConfig.value);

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
    </>
  );
}
