import { useState, useEffect, useRef } from 'preact/hooks';
import { alerts } from '../stores/alerts';
import { accessPoints, clients } from '../stores/networks';
import { stats } from '../stores/config';
import type { Alert } from '../types';

interface LogEntry {
  timestamp: number;
  level: 'info' | 'warn' | 'alert';
  message: string;
}

const MAX_LOG_ENTRIES = 500;

export function Logs() {
  const [logEntries, setLogEntries] = useState<LogEntry[]>([]);
  const [autoScroll, setAutoScroll] = useState(true);
  const logRef = useRef<HTMLDivElement>(null);
  const prevAlertsRef = useRef<number>(0);

  // Track new alerts and add them as log entries
  useEffect(() => {
    const currentAlerts = alerts.value;
    if (currentAlerts.length > prevAlertsRef.current) {
      const newAlerts = currentAlerts.slice(0, currentAlerts.length - prevAlertsRef.current);
      const newEntries: LogEntry[] = newAlerts.map((alert: Alert) => ({
        timestamp: Date.now(),
        level: 'alert' as const,
        message: `[${alert.severity.toUpperCase()}] ${alert.type.replace(/_/g, ' ')} - Source: ${alert.source}${alert.target !== '00:00:00:00:00:00' ? ` Target: ${alert.target}` : ''} (x${alert.count})`,
      }));

      setLogEntries((prev) => [...newEntries, ...prev].slice(0, MAX_LOG_ENTRIES));
    }
    prevAlertsRef.current = currentAlerts.length;
  });

  // Auto-scroll
  useEffect(() => {
    if (autoScroll && logRef.current) {
      logRef.current.scrollTop = 0;
    }
  }, [logEntries, autoScroll]);

  const handleExport = () => {
    const data = {
      exportDate: new Date().toISOString(),
      stats: stats.value,
      accessPoints: accessPoints.value,
      clients: clients.value,
      alerts: alerts.value,
      logs: logEntries,
    };

    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sanctum-export-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCSV = () => {
    const header = 'Timestamp,Level,Message\n';
    const rows = logEntries.map((entry) =>
      `${new Date(entry.timestamp).toISOString()},${entry.level},"${entry.message.replace(/"/g, '""')}"`
    ).join('\n');

    const blob = new Blob([header + rows], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sanctum-logs-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleClear = () => {
    setLogEntries([]);
    prevAlertsRef.current = alerts.value.length;
  };

  const formatTime = (ts: number): string => {
    const d = new Date(ts);
    return d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  };

  const getLevelColor = (level: string): string => {
    switch (level) {
      case 'alert': return 'var(--accent-red)';
      case 'warn': return 'var(--accent-yellow)';
      default: return 'var(--text-secondary)';
    }
  };

  return (
    <div class="card">
      <div class="card-header">
        <span class="card-title">Event Log ({logEntries.length} entries)</span>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={() => setAutoScroll(!autoScroll)}
            />
            Auto-scroll
          </label>
          <button class="btn" onClick={handleClear} disabled={logEntries.length === 0}>
            Clear
          </button>
          <button class="btn" onClick={handleExportCSV} disabled={logEntries.length === 0}>
            CSV
          </button>
          <button class="btn btn-primary" onClick={handleExport}>
            Export JSON
          </button>
        </div>
      </div>
      <div class="card-body no-padding">
        <div ref={logRef} style={{ maxHeight: '500px', overflowY: 'auto', fontFamily: 'monospace', fontSize: '0.8rem' }}>
          {logEntries.length === 0 ? (
            <div class="empty-state">
              <div class="empty-icon">📋</div>
              <div>No log entries yet</div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.5rem' }}>
                Events will appear here as they are detected.
              </div>
            </div>
          ) : (
            logEntries.map((entry, i) => (
              <div
                key={i}
                style={{
                  padding: '0.375rem 1rem',
                  borderBottom: '1px solid var(--border-color)',
                  display: 'flex',
                  gap: '0.75rem',
                }}
              >
                <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                  {formatTime(entry.timestamp)}
                </span>
                <span style={{ color: getLevelColor(entry.level), flexShrink: 0, width: '3rem' }}>
                  {entry.level.toUpperCase()}
                </span>
                <span style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>
                  {entry.message}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
