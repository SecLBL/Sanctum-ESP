import { useComputed } from '@preact/signals';
import { stats, formatUptime, formatBytes } from '../stores/config';
import { criticalCount, highCount, mediumCount, lowCount } from '../stores/alerts';
import { apCount, clientCount } from '../stores/networks';

export function Dashboard() {
  const statsValue = useComputed(() => stats.value);

  return (
    <div class="card">
      <div class="card-header">
        <span class="card-title">Dashboard</span>
      </div>
      <div class="card-body">
        <div class="stats-grid">
          <div class="stat-item">
            <div class="stat-value">{apCount.value}</div>
            <div class="stat-label">Access Points</div>
          </div>
          <div class="stat-item">
            <div class="stat-value">{clientCount.value}</div>
            <div class="stat-label">Clients</div>
          </div>
          <div class="stat-item">
            <div class="stat-value">{statsValue.value.packetsAnalyzed.toLocaleString()}</div>
            <div class="stat-label">Packets</div>
          </div>
          <div class="stat-item">
            <div class="stat-value">{formatUptime(statsValue.value.uptime)}</div>
            <div class="stat-label">Uptime</div>
          </div>
        </div>

        <div style={{ marginTop: '1rem' }}>
          <div class="card-title" style={{ marginBottom: '0.5rem' }}>Alerts by Severity</div>
          <div class="stats-grid">
            <div class="stat-item">
              <div class="stat-value critical">{criticalCount.value}</div>
              <div class="stat-label">Critical</div>
            </div>
            <div class="stat-item">
              <div class="stat-value high">{highCount.value}</div>
              <div class="stat-label">High</div>
            </div>
            <div class="stat-item">
              <div class="stat-value medium">{mediumCount.value}</div>
              <div class="stat-label">Medium</div>
            </div>
            <div class="stat-item">
              <div class="stat-value low">{lowCount.value}</div>
              <div class="stat-label">Low</div>
            </div>
          </div>
        </div>

        <div style={{ marginTop: '1rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          <div>Free Heap: {formatBytes(statsValue.value.freeHeap)}</div>
        </div>
      </div>
    </div>
  );
}
