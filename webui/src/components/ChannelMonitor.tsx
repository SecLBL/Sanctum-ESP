import { useComputed } from '@preact/signals';
import { channelData } from '../stores/config';

export function ChannelMonitor() {
  const channels = useComputed(() => {
    // Build full 1-13 channel array, filling missing with 0
    const data = channelData.value;
    const full: { ch: number; packets: number }[] = [];
    for (let i = 1; i <= 13; i++) {
      const found = data.find((c) => c.ch === i);
      full.push({ ch: i, packets: found ? found.packets : 0 });
    }
    return full;
  });

  const maxPackets = useComputed(() => {
    return Math.max(1, ...channels.value.map((c) => c.packets));
  });

  const totalPackets = useComputed(() => {
    return channels.value.reduce((sum, c) => sum + c.packets, 0);
  });

  return (
    <div class="card" style={{ height: '100%' }}>
      <div class="card-header">
        <span class="card-title">Channel Activity</span>
        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
          {totalPackets.value} packets (last 30s)
        </span>
      </div>
      <div class="card-body" style={{ display: 'flex', flexDirection: 'column', height: 'calc(100% - 49px)' }}>
        <div style={{
          flex: 1,
          display: 'flex',
          alignItems: 'flex-end',
          gap: '6px',
          padding: '1rem 0.5rem 0',
          minHeight: '200px',
        }}>
          {channels.value.map((ch) => {
            const pct = (ch.packets / maxPackets.value) * 100;
            const hasActivity = ch.packets > 0;
            return (
              <div key={ch.ch} style={{
                flex: 1,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                height: '100%',
                justifyContent: 'flex-end',
              }}>
                {hasActivity && (
                  <span style={{
                    fontSize: '0.65rem',
                    color: 'var(--text-muted)',
                    marginBottom: '4px',
                  }}>
                    {ch.packets}
                  </span>
                )}
                <div style={{
                  width: '100%',
                  maxWidth: '40px',
                  height: hasActivity ? `${Math.max(pct, 3)}%` : '2px',
                  background: hasActivity
                    ? pct > 80
                      ? 'var(--accent-red)'
                      : pct > 50
                        ? 'var(--accent-orange)'
                        : pct > 25
                          ? 'var(--accent-yellow)'
                          : 'var(--accent-blue)'
                    : 'var(--bg-hover)',
                  borderRadius: '3px 3px 0 0',
                  transition: 'height 0.3s ease, background 0.3s ease',
                  minHeight: hasActivity ? '4px' : '2px',
                }} />
              </div>
            );
          })}
        </div>
        <div style={{
          display: 'flex',
          gap: '6px',
          padding: '0.5rem 0.5rem 0',
          borderTop: '1px solid var(--border-color)',
        }}>
          {channels.value.map((ch) => (
            <div key={ch.ch} style={{
              flex: 1,
              textAlign: 'center',
              fontSize: '0.7rem',
              fontWeight: 600,
              color: ch.packets > 0 ? 'var(--text-primary)' : 'var(--text-muted)',
            }}>
              {ch.ch}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
