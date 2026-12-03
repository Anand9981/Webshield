/**
 * WebShield — Dashboard KPI Metrics Grid Component (Blueprint-Aligned)
 * 5 Scan-Data-Driven Cards with SVG Sparklines:
 * 1. Total Findings
 * 2. Critical / High
 * 3. Medium
 * 4. Low / Info
 * 5. Scan Duration
 */
export function renderKPIGrid(container, counts = {}, scanData = null) {
  const crit = counts.Critical || counts.critical || 0;
  const high = counts.High || counts.high || 0;
  const med  = counts.Medium || counts.medium || 0;
  const low  = counts.Low || counts.low || 0;
  const info = counts.Info || counts.info || 0;
  const totalFindings = crit + high + med + low + info;
  const critHigh = crit + high;
  const lowInfo  = low + info;

  // Duration
  let durationStr = '—';
  if (scanData && scanData.started_at && scanData.finished_at) {
    const ms = new Date(scanData.finished_at) - new Date(scanData.started_at);
    const secs = Math.max(0, Math.round(ms / 1000));
    durationStr = secs >= 60 ? `${Math.floor(secs/60)}m ${secs%60}s` : `${secs}s`;
  } else if (scanData && (scanData.duration_seconds !== undefined || scanData.duration !== undefined)) {
    const secs = Math.round(scanData.duration_seconds ?? scanData.duration);
    durationStr = secs >= 60 ? `${Math.floor(secs/60)}m ${secs%60}s` : `${secs}s`;
  }

  const cards = [
    {
      label: 'Total Findings',
      value: totalFindings,
      delta: totalFindings > 0 ? `${totalFindings} issues` : 'Clean',
      deltaClass: totalFindings > 0 ? 'delta-amber' : 'delta-green',
      sub: 'All Severities',
      color: '#52B788',
      spark: 'M 0 28 Q 20 32, 40 22 T 65 18 T 90 10'
    },
    {
      label: 'Critical / High',
      value: critHigh,
      delta: critHigh > 0 ? `${critHigh} urgent` : 'None',
      deltaClass: critHigh > 0 ? 'delta-red' : 'delta-green',
      sub: `${crit} Crit · ${high} High`,
      color: critHigh > 0 ? '#DC2626' : '#52B788',
      spark: 'M 0 32 Q 25 36, 50 16 T 70 22 T 90 8'
    },
    {
      label: 'Medium',
      value: med,
      delta: med > 0 ? `${med} found` : 'None',
      deltaClass: med > 0 ? 'delta-amber' : 'delta-green',
      sub: 'Elevated Risk',
      color: '#F4A261',
      spark: 'M 0 30 Q 30 26, 50 20 T 75 16 T 90 12'
    },
    {
      label: 'Low / Info',
      value: lowInfo,
      delta: lowInfo > 0 ? `${lowInfo} noted` : 'None',
      deltaClass: 'delta-cyan',
      sub: 'Informational',
      color: '#2A9D8F',
      spark: 'M 0 25 Q 25 22, 50 24 T 75 10 T 90 5'
    },
    {
      label: 'Scan Duration',
      value: durationStr,
      delta: scanData ? 'Completed' : 'No scan',
      deltaClass: 'delta-green',
      sub: 'Execution Time',
      color: '#457B9D',
      spark: 'M 0 35 Q 25 28, 45 20 T 70 14 T 90 6'
    },
  ];

  const icons = ['🛡️', '🚨', '⚠️', 'ℹ️', '⏱️'];

  container.innerHTML = `
    <section class="kpi-row kpi-row-5" aria-label="Key Performance Indicators">
      ${cards.map((c, i) => {
        const pct = i === 4
          ? (scanData ? 100 : 0)
          : (totalFindings > 0 ? Math.round((Number(c.value) / totalFindings) * 100) : 0);
        return `
        <div class="kpi-card" style="display: flex; flex-direction: column; justify-content: space-between; padding: 12px 15px; line-height: 1.45;">
          <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 8px;">
            <div>
              <div class="kpi-label" style="font-size: 10.5px; font-weight: 600; margin-bottom: 4px;">${c.label}</div>
              <div class="kpi-val" style="font-size: 22px; font-weight: 700; line-height: 1.2;">${c.value}</div>
            </div>
            <div style="width: 32px; height: 32px; border-radius: 9px; background: ${c.color}18; border: 1px solid ${c.color}33; display: flex; align-items: center; justify-content: center; font-size: 15px; flex-shrink: 0;">
              ${icons[i]}
            </div>
          </div>
          <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-top: 10px;">
            <div class="kpi-sub" style="margin: 0; gap: 6px; line-height: 1.4;">
              <span class="kpi-delta ${c.deltaClass}" style="font-weight: 600;">${c.delta}</span>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 500;">${c.sub}</span>
            </div>
            <span style="font-size: 11px; font-weight: 600; color: ${c.color}; white-space: nowrap; flex-shrink: 0;">${i === 4 ? (scanData ? 'Done' : '—') : `${pct}%`}</span>
          </div>
          <div style="margin-top: 8px;">
            <div style="height: 6px; width: 100%; background: rgba(18, 44, 33, 0.08); border-radius: 999px; overflow: hidden;">
              <div style="height: 100%; width: ${pct}%; background: ${c.color}; border-radius: 999px; transition: width 0.25s ease;"></div>
            </div>
          </div>
        </div>
      `;
      }).join('')}
    </section>
  `;
}
