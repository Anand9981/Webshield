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
      sub: 'Immediate Action',
      color: critHigh > 0 ? '#E63946' : '#52B788',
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

  container.innerHTML = `
    <section class="kpi-row kpi-row-5" aria-label="Key Performance Indicators">
      ${cards.map((c, i) => `
        <div class="kpi-card">
          <div>
            <div class="kpi-label">${c.label}</div>
            <div class="kpi-val">${c.value}</div>
            <div class="kpi-sub">
              <span class="kpi-delta ${c.deltaClass}">${c.delta}</span>
              <span style="font-size: 11.5px; color: var(--text-muted); font-weight: 600;">${c.sub}</span>
            </div>
          </div>
          <div class="kpi-sparkline-wrap">
            <svg class="kpi-sparkline" viewBox="0 0 90 42" aria-hidden="true">
              <defs>
                <linearGradient id="kpiSparkGrad${i}" x1="0" y1="0" x2="0" y2="42" gradientUnits="userSpaceOnUse">
                  <stop stop-color="${c.color}" stop-opacity="0.38"/>
                  <stop offset="1" stop-color="${c.color}" stop-opacity="0.0"/>
                </linearGradient>
              </defs>
              <path d="${c.spark} L 90 42 L 0 42 Z" fill="url(#kpiSparkGrad${i})"/>
              <path d="${c.spark}" fill="none" stroke="${c.color}" stroke-width="2.5" stroke-linecap="round"/>
            </svg>
          </div>
        </div>
      `).join('')}
    </section>
  `;
}
