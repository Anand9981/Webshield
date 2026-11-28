/**
 * WebShield — KPI Metrics Grid Component
 * 5 metric cards with hover lift, accent borders, and dynamic severity counts.
 */
export function renderKPIGrid(container, counts = {}) {
  const critical = counts.Critical || 0;
  const high = counts.High || 0;
  const medium = counts.Medium || 0;
  const low = counts.Low || 0;
  const info = counts.Info || 0;
  const total = critical + high + medium + low + info;

  const cards = [
    { label: 'Critical', count: critical, color: 'var(--sev-critical)', sub: 'RCE, SQLi, Auth Bypass' },
    { label: 'High', count: high, color: 'var(--sev-high)', sub: 'XSS, IDOR, Open Redirect' },
    { label: 'Medium', count: medium, color: 'var(--sev-medium)', sub: 'Missing CSRF, CORS Flaws' },
    { label: 'Low / Info', count: low + info, color: 'var(--sev-low)', sub: 'Missing Headers, Cookies' },
    { label: 'Total Findings', count: total, color: 'var(--sage)', sub: 'Identified Vulnerabilities' },
  ];

  container.innerHTML = `
    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 16px; margin-bottom: 24px;">
      ${cards.map(c => `
        <div class="card kpi-card" style="
          border-top: 4px solid ${c.color};
          padding: 16px;
          cursor: default;
          transition: transform 0.2s ease, box-shadow 0.2s ease;
        " onmouseover="this.style.transform='translateY(-3px)'; this.style.boxShadow='var(--shadow-md)'"
           onmouseout="this.style.transform='translateY(0)'; this.style.boxShadow='var(--shadow-sm)'">
          <div style="font-size: 11px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em;">
            ${c.label}
          </div>
          <div style="font-size: 32px; font-weight: 800; color: ${c.color}; margin: 8px 0; line-height: 1;">
            ${c.count}
          </div>
          <div style="font-size: 12px; color: var(--text-secondary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">
            ${c.sub}
          </div>
        </div>
      `).join('')}
    </div>
  `;
}
