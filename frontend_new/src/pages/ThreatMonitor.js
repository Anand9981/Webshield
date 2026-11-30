/**
 * WebShield — Threat Monitor Page (#/threats)
 * Real-time WebSocket activity feed, threat timeline (24h), 7x8 severity heatmap,
 * top vulnerable endpoints bar chart, active alerts, and scan-in-progress widget.
 */
import Chart from 'chart.js/auto';
import { api } from '../api.js';
import { store } from '../store.js';
import { router } from '../router.js';
import { wsClient } from '../ws.js';
import { ALL_CATEGORIES } from '../utils/chartHelpers.js';
import { escapeHtml, truncate } from '../utils/format.js';

let endpointsChartInstance = null;

export function cleanupThreatMonitor() {
  if (endpointsChartInstance) {
    endpointsChartInstance.destroy();
    endpointsChartInstance = null;
  }
}

export function renderThreatMonitor(container) {
  cleanupThreatMonitor();

  const liveEvents = [];

  container.innerHTML = `
    <!-- Header -->
    <div class="card" style="margin-bottom: 24px;">
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
        <div>
          <h1 style="font-size: 22px; margin: 0 0 6px; font-family: var(--font-heading);">Threat Monitor</h1>
          <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
            Real-time WebSocket scan stream, active critical alerts, 7-day × 8-category severity heatmap, and endpoint risk telemetry.
          </p>
        </div>
        <div class="status-pill" id="tm-ws-status">
          <span class="status-dot"></span>
          <span>Live WebSocket Stream</span>
        </div>
      </div>
    </div>

    <!-- 1. Scan in Progress Widget (shown when scanProgress is active) -->
    <div id="tm-progress-mount"></div>

    <!-- 2. Active Alerts (Critical / High Red Cards) -->
    <div id="tm-alerts-mount" style="margin-bottom: 24px;"></div>

    <!-- 3. Live Activity Feed + Threat Timeline (24h) -->
    <div class="tm-grid-2" style="margin-bottom: 24px;">
      <div class="chart-card" id="tm-live-feed-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">📡</div>
            <div>
              <h3 class="card-title">Live Activity Feed</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Real-time WebSocket event stream
              </span>
            </div>
          </div>
          <button id="tm-clear-feed-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 11.5px;">Clear</button>
        </div>
        <div class="activity-list" id="tm-live-feed-list" style="max-height: 300px; overflow-y: auto;"></div>
      </div>

      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">🕒</div>
            <div>
              <h3 class="card-title">Threat Timeline (Last 24h)</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Chronological scan &amp; finding events
              </span>
            </div>
          </div>
          <a href="#/history" class="btn btn-ghost" style="padding: 4px 10px; font-size: 11.5px;">Audit History →</a>
        </div>
        <div id="tm-timeline-list" style="max-height: 300px; overflow-y: auto;"></div>
      </div>
    </div>

    <!-- 4. Severity Heatmap (7-day x 8-category) + Top Vulnerable Endpoints -->
    <div class="tm-grid-2">
      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">🔥</div>
            <div>
              <h3 class="card-title">Severity Heatmap (7d × 8 Categories)</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Issue density across recent days and analyzers
              </span>
            </div>
          </div>
        </div>
        <div id="tm-heatmap-mount" style="overflow-x: auto;"></div>
      </div>

      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">🎯</div>
            <div>
              <h3 class="card-title">Top Vulnerable Endpoints</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Endpoints with highest finding counts
              </span>
            </div>
          </div>
        </div>
        <div class="chart-canvas-wrap" id="tm-endpoints-wrap">
          <canvas id="tm-endpoints-canvas"></canvas>
        </div>
      </div>
    </div>
  `;

  const progressMount = container.querySelector('#tm-progress-mount');
  const alertsMount = container.querySelector('#tm-alerts-mount');
  const liveFeedList = container.querySelector('#tm-live-feed-list');
  const timelineList = container.querySelector('#tm-timeline-list');
  const heatmapMount = container.querySelector('#tm-heatmap-mount');
  const clearFeedBtn = container.querySelector('#tm-clear-feed-btn');

  // Seed initial events from activeScan if available
  const initState = store.getState();
  if (initState.activeScan?.findings?.length) {
    initState.activeScan.findings.slice(0, 6).forEach(f => {
      liveEvents.push({
        time: 'Recent',
        dot: severityColor(f.severity),
        text: `${f.category || 'Check'}: ${f.title}`,
        badge: f.endpoint || '/',
      });
    });
  }

  function renderProgressWidget(progress) {
    if (!progress || progress.pct >= 100) {
      progressMount.innerHTML = '';
      return;
    }
    progressMount.innerHTML = `
      <div class="scan-live-progress" style="display: block; margin-bottom: 24px;">
        <div class="scan-live-head">
          <div class="scan-live-title">
            <span class="status-dot"></span>
            <span>Scan in Progress — ${escapeHtml(progress.module || 'Analyzer')}: ${escapeHtml(progress.message || 'Running checks...')}</span>
          </div>
          <span class="scan-live-pct">${progress.pct || 0}%</span>
        </div>
        <div class="scan-live-progress-bar">
          <div class="scan-live-fill" style="width: ${progress.pct || 0}%;"></div>
        </div>
      </div>
    `;
  }

  function renderLiveFeed() {
    if (liveEvents.length === 0) {
      liveFeedList.innerHTML = `
        <div class="empty-dashed" style="padding: 28px 16px;">
          <div style="font-size: 13px; color: var(--text-muted);">
            Listening for WebSocket scan events... Launch a scan on <a href="#/scan" style="color: var(--forest); font-weight: 700;">Scan &amp; Analyze</a> to watch live telemetry.
          </div>
        </div>
      `;
      return;
    }
    liveFeedList.innerHTML = liveEvents.slice(0, 20).map(ev => `
      <div class="activity-row">
        <div class="act-left">
          <span class="act-time">${escapeHtml(ev.time)}</span>
          <span class="act-dot" style="background: ${ev.dot};"></span>
          <span class="act-text">${escapeHtml(ev.text)}</span>
        </div>
        <span class="act-badge">${escapeHtml(truncate(ev.badge, 24))}</span>
      </div>
    `).join('');
  }

  function renderActiveAlerts(findings = []) {
    const urgent = findings.filter(f => {
      const s = (f.severity || '').toLowerCase();
      return s === 'critical' || s === 'high';
    });

    if (urgent.length === 0) {
      alertsMount.innerHTML = `
        <div class="card" style="text-align: center; padding: 28px 20px; border-left: 4px solid var(--mint-500);">
          <div style="font-size: 15px; font-weight: 700; color: var(--text-primary);">
            No threats detected — your system looks healthy 🎉
          </div>
          <div style="font-size: 12.5px; color: var(--text-muted); margin-top: 4px;">
            Zero Critical or High severity alerts in the active assessment.
          </div>
        </div>
      `;
      return;
    }

    alertsMount.innerHTML = `
      <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <div>
            <h3 style="margin: 0; font-size: 16px; color: var(--sev-critical); font-family: var(--font-heading);">
              🚨 Active Alerts (${urgent.length})
            </h3>
            <small style="color: var(--text-muted);">Critical &amp; High findings requiring immediate attention — click to inspect</small>
          </div>
          <a href="#/ledger?severity=High" class="btn btn-ghost" style="font-size: 12px; padding: 4px 10px;">Open Ledger →</a>
        </div>
        <div class="tm-alerts-grid">
          ${urgent.slice(0, 6).map((f, idx) => {
            const sev = (f.severity || 'high').toLowerCase();
            return `
              <div class="tm-alert-card" data-alert-idx="${idx}">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                  <span class="pill pill-${sev}">${escapeHtml(f.severity || 'High')}</span>
                  <code style="font-size: 10.5px; color: var(--text-muted);">${escapeHtml(f.category || 'Security')}</code>
                </div>
                <div style="font-size: 13.5px; font-weight: 700; color: var(--text-primary); margin-bottom: 4px;">
                  ${escapeHtml(f.title)}
                </div>
                <code style="font-size: 11px; color: var(--text-muted); display: block;">
                  ${escapeHtml(truncate(f.endpoint || '/', 40))}
                </code>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;

    alertsMount.querySelectorAll('.tm-alert-card').forEach(el => {
      el.addEventListener('click', () => {
        const idx = parseInt(el.dataset.alertIdx, 10);
        const finding = urgent[idx];
        if (finding) {
          store.setState({ selectedFinding: finding });
          router.navigate('#/ledger');
        }
      });
    });
  }

  function renderTimeline(scans = []) {
    const now = Date.now();
    const recent24h = scans.filter(s => {
      if (!s.started_at) return true;
      return (now - new Date(s.started_at).getTime()) <= 24 * 3600 * 1000;
    });
    const list = recent24h.length > 0 ? recent24h.slice(0, 8) : scans.slice(0, 5);

    if (list.length === 0) {
      timelineList.innerHTML = `
        <div class="empty-dashed" style="padding: 28px 16px;">
          <div style="font-size: 13px; color: var(--text-muted);">No scan events recorded in the last 24 hours.</div>
        </div>
      `;
      return;
    }

    timelineList.innerHTML = `
      <div class="tm-timeline">
        ${list.map(s => {
          const total = s.total_findings ?? s.findings_count ?? 0;
          const highCrit = s.high_count ?? 0;
          const dotCls = highCrit > 0 ? 'var(--sev-critical)' : total > 0 ? 'var(--sev-medium)' : 'var(--mint-500)';
          const timeStr = s.started_at ? new Date(s.started_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'Recent';
          return `
            <div class="tm-timeline-item" data-scan-id="${s.scan_id}">
              <span class="tm-timeline-dot" style="background: ${dotCls};"></span>
              <div style="flex: 1; min-width: 0;">
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px;">
                  <strong style="font-size: 13px; color: var(--text-primary);">Scan #${s.scan_id} completed</strong>
                  <span style="font-size: 11px; font-family: var(--font-mono); color: var(--text-muted);">${timeStr}</span>
                </div>
                <div style="font-size: 12px; color: var(--text-secondary); margin-top: 2px;">
                  <code>${escapeHtml(truncate(s.target_url || '', 34))}</code> · ${total} findings (${highCrit} high/crit)
                </div>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `;

    timelineList.querySelectorAll('.tm-timeline-item').forEach(el => {
      el.addEventListener('click', () => {
        const scanId = el.getAttribute('data-scan-id');
        router.navigate(scanId ? `#/history?scanId=${scanId}` : '#/history');
      });
    });
  }

  let loadedScanDetails = [];

  function _localDayKey(input) {
    const d = input ? new Date(input) : new Date();
    if (Number.isNaN(d.getTime())) return '';
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
  }

  function renderHeatmap(findings = [], scans = []) {
    // Build 7 days labels (D-6 .. Today) in local timezone
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date(Date.now() - i * 86400000);
      days.push({
        key: _localDayKey(d),
        label: i === 0 ? 'Today' : d.toLocaleDateString([], { weekday: 'short' }),
      });
    }

    // Matrix: dayIndex -> category -> count
    const matrix = days.map(() => {
      const row = {};
      ALL_CATEGORIES.forEach(c => { row[c] = 0; });
      return row;
    });

    const activeScan = store.getState().activeScan;
    const combinedScans = new Map();
    if (activeScan?.scan_id) {
      combinedScans.set(activeScan.scan_id, activeScan);
    }
    loadedScanDetails.forEach(s => {
      if (s?.scan_id && !combinedScans.has(s.scan_id)) {
        combinedScans.set(s.scan_id, s);
      }
    });

    // Populate real per-category finding counts across all 7 days
    combinedScans.forEach(scanObj => {
      const sKey = _localDayKey(scanObj.started_at || scanObj.finished_at);
      const sIdx = days.findIndex(d => d.key === sKey);
      if (sIdx === -1) return;
      (scanObj.findings || []).forEach(f => {
        const cat = f.category || 'Headers';
        if (matrix[sIdx][cat] !== undefined) {
          matrix[sIdx][cat] += 1;
        }
      });
    });

    // Fallback for any scan summaries whose details haven't loaded yet
    scans.forEach(s => {
      const id = s.scan_id ?? s.id;
      if (combinedScans.has(id)) return;
      const sKey = _localDayKey(s.started_at);
      const sIdx = days.findIndex(d => d.key === sKey);
      if (sIdx >= 0 && (s.total_findings || 0) > 0) {
        matrix[sIdx].Headers += s.total_findings || 0;
      }
    });

    heatmapMount.innerHTML = `
      <table class="tm-heatmap-table">
        <thead>
          <tr>
            <th></th>
            ${ALL_CATEGORIES.map(c => `<th title="${c}">${c.slice(0, 6)}</th>`).join('')}
          </tr>
        </thead>
        <tbody>
          ${days.map((d, rIdx) => `
            <tr>
              <td class="tm-heatmap-day">${d.label}</td>
              ${ALL_CATEGORIES.map(c => {
                const val = matrix[rIdx][c];
                const lvl = val === 0 ? 0 : val === 1 ? 1 : val <= 3 ? 2 : 3;
                return `<td><div class="tm-heat-cell lvl-${lvl}" title="${d.label} · ${c}: ${val} issue(s)">${val > 0 ? val : ''}</div></td>`;
              }).join('')}
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  function renderEndpointsChart(findings = []) {
    if (endpointsChartInstance) {
      endpointsChartInstance.destroy();
      endpointsChartInstance = null;
    }

    const canvas = container.querySelector('#tm-endpoints-canvas');
    if (!canvas) return;

    const countsByEp = {};
    findings.forEach(f => {
      const ep = f.endpoint || '/';
      countsByEp[ep] = (countsByEp[ep] || 0) + 1;
    });

    const sorted = Object.entries(countsByEp).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const labels = sorted.length > 0 ? sorted.map(([ep]) => truncate(ep, 24)) : ['No endpoints'];
    const data = sorted.length > 0 ? sorted.map(([, cnt]) => cnt) : [0];

    endpointsChartInstance = new Chart(canvas.getContext('2d'), {
      type: 'bar',
      data: {
        labels,
        datasets: [{
          label: 'Findings',
          data,
          backgroundColor: sorted.length > 0 ? '#E76F51' : '#DCE6DA',
          borderRadius: 6,
          barThickness: 20,
        }],
      },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0E2419',
            padding: 10,
            cornerRadius: 8,
          },
        },
        scales: {
          x: {
            beginAtZero: true,
            ticks: { stepSize: 1, precision: 0, color: '#81988A' },
            grid: { color: 'rgba(220, 230, 218, 0.5)' },
          },
          y: {
            grid: { display: false },
            ticks: {
              font: { family: 'JetBrains Mono, monospace', size: 11 },
              color: '#81988A',
            },
          },
        },
      },
    });
  }

  // Initial render from store
  function refreshAll() {
    if (router.currentRoute !== '#/threats') return;
    const st = store.getState();
    const findings = st.activeScan?.findings || [];
    const scans = st.scans || [];
    renderProgressWidget(st.scanProgress);
    renderActiveAlerts(findings);
    renderLiveFeed();
    renderTimeline(scans);
    renderHeatmap(findings, scans);
    renderEndpointsChart(findings);
  }

  refreshAll();

  // Fetch scans for 24h timeline + real 7-day heatmap findings
  api.listScans().then(async scans => {
    if (router.currentRoute !== '#/threats') return;
    const sevenDaysAgo = Date.now() - 7 * 86400000;
    const recentWeek = scans
      .filter(s => !s.started_at || new Date(s.started_at).getTime() >= sevenDaysAgo)
      .slice(0, 25);

    const settled = await Promise.allSettled(
      recentWeek.map(s => api.getScan(s.scan_id ?? s.id))
    );
    if (router.currentRoute !== '#/threats') return;
    loadedScanDetails = settled
      .filter(r => r.status === 'fulfilled' && r.value)
      .map(r => r.value);

    const active = store.getState().activeScan || loadedScanDetails[0] || null;
    store.setState({ scans, ...(active ? { activeScan: active } : {}) });
    refreshAll();
  }).catch(() => {});

  // Connect WebSocket for live monitoring
  wsClient.connect('0', (data) => {
    if (router.currentRoute !== '#/threats') return;
    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    let dot = 'var(--mint-500)';
    let text = data.message || data.event || 'Engine event';
    let badge = data.module || 'WS';

    if (data.event === 'check_started') {
      text = `${data.module || 'Check'} check started...`;
    } else if (data.event === 'finding') {
      dot = severityColor(data.severity);
      text = `${data.module || 'Analyzer'} found: ${data.title || 'issue'}`;
      badge = data.endpoint || badge;
    } else if (data.event === 'progress') {
      renderProgressWidget(data);
    }

    liveEvents.unshift({ time: nowTime, dot, text, badge });
    renderLiveFeed();
  });

  clearFeedBtn.addEventListener('click', () => {
    liveEvents.length = 0;
    renderLiveFeed();
  });
}

function severityColor(sev = '') {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'var(--sev-critical)';
  if (s === 'high') return 'var(--sev-high)';
  if (s === 'medium') return 'var(--sev-medium)';
  return 'var(--mint-500)';
}
