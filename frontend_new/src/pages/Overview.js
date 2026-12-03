/**
 * WebShield — Dashboard / Overview Page (Blueprint-Aligned)
 *
 * Components:
 * 1. Posture Banner — Score + Grade + target + timestamp
 * 2. 5 KPI Cards — Total Findings | Critical/High | Medium | Low/Info | Duration
 * 3. 2 Charts — Severity Donut + Category Stacked Bar
 * 4. Remediation Queue — Top 6 critical fixes
 * 5. Quick Actions — "Run New Scan" button
 * 6. Recent Scan Strip — Last 3 scans mini cards
 *
 * NOT here: QuickScanBar (→ #/scan), ActivityFeed (→ #/threats), ExportStation
 */
import { store } from '../store.js';
import { api } from '../api.js';
import { router } from '../router.js';
import { renderPostureBanner } from '../components/PostureBanner.js';
import { renderKPIGrid } from '../components/KPIGrid.js';
import { renderChartsPanel } from '../components/ChartsPanel.js';
import { renderRemediationQueue } from '../components/RemediationQueue.js';
import { renderRecentScanStrip } from '../components/RecentScanStrip.js';
import { renderDetailInspector } from '../components/DetailInspector.js';

let unsubscribeStore = null;

export function cleanupOverview() {
  if (unsubscribeStore) {
    unsubscribeStore();
    unsubscribeStore = null;
  }
}

export function renderOverview(container) {
  cleanupOverview();

  // Load recent scans for the strip, and auto-load latest scan if activeScan is empty
  api.listScans().then(async scans => {
    if (router.currentRoute !== '#/overview') return;
    if (!store.getState().activeScan && scans.length > 0) {
      try {
        const latestId = scans[0].scan_id ?? scans[0].id;
        const fullScan = await api.getScan(latestId);
        if (router.currentRoute !== '#/overview') return;
        store.setState({ scans, activeScan: fullScan });
        return;
      } catch { /* fallback to scans only */ }
    }
    store.setState({ scans });
  }).catch(() => {
    // Offline or empty fallback
  });

  function renderContent() {
    if (router.currentRoute !== '#/overview') {
      cleanupOverview();
      return;
    }
    const state = store.getState();
    const scan = state.activeScan;

    const baselineScan = scan || {
      target_url: 'http://127.0.0.1:5000',
      total_requests: 0,
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      findings: [],
    };

    container.innerHTML = `
      <div id="overview-posture-mount"></div>
      <div id="overview-ai-advisor-mount" style="margin-bottom: 18px;"></div>
      <div id="overview-quick-actions-mount"></div>
      <div id="overview-kpis-mount"></div>
      <div id="overview-charts-mount" style="margin-bottom: 24px;"></div>
      <div id="overview-remediation-mount"></div>
      <div id="overview-recent-scans-mount"></div>
      <div id="overview-inspector-mount"></div>
    `;

    const postureMount       = container.querySelector('#overview-posture-mount');
    const aiAdvisorMount     = container.querySelector('#overview-ai-advisor-mount');
    const quickActionsMount  = container.querySelector('#overview-quick-actions-mount');
    const kpisMount          = container.querySelector('#overview-kpis-mount');
    const chartsMount        = container.querySelector('#overview-charts-mount');
    const remediationMount   = container.querySelector('#overview-remediation-mount');
    const recentScansMount   = container.querySelector('#overview-recent-scans-mount');
    const inspectorMount     = container.querySelector('#overview-inspector-mount');

    // 1. Posture Banner
    renderPostureBanner(postureMount, scan || baselineScan);

    // 1b. AI Security Advisor Card (Priority & Next Steps)
    if (aiAdvisorMount) {
      const active = scan || baselineScan;
      aiAdvisorMount.innerHTML = `
        <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:16px 20px;border-left:4px solid var(--mint-500);">
          <div>
            <div style="font-size:12px;font-weight:800;text-transform:uppercase;color:var(--mint-500);letter-spacing:0.05em;">🤖 AI Security Advisor</div>
            <div style="font-size:13.5px;color:var(--text-primary);margin-top:2px;">Get an instant executive risk summary, top priority fix, and recommended next steps.</div>
          </div>
          <button id="overview-ai-triage-btn" class="btn btn-primary" style="font-size:12.5px;min-height:40px;">✨ Analyze Scan &amp; Next Steps</button>
          <div id="overview-ai-triage-out" style="display:none;width:100%;margin-top:6px;padding:12px;border-radius:10px;background:var(--bg-subtle);border:1px solid var(--border-soft);font-size:13px;white-space:pre-line;line-height:1.55;"></div>
        </div>
      `;
      const triageBtn = aiAdvisorMount.querySelector('#overview-ai-triage-btn');
      const triageOut = aiAdvisorMount.querySelector('#overview-ai-triage-out');
      triageBtn?.addEventListener('click', async () => {
        triageBtn.disabled = true;
        triageBtn.textContent = '⏳ Analyzing...';
        triageOut.style.display = 'block';
        triageOut.textContent = 'AI is prioritizing your findings...';
        try {
          const res = await api.aiScanSummary({
            target_url: active.target_url || 'http://127.0.0.1:5000',
            score: active.score ?? 100,
            grade: active.grade || 'A',
            counts: active.counts || {},
            findings: (active.findings || []).slice(0, 8),
          });
          const formatted = (res.summary || '')
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/\b(Overall Risk|Fix First|Next Steps|Next step|Priority|Summary):/g, '<strong>$1:</strong>')
            .replace(/\n/g, '<br/>');
          triageOut.innerHTML = formatted;
        } catch (err) {
          triageOut.textContent = `AI analysis failed: ${err.message}`;
        } finally {
          triageBtn.disabled = false;
          triageBtn.textContent = '✨ Analyze Scan & Next Steps';
        }
      });
    }

    // 2. Quick Actions Bar (Run New Scan + View All Findings + View History)
    renderQuickActions(quickActionsMount, baselineScan);

    // 3. KPI Cards (5)
    renderKPIGrid(kpisMount, baselineScan.counts || {}, baselineScan);

    // 4. Charts (Severity Donut + Category Stacked Bar)
    renderChartsPanel(chartsMount, baselineScan.findings || []);

    // 5. Remediation Queue
    if (baselineScan.findings && baselineScan.findings.length > 0) {
      renderRemediationQueue(remediationMount, baselineScan.findings, (selectedFinding) => {
        renderDetailInspector(inspectorMount, selectedFinding, () => {
          renderDetailInspector(inspectorMount, null);
        });
      });
    } else if (scan && scan.scan_id) {
      remediationMount.innerHTML = `
        <div class="card" style="padding: 36px 20px; text-align: center; margin-bottom: 24px; border-left: 4px solid var(--mint-500);">
          <div style="font-size: 32px; margin-bottom: 10px;">✅</div>
          <h3 style="font-size: 18px; color: var(--forest); margin-bottom: 6px;">No Vulnerabilities Found — Scan #${scan.scan_id}</h3>
          <p style="color: var(--text-muted); font-size: 13.5px; max-width: 480px; margin: 0 auto 16px;">
            Completed scan on <strong style="color: var(--forest);">${baselineScan.target_url}</strong> with 0 active findings.
          </p>
          <button id="overview-start-scan-btn" class="btn btn-primary" style="padding: 10px 24px; font-size: 14px;">
            ⚡ Run New Scan
          </button>
        </div>
      `;
      const startBtn = remediationMount.querySelector('#overview-start-scan-btn');
      if (startBtn) {
        startBtn.addEventListener('click', () => {
          router.navigate('#/scan');
        });
      }
    } else {
      remediationMount.innerHTML = `
        <div class="card empty-dashed" style="padding: 40px 20px; text-align: center; margin-bottom: 24px;">
          <div style="font-size: 32px; margin-bottom: 12px;">🛡️</div>
          <h3 style="font-size: 18px; color: var(--forest); margin-bottom: 6px;">No scans yet — run your first scan</h3>
          <p style="color: var(--text-muted); font-size: 13.5px; max-width: 440px; margin: 0 auto 16px;">
            Target environment <strong style="color: var(--forest);">${baselineScan.target_url}</strong> is ready. Execute a full vulnerability scan across all 8 analyzers.
          </p>
          <button id="overview-start-scan-btn" class="btn btn-primary" style="padding: 10px 24px; font-size: 14px;">
            ⚡ Run New Scan
          </button>
        </div>
      `;
      const startBtn = remediationMount.querySelector('#overview-start-scan-btn');
      if (startBtn) {
        startBtn.addEventListener('click', () => {
          router.navigate('#/scan');
        });
      }
    }

    // 6. Recent Scan Strip
    renderRecentScanStrip(recentScansMount);
  }

  renderContent();
  unsubscribeStore = store.subscribe(() => {
    renderContent();
  });
}

/**
 * Quick Actions Bar — Run New Scan + View All Findings + View History
 */
function renderQuickActions(container, scanData) {
  const hasFindings = scanData && scanData.findings && scanData.findings.length > 0;

  container.innerHTML = `
    <div class="dash-quick-actions" style="margin-bottom: 24px;">
      <div class="dash-quick-actions-inner">
        <button id="dash-run-scan-btn" class="btn btn-primary dash-action-btn">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <polygon points="5 3 19 12 5 21 5 3"></polygon>
          </svg>
          Run New Scan
        </button>

        ${hasFindings ? `
          <a href="#/ledger" class="btn btn-secondary dash-action-btn">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
              <polyline points="14 2 14 8 20 8"></polyline>
              <line x1="16" y1="13" x2="8" y2="13"></line>
              <line x1="16" y1="17" x2="8" y2="17"></line>
            </svg>
            View All Findings
          </a>
        ` : ''}

        <a href="#/history" class="btn btn-ghost dash-action-btn">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10"></circle>
            <polyline points="12 6 12 12 16 14"></polyline>
          </svg>
          View History
        </a>
      </div>
    </div>
  `;

  const runBtn = container.querySelector('#dash-run-scan-btn');
  if (runBtn) {
    runBtn.addEventListener('click', () => {
      router.navigate('#/scan');
    });
  }
}
