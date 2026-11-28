/**
 * WebShield — Security Posture Overview Page
 */
import { store } from '../store.js';
import { renderPostureBanner } from '../components/PostureBanner.js';
import { renderQuickScanBar } from '../components/ScanLauncher.js';
import { renderKPIGrid } from '../components/KPIGrid.js';
import { renderChartsPanel } from '../components/ChartsPanel.js';
import { renderActivityFeed } from '../components/ActivityFeed.js';
import { renderRemediationQueue } from '../components/RemediationQueue.js';
import { renderExportStation } from '../components/ExportStation.js';
import { renderDetailInspector } from '../components/DetailInspector.js';

let unsubscribeStore = null;

export function renderOverview(container) {
  if (unsubscribeStore) {
    unsubscribeStore();
    unsubscribeStore = null;
  }

  function render() {
    const state = store.getState();
    const scan = state.activeScan;

    const baselineScan = scan || {
      target_url: 'http://127.0.0.1:5000',
      total_requests: 18,
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      findings: [],
    };

    container.innerHTML = `
      <div id="overview-posture-mount"></div>
      <div id="overview-launcher-mount"></div>
      <div id="overview-kpis-mount"></div>
      <div id="overview-charts-mount" style="margin-bottom: 24px;"></div>
      <div id="overview-activity-mount" style="margin-bottom: 24px;"></div>
      <div id="overview-remediation-mount"></div>
      <div id="overview-export-mount"></div>
      <div id="overview-inspector-mount"></div>
    `;

    const postureMount = container.querySelector('#overview-posture-mount');
    const launcherMount = container.querySelector('#overview-launcher-mount');
    const kpisMount = container.querySelector('#overview-kpis-mount');
    const chartsMount = container.querySelector('#overview-charts-mount');
    const activityMount = container.querySelector('#overview-activity-mount');
    const remediationMount = container.querySelector('#overview-remediation-mount');
    const exportMount = container.querySelector('#overview-export-mount');
    const inspectorMount = container.querySelector('#overview-inspector-mount');

    renderPostureBanner(postureMount, scan || baselineScan);
    renderQuickScanBar(launcherMount);
    renderKPIGrid(kpisMount, baselineScan.counts || {}, baselineScan);
    renderChartsPanel(chartsMount, baselineScan.findings || []);
    renderActivityFeed(activityMount, scan || baselineScan);

    if (baselineScan.findings && baselineScan.findings.length > 0) {
      renderRemediationQueue(remediationMount, baselineScan.findings, (selectedFinding) => {
        renderDetailInspector(inspectorMount, selectedFinding, () => {
          renderDetailInspector(inspectorMount, null);
        });
      });
      renderExportStation(exportMount, baselineScan);
    } else {
      remediationMount.innerHTML = `
        <div class="card empty-dashed" style="padding: 40px 20px; text-align: center; margin-bottom: 24px;">
          <div style="font-size: 32px; margin-bottom: 12px;">🛡️</div>
          <h3 style="font-size: 18px; color: var(--forest); margin-bottom: 6px;">Ready for Comprehensive Security Audit</h3>
          <p style="color: var(--text-muted); font-size: 13.5px; max-width: 440px; margin: 0 auto 16px;">
            Target environment <strong style="color: var(--forest);">${baselineScan.target_url}</strong> is connected. Execute a full vulnerability scan across all 8 analyzers.
          </p>
          <button id="overview-start-scan-btn" class="btn btn-primary" style="padding: 10px 24px; font-size: 14px;">
            ⚡ Launch Security Audit
          </button>
        </div>
      `;
      const startBtn = remediationMount.querySelector('#overview-start-scan-btn');
      if (startBtn) {
        startBtn.addEventListener('click', () => {
          store.setState({ scanModalOpen: true });
        });
      }
    }
  }

  render();
  unsubscribeStore = store.subscribe(() => {
    render();
  });
}
