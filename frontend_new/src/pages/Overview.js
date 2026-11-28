/**
 * WebShield — Security Posture Overview Page
 */
import { store } from '../store.js';
import { renderPostureBanner } from '../components/PostureBanner.js';
import { renderKPIGrid } from '../components/KPIGrid.js';
import { renderChartsPanel } from '../components/ChartsPanel.js';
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

    if (!scan) {
      container.innerHTML = `
        <div class="card empty-dashed" style="padding: 60px 20px; max-width: 680px; margin: 40px auto; text-align: center;">
          <img src="/logo.svg" alt="WebShield" style="width: 56px; height: 56px; margin-bottom: 16px; opacity: 0.8;" />
          <h2 style="font-size: 24px; color: var(--forest); margin-bottom: 8px;">Run Your First Security Audit</h2>
          <p style="color: var(--text-muted); font-size: 14px; max-width: 480px; margin: 0 auto 24px;">
            Execute a comprehensive assessment across 8 core analyzers, OpenAPI routes, and passive technology fingerprinting.
          </p>
          <button id="overview-start-scan-btn" class="btn btn-primary" style="padding: 12px 28px; font-size: 15px;">
            ⚡ Launch New Scan
          </button>
        </div>
      `;

      const startBtn = container.querySelector('#overview-start-scan-btn');
      if (startBtn) {
        startBtn.addEventListener('click', () => {
          store.setState({ scanModalOpen: true });
        });
      }
      return;
    }

    container.innerHTML = `
      <div id="overview-posture-mount"></div>
      <div id="overview-kpis-mount"></div>
      <div id="overview-charts-mount" style="margin-bottom: 24px;"></div>
      <div id="overview-remediation-mount"></div>
      <div id="overview-export-mount"></div>
      <div id="overview-inspector-mount"></div>
    `;

    const postureMount = container.querySelector('#overview-posture-mount');
    const kpisMount = container.querySelector('#overview-kpis-mount');
    const chartsMount = container.querySelector('#overview-charts-mount');
    const remediationMount = container.querySelector('#overview-remediation-mount');
    const exportMount = container.querySelector('#overview-export-mount');
    const inspectorMount = container.querySelector('#overview-inspector-mount');

    renderPostureBanner(postureMount, scan);
    renderKPIGrid(kpisMount, scan.counts || {});
    renderChartsPanel(chartsMount, scan.findings || []);
    renderRemediationQueue(remediationMount, scan.findings || [], (selectedFinding) => {
      renderDetailInspector(inspectorMount, selectedFinding, () => {
        renderDetailInspector(inspectorMount, null);
      });
    });
    renderExportStation(exportMount, scan);
  }

  render();
  unsubscribeStore = store.subscribe(() => {
    // Only re-render if activeScan changed
    render();
  });
}
