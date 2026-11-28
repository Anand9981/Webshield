/**
 * WebShield — Fix & Verify (Diff Engine) Page
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { router } from '../router.js';
import { renderScanSelector } from '../components/ScanSelector.js';
import { renderDiffView } from '../components/DiffView.js';
import { toast } from '../components/Toast.js';

export function renderFixVerify(container) {
  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <h1 style="font-size: 22px; margin-bottom: 6px;">Differential Fix & Verification Engine</h1>
      <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
        Compare pre-patch baseline audit reports against post-patch verification rescans to calculate posture score deltas, verify resolved vulnerabilities, track persistent exposures, and alert on regression defects.
      </p>
    </div>

    <div id="verify-selector-mount"></div>
    <div id="verify-diff-mount"></div>
    <div id="verify-inspector-mount"></div>
  `;

  const selectorMount = container.querySelector('#verify-selector-mount');
  const diffMount = container.querySelector('#verify-diff-mount');
  const inspectorMount = container.querySelector('#verify-inspector-mount');

  async function init() {
    try {
      const scans = await api.listScans();
      store.setState({ scans });

      if (scans.length < 2) {
        renderScanSelector(selectorMount, scans);
        diffMount.innerHTML = '';
        return;
      }

      const defaultA = scans.length >= 2 ? scans[1].scan_id : scans[0].scan_id;
      const defaultB = scans[0].scan_id;

      renderScanSelector(selectorMount, scans, defaultA, defaultB, async (a, b) => {
        executeDiff(a, b);
      });

      executeDiff(defaultA, defaultB);
    } catch (err) {
      selectorMount.innerHTML = `
        <div class="card" style="color: var(--sev-critical); padding: 20px;">
          Failed to load scans: ${err.message}
        </div>
      `;
    }
  }

  async function executeDiff(a, b) {
    diffMount.innerHTML = `
      <div class="card" style="text-align: center; padding: 40px; color: var(--text-muted);">
        Computing differential security delta between #${a} and #${b}...
      </div>
    `;

    try {
      const diffData = await api.compare(a, b);
      renderDiffView(diffMount, diffData, async (finding) => {
        if (!store.getState().activeScan) {
          try {
            const fullB = await api.getScan(b);
            store.setState({ activeScan: fullB, selectedFinding: finding });
          } catch {
            store.setState({ selectedFinding: finding });
          }
        } else {
          store.setState({ selectedFinding: finding });
        }
        router.navigate('#/ledger');
      });
      toast.success(`Differential report generated for #${a} vs #${b}`);
    } catch (err) {
      diffMount.innerHTML = `
        <div class="card" style="text-align: center; padding: 32px; color: var(--sev-critical);">
          Comparison error: ${err.message}
        </div>
      `;
      toast.error(`Comparison failed: ${err.message}`);
    }
  }

  init();
}
