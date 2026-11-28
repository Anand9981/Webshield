/**
 * WebShield — Audit History Page
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { router } from '../router.js';
import { renderHistoryTable } from '../components/HistoryTable.js';
import { toast } from '../components/Toast.js';

export function renderHistory(container) {
  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <h1 style="font-size: 22px; margin-bottom: 6px;">Audit Assessment History</h1>
      <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
        Permanent archive of all authorized scans executed against local, staging, and API targets.
      </p>
    </div>

    <div id="history-content-mount">
      <div style="text-align: center; padding: 40px; color: var(--text-muted);">
        Loading historical audit runs from database...
      </div>
    </div>
  `;

  const contentMount = container.querySelector('#history-content-mount');

  async function loadHistory() {
    try {
      const scans = await api.listScans();
      store.setState({ scans });

      renderHistoryTable(
        contentMount,
        scans,
        store.getState().activeScan?.scan_id,
        {
          onLoad: async (scanId) => {
            try {
              const fullScan = await api.getScan(scanId);
              store.setState({ activeScan: fullScan });
              toast.success(`Loaded scan #${scanId} into active session`);
              router.navigate('#/overview');
            } catch (err) {
              toast.error(`Failed to load scan: ${err.message}`);
            }
          },
          onOpenLedger: async (scanId) => {
            try {
              const fullScan = await api.getScan(scanId);
              store.setState({ activeScan: fullScan });
              router.navigate('#/ledger');
            } catch (err) {
              toast.error(`Failed to open ledger: ${err.message}`);
            }
          },
          onDelete: async (scanId) => {
            if (!confirm(`Are you sure you want to permanently delete audit run #${scanId}?`)) {
              return;
            }
            try {
              await api.deleteScan(scanId);
              toast.info(`Deleted scan #${scanId}`);
              if (store.getState().activeScan?.scan_id === scanId) {
                store.setState({ activeScan: null });
              }
              loadHistory();
            } catch (err) {
              toast.error(`Delete failed: ${err.message}`);
            }
          },
          onRefresh: () => {
            toast.info('Refreshing scan history...');
            loadHistory();
          },
          onClearAll: async () => {
            if (!confirm('Are you sure you want to delete ALL historical scans? This action cannot be undone.')) {
              return;
            }
            try {
              for (const s of scans) {
                await api.deleteScan(s.scan_id);
              }
              store.setState({ activeScan: null, scans: [] });
              toast.success('All historical scans cleared');
              loadHistory();
            } catch (err) {
              toast.error(`Error clearing scans: ${err.message}`);
            }
          },
        }
      );
    } catch (err) {
      contentMount.innerHTML = `
        <div class="card" style="color: var(--sev-critical); padding: 24px; text-align: center;">
          Failed to fetch audit history: ${err.message}
        </div>
      `;
    }
  }

  loadHistory();
}
