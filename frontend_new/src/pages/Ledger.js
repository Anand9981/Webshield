/**
 * WebShield — Vulnerability Findings Ledger Page
 */
import { store } from '../store.js';
import { router } from '../router.js';
import { toast } from '../components/Toast.js';
import { renderFilterBar } from '../components/FilterBar.js';
import { renderFindingsLedger } from '../components/FindingsLedger.js';
import { renderDetailInspector } from '../components/DetailInspector.js';

export function renderLedger(container, queryParams = {}) {
  const state = store.getState();
  const scan = state.activeScan;

  if (!scan) {
    container.innerHTML = `
      <div class="card empty-dashed" style="padding: 60px 20px; max-width: 600px; margin: 40px auto; text-align: center;">
        <h3 style="color: var(--forest); margin-bottom: 8px;">Run a scan first</h3>
        <p style="color: var(--text-muted); font-size: 14px; margin-bottom: 20px;">
          The vulnerability ledger presents an exhaustive, searchable inventory of all detected security issues.
        </p>
        <button id="ledger-launch-scan-btn" class="btn btn-primary">
          Go to Scan &amp; Analyze →
        </button>
      </div>
    `;

    const btn = container.querySelector('#ledger-launch-scan-btn');
    if (btn) {
      btn.addEventListener('click', () => {
        router.navigate('#/scan');
      });
    }
    return;
  }

  // Pre-seed filters from query params or store
  let currentFilters = {
    severity: queryParams.severity || state.filters.severity || 'all',
    category: queryParams.category || state.filters.category || 'all',
    search: queryParams.search || state.filters.search || '',
    sort: queryParams.sort || state.filters.sort || 'severity',
  };

  container.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 8px;">
      <div>
        <h1 style="font-size: 22px; margin: 0 0 4px; color: var(--text-primary);">Vulnerability Findings Ledger</h1>
        <small style="color: var(--text-muted);">
          Scan #${scan.scan_id} (${scan.target_url}) · ${scan.findings?.length || 0} total findings
        </small>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <button id="ledger-export-view-btn" class="btn btn-secondary" style="font-size: 13px;">
          📦 Export Current View (JSON)
        </button>
        <a href="#/overview" class="btn btn-ghost" style="font-size: 13px;">
          ← Back to Dashboard
        </a>
      </div>
    </div>

    <div id="ledger-filter-mount"></div>
    <div id="ledger-table-mount"></div>
    <div id="ledger-inspector-mount"></div>
  `;

  const filterMount = container.querySelector('#ledger-filter-mount');
  const tableMount = container.querySelector('#ledger-table-mount');
  const inspectorMount = container.querySelector('#ledger-inspector-mount');

  function updateTable() {
    renderFindingsLedger(
      tableMount,
      scan.findings || [],
      currentFilters,
      (selectedFinding) => {
        store.setState({ selectedFinding });
        renderDetailInspector(inspectorMount, selectedFinding, () => {
          renderDetailInspector(inspectorMount, null);
        });
      },
      () => {
        currentFilters = { severity: 'all', category: 'all', search: '', sort: 'severity' };
        renderFilterBar(filterMount, scan.findings || [], currentFilters, onFilterChange);
        updateTable();
      }
    );
  }

  function onFilterChange(newFilters) {
    currentFilters = newFilters;
    store.setState({ filters: newFilters });
    updateTable();
  }

  renderFilterBar(filterMount, scan.findings || [], currentFilters, onFilterChange);
  updateTable();

  // Export Current View (filtered findings JSON)
  const exportBtn = container.querySelector('#ledger-export-view-btn');
  if (exportBtn) {
    exportBtn.addEventListener('click', () => {
      const filtered = (scan.findings || []).filter(f => {
        if (currentFilters.severity && currentFilters.severity !== 'all') {
          if ((f.severity || '').toLowerCase() !== currentFilters.severity.toLowerCase()) return false;
        }
        if (currentFilters.category && currentFilters.category !== 'all') {
          if ((f.category || '').toLowerCase() !== currentFilters.category.toLowerCase()) return false;
        }
        if (currentFilters.search && currentFilters.search.trim()) {
          const q = currentFilters.search.toLowerCase().trim();
          const match = (f.title || '').toLowerCase().includes(q) ||
                        (f.endpoint || '').toLowerCase().includes(q) ||
                        (f.parameter || '').toLowerCase().includes(q) ||
                        (f.category || '').toLowerCase().includes(q);
          if (!match) return false;
        }
        return true;
      });

      const fmtSel = container.querySelector('#ledger-export-fmt');
      const fmt = fmtSel ? fmtSel.value : 'json';
      let content, mime, ext;
      if (fmt === 'csv') {
        const cols = ['finding_id', 'severity', 'confidence', 'category', 'title', 'endpoint', 'parameter', 'evidence', 'remediation'];
        const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
        content = [cols.join(','), ...filtered.map(f => cols.map(c => esc(f[c])).join(','))].join('\n');
        mime = 'text/csv;charset=utf-8;';
        ext = 'csv';
      } else {
        content = JSON.stringify(filtered, null, 2);
        mime = 'application/json';
        ext = 'json';
      }
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `webshield-ledger-scan-${scan.scan_id}-filtered.${ext}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success(`Exported ${filtered.length} filtered finding(s) as ${ext.toUpperCase()}`);
    });
  }

  // If a finding was pre-selected (e.g. from global search), open inspector immediately
  if (state.selectedFinding) {
    renderDetailInspector(inspectorMount, state.selectedFinding, () => {
      renderDetailInspector(inspectorMount, null);
      store.setState({ selectedFinding: null });
    });
  }
}
