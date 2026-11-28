/**
 * WebShield — Vulnerability Findings Ledger Page
 */
import { store } from '../store.js';
import { renderFilterBar } from '../components/FilterBar.js';
import { renderFindingsLedger } from '../components/FindingsLedger.js';
import { renderDetailInspector } from '../components/DetailInspector.js';

export function renderLedger(container, queryParams = {}) {
  const state = store.getState();
  const scan = state.activeScan;

  if (!scan) {
    container.innerHTML = `
      <div class="card empty-dashed" style="padding: 60px 20px; max-width: 600px; margin: 40px auto; text-align: center;">
        <h3 style="color: var(--forest); margin-bottom: 8px;">Run a scan to see findings</h3>
        <p style="color: var(--text-muted); font-size: 14px; margin-bottom: 20px;">
          The vulnerability ledger presents an exhaustive, searchable inventory of all detected security issues.
        </p>
        <button id="ledger-launch-scan-btn" class="btn btn-primary">
          Launch New Scan
        </button>
      </div>
    `;

    const btn = container.querySelector('#ledger-launch-scan-btn');
    if (btn) {
      btn.addEventListener('click', () => {
        store.setState({ scanModalOpen: true });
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
      <div>
        <a href="#/overview" class="btn btn-ghost" style="font-size: 13px;">
          ← Back to Posture Overview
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

  // If a finding was pre-selected (e.g. from global search), open inspector immediately
  if (state.selectedFinding) {
    renderDetailInspector(inspectorMount, state.selectedFinding, () => {
      renderDetailInspector(inspectorMount, null);
      store.setState({ selectedFinding: null });
    });
  }
}
