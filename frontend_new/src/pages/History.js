/**
 * WebShield — Audit History Page (#/history)
 * Statistics Strip, Filters (date range, URL search, High+ severity), History Table with Bulk Actions, and Reports Repository.
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { router } from '../router.js';
import { renderHistoryTable } from '../components/HistoryTable.js';
import { toast } from '../components/Toast.js';
import { escapeHtml, truncate } from '../utils/format.js';

export function renderHistory(container, queryParams = {}) {
  let allScans = [];
  let checkedIds = new Set();
  const initialScanId = queryParams.scanId ? parseInt(queryParams.scanId, 10) : null;
  const filterState = {
    range: 'all',
    search: '',
    highOnly: false,
  };

  container.innerHTML = `
    <div class="card" style="margin-bottom: 20px;">
      <h1 style="font-size: 22px; margin: 0 0 6px; font-family: var(--font-heading);">Audit History</h1>
      <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
        View, reload, or download past security scans.
      </p>
    </div>

    <!-- 1. Statistics Strip -->
    <div id="history-stats-mount" style="margin-bottom: 20px;"></div>

    <!-- 2. Filters Bar -->
    <div class="card" style="margin-bottom: 20px; padding: 14px 18px;">
      <div style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap;">
        <div style="flex: 2; min-width: 220px;">
          <input type="text" id="hist-filter-search" class="input" placeholder="Search by target URL..." />
        </div>
        <div style="min-width: 150px;">
          <select id="hist-filter-range" class="select">
            <option value="all">All Time</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
          </select>
        </div>
        <label style="display: inline-flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text-secondary);">
          <input type="checkbox" id="hist-filter-high" />
          <span>High / Critical Only</span>
        </label>
        <button id="hist-filter-reset" class="btn btn-ghost" style="font-size: 12px; padding: 6px 12px;">
          Reset
        </button>
      </div>
    </div>

    <!-- 3. History Table & Reports Repository -->
    <div id="history-content-mount">
      <div style="text-align: center; padding: 40px; color: var(--text-muted);">
        Loading historical audit runs from database...
      </div>
    </div>
  `;

  const statsMount = container.querySelector('#history-stats-mount');
  const contentMount = container.querySelector('#history-content-mount');
  const searchInput = container.querySelector('#hist-filter-search');
  const rangeSelect = container.querySelector('#hist-filter-range');
  const highCheckbox = container.querySelector('#hist-filter-high');
  const resetBtn = container.querySelector('#hist-filter-reset');

  function renderStatsStrip(scans) {
    const total = scans.length;
    const sumFindings = scans.reduce((acc, s) => acc + (s.total_findings ?? s.findings_count ?? 0), 0);
    const avgFindings = total > 0 ? (sumFindings / total).toFixed(1) : '0.0';

    // Most scanned target
    const targetCounts = {};
    let bestScore = total > 0 ? 0 : '—';
    scans.forEach(s => {
      if (s.target_url) targetCounts[s.target_url] = (targetCounts[s.target_url] || 0) + 1;
      const sc = s.score ?? 100;
      if (typeof bestScore === 'number' && sc > bestScore) bestScore = sc;
    });
    const topTargetEntry = Object.entries(targetCounts).sort((a, b) => b[1] - a[1])[0];
    const mostScanned = topTargetEntry ? truncate(topTargetEntry[0], 26) : '—';

    statsMount.innerHTML = `
      <div class="grid-12">
        <div class="col-3 card" style="padding: 14px 18px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">Total Scans</div>
          <div style="font-size: 22px; font-weight: 800; color: var(--forest); margin-top: 4px;">${total}</div>
        </div>
        <div class="col-3 card" style="padding: 14px 18px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">Avg Findings / Scan</div>
          <div style="font-size: 22px; font-weight: 800; color: var(--text-primary); margin-top: 4px;">${avgFindings}</div>
        </div>
        <div class="col-3 card" style="padding: 14px 18px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">Most Scanned Target</div>
          <div style="font-size: 13px; font-weight: 700; color: var(--text-primary); margin-top: 8px; font-family: var(--font-mono);" title="${escapeHtml(topTargetEntry?.[0] || '')}">${escapeHtml(mostScanned)}</div>
        </div>
        <div class="col-3 card" style="padding: 14px 18px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted);">Best Posture Score</div>
          <div style="font-size: 22px; font-weight: 800; color: var(--emerald); margin-top: 4px;">${typeof bestScore === 'number' ? `${bestScore}/100` : bestScore}</div>
        </div>
      </div>
    `;
  }

  function getFilteredScans() {
    const now = Date.now();
    return allScans.filter(s => {
      if (filterState.search) {
        const url = (s.target_url || '').toLowerCase();
        if (!url.includes(filterState.search.toLowerCase())) return false;
      }
      if (filterState.highOnly && (s.high_count || 0) <= 0) {
        return false;
      }
      if (filterState.range !== 'all' && s.started_at) {
        const days = filterState.range === '7d' ? 7 : 30;
        if (now - new Date(s.started_at).getTime() > days * 86400000) return false;
      }
      return true;
    });
  }

  function renderTable() {
    const filtered = getFilteredScans();
    renderHistoryTable(
      contentMount,
      filtered,
      initialScanId || store.getState().activeScan?.scan_id,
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
          if (!confirm(`Are you sure you want to permanently delete audit run #${scanId}?`)) return;
          const prevScans = allScans;
          allScans = allScans.filter(s => s.scan_id !== scanId);
          checkedIds.delete(scanId);
          store.setState({
            scans: allScans,
            activeScan: store.getState().activeScan?.scan_id === scanId ? null : store.getState().activeScan,
          });
          renderStatsStrip(allScans);
          renderTable();
          try {
            await api.deleteScan(scanId);
            toast.info(`Deleted scan #${scanId}`);
          } catch (err) {
            allScans = prevScans;
            store.setState({ scans: prevScans });
            renderStatsStrip(allScans);
            renderTable();
            toast.error(`Delete failed: ${err.message}`);
          }
        },
        onRefresh: () => {
          toast.info('Refreshing scan history...');
          loadHistory();
        },
        onClearAll: async () => {
          if (!confirm('Are you sure you want to delete ALL historical scans? This action cannot be undone.')) return;
          const prevScans = allScans;
          const ids = allScans.map(s => s.scan_id);
          allScans = [];
          checkedIds.clear();
          store.setState({ activeScan: null, scans: [] });
          renderStatsStrip(allScans);
          renderTable();
          try {
            await Promise.all(ids.map(id => api.deleteScan(id)));
            toast.success('All historical scans cleared');
          } catch (err) {
            allScans = prevScans;
            store.setState({ scans: prevScans });
            renderStatsStrip(allScans);
            renderTable();
            toast.error(`Error clearing scans: ${err.message}`);
          }
        },
        onToggleCheck: (id, isChecked) => {
          if (isChecked) checkedIds.add(id);
          else checkedIds.delete(id);
          renderTable();
        },
        onToggleAll: (ids, isChecked) => {
          ids.forEach(id => {
            if (isChecked) checkedIds.add(id);
            else checkedIds.delete(id);
          });
          renderTable();
        },
        onBulkDelete: async () => {
          if (checkedIds.size === 0) return;
          if (!confirm(`Delete ${checkedIds.size} selected scan(s)?`)) return;
          const ids = Array.from(checkedIds);
          const prevScans = allScans;
          allScans = allScans.filter(s => !checkedIds.has(s.scan_id));
          checkedIds.clear();
          store.setState({ scans: allScans });
          renderStatsStrip(allScans);
          renderTable();
          try {
            await Promise.all(ids.map(id => api.deleteScan(id)));
            toast.success(`Deleted ${ids.length} scan(s)`);
          } catch (err) {
            allScans = prevScans;
            store.setState({ scans: prevScans });
            renderStatsStrip(allScans);
            renderTable();
            toast.error(`Bulk delete failed: ${err.message}`);
          }
        },
        onBulkExport: () => {
          const selectedScans = allScans.filter(s => checkedIds.has(s.scan_id));
          const asCsv = confirm('Click OK to export as CSV, or Cancel to export as JSON.');
          let content, mime, ext;
          if (asCsv) {
            const cols = ['scan_id', 'target_url', 'started_at', 'duration', 'total_findings', 'score', 'grade', 'status'];
            const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
            content = [cols.join(','), ...selectedScans.map(s => cols.map(c => esc(s[c])).join(','))].join('\n');
            mime = 'text/csv;charset=utf-8;';
            ext = 'csv';
          } else {
            content = JSON.stringify(selectedScans, null, 2);
            mime = 'application/json';
            ext = 'json';
          }
          const blob = new Blob([content], { type: mime });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `webshield-history-summary-${Date.now()}.${ext}`;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
          toast.success(`Exported ${selectedScans.length} scan summaries as ${ext.toUpperCase()}`);
        },
      },
      { page: 1, pageSize: 10 },
      checkedIds
    );
  }

  async function loadHistory() {
    try {
      allScans = await api.listScans();
      store.setState({ scans: allScans });
      renderStatsStrip(allScans);
      renderTable();
    } catch (err) {
      contentMount.innerHTML = `
        <div class="card" style="color: var(--sev-critical); padding: 24px; text-align: center;">
          Failed to fetch audit history: ${err.message}
        </div>
      `;
    }
  }

  // Filter listeners
  searchInput.addEventListener('input', () => {
    filterState.search = searchInput.value.trim();
    renderTable();
  });
  rangeSelect.addEventListener('change', () => {
    filterState.range = rangeSelect.value;
    renderTable();
  });
  highCheckbox.addEventListener('change', () => {
    filterState.highOnly = highCheckbox.checked;
    renderTable();
  });
  resetBtn.addEventListener('click', () => {
    filterState.range = 'all';
    filterState.search = '';
    filterState.highOnly = false;
    searchInput.value = '';
    rangeSelect.value = 'all';
    highCheckbox.checked = false;
    renderTable();
  });

  loadHistory();
}
