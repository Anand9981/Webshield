/**
 * WebShield — Audit History Table Component & Reports Repository
 */
import { api } from '../api.js';
import { formatDuration, escapeHtml } from '../utils/format.js';

export function renderHistoryTable(
  container,
  scans = [],
  selectedScanId = null,
  actions = {},
  pagination = { page: 1, pageSize: 10 },
  checkedIds = new Set()
) {
  const {
    onLoad = null,
    onOpenLedger = null,
    onDelete = null,
    onRefresh = null,
    onClearAll = null,
    onToggleCheck = null,
    onToggleAll = null,
    onBulkDelete = null,
    onBulkExport = null,
  } = actions;

  if (!scans || scans.length === 0) {
    container.innerHTML = `
      <div class="card empty-dashed">
        <h4 style="margin: 0 0 6px;">No scans yet — your scan history will appear here</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0 0 16px;">
          Historical security assessments and posture runs are stored permanently in the SQLite database.
        </p>
        <a href="#/scan" class="btn btn-primary" style="font-size: 13px;">Launch New Scan →</a>
      </div>
    `;
    return;
  }

  // Pagination
  const pageSize = pagination.pageSize || 10;
  const totalPages = Math.ceil(scans.length / pageSize);
  const currentPage = Math.min(Math.max(1, pagination.page || 1), totalPages);
  const startIdx = (currentPage - 1) * pageSize;
  const pageScans = scans.slice(startIdx, startIdx + pageSize);

  const activeId = selectedScanId || pageScans[0]?.scan_id;
  const selectedScan = scans.find(s => s.scan_id === activeId) || pageScans[0];
  const allPageChecked = pageScans.length > 0 && pageScans.every(s => checkedIds.has(s.scan_id));

  container.innerHTML = `
    <div class="card" style="padding: 0; overflow: hidden; margin-bottom: 24px;">
      <!-- Toolbar -->
      <div style="display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; border-bottom: 1px solid var(--border-soft); background: var(--bg-subtle); flex-wrap: wrap; gap: 10px;">
        <div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap;">
          <span style="font-size: 13px; font-weight: 700; color: var(--text-primary);">
            Audit Run Database (${scans.length} scans)
          </span>
          ${checkedIds.size > 0 ? `
            <div style="display: inline-flex; align-items: center; gap: 8px; padding-left: 10px; border-left: 1px solid var(--border-soft);">
              <span style="font-size: 12px; font-weight: 700; color: var(--forest);">${checkedIds.size} selected</span>
              <button id="bulk-export-btn" class="btn btn-secondary" style="padding: 3px 10px; font-size: 11.5px;">
                📦 Export Summary
              </button>
              <button id="bulk-delete-btn" class="btn btn-ghost" style="padding: 3px 10px; font-size: 11.5px; color: var(--sev-critical); border-color: var(--sev-critical);">
                🗑 Delete Selected
              </button>
            </div>
          ` : ''}
        </div>
        <div style="display: flex; gap: 8px;">
          <button id="toolbar-refresh-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px;">
            ↻ Refresh
          </button>
          <button id="toolbar-clear-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px; color: var(--sev-critical);">
            Clear All History
          </button>
        </div>
      </div>

      <!-- Scans Table -->
      <div style="overflow-x: auto;">
        <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 13px;">
          <thead>
            <tr style="border-bottom: 2px solid var(--border-soft); color: var(--text-muted); background: var(--bg-surface);">
              <th style="padding: 10px 12px; width: 32px;">
                <input type="checkbox" id="hist-select-all" ${allPageChecked ? 'checked' : ''} title="Select all on page" />
              </th>
              <th style="padding: 10px 12px;">ID</th>
              <th style="padding: 10px 12px;">Target</th>
              <th style="padding: 10px 12px;">Started</th>
              <th style="padding: 10px 12px;">Duration</th>
              <th style="padding: 10px 12px;">Total</th>
              <th style="padding: 10px 12px;">High/Crit</th>
              <th style="padding: 10px 12px;">Med</th>
              <th style="padding: 10px 12px;">Low/Info</th>
              <th style="padding: 10px 12px; text-align: right;">Actions</th>
            </tr>
          </thead>
          <tbody>
            ${pageScans.map(s => {
              const isSelected = s.scan_id === activeId;
              const isChecked = checkedIds.has(s.scan_id);
              const highCrit = (s.high_count || 0);
              const med = (s.medium_count || 0);
              const lowInfo = (s.low_info_count || 0);
              const total = s.total_findings ?? (s.findings_count || 0);
              const duration = formatDuration(s.duration_seconds ?? s.duration ?? 0);
              const dateStr = (s.started_at || '').slice(0, 19).replace('T', ' ');

              return `
                <tr class="history-scan-row" data-id="${s.scan_id}" style="
                  border-bottom: 1px solid var(--border-soft);
                  cursor: pointer;
                  background: ${isSelected ? 'var(--bg-tint)' : 'transparent'};
                  transition: background 0.15s ease;
                ">
                  <td style="padding: 10px 12px;">
                    <input type="checkbox" class="hist-row-checkbox" data-id="${s.scan_id}" ${isChecked ? 'checked' : ''} />
                  </td>
                  <td style="padding: 10px 12px; font-family: var(--font-mono); font-weight: bold;">
                    #${s.scan_id}
                  </td>
                  <td style="padding: 10px 12px;">
                    <strong>${escapeHtml(s.target_url)}</strong>
                  </td>
                  <td style="padding: 10px 12px; color: var(--text-muted); font-size: 12px;">
                    ${dateStr}
                  </td>
                  <td style="padding: 10px 12px;">${duration}</td>
                  <td style="padding: 10px 12px;">
                    <span class="pill pill-info">${total}</span>
                  </td>
                  <td style="padding: 10px 12px;">
                    <span class="pill ${highCrit > 0 ? 'pill-critical' : 'pill-safe'}">${highCrit}</span>
                  </td>
                  <td style="padding: 10px 12px;">
                    <span class="pill ${med > 0 ? 'pill-warn' : 'pill-safe'}">${med}</span>
                  </td>
                  <td style="padding: 10px 12px; color: var(--text-muted);">${lowInfo}</td>
                  <td style="padding: 10px 12px; text-align: right; white-space: nowrap;">
                    <button class="btn btn-ghost history-action-btn" data-action="load" data-id="${s.scan_id}" style="padding: 4px 8px; font-size: 11px;" title="Load">
                      <span>📂</span><span class="hist-action-label"> Load</span>
                    </button>
                    <button class="btn btn-ghost history-action-btn" data-action="ledger" data-id="${s.scan_id}" style="padding: 4px 8px; font-size: 11px;" title="Ledger">
                      <span>📋</span><span class="hist-action-label"> Ledger</span>
                    </button>
                    <button class="btn btn-ghost history-action-btn" data-action="delete" data-id="${s.scan_id}" style="padding: 4px 8px; font-size: 11px; color: var(--sev-critical);" title="Delete">
                      <span>🗑️</span><span class="hist-action-label"> Delete</span>
                    </button>
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>

      <!-- Pagination -->
      <div class="hist-pagination" style="display: flex; justify-content: space-between; align-items: center; padding: 10px 16px; border-top: 1px solid var(--border-soft); background: var(--bg-subtle); gap: 10px; flex-wrap: wrap;">
        <span style="font-size: 12px; color: var(--text-muted);">
          Page ${currentPage} of ${totalPages} (${scans.length} runs)
        </span>
        <div class="hist-pagination-btns" style="display: flex; gap: 6px;">
          <button id="hist-prev-page" class="btn btn-ghost" style="padding: 2px 8px; font-size: 11px;" ${currentPage <= 1 ? 'disabled' : ''}>
            Prev
          </button>
          <button id="hist-next-page" class="btn btn-ghost" style="padding: 2px 8px; font-size: 11px;" ${currentPage >= totalPages ? 'disabled' : ''}>
            Next
          </button>
        </div>
      </div>
    </div>

    <!-- Reports Repository for Selected Scan -->
    ${selectedScan ? `
      <div class="card" style="background: var(--bg-subtle); border-left: 4px solid var(--forest);">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
          <div>
            <h4 style="margin: 0 0 4px;">Reports Repository — Scan #${selectedScan.scan_id}</h4>
            <small style="color: var(--text-muted);">
              ${escapeHtml(selectedScan.target_url)} · Score: ${selectedScan.score ?? 100}/100 · Date: ${(selectedScan.started_at || '').slice(0, 19).replace('T', ' ')}
            </small>
          </div>
          <span class="pill pill-safe">Archived</span>
        </div>

        <div style="display: flex; gap: 12px; flex-wrap: wrap;">
          <button type="button" data-fmt="pdf" class="btn btn-secondary hist-export-btn" style="font-size: 12px;">
            📕 Download PDF Executive Report
          </button>
          <button type="button" data-fmt="html" class="btn btn-secondary hist-export-btn" style="font-size: 12px;">
            📄 Download HTML Report
          </button>
          <button type="button" data-fmt="json" class="btn btn-secondary hist-export-btn" style="font-size: 12px;">
            ⚙️ Download JSON Export
          </button>
          <button type="button" data-fmt="csv" class="btn btn-secondary hist-export-btn" style="font-size: 12px;">
            📊 Download CSV Spreadsheet
          </button>
        </div>
      </div>
    ` : ''}
  `;

  // Row selection
  container.querySelectorAll('.hist-export-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      if (!selectedScan) return;
      const fmt = btn.getAttribute('data-fmt');
      await api.downloadExport(selectedScan.scan_id, fmt, `webshield-${selectedScan.scan_id}.${fmt}`);
    });
  });

  container.querySelectorAll('.history-scan-row').forEach(row => {
    row.addEventListener('click', (e) => {
      if (e.target.closest('.history-action-btn') || e.target.closest('.hist-row-checkbox')) return;
      const id = parseInt(row.getAttribute('data-id'), 10);
      renderHistoryTable(container, scans, id, actions, { page: currentPage, pageSize }, checkedIds);
    });
  });

  // Checkboxes
  const selectAllCb = container.querySelector('#hist-select-all');
  if (selectAllCb && onToggleAll) {
    selectAllCb.addEventListener('change', (e) => {
      onToggleAll(pageScans.map(s => s.scan_id), e.target.checked);
    });
  }

  container.querySelectorAll('.hist-row-checkbox').forEach(cb => {
    cb.addEventListener('change', (e) => {
      e.stopPropagation();
      const id = parseInt(cb.getAttribute('data-id'), 10);
      if (onToggleCheck) onToggleCheck(id, cb.checked);
    });
  });

  // Bulk buttons
  const bulkDelBtn = container.querySelector('#bulk-delete-btn');
  if (bulkDelBtn && onBulkDelete) bulkDelBtn.addEventListener('click', onBulkDelete);

  const bulkExpBtn = container.querySelector('#bulk-export-btn');
  if (bulkExpBtn && onBulkExport) bulkExpBtn.addEventListener('click', onBulkExport);

  // Actions
  container.querySelectorAll('.history-action-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const action = btn.getAttribute('data-action');
      const id = parseInt(btn.getAttribute('data-id'), 10);

      if (action === 'load' && onLoad) onLoad(id);
      else if (action === 'ledger' && onOpenLedger) onOpenLedger(id);
      else if (action === 'delete' && onDelete) onDelete(id);
    });
  });

  // Toolbar
  const refreshBtn = container.querySelector('#toolbar-refresh-btn');
  if (refreshBtn && onRefresh) refreshBtn.addEventListener('click', onRefresh);

  const clearBtn = container.querySelector('#toolbar-clear-btn');
  if (clearBtn && onClearAll) clearBtn.addEventListener('click', onClearAll);

  // Pagination
  const prevBtn = container.querySelector('#hist-prev-page');
  if (prevBtn) {
    prevBtn.addEventListener('click', () => {
      renderHistoryTable(container, scans, activeId, actions, { page: currentPage - 1, pageSize }, checkedIds);
    });
  }

  const nextBtn = container.querySelector('#hist-next-page');
  if (nextBtn) {
    nextBtn.addEventListener('click', () => {
      renderHistoryTable(container, scans, activeId, actions, { page: currentPage + 1, pageSize }, checkedIds);
    });
  }
}
