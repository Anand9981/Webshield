/**
 * WebShield — Audit History Table Component & Reports Repository
 */
import { formatDuration } from '../utils/format.js';

export function renderHistoryTable(
  container,
  scans = [],
  selectedScanId = null,
  actions = {},
  pagination = { page: 1, pageSize: 10 }
) {
  const { onLoad = null, onOpenLedger = null, onDelete = null, onRefresh = null, onClearAll = null } = actions;

  if (!scans || scans.length === 0) {
    container.innerHTML = `
      <div class="card empty-dashed">
        <h4 style="margin: 0 0 6px;">No scans yet — run your first scan</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0 0 16px;">
          Historical security assessments and posture runs are stored permanently in the SQLite database.
        </p>
        <a href="#/overview" class="btn btn-primary" style="font-size: 13px;">Launch New Scan →</a>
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

  container.innerHTML = `
    <div class="card" style="padding: 0; overflow: hidden; margin-bottom: 24px;">
      <!-- Toolbar -->
      <div style="display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; border-bottom: 1px solid var(--border-soft); background: var(--bg-subtle);">
        <div style="font-size: 13px; font-weight: 700; color: var(--text-primary);">
          Audit Run Database (${scans.length} historical scans)
        </div>
        <div style="display: flex; gap: 8px;">
          <button id="toolbar-refresh-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px;">
            ↻ Refresh
          </button>
          <button id="toolbar-clear-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px; color: var(--sev-critical);">
            Clear All
          </button>
        </div>
      </div>

      <!-- Scans Table -->
      <div style="overflow-x: auto;">
        <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 13px;">
          <thead>
            <tr style="border-bottom: 2px solid var(--border-soft); color: var(--text-muted); background: var(--bg-surface);">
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
                  <td style="padding: 10px 12px; font-family: var(--font-mono); font-weight: bold;">
                    #${s.scan_id}
                  </td>
                  <td style="padding: 10px 12px;">
                    <strong>${s.target_url}</strong>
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
                    <button class="btn btn-ghost history-action-btn" data-action="load" data-id="${s.scan_id}" style="padding: 3px 8px; font-size: 11px;">
                      Load
                    </button>
                    <button class="btn btn-ghost history-action-btn" data-action="ledger" data-id="${s.scan_id}" style="padding: 3px 8px; font-size: 11px;">
                      Ledger
                    </button>
                    <button class="btn btn-ghost history-action-btn" data-action="delete" data-id="${s.scan_id}" style="padding: 3px 8px; font-size: 11px; color: var(--sev-critical);">
                      Delete
                    </button>
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>

      <!-- Pagination -->
      <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px 16px; border-top: 1px solid var(--border-soft); background: var(--bg-subtle);">
        <span style="font-size: 12px; color: var(--text-muted);">
          Page ${currentPage} of ${totalPages} (${scans.length} runs)
        </span>
        <div style="display: flex; gap: 6px;">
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
            <small style="color: var(--text-muted);">${selectedScan.target_url} · Score: ${selectedScan.score || 0}/100</small>
          </div>
          <span class="pill pill-safe">Archived</span>
        </div>

        <div style="display: flex; gap: 12px; flex-wrap: wrap;">
          <a href="/api/scans/${selectedScan.scan_id}/export/html" download="webshield-${selectedScan.scan_id}.html" class="btn btn-secondary" style="font-size: 12px;">
            📄 Download HTML Report
          </a>
          <a href="/api/scans/${selectedScan.scan_id}/export/json" download="webshield-${selectedScan.scan_id}.json" class="btn btn-secondary" style="font-size: 12px;">
            ⚙️ Download JSON Export
          </a>
          <a href="/api/scans/${selectedScan.scan_id}/export/csv" download="webshield-${selectedScan.scan_id}.csv" class="btn btn-secondary" style="font-size: 12px;">
            📊 Download CSV Spreadsheet
          </a>
        </div>
      </div>
    ` : ''}
  `;

  // Row selection
  container.querySelectorAll('.history-scan-row').forEach(row => {
    row.addEventListener('click', (e) => {
      if (e.target.closest('.history-action-btn')) return;
      const id = parseInt(row.getAttribute('data-id'), 10);
      renderHistoryTable(container, scans, id, actions, { page: currentPage, pageSize });
    });
  });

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
      renderHistoryTable(container, scans, activeId, actions, { page: currentPage - 1, pageSize });
    });
  }

  const nextBtn = container.querySelector('#hist-next-page');
  if (nextBtn) {
    nextBtn.addEventListener('click', () => {
      renderHistoryTable(container, scans, activeId, actions, { page: currentPage + 1, pageSize });
    });
  }
}
