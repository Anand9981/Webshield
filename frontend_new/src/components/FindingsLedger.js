/**
 * WebShield — Findings Ledger Table Component
 */
import { escapeHtml, truncate } from '../utils/format.js';

const SEVERITY_ORDER = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function renderFindingsLedger(
  container,
  findings = [],
  filters = {},
  onSelectFinding = null,
  onResetFilters = null,
  pagination = { page: 1, pageSize: 25 }
) {
  // 1. Filter findings
  let filtered = findings.filter(f => {
    // Severity filter
    if (filters.severity && filters.severity !== 'all') {
      if ((f.severity || '').toLowerCase() !== filters.severity.toLowerCase()) {
        return false;
      }
    }
    // Category filter
    if (filters.category && filters.category !== 'all') {
      if ((f.category || '').toLowerCase() !== filters.category.toLowerCase()) {
        return false;
      }
    }
    // Search query
    if (filters.search && filters.search.trim()) {
      const q = filters.search.toLowerCase().trim();
      const titleMatch = (f.title || '').toLowerCase().includes(q);
      const endpointMatch = (f.endpoint || '').toLowerCase().includes(q);
      const paramMatch = (f.parameter || '').toLowerCase().includes(q);
      const catMatch = (f.category || '').toLowerCase().includes(q);
      if (!titleMatch && !endpointMatch && !paramMatch && !catMatch) {
        return false;
      }
    }
    return true;
  });

  // 2. Sort findings
  const sortBy = filters.sort || 'severity';
  const sortDir = filters.sortDir || 'desc';

  filtered.sort((a, b) => {
    let cmp = 0;
    if (sortBy === 'severity') {
      const orderA = SEVERITY_ORDER[(a.severity || '').toLowerCase()] || 0;
      const orderB = SEVERITY_ORDER[(b.severity || '').toLowerCase()] || 0;
      cmp = orderB - orderA; // default high to low
    } else if (sortBy === 'category') {
      cmp = (a.category || '').localeCompare(b.category || '');
    } else if (sortBy === 'endpoint') {
      cmp = (a.endpoint || '').localeCompare(b.endpoint || '');
    } else if (sortBy === 'title') {
      cmp = (a.title || '').localeCompare(b.title || '');
    }
    return sortDir === 'asc' ? -cmp : cmp;
  });

  // Empty State
  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="empty-dashed card">
        <h4 style="margin-bottom: 6px; color: var(--text-primary);">No findings match your filters</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 16px;">
          Try broadening your search term or selecting another severity/category.
        </p>
        <button id="ledger-empty-reset-btn" class="btn btn-secondary" style="font-size: 13px;">
          Reset Filters
        </button>
      </div>
    `;

    const resetBtn = container.querySelector('#ledger-empty-reset-btn');
    if (resetBtn && onResetFilters) {
      resetBtn.addEventListener('click', onResetFilters);
    }
    return;
  }

  // 3. Paginate
  const pageSize = pagination.pageSize || 25;
  const totalPages = Math.ceil(filtered.length / pageSize);
  const currentPage = Math.min(Math.max(1, pagination.page || 1), totalPages);
  const startIdx = (currentPage - 1) * pageSize;
  const paginatedRows = filtered.slice(startIdx, startIdx + pageSize);

  container.innerHTML = `
    <div class="card desktop-table-wrap" style="padding: 0; overflow: hidden;">
      <div style="overflow-x: auto;">
        <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 13px;">
          <thead>
            <tr style="border-bottom: 2px solid var(--border-soft); color: var(--text-muted); background: var(--bg-subtle);">
              <th style="padding: 12px 14px; width: 60px;">#</th>
              <th style="padding: 12px 14px; width: 110px;">Severity</th>
              <th style="padding: 12px 14px;">Title</th>
              <th style="padding: 12px 14px;">Category</th>
              <th style="padding: 12px 14px;">Endpoint</th>
              <th style="padding: 12px 14px;">Parameter</th>
              <th style="padding: 12px 14px; width: 110px;">Confidence</th>
              <th style="padding: 12px 14px; text-align: right; width: 80px;">Action</th>
            </tr>
          </thead>
          <tbody>
            ${paginatedRows.map((f, i) => {
              const sev = (f.severity || 'info').toLowerCase();
              return `
                <tr class="ledger-row" data-index="${startIdx + i}" style="border-bottom: 1px solid var(--border-soft); cursor: pointer; transition: background 0.15s ease;">
                  <td style="padding: 12px 14px; color: var(--text-muted); font-family: var(--font-mono); font-size: 11px;">
                    ${f.finding_id || `#${startIdx + i + 1}`}
                  </td>
                  <td style="padding: 12px 14px;">
                    <span class="pill pill-${sev}">${f.severity || 'Info'}</span>
                  </td>
                  <td style="padding: 12px 14px; font-weight: 600; color: var(--text-primary);">
                    ${escapeHtml(f.title)}
                  </td>
                  <td style="padding: 12px 14px;">
                    <span class="pill pill-info" style="font-size: 10px;">${escapeHtml(f.category || 'General')}</span>
                  </td>
                  <td style="padding: 12px 14px;" title="${escapeHtml(f.endpoint || '/')}">
                    <code style="font-size: 12px;">${escapeHtml(truncate(f.endpoint || '/', 30))}</code>
                  </td>
                  <td style="padding: 12px 14px; color: var(--text-secondary); font-family: var(--font-mono); font-size: 11px;">
                    ${escapeHtml(f.parameter || '—')}
                  </td>
                  <td style="padding: 12px 14px;">
                    <span class="pill pill-safe" style="font-size: 10px;">${f.confidence || 'Firm'}</span>
                  </td>
                  <td style="padding: 12px 14px; text-align: right;">
                    <button class="btn btn-ghost inspect-btn" data-index="${startIdx + i}" style="padding: 3px 8px; font-size: 11px;">
                      Inspect
                    </button>
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>

      <!-- Pagination Toolbar -->
      <div style="display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; border-top: 1px solid var(--border-soft); background: var(--bg-subtle); flex-wrap: wrap; gap: 8px;">
        <span style="font-size: 12px; color: var(--text-muted);">
          Showing <strong>${startIdx + 1}–${Math.min(startIdx + pageSize, filtered.length)}</strong> of <strong>${filtered.length}</strong> findings
        </span>

        <div style="display: flex; gap: 6px; align-items: center;">
          <button id="prev-page-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px;" ${currentPage <= 1 ? 'disabled' : ''}>
            Previous
          </button>
          <span style="font-size: 12px; font-weight: 600; padding: 0 6px;">
            Page ${currentPage} of ${totalPages}
          </span>
          <button id="next-page-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px;" ${currentPage >= totalPages ? 'disabled' : ''}>
            Next
          </button>
        </div>
      </div>
    </div>

    <!-- Mobile Card View (<768px) -->
    <div class="mobile-ledger-cards">
      ${paginatedRows.map((f, i) => {
        const sev = (f.severity || 'info').toLowerCase();
        return `
          <div class="card card-lift ledger-mobile-card" data-index="${startIdx + i}" style="padding: 14px; margin-bottom: 12px; cursor: pointer;">
            <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px; flex-wrap: wrap;">
              <span class="pill pill-${sev}">${f.severity || 'Info'}</span>
              <strong style="font-size: 13.5px; color: var(--text-primary);">${escapeHtml(f.title)}</strong>
            </div>
            <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 10px;">
              <span>${escapeHtml(f.category || 'General')}</span> · <code>${escapeHtml(truncate(f.endpoint || '/', 36))}</code>
            </div>
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span class="pill pill-safe" style="font-size: 10px;">${f.confidence || 'Firm'}</span>
              <button class="btn btn-secondary" style="padding: 6px 12px; font-size: 12px;">View Details →</button>
            </div>
          </div>
        `;
      }).join('')}
    </div>
  `;

  // Row & mobile card click & inspect handlers
  container.querySelectorAll('.ledger-row, .ledger-mobile-card').forEach(row => {
    row.addEventListener('click', (e) => {
      const idx = parseInt(row.getAttribute('data-index'), 10);
      const selected = filtered[idx];
      if (onSelectFinding && selected) {
        onSelectFinding(selected);
      }
    });

    row.addEventListener('mouseenter', () => {
      row.style.background = 'var(--bg-elevated)';
    });
    row.addEventListener('mouseleave', () => {
      row.style.background = 'transparent';
    });
  });

  // Pagination button handlers
  const prevBtn = container.querySelector('#prev-page-btn');
  const nextBtn = container.querySelector('#next-page-btn');

  if (prevBtn) {
    prevBtn.addEventListener('click', () => {
      renderFindingsLedger(container, findings, filters, onSelectFinding, onResetFilters, {
        page: currentPage - 1,
        pageSize,
      });
    });
  }

  if (nextBtn) {
    nextBtn.addEventListener('click', () => {
      renderFindingsLedger(container, findings, filters, onSelectFinding, onResetFilters, {
        page: currentPage + 1,
        pageSize,
      });
    });
  }
}
