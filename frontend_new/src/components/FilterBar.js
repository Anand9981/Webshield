/**
 * WebShield — Filter Bar Component for Findings Ledger
 */
import { groupFindings, ALL_CATEGORIES } from '../utils/chartHelpers.js';

let searchDebounceTimer = null;

export function renderFilterBar(container, findings = [], filters = {}, onFilterChange = null) {
  const sevCounts = groupFindings(findings, 'severity');
  const catCounts = groupFindings(findings, 'category');

  const severities = ['all', 'Critical', 'High', 'Medium', 'Low', 'Info'];
  const categories = ['all', ...ALL_CATEGORIES];

  container.innerHTML = `
    <div class="card" style="margin-bottom: 16px; background: var(--bg-surface); padding: 14px;">
      <div style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap;">
        <!-- Search input -->
        <div style="flex: 2; min-width: 220px; position: relative;">
          <input
            type="text"
            id="filter-search-input"
            class="input"
            placeholder="Search findings by title, endpoint, param..."
            value="${filters.search || ''}"
          />
        </div>

        <!-- Severity Filter -->
        <div style="flex: 1; min-width: 140px;">
          <select id="filter-severity-select" class="select">
            ${severities.map(s => {
              const label = s === 'all' ? `All Severities (${findings.length})` : `${s} (${sevCounts[s] || 0})`;
              const selected = (filters.severity || 'all').toLowerCase() === s.toLowerCase() ? 'selected' : '';
              return `<option value="${s.toLowerCase()}" ${selected}>${label}</option>`;
            }).join('')}
          </select>
        </div>

        <!-- Category Filter -->
        <div style="flex: 1; min-width: 160px;">
          <select id="filter-category-select" class="select">
            ${categories.map(c => {
              const label = c === 'all' ? `All Categories (${findings.length})` : `${c} (${catCounts[c] || 0})`;
              const selected = (filters.category || 'all').toLowerCase() === c.toLowerCase() ? 'selected' : '';
              return `<option value="${c.toLowerCase()}" ${selected}>${label}</option>`;
            }).join('')}
          </select>
        </div>

        <!-- Sort Select -->
        <div style="flex: 1; min-width: 140px;">
          <select id="filter-sort-select" class="select">
            <option value="severity" ${(filters.sort || 'severity') === 'severity' ? 'selected' : ''}>Sort: Severity</option>
            <option value="category" ${filters.sort === 'category' ? 'selected' : ''}>Sort: Category</option>
            <option value="endpoint" ${filters.sort === 'endpoint' ? 'selected' : ''}>Sort: Endpoint</option>
            <option value="title" ${filters.sort === 'title' ? 'selected' : ''}>Sort: Title</option>
          </select>
        </div>

        <!-- Reset Button -->
        <div>
          <button id="filter-reset-btn" class="btn btn-ghost" style="padding: 8px 12px; font-size: 13px;">
            Reset Filters
          </button>
        </div>
      </div>
    </div>
  `;

  const searchInput = container.querySelector('#filter-search-input');
  const severitySelect = container.querySelector('#filter-severity-select');
  const categorySelect = container.querySelector('#filter-category-select');
  const sortSelect = container.querySelector('#filter-sort-select');
  const resetBtn = container.querySelector('#filter-reset-btn');

  function emitChange(updated) {
    if (onFilterChange) {
      onFilterChange({ ...filters, ...updated });
    }
  }

  searchInput.addEventListener('input', (e) => {
    clearTimeout(searchDebounceTimer);
    const val = e.target.value;
    searchDebounceTimer = setTimeout(() => {
      emitChange({ search: val });
    }, 300);
  });

  severitySelect.addEventListener('change', (e) => {
    emitChange({ severity: e.target.value });
  });

  categorySelect.addEventListener('change', (e) => {
    emitChange({ category: e.target.value });
  });

  sortSelect.addEventListener('change', (e) => {
    emitChange({ sort: e.target.value });
  });

  resetBtn.addEventListener('click', () => {
    searchInput.value = '';
    severitySelect.value = 'all';
    categorySelect.value = 'all';
    sortSelect.value = 'severity';
    emitChange({ search: '', severity: 'all', category: 'all', sort: 'severity' });
  });
}
