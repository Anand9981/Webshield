/**
 * WebShield — Header Navigation Component
 */
import { store } from '../store.js';
import { router } from '../router.js';
import { escapeHtml, truncate } from '../utils/format.js';

export function renderHeader(container, pageTitle = 'Overview') {
  const state = store.getState();
  const targetUrl = state.activeScan?.target_url || 'No active target';
  const theme = state.theme || 'light';

  container.innerHTML = `
    <header class="ws-header">
      <!-- Left: Mobile Toggle & Breadcrumbs -->
      <div class="ws-header-left">
        <button id="header-hamburger" class="ws-hamburger-btn" aria-label="Toggle Navigation">☰</button>
        <div class="ws-header-breadcrumb">
          <span>WebShield</span>
          <span>/</span>
          <strong id="header-page-title">${escapeHtml(pageTitle)}</strong>
        </div>
      </div>

      <!-- Center: Global Search Across Findings -->
      <div class="ws-header-search">
        <input
          type="text"
          id="global-search-input"
          class="input"
          placeholder="Global search findings (XSS, SQLi, CSRF, endpoints)..."
          autocomplete="off"
        />
        <div class="ws-search-dropdown" id="global-search-dropdown"></div>
      </div>

      <!-- Right: Target Badge, Theme & New Scan Modal Trigger -->
      <div class="ws-header-actions">
        <div class="ws-target-badge" title="Current Audit Target">
          🎯 ${escapeHtml(truncate(targetUrl, 26))}
        </div>

        <button id="header-theme-btn" class="btn-icon" title="Toggle Theme" aria-label="Toggle Theme">
          ${theme === 'dark' ? '☀️' : '🌙'}
        </button>

        <button id="open-scan-launcher-btn" class="btn btn-primary" style="font-size: 13px;">
          + New Scan
        </button>
      </div>
    </header>
  `;

  // Hamburger toggle for mobile sidebar
  const hamburger = container.querySelector('#header-hamburger');
  if (hamburger) {
    hamburger.addEventListener('click', () => {
      const sidebar = document.querySelector('.ws-sidebar');
      const backdrop = document.querySelector('.ws-sidebar-backdrop');
      if (sidebar) sidebar.classList.toggle('open');
      if (backdrop) backdrop.classList.toggle('open');
    });
  }

  // Theme toggle
  const themeBtn = container.querySelector('#header-theme-btn');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const nextTheme = store.getState().theme === 'dark' ? 'light' : 'dark';
      store.setState({ theme: nextTheme });
    });
  }

  // "New Scan" modal open
  const newScanBtn = container.querySelector('#open-scan-launcher-btn');
  if (newScanBtn) {
    newScanBtn.addEventListener('click', () => {
      store.setState({ scanModalOpen: true });
    });
  }

  // Global search implementation
  const searchInput = container.querySelector('#global-search-input');
  const searchDropdown = container.querySelector('#global-search-dropdown');

  if (searchInput && searchDropdown) {
    searchInput.addEventListener('input', (e) => {
      const query = e.target.value.toLowerCase().trim();
      if (!query) {
        searchDropdown.classList.remove('open');
        searchDropdown.innerHTML = '';
        return;
      }

      const activeFindings = store.getState().activeScan?.findings || [];
      const matches = activeFindings.filter(f =>
        (f.title || '').toLowerCase().includes(query) ||
        (f.endpoint || '').toLowerCase().includes(query) ||
        (f.category || '').toLowerCase().includes(query) ||
        (f.parameter || '').toLowerCase().includes(query)
      ).slice(0, 6);

      if (matches.length === 0) {
        searchDropdown.innerHTML = `
          <div style="padding: 10px; font-size: 12px; color: var(--text-muted); text-align: center;">
            No findings match "${escapeHtml(query)}"
          </div>
        `;
        searchDropdown.classList.add('open');
        return;
      }

      searchDropdown.innerHTML = matches.map(m => `
        <div class="ws-search-result-item" data-id="${m.finding_id}">
          <div>
            <strong>${escapeHtml(m.title)}</strong>
            <small style="display: block; color: var(--text-muted); font-size: 11px;">
              ${escapeHtml(m.category)} · <code>${escapeHtml(truncate(m.endpoint, 28))}</code>
            </small>
          </div>
          <span class="pill pill-${(m.severity || 'info').toLowerCase()}">${m.severity}</span>
        </div>
      `).join('');

      searchDropdown.classList.add('open');

      searchDropdown.querySelectorAll('.ws-search-result-item').forEach(item => {
        item.addEventListener('click', () => {
          const fid = item.getAttribute('data-id');
          const found = activeFindings.find(x => x.finding_id === fid);
          searchDropdown.classList.remove('open');
          searchInput.value = '';
          if (found) {
            store.setState({ selectedFinding: found });
            router.navigate('#/ledger');
          }
        });
      });
    });

    document.addEventListener('click', (e) => {
      if (!searchInput.contains(e.target) && !searchDropdown.contains(e.target)) {
        searchDropdown.classList.remove('open');
      }
    });
  }
}
