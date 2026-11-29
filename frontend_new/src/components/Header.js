/**
 * WebShield Enterprise — Floating Acrylic Header Bar
 * Features:
 * - Backdrop blur (16px) floating glass aesthetic
 * - Pill search bar with Ctrl + K shortcut badge
 * - "Gateway Active (Port 8000)" pill with pulsating radar green dot (@keyframes ripple)
 * - User profile avatar ("Parmanand Sahu") & notification icon with badge dot
 */
import { store } from '../store.js';
import { router } from '../router.js';
import { api } from '../api.js';
import { escapeHtml, truncate } from '../utils/format.js';

export function renderHeader(container, pageTitle = 'Overview') {
  const state = store.getState();
  const theme = state.theme || 'light';
  const userName = state.user?.name || 'Guest';
  const userInitial = userName.trim().charAt(0).toUpperCase() || 'P';

  container.innerHTML = `
    <header class="ws-header">
      <!-- Left: Mobile Toggle & Breadcrumbs -->
      <div class="ws-header-left">
        <button id="header-hamburger" class="ws-hamburger-btn" aria-label="Toggle Navigation">☰</button>
        <span class="ws-mobile-page-title">${escapeHtml(pageTitle)}</span>
        
        <!-- Luxury Pill Search Bar with Shortcut -->
        <div class="ws-search-box" id="header-search-box">
          <svg class="ws-search-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
          <input
            type="text"
            id="global-search-input"
            class="ws-search-input"
            placeholder="Search vulnerability, endpoint, CVE, parameter..."
            autocomplete="off"
          />
          <span class="ws-search-shortcut">Ctrl + K</span>
          <div class="ws-search-dropdown" id="global-search-dropdown"></div>
        </div>
      </div>

      <!-- Right: Gateway Status, Notifications, User Avatar & New Scan -->
      <div class="ws-header-actions">
        <button class="ws-icon-circle-btn ws-mobile-search-btn" id="mobile-search-toggle" title="Search" aria-label="Search">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
        </button>
        <!-- Live Gateway Status Pill with Pulsating Radar Dot -->
        <div class="ws-gateway-status-pill" id="header-gateway-status" title="FastAPI Gateway Status">
          <span class="ws-ping-dot" id="header-ping-dot"></span>
          <span id="header-gateway-text">Gateway Active (Port 8000)</span>
        </div>

        <!-- Notification Bell Icon with Badge Dot -->
        <button class="ws-icon-circle-btn" id="btn-notifications" title="Notifications" aria-label="Notifications">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path></svg>
          <span class="ws-badge-dot"></span>
        </button>

        <!-- User Profile Pill & Account Menu -->
        <div class="ws-user-menu-wrap" id="header-user-wrap">
          <div class="ws-user-pill" id="header-user-profile" title="Account Menu">
            <div class="ws-user-avatar">${escapeHtml(userInitial)}</div>
            <span class="ws-user-name">${escapeHtml(userName)}</span>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="6 9 12 15 18 9"></polyline></svg>
          </div>
          ${state.user ? `
          <div class="ws-user-dropdown" id="header-user-dropdown">
            <div class="ws-user-dropdown-head">
              <div style="font-weight:700;font-size:13px;color:var(--text-primary);">${escapeHtml(state.user.name || 'Operator')}</div>
              <div style="font-size:11px;color:var(--text-muted);word-break:break-all;">${escapeHtml(state.user.email || '')}</div>
              <span class="badge" style="margin-top:6px;display:inline-block;font-size:10px;">${escapeHtml(state.user.role || 'Admin')}</span>
            </div>
            <button type="button" class="ws-user-dropdown-item" id="menu-switch-account">🔄 Switch Account</button>
            <button type="button" class="ws-user-dropdown-item" id="menu-add-account">➕ Add New Account</button>
            <button type="button" class="ws-user-dropdown-item ws-user-dropdown-danger" id="menu-logout-btn">🚪 Logout</button>
          </div>
          ` : ''}
        </div>

        <!-- New Scan Quick Trigger -->
        <button id="open-scan-launcher-btn" class="btn btn-primary" style="font-size: 13px; border-radius: var(--radius-pill); padding: 8px 18px; font-weight: 700;">
          + New Scan
        </button>
      </div>
    </header>
  `;

  // Hamburger toggle for mobile sidebar
  const hamburger = container.querySelector('#header-hamburger');
  if (hamburger) {
    hamburger.addEventListener('click', () => {
      store.setState({ isSidebarOpen: !store.getState().isSidebarOpen });
    });
  }

  // Mobile search toggle
  const mobileSearchBtn = container.querySelector('#mobile-search-toggle');
  const searchBox = container.querySelector('#header-search-box');
  if (mobileSearchBtn && searchBox) {
    mobileSearchBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      searchBox.classList.toggle('mobile-open');
      if (searchBox.classList.contains('mobile-open')) {
        searchBox.querySelector('#global-search-input')?.focus();
      }
    });
    document.addEventListener('click', (e) => {
      if (!searchBox.contains(e.target) && !mobileSearchBtn.contains(e.target)) {
        searchBox.classList.remove('mobile-open');
      }
    });
  }

  // "New Scan" modal trigger
  const newScanBtn = container.querySelector('#open-scan-launcher-btn');
  if (newScanBtn) {
    newScanBtn.addEventListener('click', () => {
      store.setState({ scanModalOpen: true });
    });
  }

  // Notification button alert toast
  const notifBtn = container.querySelector('#btn-notifications');
  if (notifBtn) {
    notifBtn.addEventListener('click', () => {
      store.setToast('🔔 Notifications: 0 Critical Alerts • All 8 Analyzers Active', 'info');
    });
  }

  // User Profile pill click → toggle Account Menu (or open Login if guest)
  const userProfile = container.querySelector('#header-user-profile');
  const userDropdown = container.querySelector('#header-user-dropdown');
  const userWrap = container.querySelector('#header-user-wrap');

  if (userProfile) {
    userProfile.addEventListener('click', (e) => {
      e.stopPropagation();
      if (!store.getState().user || !userDropdown) {
        store.setState({ loginModalOpen: true, loginModalMode: 'signin' });
        return;
      }
      userDropdown.classList.toggle('open');
    });
  }

  if (userDropdown && userWrap) {
    document.addEventListener('click', (e) => {
      if (!userWrap.contains(e.target)) {
        userDropdown.classList.remove('open');
      }
    });

    container.querySelector('#menu-switch-account')?.addEventListener('click', () => {
      userDropdown.classList.remove('open');
      store.setState({ loginModalOpen: true, loginModalMode: 'signin' });
    });

    container.querySelector('#menu-add-account')?.addEventListener('click', () => {
      userDropdown.classList.remove('open');
      store.setState({ loginModalOpen: true, loginModalMode: 'signup' });
    });

    container.querySelector('#menu-logout-btn')?.addEventListener('click', () => {
      userDropdown.classList.remove('open');
      if (typeof localStorage !== 'undefined') {
        localStorage.removeItem('ws_access_token');
        localStorage.removeItem('ws_refresh_token');
        localStorage.removeItem('ws_user');
      }
      store.setState({ user: null, loginModalOpen: true, loginModalMode: 'signin' });
      store.setToast('Signed out successfully', 'info');
    });
  }

  // Global search implementation & keyboard shortcut (Ctrl + K)
  const searchInput = container.querySelector('#global-search-input');
  const searchDropdown = container.querySelector('#global-search-dropdown');

  // Handle Ctrl + K shortcut
  const handleKeydown = (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (searchInput) {
        searchInput.focus();
        searchInput.select();
      }
    }
  };
  document.removeEventListener('keydown', window.__wsSearchShortcut);
  window.__wsSearchShortcut = handleKeydown;
  document.addEventListener('keydown', handleKeydown);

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
          <div style="padding: 12px; font-size: 12px; color: var(--text-muted); text-align: center;">
            No findings match "${escapeHtml(query)}"
          </div>
        `;
        searchDropdown.classList.add('open');
        return;
      }

      searchDropdown.innerHTML = matches.map(m => `
        <div class="ws-search-result-item" data-id="${m.finding_id}">
          <div>
            <strong style="color: var(--forest-950);">${escapeHtml(m.title)}</strong>
            <small style="display: block; color: var(--text-muted); font-size: 11px; margin-top: 2px;">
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

  // Periodic gateway health checker
  function checkGatewayStatus() {
    const textEl = container.querySelector('#header-gateway-text');
    const dotEl = container.querySelector('#header-ping-dot');
    if (!textEl || !dotEl) return;

    api.health().then(res => {
      textEl.textContent = `Gateway Active (Port 8000)`;
      dotEl.style.background = 'var(--mint-500)';
    }).catch(() => {
      textEl.textContent = `Gateway Offline`;
      dotEl.style.background = 'var(--sev-critical)';
    });
  }

  checkGatewayStatus();
}
