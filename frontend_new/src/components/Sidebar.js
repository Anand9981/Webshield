/**
 * WebShield — Sidebar Navigation Component
 */
import { store } from '../store.js';
import { api } from '../api.js';

let healthInterval = null;

export function renderSidebar(container, currentPath = '#/overview') {
  const state = store.getState();
  const theme = state.theme || 'light';

  const navItems = [
    { path: '#/overview', label: 'Overview', icon: '📊' },
    { path: '#/ledger', label: 'Vulnerability Ledger', icon: '📋' },
    { path: '#/verify', label: 'Fix Verification', icon: '⚖️' },
    { path: '#/recon', label: 'Reconnaissance', icon: '🛰️' },
    { path: '#/history', label: 'Audit History', icon: '🕒' },
    { path: '#/settings', label: 'Settings', icon: '⚙️' },
  ];

  container.innerHTML = `
    <div class="ws-sidebar-backdrop" id="sidebar-backdrop"></div>
    <aside class="ws-sidebar" id="sidebar-element">
      <!-- Top Brand -->
      <div class="ws-sidebar-brand">
        <a href="#/overview" class="ws-sidebar-brand-left">
          <img src="/logo.svg" alt="WebShield Emblem" />
          <span>WebShield</span>
        </a>
        <span class="pill pill-safe" style="font-size: 9px; padding: 1px 5px;">v3.0</span>
      </div>

      <!-- Navigation Links -->
      <nav class="ws-sidebar-nav">
        ${navItems.map(item => {
          const isActive = currentPath.startsWith(item.path);
          return `
            <a href="${item.path}" class="ws-nav-item ${isActive ? 'active' : ''}">
              <span style="font-size: 16px;">${item.icon}</span>
              <span>${item.label}</span>
            </a>
          `;
        }).join('')}
      </nav>

      <!-- Bottom Status & Controls -->
      <div class="ws-sidebar-bottom">
        <!-- API Health Ping Indicator -->
        <div class="ws-api-status" id="sidebar-api-status">
          <div class="ws-status-dot" id="api-status-dot"></div>
          <span id="api-status-text">FastAPI Gateway</span>
        </div>

        <!-- Theme Toggle Button -->
        <button id="sidebar-theme-toggle" class="btn btn-ghost" style="width: 100%; justify-content: flex-start; gap: 10px; font-size: 13px;">
          <span>${theme === 'dark' ? '☀️' : '🌙'}</span>
          <span>${theme === 'dark' ? 'Alabaster Light' : 'Deep Forest Dark'}</span>
        </button>
      </div>
    </aside>
  `;

  // Mobile backdrop close
  const backdrop = container.querySelector('#sidebar-backdrop');
  const sidebarEl = container.querySelector('#sidebar-element');

  if (backdrop && sidebarEl) {
    backdrop.addEventListener('click', () => {
      sidebarEl.classList.remove('open');
      backdrop.classList.remove('open');
    });
  }

  // Theme toggle
  const themeBtn = container.querySelector('#sidebar-theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const nextTheme = store.getState().theme === 'dark' ? 'light' : 'dark';
      store.setState({ theme: nextTheme });
    });
  }

  // Gateway health ping (every 30s)
  function pingHealth() {
    const dot = container.querySelector('#api-status-dot');
    const txt = container.querySelector('#api-status-text');
    if (!dot || !txt) return;

    api.health().then(res => {
      dot.className = 'ws-status-dot online';
      txt.textContent = `Gateway v${res.version || '3.0'} (Online)`;
    }).catch(() => {
      dot.className = 'ws-status-dot offline';
      txt.textContent = 'Gateway Disconnected';
    });
  }

  pingHealth();
  if (!healthInterval) {
    healthInterval = setInterval(pingHealth, 30000);
  }
}
