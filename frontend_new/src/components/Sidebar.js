/**
 * WebShield Enterprise — Sidebar Navigation Component
 * Features:
 * - Full-height continuous vertical abstract silk waves
 * - Metallic 3D shield emblem & clean Enterprise branding
 * - Smooth nav items with 'LIVE' badge & active pill elevation
 * - Luxury 'Your Security Our Priority' promo card with Quick Audit trigger
 */
import { store } from '../store.js';
import { api } from '../api.js';

let healthInterval = null;

export function renderSidebar(container, currentPath = '#/overview') {
  const state = store.getState();
  const theme = state.theme || 'light';

  // Navigation Links Definition with crisp vector icons
  const navItems = [
    {
      path: '#/overview',
      label: 'Dashboard',
      badge: 'LIVE',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path><polyline points="9 22 9 12 15 12 15 22"></polyline></svg>`
    },
    {
      path: '#/threats',
      label: 'Threat Monitor',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>`
    },
    {
      path: '#/scan',
      label: 'Scan & Analyze',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>`
    },
    {
      path: '#/verify',
      label: 'Fix Verification',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>`
    },
    {
      path: '#/recon',
      label: 'Recon & Surface',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>`
    },
    {
      path: '#/history',
      label: 'Audit History',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="20" x2="18" y2="10"></line><line x1="12" y1="20" x2="12" y2="4"></line><line x1="6" y1="20" x2="6" y2="14"></line></svg>`
    },
    {
      path: '#/settings',
      label: 'Settings',
      icon: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>`
    },
  ];

  container.innerHTML = `
    <div class="ws-sidebar-backdrop ${state.isSidebarOpen ? 'open' : ''}" id="sidebar-backdrop"></div>
    <aside class="ws-sidebar ${state.isSidebarOpen ? 'open' : ''}" id="sidebar-element">

      <!-- Full-Height Continuous Vertical Abstract Silk Waves -->
      <div class="sidebar-full-bg-wave">
        <svg viewBox="0 0 260 1000" preserveAspectRatio="none" fill="none">
          <defs>
            <linearGradient id="sbFullWave1" x1="0" y1="0" x2="260" y2="1000" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#D8F3DC" stop-opacity="0.50"/>
              <stop offset="25%" stop-color="#B7E4C7" stop-opacity="0.30"/>
              <stop offset="55%" stop-color="#74C69D" stop-opacity="0.20"/>
              <stop offset="80%" stop-color="#52B788" stop-opacity="0.25"/>
              <stop offset="100%" stop-color="#1B4332" stop-opacity="0.40"/>
            </linearGradient>

            <linearGradient id="sbFullWave2" x1="260" y1="100" x2="0" y2="900" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#95D5B2" stop-opacity="0.30"/>
              <stop offset="45%" stop-color="#52B788" stop-opacity="0.15"/>
              <stop offset="85%" stop-color="#2D6A4F" stop-opacity="0.20"/>
              <stop offset="100%" stop-color="#D8F3DC" stop-opacity="0.05"/>
            </linearGradient>

            <filter id="sbFullGlow" x="-10%" y="-10%" width="120%" height="120%">
              <feGaussianBlur stdDeviation="3" result="blur"/>
              <feComposite in="SourceGraphic" in2="blur" operator="over"/>
            </filter>
          </defs>

          <!-- Flowing Ribbon 1 -->
          <path d="M0 0 C150 90, 210 240, 105 400 C15 540, 195 700, 135 830 C85 930, 200 970, 260 1000 L0 1000 Z" fill="url(#sbFullWave1)"/>
          
          <!-- Flowing Ribbon 2 -->
          <path d="M0 140 C170 220, 250 380, 150 520 C60 660, 230 790, 190 920 C160 970, 210 990, 260 1000 L0 1000 Z" fill="url(#sbFullWave2)"/>
          
          <!-- Specular Light Wave Crest Highlight -->
          <path d="M0 25 C140 100, 205 250, 105 405 C18 545, 190 705, 135 835 C88 935, 200 975, 260 1000" stroke="rgba(255,255,255,0.7)" stroke-width="2" stroke-linecap="round" fill="none" filter="url(#sbFullGlow)"/>
          <path d="M0 150 C160 230, 240 390, 145 525 C65 665, 225 795, 185 925" stroke="rgba(183, 228, 199, 0.5)" stroke-width="1.5" stroke-linecap="round" fill="none"/>
        </svg>
      </div>

      <!-- Top Section: Brand & Navigation -->
      <div class="ws-sidebar-top">
        <button id="sidebar-close-btn" class="ws-sidebar-close-btn" aria-label="Close Navigation" title="Close">✕</button>
        <!-- Top Brand Emblem -->
        <a href="#/overview" class="ws-sidebar-brand">
          <div class="ws-brand-icon">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L4 6v6.2c0 5.4 3.4 10.4 8 11.8 4.6-1.4 8-6.4 8-11.8V6l-8-4z" fill="url(#sbBrandGrad)" stroke="#88D8B0" stroke-width="1.5"/>
              <path d="M12 8v8m-3-4h6" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round"/>
              <defs>
                <linearGradient id="sbBrandGrad" x1="4" y1="2" x2="20" y2="24" gradientUnits="userSpaceOnUse">
                  <stop stop-color="#62C798"/>
                  <stop offset="1" stop-color="#122C21"/>
                </linearGradient>
              </defs>
            </svg>
          </div>
          <div>
            <div class="ws-brand-title">WebShield</div>
            <div class="ws-brand-sub">Enterprise • v3.0</div>
          </div>
        </a>

        <!-- Navigation Links -->
        <nav class="ws-sidebar-nav">
          ${navItems.map(item => {
            const isActive = currentPath.startsWith(item.path);
            return `
              <a href="${item.path}" 
                 class="ws-nav-item ${isActive ? 'active' : ''}">
                <span style="display:flex; align-items:center;">${item.icon}</span>
                <span>${item.label}</span>
                ${item.badge ? `<span class="ws-nav-badge">${item.badge}</span>` : ''}
              </a>
            `;
          }).join('')}
        </nav>
      </div>

      <!-- Bottom Section: Luxury Card & Footer -->
      <div class="ws-sidebar-bottom">
        ${(typeof sessionStorage !== 'undefined' && sessionStorage.getItem('ws_promo_dismissed') === '1') ? '' : `
        <div class="ws-sidebar-card" id="sidebar-promo-card" style="position: relative;">
          <button type="button" id="sidebar-promo-close" aria-label="Dismiss" title="Dismiss" style="position: absolute; top: 8px; right: 8px; width: 24px; height: 24px; border-radius: 50%; border: none; background: rgba(18,44,33,0.08); color: var(--text-muted); cursor: pointer; font-size: 12px; display: flex; align-items: center; justify-content: center;">✕</button>
          <div class="ws-sidebar-card-shield">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L4 6v6.2c0 5.4 3.4 10.4 8 11.8 4.6-1.4 8-6.4 8-11.8V6l-8-4z" fill="#245A43"/>
              <path d="M9 12l2 2 4-4" stroke="#88D8B0" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <h5>Your Security<br>Our Priority</h5>
          <p>Continuous AI-driven heuristic & vulnerability engine running.</p>
          <button class="btn-sidebar-audit" id="btn-quick-audit">Quick Audit →</button>
        </div>
        `}

        <div class="ws-sidebar-footer">
          <span class="ws-sidebar-version">WebShield Enterprise v3.0</span>
          <!-- Theme Toggle -->
          <button id="sidebar-theme-toggle" class="btn btn-ghost" style="padding: 4px 8px; font-size: 12px;" title="Toggle Theme">
            <span>${theme === 'dark' ? '☀️' : '🌙'}</span>
          </button>
        </div>
      </div>
    </aside>
  `;

  // Attach event handlers
  const promoCard = container.querySelector('#sidebar-promo-card');
  const promoCloseBtn = container.querySelector('#sidebar-promo-close');
  const dismissPromo = () => {
    if (promoCard) promoCard.remove();
    if (typeof sessionStorage !== 'undefined') sessionStorage.setItem('ws_promo_dismissed', '1');
  };
  if (promoCloseBtn) {
    promoCloseBtn.addEventListener('click', dismissPromo);
  }

  const quickAuditBtn = container.querySelector('#btn-quick-audit');
  if (quickAuditBtn) {
    quickAuditBtn.addEventListener('click', (e) => {
      e.preventDefault();
      dismissPromo();
      store.setState({ scanModalOpen: true });
    });
  }

  // Mobile backdrop & close button
  const backdrop = container.querySelector('#sidebar-backdrop');
  const closeBtn = container.querySelector('#sidebar-close-btn');
  const closeDrawer = () => store.setState({ isSidebarOpen: false });
  if (backdrop) backdrop.addEventListener('click', closeDrawer);
  if (closeBtn) closeBtn.addEventListener('click', closeDrawer);

  // Close drawer on mobile when a nav item is clicked
  container.querySelectorAll('.ws-nav-item').forEach(link => {
    link.addEventListener('click', () => {
      if (store.getState().isSidebarOpen) {
        store.setState({ isSidebarOpen: false });
      }
    });
  });

  // Theme toggle
  const themeBtn = container.querySelector('#sidebar-theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const nextTheme = store.getState().theme === 'dark' ? 'light' : 'dark';
      store.setState({ theme: nextTheme });
    });
  }

  // Gateway health ping
  function pingHealth() {
    api.health().then(res => {
      // Health state can be consumed globally
    }).catch(() => {
      // Offline fallback
    });
  }

  pingHealth();
  if (!healthInterval) {
    healthInterval = setInterval(pingHealth, 30000);
  }
}
