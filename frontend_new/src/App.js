/**
 * WebShield — Root Application Shell & Layout Coordinator
 */
import { router } from './router.js';
import { store } from './store.js';
import { renderSidebar } from './components/Sidebar.js';
import { renderHeader } from './components/Header.js';
import { renderToast } from './components/Toast.js';
import { renderScanLauncherModal } from './components/ScanLauncher.js';
import { renderLoginModal } from './components/LoginModal.js';

import { renderOverview, cleanupOverview } from './pages/Overview.js';
import { renderThreatMonitor, cleanupThreatMonitor } from './pages/ThreatMonitor.js';
import { renderScanAnalyze } from './pages/ScanAnalyze.js';
import { renderLedger } from './pages/Ledger.js';
import { renderFixVerify } from './pages/FixVerify.js';
import { renderHistory } from './pages/History.js';
import { renderRecon } from './pages/Recon.js';
import { renderSettings } from './pages/Settings.js';

const routes = {
  '#/overview': { render: renderOverview, title: 'Dashboard' },
  '#/threats':  { render: renderThreatMonitor, title: 'Threat Monitor' },
  '#/scan':     { render: renderScanAnalyze, title: 'Scan & Analyze' },
  '#/ledger':   { render: renderLedger, title: 'Vulnerability Ledger' },
  '#/verify':   { render: renderFixVerify, title: 'Fix Verification' },
  '#/history':  { render: renderHistory, title: 'Audit History' },
  '#/recon':    { render: renderRecon, title: 'Reconnaissance' },
  '#/settings': { render: renderSettings, title: 'Settings' },
};

export function initApp() {
  const root = document.getElementById('app');
  root.innerHTML = `
    <div id="sidebar-container"></div>
    <div id="header-container"></div>
    <main id="main-content" class="ws-main"></main>
    <div id="toast-container"></div>
    <div id="modal-container"></div>
  `;

  const sidebarContainer = document.getElementById('sidebar-container');
  const headerContainer = document.getElementById('header-container');
  const mainContent = document.getElementById('main-content');
  const toastContainer = document.getElementById('toast-container');
  const modalContainer = document.getElementById('modal-container');

  renderToast(toastContainer);

  let currentPath = '#/overview';
  let currentTitle = 'Overview';
  let currentRouteObj = routes['#/overview'];
  let currentQueryParams = {};

  function renderAuthGate() {
    sidebarContainer.innerHTML = '';
    mainContent.innerHTML = `
      <div class="card" style="max-width: 420px; margin: 48px auto; text-align: center; padding: 32px 24px;">
        <div style="font-size: 40px; margin-bottom: 12px;">🛡️</div>
        <h2 style="margin: 0 0 8px; font-size: 20px;">Authentication Required</h2>
        <p style="color: var(--text-muted); font-size: 14px; margin: 0 0 20px;">
          Please sign in to access WebShield Enterprise security dashboards, scans, and reports.
        </p>
        <button id="auth-gate-login-btn" class="btn btn-primary" style="width: 100%; height: 44px;">
          Sign In to WebShield
        </button>
      </div>
    `;
    const btn = mainContent.querySelector('#auth-gate-login-btn');
    if (btn) {
      btn.addEventListener('click', () => store.setState({ loginModalOpen: true }));
    }
  }

  function renderLayout(path, title) {
    currentPath = path;
    currentTitle = title;
    const isAuthed = Boolean(store.getState().user);
    if (isAuthed) {
      renderSidebar(sidebarContainer, path);
    } else {
      sidebarContainer.innerHTML = '';
    }
    renderHeader(headerContainer, title);
  }

  let lastUserName = store.getState().user?.name || null;

  // Subscribe modal, sidebar & user state
  store.subscribe((state) => {
    const isAuthed = Boolean(state.user);
    const sidebarEl = document.getElementById('sidebar-element');
    const backdropEl = document.getElementById('sidebar-backdrop');
    if (sidebarEl) sidebarEl.classList.toggle('open', isAuthed && Boolean(state.isSidebarOpen));
    if (backdropEl) backdropEl.classList.toggle('open', isAuthed && Boolean(state.isSidebarOpen));

    const nextUserName = state.user?.name || null;
    if (nextUserName !== lastUserName) {
      lastUserName = nextUserName;
      renderLayout(currentPath, currentTitle);
      if (isAuthed && currentRouteObj) {
        mainContent.innerHTML = '';
        currentRouteObj.render(mainContent, currentQueryParams);
      } else if (!isAuthed) {
        renderAuthGate();
      }
    }

    if (state.scanModalOpen && isAuthed) {
      renderScanLauncherModal(modalContainer, () => {
        modalContainer.innerHTML = '';
      }, (completedScan) => {
        modalContainer.innerHTML = '';
        router.navigate('#/overview');
      });
    } else if (state.loginModalOpen) {
      renderLoginModal(modalContainer, () => {
        modalContainer.innerHTML = '';
      });
    } else {
      modalContainer.innerHTML = '';
    }
  });

  // Wire router
  router.setRoutes(routes);
  router.onRoute((path, routeObj, queryParams) => {
    cleanupOverview();
    cleanupThreatMonitor();
    currentRouteObj = routeObj;
    currentQueryParams = queryParams;
    renderLayout(path, routeObj.title);
    if (!store.getState().user) {
      renderAuthGate();
      store.setState({ loginModalOpen: true });
      return;
    }
    mainContent.innerHTML = '';
    routeObj.render(mainContent, queryParams);
  });

  router.start();
}
