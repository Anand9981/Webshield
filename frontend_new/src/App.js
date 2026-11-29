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

  function renderLayout(path, title) {
    currentPath = path;
    currentTitle = title;
    renderSidebar(sidebarContainer, path);
    renderHeader(headerContainer, title);
  }

  let lastUserName = store.getState().user?.name;

  // Subscribe modal, sidebar & user state
  store.subscribe((state) => {
    const sidebarEl = document.getElementById('sidebar-element');
    const backdropEl = document.getElementById('sidebar-backdrop');
    if (sidebarEl) sidebarEl.classList.toggle('open', Boolean(state.isSidebarOpen));
    if (backdropEl) backdropEl.classList.toggle('open', Boolean(state.isSidebarOpen));

    if (state.user?.name !== lastUserName) {
      lastUserName = state.user?.name;
      renderHeader(headerContainer, currentTitle);
    }

    if (state.scanModalOpen) {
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
    renderLayout(path, routeObj.title);
    mainContent.innerHTML = '';
    routeObj.render(mainContent, queryParams);
  });

  router.start();
}
