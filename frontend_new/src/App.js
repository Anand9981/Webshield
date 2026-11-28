/**
 * WebShield — Root Application Shell & Layout Coordinator
 */
import { router } from './router.js';
import { store } from './store.js';
import { renderSidebar } from './components/Sidebar.js';
import { renderHeader } from './components/Header.js';
import { renderToast } from './components/Toast.js';
import { renderScanLauncherModal } from './components/ScanLauncher.js';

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

  // Subscribe modal state
  store.subscribe((state) => {
    if (state.scanModalOpen) {
      renderScanLauncherModal(modalContainer, () => {
        modalContainer.innerHTML = '';
      }, (completedScan) => {
        modalContainer.innerHTML = '';
        router.navigate('#/overview');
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
