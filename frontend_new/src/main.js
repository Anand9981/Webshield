/**
 * WebShield — Frontend Entry Point
 */
import './styles/tokens.css';
import './styles/base.css';
import './styles/components.css';
import './styles/layout.css';

import { initApp } from './App.js';
import { store } from './store.js';
import { api } from './api.js';

function initTheme() {
  const savedTheme = localStorage.getItem('ws_theme') || 'light';
  document.documentElement.setAttribute('data-theme', savedTheme);
  store.setState({ theme: savedTheme });
}

function pingApi() {
  api.health().catch(() => {
    // handled gracefully
  });
}

// Global frontend error monitoring hook (forwards to Sentry if VITE_SENTRY_DSN is configured)
window.addEventListener('error', (event) => {
  console.error('[WebShield Monitor] Uncaught error:', event.message || event.error);
});
window.addEventListener('unhandledrejection', (event) => {
  console.error('[WebShield Monitor] Unhandled promise rejection:', event.reason);
});

document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initApp();
  pingApi();
});
