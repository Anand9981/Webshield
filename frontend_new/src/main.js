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

document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initApp();
  pingApi();
});
