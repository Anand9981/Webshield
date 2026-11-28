/**
 * WebShield — State Store (Pub/Sub)
 */
import { toast } from './components/Toast.js';

const storage = typeof localStorage !== 'undefined'
  ? localStorage
  : { getItem: () => null, setItem: () => {}, removeItem: () => {} };

const initialState = {
  theme: storage.getItem('ws_theme') || 'light',
  fontSize: storage.getItem('ws_font_size') || 'medium',
  apiUrl: storage.getItem('ws_api_url') || 'http://127.0.0.1:8000',
  activeScan: null,
  scanProgress: null,
  scans: [],
  filters: {
    severity: 'all',
    category: 'all',
    search: '',
    sort: 'severity',
  },
  selectedFinding: null,
  scanModalOpen: false,
};

function applyTheme(theme) {
  if (typeof document === 'undefined') return;
  let resolved = theme;
  if (theme === 'auto') {
    const prefersDark = typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches;
    resolved = prefersDark ? 'dark' : 'light';
  }
  document.documentElement.setAttribute('data-theme', resolved);
}

function applyFontSize(size) {
  if (typeof document === 'undefined') return;
  const map = { small: '13px', medium: '14px', large: '16px' };
  document.documentElement.style.fontSize = map[size] || '14px';
}

export class Store {
  constructor(state) {
    this.state = state;
    this.listeners = new Set();
  }

  getState() {
    return this.state;
  }

  setState(patch) {
    this.state = { ...this.state, ...patch };
    if ('theme' in patch) {
      storage.setItem('ws_theme', patch.theme);
      applyTheme(patch.theme);
    }
    if ('fontSize' in patch) {
      storage.setItem('ws_font_size', patch.fontSize);
      applyFontSize(patch.fontSize);
    }
    if ('apiUrl' in patch) {
      storage.setItem('ws_api_url', patch.apiUrl);
    }
    this.listeners.forEach((listener) => listener(this.state));
  }

  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  setToast(message, type = 'info') {
    if (toast && typeof toast.show === 'function') {
      toast.show(message, type);
    }
  }
}

export const store = new Store(initialState);
applyTheme(initialState.theme);
applyFontSize(initialState.fontSize);
