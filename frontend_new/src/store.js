/**
 * WebShield — State Store (Pub/Sub)
 */
import { toast } from './components/Toast.js';

const storage = typeof localStorage !== 'undefined'
  ? localStorage
  : { getItem: () => null, setItem: () => {}, removeItem: () => {} };

const savedUser = (() => {
  try {
    return JSON.parse(storage.getItem('ws_user') || 'null');
  } catch {
    return null;
  }
})();

const envApiUrl = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_URL)
  ? import.meta.env.VITE_API_URL.replace(/\/+$/, '')
  : '';
const defaultApiUrl = envApiUrl
  || ((typeof window !== 'undefined' && window.location?.origin) ? window.location.origin : 'http://127.0.0.1:8000');

const initialState = {
  theme: storage.getItem('ws_theme') || 'light',
  fontSize: storage.getItem('ws_font_size') || 'medium',
  user: savedUser,
  loginModalOpen: !savedUser,
  isSidebarOpen: false,
  apiUrl: storage.getItem('ws_api_url') || defaultApiUrl,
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
  notifications: (() => {
    try {
      return JSON.parse(storage.getItem('ws_notifications') || '[]');
    } catch {
      return [];
    }
  })(),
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
  const pxMap = { small: '13px', medium: '14px', large: '16px' };
  const zoomMap = { small: '0.92', medium: '1', large: '1.12' };
  document.documentElement.style.fontSize = pxMap[size] || '14px';
  if (document.body) {
    document.body.style.zoom = zoomMap[size] || '1';
  }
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
    if ('user' in patch && patch.user) {
      storage.setItem('ws_user', JSON.stringify(patch.user));
    }
    this.listeners.forEach((listener) => listener(this.state));
  }

  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  setToast(message, type = 'info') {
    const entry = {
      id: Date.now() + Math.random(),
      message,
      type,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };
    const next = [entry, ...(this.state.notifications || [])].slice(0, 30);
    storage.setItem('ws_notifications', JSON.stringify(next));
    this.setState({ notifications: next });
    if (toast && typeof toast.show === 'function') {
      toast.show(message, type);
    }
  }

  clearNotifications() {
    storage.removeItem('ws_notifications');
    this.setState({ notifications: [] });
  }
}

export const store = new Store(initialState);
applyTheme(initialState.theme);
applyFontSize(initialState.fontSize);

if (typeof window !== 'undefined') {
  window.addEventListener('ws:notifications', (e) => {
    store.setState({ notifications: Array.isArray(e.detail) ? e.detail : [] });
  });
}
