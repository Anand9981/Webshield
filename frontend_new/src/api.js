/**
 * WebShield — API Client Wrapper (with JWT Bearer Auth + Auto-Refresh)
 * Handles scan triggering, history fetching, exports, diff comparisons, recon, and auth.
 */
import { store } from './store.js';

function getBaseUrl() {
  const envUrl = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_URL)
    ? import.meta.env.VITE_API_URL.replace(/\/+$/, '')
    : '';
  return envUrl;
}

function getAccessToken() {
  return typeof localStorage !== 'undefined' ? localStorage.getItem('ws_access_token') : null;
}

function getRefreshToken() {
  return typeof localStorage !== 'undefined' ? localStorage.getItem('ws_refresh_token') : null;
}

async function tryRefreshToken() {
  const refreshToken = getRefreshToken();
  if (!refreshToken) return false;
  try {
    const res = await fetch(`${getBaseUrl()}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
    if (!res.ok) return false;
    const data = await res.json();
    if (data.access_token && typeof localStorage !== 'undefined') {
      localStorage.setItem('ws_access_token', data.access_token);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

const _getCache = new Map();

function _invalidateScanCache() {
  _getCache.clear();
}

async function request(path, options = {}, retryOnAuth = true) {
  const method = (options.method || 'GET').toUpperCase();
  if (method === 'GET' && (path === '/api/scans' || /^\/api\/scans\/\d+$/.test(path) || path.startsWith('/api/scans/compare') || path === '/api/allowed-targets')) {
    const cached = _getCache.get(path);
    const ttl = path === '/api/scans' ? 30000 : 120000;
    if (cached && Date.now() - cached.ts < ttl) {
      return cached.data;
    }
  } else if (method !== 'GET' && path.startsWith('/api/scan')) {
    _invalidateScanCache();
  }

  const url = `${getBaseUrl()}${path}`;
  const token = getAccessToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  try {
    const res = await fetch(url, { ...options, headers });

    if (res.status === 401 && retryOnAuth && !path.startsWith('/api/auth/')) {
      const refreshed = await tryRefreshToken();
      if (refreshed) {
        return request(path, options, false);
      }
      store.setState({ loginModalOpen: true });
    }

    if (!res.ok) {
      let errorMsg = `HTTP Error ${res.status}`;
      try {
        const errJson = await res.json();
        errorMsg = errJson.detail || errorMsg;
      } catch {
        // fallback
      }
      throw new Error(errorMsg);
    }

    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const data = await res.json();
      const isScanDetail = /^\/api\/scans\/\d+$/.test(path);
      if (
        method === 'GET' &&
        (
          path === '/api/scans' ||
          (isScanDetail && data?.status === 'completed') ||
          path.startsWith('/api/scans/compare') ||
          path === '/api/allowed-targets'
        )
      ) {
        _getCache.set(path, { ts: Date.now(), data });
      }
      return data;
    }
    return await res.text();
  } catch (err) {
    console.error(`API request failed: ${path}`, err);
    throw err;
  }
}

export const api = {
  // Health
  health: () => request('/api/health'),

  // Scans
  invalidateScanCache: () => _invalidateScanCache(),
  allowedTargets: () => request('/api/allowed-targets'),
  scan: (scanRequest) => request('/api/scan', {
    method: 'POST',
    body: JSON.stringify(scanRequest),
  }),
  listScans: async () => {
    const rows = await request('/api/scans');
    return Array.isArray(rows)
      ? rows.map(s => ({ ...s, scan_id: s.scan_id ?? s.id }))
      : [];
  },
  getScan: (id) => request(`/api/scans/${id}`),
  deleteScan: (id) => request(`/api/scans/${id}`, { method: 'DELETE' }),
  compare: (a, b) => request(`/api/scans/compare?a=${a}&b=${b}`),

  // Export
  exportScan: (id, fmt = 'json') => `${getBaseUrl()}/api/scans/${id}/export/${fmt}`,
  headExport: async (id, fmt = 'json') => {
    const token = getAccessToken();
    return fetch(`${getBaseUrl()}/api/scans/${id}/export/${fmt}`, {
      method: 'HEAD',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
  },
  downloadExport: async (id, fmt = 'json', filename = null) => {
    const token = getAccessToken();
    let res = await fetch(`${getBaseUrl()}/api/scans/${id}/export/${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (res.status === 401 && await tryRefreshToken()) {
      const nextToken = getAccessToken();
      res = await fetch(`${getBaseUrl()}/api/scans/${id}/export/${fmt}`, {
        headers: nextToken ? { Authorization: `Bearer ${nextToken}` } : {},
      });
    }
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || `webshield-scan-${id}.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // Recon
  fingerprint: (targetUrl) => request(`/api/fingerprint?url=${encodeURIComponent(targetUrl)}`),
  surface: (targetUrl) => request(`/api/surface?url=${encodeURIComponent(targetUrl)}`),

  // Custom Rules
  listRules: () => request('/api/rules'),
  reloadRules: () => request('/api/rules/reload', { method: 'POST' }),

  // Auth & Audit Logs
  login: (credentials) => request('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify(credentials),
  }),
  register: (payload) => request('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
  forgotPassword: (email) => request('/api/auth/forgot-password', {
    method: 'POST',
    body: JSON.stringify({ email }),
  }),
  resetPassword: (payload) => request('/api/auth/reset-password', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
  auditLogs: () => request('/api/auth/audit-logs'),
  deleteAccount: () => request('/api/auth/me', { method: 'DELETE' }),

  // AI Remediation
  aiFix: (payload) => request('/api/ai/fix', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
  aiAsk: (payload) => request('/api/ai/ask', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
  aiScanSummary: (payload) => request('/api/ai/scan-summary', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
};
