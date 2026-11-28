/**
 * WebShield — API Client Wrapper
 * Handles scan triggering, history fetching, exports, diff comparisons, and recon.
 */
import { store } from './store.js';

function getBaseUrl() {
  // If running via Vite proxy, empty string or relative path uses proxy; otherwise store.apiUrl
  return '';
}

async function request(path, options = {}) {
  const url = `${getBaseUrl()}${path}`;
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {})
  };

  try {
    const res = await fetch(url, { ...options, headers });
    if (!res.ok) {
      let errorMsg = `HTTP Error ${res.status}`;
      try {
        const errJson = await res.json();
        errorMsg = errJson.detail || errorMsg;
      } catch (e) {
        // fallback
      }
      throw new Error(errorMsg);
    }
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      return await res.json();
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
  scan: (scanRequest) => request('/api/scan', {
    method: 'POST',
    body: JSON.stringify(scanRequest)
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

  // Recon
  fingerprint: (targetUrl) => request(`/api/fingerprint?url=${encodeURIComponent(targetUrl)}`),
  surface: (targetUrl) => request(`/api/surface?url=${encodeURIComponent(targetUrl)}`),

  // Custom Rules
  listRules: () => request('/api/rules'),
  reloadRules: () => request('/api/rules/reload', { method: 'POST' }),

  // Auth
  login: (credentials) => request('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify(credentials),
  }),
};
