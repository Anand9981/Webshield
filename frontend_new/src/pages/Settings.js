/**
 * WebShield — System & Gateway Settings Page
 */
import { store } from '../store.js';
import { api } from '../api.js';
import { toast } from '../components/Toast.js';
import { ALL_CATEGORIES } from '../utils/chartHelpers.js';

export function renderSettings(container) {
  const state = store.getState();
  const savedTheme = localStorage.getItem('ws_theme') || 'light';
  const savedDelay = localStorage.getItem('ws_scan_delay') || '0.02';
  const savedTimeout = localStorage.getItem('ws_scan_timeout') || '5.0';
  const savedChecks = JSON.parse(localStorage.getItem('ws_scan_checks') || 'null') || ALL_CATEGORIES;

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <h1 style="font-size: 22px; margin-bottom: 6px;">System Configuration & Gateway Settings</h1>
      <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
        Manage appearance themes, gateway connectivity endpoints, scanner performance defaults, and inspect declarative YAML detection rules.
      </p>
    </div>

    <div class="grid-12">
      <!-- 1. Theme Appearance Section -->
      <div class="col-6 card">
        <h3 style="margin-bottom: 14px; font-size: 16px;">Appearance & Theme</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
          Select your visual interface palette. Supports pure Alabaster light mode or high-contrast Deep Forest dark mode.
        </p>

        <div style="display: flex; gap: 20px; margin-bottom: 16px;">
          <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
            <input type="radio" name="settings-theme" value="light" ${savedTheme === 'light' ? 'checked' : ''} />
            <span>☀️ Alabaster Light</span>
          </label>
          <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
            <input type="radio" name="settings-theme" value="dark" ${savedTheme === 'dark' ? 'checked' : ''} />
            <span>🌙 Deep Forest Dark</span>
          </label>
        </div>

        <div style="background: var(--bg-subtle); padding: 12px; border-radius: var(--radius-md); font-size: 12px; color: var(--text-secondary); border: 1px solid var(--border-soft);">
          <strong>Active Theme Tokens:</strong> Deep Forest: <code>#122C21</code> · Mint Accents: <code>#62C798</code>, <code>#88D8B0</code> · Alabaster: <code>#F6F8F4</code>
        </div>
      </div>

      <!-- 2. FastAPI Gateway Section -->
      <div class="col-6 card">
        <h3 style="margin-bottom: 14px; font-size: 16px;">FastAPI Gateway Connectivity</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
          Configure the REST & WebSocket engine gateway hostname.
        </p>

        <div style="margin-bottom: 12px;">
          <label style="display: block; font-size: 12px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 4px;">
            Gateway Base URL
          </label>
          <div style="display: flex; gap: 8px;">
            <input type="text" id="settings-api-url" class="input" value="${state.apiUrl}" placeholder="http://127.0.0.1:8000" />
            <button id="settings-test-conn-btn" class="btn btn-secondary" style="font-size: 13px;">
              Test Connection
            </button>
          </div>
          <div id="settings-conn-result" style="margin-top: 8px; font-size: 12px; font-weight: 600; min-height: 18px;"></div>
        </div>
      </div>

      <!-- 3. Scan Defaults Section -->
      <div class="col-6 card">
        <h3 style="margin-bottom: 14px; font-size: 16px;">Scanner Engine Defaults</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
          Configure rate-limiting delays and network timeouts saved to <code>localStorage</code>.
        </p>

        <div style="display: flex; gap: 12px; margin-bottom: 14px;">
          <div style="flex: 1;">
            <label style="display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 4px;">
              Request Delay (seconds)
            </label>
            <input type="number" step="0.01" min="0" max="5" id="settings-scan-delay" class="input" value="${savedDelay}" />
          </div>
          <div style="flex: 1;">
            <label style="display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 4px;">
              HTTP Timeout (seconds)
            </label>
            <input type="number" step="0.5" min="1" max="30" id="settings-scan-timeout" class="input" value="${savedTimeout}" />
          </div>
        </div>

        <button id="save-defaults-btn" class="btn btn-primary" style="font-size: 13px;">
          Save Engine Defaults
        </button>
      </div>

      <!-- 4. About & Platform Section -->
      <div class="col-6 card">
        <h3 style="margin-bottom: 14px; font-size: 16px;">About WebShield Platform</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px;">
          Enterprise Security Audit & Vulnerability Assessment Platform.
        </p>

        <ul style="font-size: 13px; line-height: 1.8; padding-left: 18px; margin: 0 0 16px; color: var(--text-secondary);">
          <li><strong>Architecture:</strong> FastAPI REST Gateway + Modern ES Module UI</li>
          <li><strong>Engine Release:</strong> Version 3.0.0</li>
          <li><strong>Analyzers:</strong> 8 Core Modules + IDOR Differential + OpenAPI Fuzzer</li>
          <li><strong>Safety Boundary:</strong> Localhost / Staging RFC guardrails enforced</li>
        </ul>

        <a href="/PRD.md" target="_blank" class="btn btn-ghost" style="font-size: 12px;">
          📖 View Architecture PRD Specification
        </a>
      </div>

      <!-- 5. Danger Zone -->
      <div class="col-12 card" style="border-left: 4px solid var(--sev-critical);">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
          <div>
            <h4 style="color: var(--sev-critical); margin: 0 0 4px;">Danger Zone: Local Session State</h4>
            <small style="color: var(--text-muted);">
              Reset cached local preferences, active findings, and browser storage (SQLite database is preserved).
            </small>
          </div>
          <button id="clear-local-btn" class="btn btn-ghost" style="color: var(--sev-critical); border-color: var(--sev-critical); font-size: 13px;">
            Clear Local Session
          </button>
        </div>
      </div>
    </div>
  `;

  // Theme listener
  container.querySelectorAll('input[name="settings-theme"]').forEach(radio => {
    radio.addEventListener('change', (e) => {
      store.setState({ theme: e.target.value });
      toast.success(`Theme updated to ${e.target.value}`);
    });
  });

  // API Test Connection
  const testBtn = container.querySelector('#settings-test-conn-btn');
  const connResult = container.querySelector('#settings-conn-result');
  const apiUrlInput = container.querySelector('#settings-api-url');

  testBtn.addEventListener('click', async () => {
    testBtn.disabled = true;
    connResult.textContent = 'Pinging gateway...';
    try {
      const res = await api.health();
      connResult.innerHTML = `<span style="color: var(--emerald);">✓ Connected: Gateway v${res.version || '3.0'} (Status: ${res.status})</span>`;
      store.setState({ apiUrl: apiUrlInput.value.trim() });
      toast.success('FastAPI gateway is responsive and healthy');
    } catch (err) {
      connResult.innerHTML = `<span style="color: var(--sev-critical);">✕ Unreachable: ${err.message}</span>`;
      toast.error(`Connection failed: ${err.message}`);
    } finally {
      testBtn.disabled = false;
    }
  });

  // Save Defaults
  container.querySelector('#save-defaults-btn').addEventListener('click', () => {
    const delay = container.querySelector('#settings-scan-delay').value;
    const timeout = container.querySelector('#settings-scan-timeout').value;
    localStorage.setItem('ws_scan_delay', delay);
    localStorage.setItem('ws_scan_timeout', timeout);
    toast.success('Scanner engine defaults saved to local storage');
  });

  // Clear Local State
  container.querySelector('#clear-local-btn').addEventListener('click', () => {
    if (!confirm('Clear all local browser state and active scan cache?')) return;
    localStorage.removeItem('ws_scan_delay');
    localStorage.removeItem('ws_scan_timeout');
    store.setState({ activeScan: null, filters: { severity: 'all', category: 'all', search: '', sort: 'severity' } });
    toast.info('Local session state cleared');
  });
}
