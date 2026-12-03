/**
 * WebShield — System & Gateway Settings Page (#/settings)
 * Appearance (Light / Dark / Auto, Font Size), API Connection, Scan Defaults,
 * Custom YAML Rules, About, and Danger Zone.
 */
import { store } from '../store.js';
import { api } from '../api.js';
import { toast } from '../components/Toast.js';
import { ALL_CATEGORIES } from '../utils/chartHelpers.js';
import { escapeHtml } from '../utils/format.js';

export function renderSettings(container) {
  const state = store.getState();
  const savedTheme = localStorage.getItem('ws_theme') || state.theme || 'light';
  const savedFontSize = localStorage.getItem('ws_font_size') || state.fontSize || 'medium';
  const savedDelay = localStorage.getItem('ws_scan_delay') || '0.02';
  const savedTimeout = localStorage.getItem('ws_scan_timeout') || '5.0';
  const savedChecks = JSON.parse(localStorage.getItem('ws_scan_checks') || 'null') || ALL_CATEGORIES;

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <h1 style="font-size: 22px; margin: 0 0 6px; font-family: var(--font-heading);">Settings</h1>
      <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
        Manage theme, font size, API connection, and scanner defaults.
      </p>
    </div>

    <div class="grid-12">
      <!-- 1. Appearance Section -->
      <div class="col-6 card">
        <h3 style="margin: 0 0 10px; font-size: 16px;">Appearance</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
          Choose your interface theme and typography scale with live preview.
        </p>

        <div style="margin-bottom: 16px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px;">Theme</div>
          <div style="display: flex; gap: 18px; flex-wrap: wrap;">
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
              <input type="radio" name="settings-theme" value="light" ${savedTheme === 'light' ? 'checked' : ''} />
              <span>☀️ Light</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
              <input type="radio" name="settings-theme" value="dark" ${savedTheme === 'dark' ? 'checked' : ''} />
              <span>🌙 Dark</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
              <input type="radio" name="settings-theme" value="auto" ${savedTheme === 'auto' ? 'checked' : ''} />
              <span>🖥️ Auto (System)</span>
            </label>
          </div>
        </div>

        <div style="margin-bottom: 16px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px;">Font Size</div>
          <div style="display: flex; gap: 18px; flex-wrap: wrap;">
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
              <input type="radio" name="settings-fontsize" value="small" ${savedFontSize === 'small' ? 'checked' : ''} />
              <span>Small</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
              <input type="radio" name="settings-fontsize" value="medium" ${savedFontSize === 'medium' ? 'checked' : ''} />
              <span>Medium</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600;">
              <input type="radio" name="settings-fontsize" value="large" ${savedFontSize === 'large' ? 'checked' : ''} />
              <span>Large</span>
            </label>
          </div>
        </div>

        <div style="background: var(--bg-subtle); padding: 12px; border-radius: var(--radius-md); font-size: 12px; color: var(--text-secondary); border: 1px solid var(--border-soft);">
          <strong>Live Preview:</strong> Theme = <code>${savedTheme}</code> · Font Size = <code>${savedFontSize}</code>
        </div>
      </div>

      <!-- 2. API Connection Section -->
      <div class="col-6 card">
        <h3 style="margin: 0 0 10px; font-size: 16px;">API Connection</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
          Configure the FastAPI REST &amp; WebSocket engine gateway URL.
        </p>

        <div style="margin-bottom: 12px;">
          <label style="display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 6px;">
            API Base URL
          </label>
          <div style="display: flex; gap: 8px;">
            <input type="text" id="settings-api-url" class="input" value="${escapeHtml(state.apiUrl)}" placeholder="http://127.0.0.1:8000" />
            <button id="settings-test-conn-btn" class="btn btn-secondary" style="font-size: 13px;">
              Test Connection
            </button>
          </div>
          <div id="settings-conn-result" style="margin-top: 10px; font-size: 12px; font-weight: 600; min-height: 18px;"></div>
        </div>
      </div>

      <!-- 3. Scan Defaults Section -->
      <div class="col-6 card">
        <h3 style="margin: 0 0 10px; font-size: 16px;">Scan Defaults</h3>
        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
          Default delay, timeout, and enabled security checks saved to <code>localStorage</code>.
        </p>

        <div style="display: flex; gap: 12px; margin-bottom: 14px;">
          <div style="flex: 1;">
            <label style="display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 4px;">
              Default Delay (seconds)
            </label>
            <input type="number" step="0.01" min="0" max="5" id="settings-scan-delay" class="input" value="${savedDelay}" />
          </div>
          <div style="flex: 1;">
            <label style="display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 4px;">
              Default Timeout (seconds)
            </label>
            <input type="number" step="0.5" min="1" max="30" id="settings-scan-timeout" class="input" value="${savedTimeout}" />
          </div>
        </div>

        <div style="margin-bottom: 16px;">
          <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px;">
            Default Checks Enabled
          </div>
          <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px;">
            ${ALL_CATEGORIES.map(cat => `
              <label style="display: flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer;">
                <input type="checkbox" class="settings-default-check" value="${cat}" ${savedChecks.includes(cat) ? 'checked' : ''} />
                <span>${cat}</span>
              </label>
            `).join('')}
          </div>
        </div>

        <button id="save-defaults-btn" class="btn btn-primary" style="font-size: 13px;">
          Save Defaults
        </button>
      </div>

      <!-- 4. Custom YAML Rules Section -->
      <div class="col-6 card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <div>
            <h3 style="margin: 0 0 4px; font-size: 16px;">Custom YAML Rules</h3>
            <small style="color: var(--text-muted);">Declarative rules loaded from <code>GET /api/rules</code></small>
          </div>
          <button id="settings-reload-rules-btn" class="btn btn-secondary" style="font-size: 12px; padding: 6px 12px;">
            ↻ Reload Rules
          </button>
        </div>
        <div id="settings-rules-list" style="max-height: 220px; overflow-y: auto;">
          <div style="font-size: 12.5px; color: var(--text-muted); padding: 16px 0;">Loading YAML rules...</div>
        </div>
      </div>

      <!-- 5. About Section -->
      <div class="col-12 card">
        <h3 style="margin: 0 0 10px; font-size: 16px;">About WebShield Platform</h3>
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;">
          <ul style="font-size: 13px; line-height: 1.8; padding-left: 18px; margin: 0; color: var(--text-secondary);">
            <li><strong>Version:</strong> 3.0.0</li>
            <li><strong>Build Date:</strong> 2026-11-28</li>
            <li><strong>Architecture:</strong> FastAPI REST Gateway + Modern ES Module UI</li>
          </ul>
          <div style="display: flex; gap: 10px; flex-wrap: wrap;">
            <a href="/PRD.md" target="_blank" class="btn btn-secondary" style="font-size: 12.5px;">
              📖 View PRD Specification
            </a>
            <a href="https://github.com/Anand9981/Webshield" target="_blank" rel="noopener noreferrer" class="btn btn-ghost" style="font-size: 12.5px;">
              🔗 GitHub Repository
            </a>
          </div>
        </div>
      </div>

      <!-- 6. Danger Zone -->
      <div class="col-12 card" style="border-left: 4px solid var(--sev-critical);">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
          <div>
            <h4 style="color: var(--sev-critical); margin: 0 0 4px;">Danger Zone</h4>
            <small style="color: var(--text-muted);">
              Clear local browser history or reset all application settings to factory defaults (SQLite database is preserved).
            </small>
          </div>
          <div style="display: flex; gap: 10px; flex-wrap: wrap;">
            <button id="clear-local-btn" class="btn btn-ghost" style="color: var(--sev-critical); border-color: var(--sev-critical); font-size: 13px;">
              Clear Local History
            </button>
            <button id="reset-all-settings-btn" class="btn btn-ghost" style="color: var(--sev-critical); border-color: var(--sev-critical); font-size: 13px;">
              Reset All Settings
            </button>
            <button id="delete-account-settings-btn" class="btn btn-ghost" style="color: #fff; background: var(--sev-critical); border-color: var(--sev-critical); font-size: 13px;">
              🗑️ Delete Account
            </button>
          </div>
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

  // Font size listener
  container.querySelectorAll('input[name="settings-fontsize"]').forEach(radio => {
    radio.addEventListener('change', (e) => {
      store.setState({ fontSize: e.target.value });
      toast.success(`Font size updated to ${e.target.value}`);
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
      connResult.innerHTML = `<span style="color: var(--sev-critical);">✕ Unreachable: ${escapeHtml(err.message)}</span>`;
      toast.error(`Connection failed: ${err.message}`);
    } finally {
      testBtn.disabled = false;
    }
  });

  // Save Defaults
  container.querySelector('#save-defaults-btn').addEventListener('click', () => {
    const delay = container.querySelector('#settings-scan-delay').value;
    const timeout = container.querySelector('#settings-scan-timeout').value;
    const checks = Array.from(container.querySelectorAll('.settings-default-check:checked')).map(cb => cb.value);
    localStorage.setItem('ws_scan_delay', delay);
    localStorage.setItem('ws_scan_timeout', timeout);
    localStorage.setItem('ws_scan_checks', JSON.stringify(checks));
    toast.success('Scan defaults saved to localStorage');
  });

  // Load & Reload Custom YAML Rules
  const rulesList = container.querySelector('#settings-rules-list');
  const reloadRulesBtn = container.querySelector('#settings-reload-rules-btn');

  async function loadRules() {
    try {
      const res = await api.listRules();
      const rules = Array.isArray(res) ? res : (res.rules || []);
      if (rules.length === 0) {
        rulesList.innerHTML = `<div style="font-size: 12.5px; color: var(--text-muted); padding: 12px 0;">No custom YAML rules loaded.</div>`;
        return;
      }
      rulesList.innerHTML = rules.map(r => `
        <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border-bottom: 1px solid var(--border-soft); font-size: 12.5px;">
          <div>
            <strong>${escapeHtml(r.name || r.id || 'Rule')}</strong>
            <div style="font-size: 11px; color: var(--text-muted);">${escapeHtml(r.description || r.match || '')}</div>
          </div>
          <span class="pill pill-${(r.severity || 'info').toLowerCase()}">${escapeHtml(r.severity || 'Info')}</span>
        </div>
      `).join('');
    } catch (err) {
      rulesList.innerHTML = `<div style="font-size: 12px; color: var(--text-muted); padding: 12px 0;">Could not load rules (${escapeHtml(err.message)}).</div>`;
    }
  }

  loadRules();

  reloadRulesBtn.addEventListener('click', async () => {
    reloadRulesBtn.disabled = true;
    try {
      await api.reloadRules();
      await loadRules();
      toast.success('YAML rules reloaded from disk');
    } catch (err) {
      toast.error(`Reload failed: ${err.message}`);
    } finally {
      reloadRulesBtn.disabled = false;
    }
  });

  // Clear Local History
  container.querySelector('#clear-local-btn').addEventListener('click', () => {
    if (!confirm('Clear local session history and active scan cache?')) return;
    store.setState({ activeScan: null, scans: [], selectedFinding: null });
    toast.info('Local session history cleared');
  });

  // Reset All Settings
  container.querySelector('#reset-all-settings-btn').addEventListener('click', () => {
    if (!confirm('Reset all WebShield settings to factory defaults?')) return;
    localStorage.removeItem('ws_theme');
    localStorage.removeItem('ws_font_size');
    localStorage.removeItem('ws_api_url');
    localStorage.removeItem('ws_scan_delay');
    localStorage.removeItem('ws_scan_timeout');
    localStorage.removeItem('ws_scan_checks');
    store.setState({
      theme: 'light',
      fontSize: 'medium',
      apiUrl: 'http://127.0.0.1:8000',
      filters: { severity: 'all', category: 'all', search: '', sort: 'severity' },
    });
    toast.success('All settings reset to defaults');
    renderSettings(container);
  });

  // Delete Account
  container.querySelector('#delete-account-settings-btn')?.addEventListener('click', async () => {
    if (!confirm('Permanently delete your account? This cannot be undone.')) return;
    try {
      await api.deleteAccount();
      if (typeof localStorage !== 'undefined') {
        localStorage.removeItem('ws_access_token');
        localStorage.removeItem('ws_refresh_token');
        localStorage.removeItem('ws_user');
      }
      store.setState({ user: null, loginModalOpen: true, loginModalMode: 'signup' });
      toast.info('Account deleted successfully');
    } catch (err) {
      toast.error(err.message || 'Failed to delete account');
    }
  });
}
