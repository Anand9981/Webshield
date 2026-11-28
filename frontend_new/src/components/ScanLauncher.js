/**
 * WebShield — Interactive Scan Launcher Component & Modal
 * Fully wired to FastAPI /api/scan and WebSocket live progress broadcasting.
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { wsClient } from '../ws.js';
import { toast } from './Toast.js';

export function renderScanLauncher(container, onComplete = null) {
  const checksList = [
    { id: 'Headers', label: 'Security Headers', default: true },
    { id: 'Cookies', label: 'Cookie Flags', default: true },
    { id: 'XSS', label: 'Cross-Site Scripting (XSS)', default: true },
    { id: 'SQLi', label: 'SQL Injection', default: true },
    { id: 'InfoDisclosure', label: 'Information Disclosure', default: true },
    { id: 'CSRF', label: 'CSRF Tokens', default: true },
    { id: 'OpenRedirect', label: 'Open Redirect', default: true },
    { id: 'CORS', label: 'CORS Misconfiguration', default: true },
  ];

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom: 16px;">
        <h3 style="font-size: 18px; color: var(--text-primary);">Authorized Vulnerability Scanner</h3>
        <span class="pill pill-info">8 Modular Analyzers</span>
      </div>

      <div style="display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap;">
        <div style="flex: 2; min-width: 280px;">
          <label style="display:block; font-size: 12px; font-weight: 700; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase;">
            Target Endpoint URL
          </label>
          <input type="text" id="launcher-url" class="input" placeholder="http://127.0.0.1:5000" value="http://127.0.0.1:5000" />
        </div>
        <div style="flex: 1; min-width: 180px;">
          <label style="display:block; font-size: 12px; font-weight: 700; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase;">
            Query Params (Optional)
          </label>
          <input type="text" id="launcher-params" class="input" placeholder="q=test,id=1" />
        </div>
      </div>

      <div style="margin-bottom: 16px;">
        <label style="display:block; font-size: 12px; font-weight: 700; color: var(--text-muted); margin-bottom: 8px; text-transform: uppercase;">
          Security Analyzers (Toggle Checks)
        </label>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 8px; font-size: 13px;">
          ${checksList.map(c => `
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer;">
              <input type="checkbox" class="check-module-box" value="${c.id}" ${c.default ? 'checked' : ''} />
              <span>${c.label}</span>
            </label>
          `).join('')}
        </div>
      </div>

      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 16px; padding-top: 12px; border-top: 1px solid var(--border-soft);">
        <div style="display: flex; gap: 16px; font-size: 13px;">
          <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
            <input type="checkbox" id="launcher-crawl" checked />
            <span>Deep Crawler (Same-Origin)</span>
          </label>
        </div>
        <button id="run-scan-btn" class="btn btn-primary" style="padding: 10px 24px; font-size: 15px;">
          ⚡ Launch Security Audit
        </button>
      </div>

      <!-- Live Scan Progress Bar -->
      <div id="scan-progress-box" style="display: none; margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--border-soft);">
        <div style="display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 6px;">
          <span id="scan-progress-module" style="font-weight: 600; color: var(--forest);">Starting scan...</span>
          <span id="scan-progress-pct" style="font-weight: 700; color: var(--sage);">0%</span>
        </div>
        <div style="width: 100%; height: 8px; background: var(--bg-subtle); border-radius: 4px; overflow: hidden;">
          <div id="scan-progress-fill" style="width: 0%; height: 100%; background: var(--sage); transition: width 0.3s ease;"></div>
        </div>
      </div>
    </div>
  `;

  wireLauncher(container, onComplete);
}

export function renderScanLauncherModal(container, onClose = null, onComplete = null) {
  container.innerHTML = `
    <div class="ws-modal-overlay" id="scan-modal-overlay">
      <div class="ws-modal-content" style="padding: 24px; position: relative;">
        <button id="close-modal-btn" class="btn-icon" style="position: absolute; top: 16px; right: 16px;">✕</button>
        <div id="modal-launcher-mount"></div>
      </div>
    </div>
  `;

  const mount = container.querySelector('#modal-launcher-mount');
  renderScanLauncher(mount, (scan) => {
    store.setState({ scanModalOpen: false });
    if (onComplete) onComplete(scan);
  });

  const overlay = container.querySelector('#scan-modal-overlay');
  const closeBtn = container.querySelector('#close-modal-btn');

  function close() {
    store.setState({ scanModalOpen: false });
    if (onClose) onClose();
  }

  closeBtn.addEventListener('click', close);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) close();
  });
}

function wireLauncher(container, onComplete) {
  const btn = container.querySelector('#run-scan-btn');
  const progressBox = container.querySelector('#scan-progress-box');
  const progressFill = container.querySelector('#scan-progress-fill');
  const progressModule = container.querySelector('#scan-progress-module');
  const progressPct = container.querySelector('#scan-progress-pct');

  btn.addEventListener('click', async () => {
    const url = container.querySelector('#launcher-url').value.trim();
    if (!url) {
      toast.error('Please enter a target URL');
      return;
    }

    const paramsStr = container.querySelector('#launcher-params').value.trim();
    const crawl = container.querySelector('#launcher-crawl').checked;

    // Collect enabled checks
    const enabledChecks = [];
    container.querySelectorAll('.check-module-box:checked').forEach(cb => {
      enabledChecks.push(cb.value);
    });

    btn.disabled = true;
    btn.textContent = '⏳ Audit in Progress...';
    progressBox.style.display = 'block';
    progressFill.style.width = '5%';
    progressPct.textContent = '5%';
    progressModule.textContent = 'Initializing engine & discovery...';

    // Connect WebSocket for live feedback
    wsClient.connect('0', (data) => {
      if (data.event === 'progress' || data.event === 'check_started') {
        const pct = data.pct || 0;
        progressFill.style.width = `${pct}%`;
        progressPct.textContent = `${pct}%`;
        progressModule.textContent = data.message || `Running ${data.module || 'Analyzer'}...`;
      }
    });

    try {
      toast.info(`Auditing ${url}...`);
      const scanResponse = await api.scan({
        url,
        crawl,
        params: paramsStr,
        checks_enabled: enabledChecks,
      });

      // Scan complete
      progressFill.style.width = '100%';
      progressPct.textContent = '100%';
      progressModule.textContent = `Completed in ${scanResponse.duration}s!`;

      // Fetch full details with findings
      const fullDetail = await api.getScan(scanResponse.scan_id);
      store.setState({ activeScan: fullDetail });
      toast.success(`Audit #${fullDetail.scan_id} finished: ${fullDetail.findings?.length || 0} findings detected`);

      if (onComplete) onComplete(fullDetail);
    } catch (err) {
      toast.error(`Scan error: ${err.message}`);
      progressModule.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
      btn.textContent = '⚡ Launch Security Audit';
      setTimeout(() => {
        if (progressBox) progressBox.style.display = 'none';
      }, 3500);
    }
  });
}
