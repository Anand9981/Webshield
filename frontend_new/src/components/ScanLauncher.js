/**
 * WebShield — Interactive Scan Launcher Component & 5-Stage Live Audit Drawer
 * Features quick scan launcher bar, modal launcher, real-time 5-stage progress drawer,
 * and live integration with FastAPI WebSocket and /api/scan endpoints.
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { wsClient } from '../ws.js';
import { toast } from './Toast.js';

/**
 * Standard 5-Stage Live Audit Stages Definition
 */
export const AUDIT_STAGES = [
  { id: 'step-1', pct: 20, label: '1. Recon & Target Probing', desc: 'Crawling target & discovering routes' },
  { id: 'step-2', pct: 45, label: '2. Security Headers & CORS', desc: 'Auditing Security Headers, CSP & HttpOnly Cookies' },
  { id: 'step-3', pct: 70, label: '3. Injection & SSTI Checks', desc: 'Executing SQLi, XSS & Differential IDOR probes' },
  { id: 'step-4', pct: 90, label: '4. Auth & IDOR Simulation', desc: 'Inspecting JWT tokens & OpenAPI schema definitions' },
  { id: 'step-5', pct: 100, label: '5. Report Ready & Posture Updated', desc: 'Audit Complete! Dynamic Posture Score generated' },
];

/**
 * Renders the sleek Quick Scan Launcher Bar with 5-stage live audit progress drawer
 */
export function renderQuickScanBar(container, onComplete = null) {
  const currentTarget = store.getState().activeScan?.target_url || 'http://127.0.0.1:5000';

  container.innerHTML = `
    <!-- Quick Interactive Audit Launcher Bar -->
    <div class="quick-scan-bar">
      <div class="scan-target-info">
        <div class="scan-target-icon">🎯</div>
        <div>
          <div class="scan-target-label">Target Host</div>
          <div class="scan-target-host-display" id="display-target-host">${currentTarget}</div>
        </div>
      </div>

      <div class="scan-input-wrap">
        <input
          type="text"
          id="quick-target-input"
          class="quick-scan-input"
          value="${currentTarget}"
          placeholder="Enter target URL (e.g. http://127.0.0.1:5000 or https://api.target.com)..."
          aria-label="Target Endpoint URL"
        />
      </div>

      <button class="btn-run-audit" id="btn-quick-run-audit">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
          <polygon points="5 3 19 12 5 21 5 3"></polygon>
        </svg>
        <span>Launch Live Audit</span>
      </button>
    </div>

    <!-- Live Scan Real-Time 5-Stage Drawer (Appears upon Launch) -->
    <div class="scan-live-progress" id="quick-scan-drawer">
      <div class="scan-live-head">
        <div class="scan-live-title">
          <span class="status-dot"></span>
          <span id="quick-scan-status-text">Initializing WebShield Engine v3.0...</span>
        </div>
        <span class="scan-live-pct" id="quick-scan-pct-text">0%</span>
      </div>

      <div class="scan-live-progress-bar">
        <div class="scan-live-fill" id="quick-scan-fill"></div>
      </div>

      <div class="scan-live-steps" id="quick-scan-steps">
        ${AUDIT_STAGES.map(s => `
          <span class="scan-live-step" id="quick-${s.id}">
            ${s.label}
          </span>
        `).join('')}
      </div>
    </div>
  `;

  const btn = container.querySelector('#btn-quick-run-audit');
  const input = container.querySelector('#quick-target-input');
  const displayHost = container.querySelector('#display-target-host');
  const drawer = container.querySelector('#quick-scan-drawer');
  const fill = container.querySelector('#quick-scan-fill');
  const statusText = container.querySelector('#quick-scan-status-text');
  const pctText = container.querySelector('#quick-scan-pct-text');
  const stepsWrap = container.querySelector('#quick-scan-steps');

  // Sync display with input typing
  input.addEventListener('input', () => {
    displayHost.textContent = input.value.trim() || 'http://127.0.0.1:5000';
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      btn.click();
    }
  });

  btn.addEventListener('click', () => {
    const targetUrl = input.value.trim() || 'http://127.0.0.1:5000';
    executeLiveAuditEngine({
      url: targetUrl,
      crawl: true,
      allow_remote: true,
      checks_enabled: ['Headers', 'Cookies', 'XSS', 'SQLi', 'InfoDisclosure', 'CSRF', 'OpenRedirect', 'CORS', 'SSL_TLS', 'LFI', 'SSRF', 'DNSRecon'],
      btn,
      drawer,
      fill,
      statusText,
      pctText,
      stepsWrap,
      stepPrefix: 'quick-',
      onComplete,
    });
  });
}

/**
 * Renders the Full Scan Launcher (used in dedicated scan view or modal)
 */
export function renderScanLauncher(container, onComplete = null) {
  const currentTarget = store.getState().activeScan?.target_url || 'http://127.0.0.1:5000';

  const checksList = [
    { id: 'Headers', label: 'Security Headers', default: true },
    { id: 'Cookies', label: 'Cookie Flags & Attributes', default: true },
    { id: 'XSS', label: 'Cross-Site Scripting (XSS)', default: true },
    { id: 'SQLi', label: 'SQL Injection Probing', default: true },
    { id: 'InfoDisclosure', label: 'Information Disclosure', default: true },
    { id: 'CSRF', label: 'CSRF Protection', default: true },
    { id: 'OpenRedirect', label: 'Open Redirect Checking', default: true },
    { id: 'CORS', label: 'CORS Misconfiguration', default: true },
    { id: 'SSL_TLS', label: 'SSL / TLS Posture', default: true },
    { id: 'LFI', label: 'Path Traversal (LFI)', default: true },
    { id: 'SSRF', label: 'SSRF Probing', default: true },
    { id: 'DNSRecon', label: 'DNS & security.txt', default: true },
  ];

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom: 18px;">
        <div>
          <h3 style="font-size: 19px; color: var(--forest-950); font-weight: 800; margin-bottom: 4px;">
            Authorized Vulnerability Scanner
          </h3>
          <p style="font-size: 12.5px; color: var(--text-secondary); margin: 0;">
            Real-time passive and active audit across 8 modular security analyzers.
          </p>
        </div>
        <span class="status-pill" style="font-size: 11.5px;">
          <span class="status-dot"></span> 8 Modular Analyzers
        </span>
      </div>

      <div style="display: flex; gap: 14px; margin-bottom: 18px; flex-wrap: wrap;">
        <div style="flex: 2; min-width: 280px;">
          <label style="display:block; font-size: 11px; font-weight: 800; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.05em;">
            Target Endpoint URL
          </label>
          <input type="text" id="launcher-url" class="quick-scan-input" placeholder="http://127.0.0.1:5000" value="${currentTarget}" />
        </div>
        <div style="flex: 1; min-width: 180px;">
          <label style="display:block; font-size: 11px; font-weight: 800; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.05em;">
            Query Params (Optional)
          </label>
          <input type="text" id="launcher-params" class="quick-scan-input" placeholder="q=test,id=1" />
        </div>
      </div>

      <div style="margin-bottom: 20px;">
        <label style="display:block; font-size: 11px; font-weight: 800; color: var(--text-muted); margin-bottom: 10px; text-transform: uppercase; letter-spacing: 0.05em;">
          Active Security Analyzers
        </label>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; font-size: 13px;">
          ${checksList.map(c => `
            <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; padding: 6px 10px; background: var(--bg-subtle); border-radius: var(--radius-sm); border: 1px solid var(--border-soft);">
              <input type="checkbox" class="check-module-box" value="${c.id}" ${c.default ? 'checked' : ''} />
              <span style="font-weight: 600; color: var(--forest-900); font-size: 12.5px;">${c.label}</span>
            </label>
          `).join('')}
        </div>
      </div>

      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 16px; padding-top: 16px; border-top: 1px solid var(--border-soft);">
        <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text-secondary);">
          <input type="checkbox" id="launcher-crawl" checked />
          <span>Deep Crawler (Same-Origin Route Discovery)</span>
        </label>
        <button id="run-scan-btn" class="btn-run-audit">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <polygon points="5 3 19 12 5 21 5 3"></polygon>
          </svg>
          <span>Launch Live Audit</span>
        </button>
      </div>

      <!-- Live Scan Real-Time 5-Stage Drawer -->
      <div class="scan-live-progress" id="modal-scan-drawer" style="margin-top: 20px; margin-bottom: 0;">
        <div class="scan-live-head">
          <div class="scan-live-title">
            <span class="status-dot"></span>
            <span id="modal-scan-status-text">Initializing WebShield Engine v3.0...</span>
          </div>
          <span class="scan-live-pct" id="modal-scan-pct-text">0%</span>
        </div>

        <div class="scan-live-progress-bar">
          <div class="scan-live-fill" id="modal-scan-fill"></div>
        </div>

        <div class="scan-live-steps" id="modal-scan-steps">
          ${AUDIT_STAGES.map(s => `
            <span class="scan-live-step" id="modal-${s.id}">
              ${s.label}
            </span>
          `).join('')}
        </div>
      </div>
    </div>
  `;

  const btn = container.querySelector('#run-scan-btn');
  const urlInput = container.querySelector('#launcher-url');
  const paramsInput = container.querySelector('#launcher-params');
  const crawlCheckbox = container.querySelector('#launcher-crawl');
  const drawer = container.querySelector('#modal-scan-drawer');
  const fill = container.querySelector('#modal-scan-fill');
  const statusText = container.querySelector('#modal-scan-status-text');
  const pctText = container.querySelector('#modal-scan-pct-text');
  const stepsWrap = container.querySelector('#modal-scan-steps');

  btn.addEventListener('click', () => {
    const url = urlInput.value.trim() || 'http://127.0.0.1:5000';
    const paramsStr = paramsInput.value.trim();
    const crawl = crawlCheckbox.checked;

    const enabledChecks = [];
    container.querySelectorAll('.check-module-box:checked').forEach(cb => {
      enabledChecks.push(cb.value);
    });

    executeLiveAuditEngine({
      url,
      params: paramsStr,
      crawl,
      checks_enabled: enabledChecks,
      btn,
      drawer,
      fill,
      statusText,
      pctText,
      stepsWrap,
      stepPrefix: 'modal-',
      onComplete,
    });
  });
}

/**
 * Modal Wrapper for Scan Launcher
 */
export function renderScanLauncherModal(container, onClose = null, onComplete = null) {
  container.innerHTML = `
    <div class="ws-modal-overlay" id="scan-modal-overlay">
      <div class="ws-modal-content" style="max-width: 720px; padding: 28px; position: relative; background: var(--bg-surface); border-radius: var(--radius-2xl); border: 1px solid var(--border-soft); box-shadow: var(--shadow-xl);">
        <button id="close-modal-btn" class="btn-icon" style="position: absolute; top: 20px; right: 20px; border-radius: 50%;" title="Close">✕</button>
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

/**
 * Core Live Audit Engine
 * Coordinates 5-stage sequential UI drawer animations, FastAPI WebSocket stream, and HTTP POST /api/scan.
 */
async function executeLiveAuditEngine({
  url,
  params = '',
  crawl = true,
  checks_enabled = [],
  btn,
  drawer,
  fill,
  statusText,
  pctText,
  stepsWrap,
  stepPrefix = '',
  onComplete = null,
}) {
  if (!url) {
    toast.error('Please enter a target URL');
    return;
  }

  // Lock UI & Open Live Drawer
  btn.disabled = true;
  const originalBtnHTML = btn.innerHTML;
  btn.innerHTML = `
    <span class="status-dot" style="background: #FFFFFF; animation: ripple 1.2s infinite;"></span>
    <span>Auditing Target...</span>
  `;

  drawer.style.display = 'block';
  fill.style.width = '5%';
  pctText.textContent = '5%';
  statusText.textContent = `Connecting to WebShield Gateway at port 8000...`;

  // Reset steps classes
  stepsWrap.querySelectorAll('.scan-live-step').forEach(stepEl => {
    stepEl.classList.remove('active', 'completed');
  });

  // Track progress and stages
  let currentStageIndex = 0;
  let scanFinished = false;

  function setStage(index) {
    if (index >= AUDIT_STAGES.length) return;
    currentStageIndex = index;
    const stage = AUDIT_STAGES[index];

    fill.style.width = `${stage.pct}%`;
    pctText.textContent = `${stage.pct}%`;
    statusText.textContent = `${stage.desc} (${url})`;

    // Update step element highlights
    stepsWrap.querySelectorAll('.scan-live-step').forEach((stepEl, idx) => {
      if (idx < index) {
        stepEl.classList.remove('active');
        stepEl.classList.add('completed');
      } else if (idx === index) {
        stepEl.classList.add('active');
        stepEl.classList.remove('completed');
      } else {
        stepEl.classList.remove('active', 'completed');
      }
    });
  }

  setStage(0);

  // Progressive timer to simulate stages if backend is fast or asynchronous
  const stageTimer = setInterval(() => {
    if (!scanFinished && currentStageIndex < 3) {
      setStage(currentStageIndex + 1);
    }
  }, 750);

  // Connect WebSocket for live gateway event stream
  wsClient.connect('0', (data) => {
    if (data.event === 'progress' || data.event === 'check_started') {
      const pct = data.pct || 0;
      if (pct > 0) {
        fill.style.width = `${pct}%`;
        pctText.textContent = `${pct}%`;
      }
      if (data.module) {
        statusText.textContent = `Analyzer: ${data.module} — ${data.message || 'Scanning target...'}`;
      }
    }
  });

  try {
    toast.info(`⚡ Live Security Audit initiated for ${url}...`);

    const scanResponse = await api.scan({
      url,
      crawl,
      params,
      allow_remote: true,
      checks_enabled,
    });

    // Poll until background scan completes
    let fullDetail = scanResponse;
    if (scanResponse?.scan_id) {
      const deadline = Date.now() + 90000;
      while (Date.now() < deadline) {
        fullDetail = await api.getScan(scanResponse.scan_id);
        if (fullDetail.status === 'completed' || fullDetail.status === 'failed') {
          break;
        }
        statusText.textContent = `Scanning ${url} (${fullDetail.status || 'running'})...`;
        await new Promise(r => setTimeout(r, 800));
      }
    }

    scanFinished = true;
    clearInterval(stageTimer);

    if (fullDetail.status === 'failed') {
      throw new Error('Scan failed on backend worker.');
    }

    setStage(4);
    fill.style.width = '100%';
    pctText.textContent = '100%';
    statusText.textContent = `✅ Audit Complete! ${fullDetail.findings?.length || 0} finding(s) on ${url}`;

    // Update global application store with REAL scan data
    api.invalidateScanCache?.();
    const prevScans = store.getState().scans || [];
    const mergedScans = [
      fullDetail,
      ...prevScans.filter(s => (s.scan_id ?? s.id) !== fullDetail.scan_id),
    ];
    store.setState({ activeScan: fullDetail, scans: mergedScans });
    toast.success(`Audit Finished! ${fullDetail.findings?.length || 0} real findings recorded.`);

    if (onComplete) {
      onComplete(fullDetail);
    }
  } catch (err) {
    scanFinished = true;
    clearInterval(stageTimer);
    fill.style.width = '0%';
    pctText.textContent = 'Error';
    statusText.textContent = `❌ ${err.message || 'Scan failed'}`;
    toast.error(err.message || 'Scan failed');
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalBtnHTML;

    // Gracefully fade out drawer after inspection window
    setTimeout(() => {
      if (drawer) {
        drawer.style.display = 'none';
      }
    }, 4500);
  }
}
