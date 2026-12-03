/**
 * WebShield — Scan & Analyze Page (#/scan)
 * Full-width Scan Launcher Form, Live Progress Panel, Config Preview, and CLI Command generator.
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { router } from '../router.js';
import { wsClient } from '../ws.js';
import { toast } from '../components/Toast.js';

const CHECK_GROUPS = [
  {
    title: 'Surface & Configuration',
    checks: [
      { id: 'Headers', label: 'Security Headers', desc: 'CSP, HSTS, X-Frame-Options' },
      { id: 'Cookies', label: 'Cookies', desc: 'HttpOnly, Secure, SameSite' },
      { id: 'InfoDisclosure', label: 'Info Disclosure', desc: 'Stack traces, server leaks' },
      { id: 'CORS', label: 'CORS', desc: 'Wildcard & origin reflection' },
      { id: 'SSL_TLS', label: 'SSL / TLS', desc: 'Cert expiry & weak TLS 1.0/1.1' },
      { id: 'DNSRecon', label: 'DNS & security.txt', desc: 'RFC 9116 & DNS profile' },
    ],
  },
  {
    title: 'Active Injection & Auth',
    checks: [
      { id: 'XSS', label: 'Cross-Site Scripting (XSS)', desc: 'Reflected & DOM payloads' },
      { id: 'SQLi', label: 'SQL Injection (SQLi)', desc: 'Error & boolean probes' },
      { id: 'CSRF', label: 'CSRF Protection', desc: 'Token & origin validation' },
      { id: 'OpenRedirect', label: 'Open Redirect', desc: 'Unvalidated redirect params' },
      { id: 'LFI', label: 'Path Traversal (LFI)', desc: '../../etc/passwd & win.ini' },
      { id: 'SSRF', label: 'SSRF Probe', desc: 'Cloud metadata & internal fetch' },
    ],
  },
];

const ALL_CHECK_IDS = CHECK_GROUPS.flatMap(g => g.checks.map(c => c.id));

export function renderScanAnalyze(container, queryParams = {}) {
  const state = store.getState();
  const initialUrl = queryParams.url || state.activeScan?.target_url || 'http://127.0.0.1:5000';
  const savedDelay = localStorage.getItem('ws_scan_delay') || '0.02';
  const savedTimeout = localStorage.getItem('ws_scan_timeout') || '5.0';

  let isScanning = false;
  let cancelled = false;

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
        <div>
          <h1 style="font-size: 22px; margin: 0 0 6px; font-family: var(--font-heading);">Scan &amp; Analyze</h1>
          <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
            Enter a target URL, choose your checks, and run a security scan.
          </p>
        </div>
        <span class="status-pill" style="font-size: 11.5px;">
          <span class="status-dot"></span> 12+ Security Checks
        </span>
      </div>
    </div>

    <!-- Scan Configuration Preview Banner -->
    <div class="scan-preview-banner" id="scan-config-preview">
      <span style="font-size: 16px;">⚡</span>
      <span id="scan-preview-text">This scan will run <strong>8 checks</strong> against <code>127.0.0.1:5000</code> in <strong>~3-5s</strong></span>
    </div>

    <!-- Full-Width Scan Launcher Form -->
    <div class="card" style="margin-bottom: 24px;">
      <form id="scan-analyze-form" onsubmit="return false;">
        <!-- Row 1: Target URL + Parameters + Method -->
        <div class="scan-form-grid-3" style="margin-bottom: 18px;">
          <div style="grid-column: span 2;">
            <label class="scan-field-label" for="scan-url-input">Target URL</label>
            <input type="text" id="scan-url-input" class="input" value="${initialUrl}" placeholder="http://127.0.0.1:5000" required />
            <div id="scan-allowed-targets" style="display: none; margin-top: 8px; flex-wrap: wrap; gap: 6px; align-items: center;"></div>
          </div>
          <div>
            <label class="scan-field-label" for="scan-method-select">Method</label>
            <select id="scan-method-select" class="select">
              <option value="GET" selected>GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
        </div>

        <!-- Row 2: Parameters + Cookie -->
        <div class="scan-form-grid-2" style="margin-bottom: 18px;">
          <div>
            <label class="scan-field-label" for="scan-params-input">Parameters (Optional)</label>
            <input type="text" id="scan-params-input" class="input" placeholder="q=test,id=1" />
          </div>
          <div>
            <label class="scan-field-label" for="scan-cookie-input">Cookie Header (Optional)</label>
            <input type="text" id="scan-cookie-input" class="input" placeholder="session=eyJ...; csrftoken=..." />
          </div>
        </div>

        <!-- Row 3: Delay & Timeout Sliders -->
        <div class="scan-form-grid-2" style="margin-bottom: 22px;">
          <div class="scan-slider-box">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <label class="scan-field-label" for="scan-delay-slider" style="margin: 0;">Request Delay</label>
              <code id="scan-delay-val" style="font-size: 12px; font-weight: 700; color: var(--forest);">${savedDelay}s</code>
            </div>
            <input type="range" id="scan-delay-slider" min="0" max="2" step="0.01" value="${savedDelay}" class="scan-range-input" />
          </div>
          <div class="scan-slider-box">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <label class="scan-field-label" for="scan-timeout-slider" style="margin: 0;">HTTP Timeout</label>
              <code id="scan-timeout-val" style="font-size: 12px; font-weight: 700; color: var(--forest);">${savedTimeout}s</code>
            </div>
            <input type="range" id="scan-timeout-slider" min="1" max="30" step="0.5" value="${savedTimeout}" class="scan-range-input" />
          </div>
        </div>

        <!-- Row 4: 8 Check Checkboxes (Grouped) -->
        <div style="margin-bottom: 20px;">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
            <label class="scan-field-label" style="margin: 0;">Security Checks (8 Analyzers)</label>
            <div style="display: flex; gap: 8px;">
              <button type="button" id="checks-select-all" class="btn btn-ghost" style="padding: 3px 10px; font-size: 11.5px;">Select All</button>
              <button type="button" id="checks-clear-all" class="btn btn-ghost" style="padding: 3px 10px; font-size: 11.5px;">Clear</button>
            </div>
          </div>

          <div class="scan-check-groups">
            ${CHECK_GROUPS.map(group => `
              <div class="scan-check-group">
                <div class="scan-check-group-title">${group.title}</div>
                <div class="scan-check-grid">
                  ${group.checks.map(chk => `
                    <label class="scan-check-item">
                      <input type="checkbox" class="scan-check-box" value="${chk.id}" checked />
                      <div>
                        <div style="font-size: 12.5px; font-weight: 700; color: var(--text-primary);">${chk.label}</div>
                        <div style="font-size: 11px; color: var(--text-muted);">${chk.desc}</div>
                      </div>
                    </label>
                  `).join('')}
                </div>
              </div>
            `).join('')}
          </div>
        </div>

        <!-- Row 5: Deep Crawler + Allow Remote + Collapsible Advanced Options -->
        <div style="margin-bottom: 20px;">
          <div style="display: flex; gap: 20px; flex-wrap: wrap; margin-bottom: 12px;">
            <label style="display: inline-flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text-secondary);">
              <input type="checkbox" id="scan-crawl-checkbox" checked />
              <span>Enable Deep Crawler (Same-Origin Route &amp; Form Discovery)</span>
            </label>
            <label style="display: inline-flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text-secondary);">
              <input type="checkbox" id="scan-allow-remote-checkbox" checked />
              <span>Allow Remote Targets (Public / Staging URLs)</span>
            </label>
          </div>

          <details class="scan-advanced-details" id="scan-advanced-details">
            <summary class="scan-advanced-summary">
              <span>⚙️ Advanced Options (Auth Profile, IDOR Profile, OpenAPI Path)</span>
            </summary>
            <div class="scan-advanced-body">
              <div class="scan-form-grid-2" style="margin-bottom: 14px;">
                <div>
                  <label class="scan-field-label" for="scan-openapi-path">OpenAPI Spec Path (Optional)</label>
                  <input type="text" id="scan-openapi-path" class="input" placeholder="/openapi.json" />
                </div>
                <div>
                  <label class="scan-field-label" for="scan-idor-endpoints">IDOR Test Endpoints (Comma-separated)</label>
                  <input type="text" id="scan-idor-endpoints" class="input" placeholder="/api/orders/1,/api/users/2" />
                </div>
              </div>

              <div style="padding-top: 10px; border-top: 1px dashed var(--border-soft);">
                <div style="font-size: 11.5px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; margin-bottom: 10px;">
                  Auth Profile (Optional Form Login)
                </div>
                <div class="scan-form-grid-3">
                  <div>
                    <label class="scan-field-label" for="scan-auth-login-url">Login URL</label>
                    <input type="text" id="scan-auth-login-url" class="input" placeholder="http://127.0.0.1:5000/login" />
                  </div>
                  <div>
                    <label class="scan-field-label" for="scan-auth-user">Username</label>
                    <input type="text" id="scan-auth-user" class="input" placeholder="admin" />
                  </div>
                  <div>
                    <label class="scan-field-label" for="scan-auth-pass">Password</label>
                    <input type="password" id="scan-auth-pass" class="input" placeholder="••••••••" />
                  </div>
                </div>
              </div>
            </div>
          </details>
        </div>

        <!-- Primary Action Button -->
        <div style="display: flex; justify-content: flex-end; gap: 12px; padding-top: 16px; border-top: 1px solid var(--border-soft);">
          <button type="submit" id="scan-run-btn" class="btn-run-audit">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <polygon points="5 3 19 12 5 21 5 3"></polygon>
            </svg>
            <span>Run Scan</span>
          </button>
        </div>
      </form>
    </div>

    <!-- Live Progress Panel (Appears after clicking Run) -->
    <div class="scan-live-progress" id="scan-page-progress" style="display: none; margin-bottom: 24px;">
      <div class="scan-live-head">
        <div class="scan-live-title">
          <span class="status-dot"></span>
          <span id="scan-progress-status">Initializing WebShield Engine...</span>
        </div>
        <div style="display: flex; align-items: center; gap: 12px;">
          <span class="scan-live-pct" id="scan-progress-pct">0%</span>
          <button type="button" id="scan-cancel-btn" class="btn btn-ghost" style="padding: 4px 12px; font-size: 12px; color: #FF8A8A; border-color: rgba(255,138,138,0.4);">
            Cancel
          </button>
        </div>
      </div>

      <div class="scan-live-progress-bar">
        <div class="scan-live-fill" id="scan-progress-fill"></div>
      </div>

      <div class="scan-per-check-grid" id="scan-per-check-list"></div>
    </div>

    <!-- Recent Scan Commands (CLI Equivalent) -->
    <div class="card">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
        <div>
          <h3 style="margin: 0; font-size: 15px; font-family: var(--font-heading);">CLI Equivalent Command</h3>
          <small style="color: var(--text-muted);">Copy-paste to run this exact scan from your terminal</small>
        </div>
        <button type="button" id="copy-cli-btn" class="btn btn-secondary" style="font-size: 12px; padding: 6px 14px;">
          📋 Copy Command
        </button>
      </div>
      <div class="code-box" id="scan-cli-preview" style="padding: 14px 16px; font-size: 12.5px;"></div>
    </div>
  `;

  // === DOM References ===
  const form = container.querySelector('#scan-analyze-form');
  const urlInput = container.querySelector('#scan-url-input');
  const allowedTargetsWrap = container.querySelector('#scan-allowed-targets');
  if (allowedTargetsWrap && urlInput) {
    api.allowedTargets().then((res) => {
      const list = res?.targets || [];
      if (!list.length) return;
      allowedTargetsWrap.style.display = 'flex';
      allowedTargetsWrap.innerHTML = `<span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">Quick Pick:</span>` +
        list.map((host) => {
          const isHttpOnly = host.startsWith('localhost') || host.startsWith('127.0.0.1') || host.endsWith('.vulnweb.com') || host === 'zero.webappsecurity.com';
          const full = isHttpOnly ? `http://${host}` : `https://${host}`;
          return `<button type="button" class="btn btn-outline quick-target-chip" data-url="${full}" style="font-size: 11px; padding: 3px 9px; min-height: 28px;">${host}</button>`;
        }).join('');
      allowedTargetsWrap.querySelectorAll('.quick-target-chip').forEach((chip) => {
        chip.addEventListener('click', () => {
          urlInput.value = chip.dataset.url;
          urlInput.dispatchEvent(new Event('input', { bubbles: true }));
        });
      });
    }).catch(() => {});
  }
  const methodSelect = container.querySelector('#scan-method-select');
  const paramsInput = container.querySelector('#scan-params-input');
  const cookieInput = container.querySelector('#scan-cookie-input');
  const delaySlider = container.querySelector('#scan-delay-slider');
  const delayVal = container.querySelector('#scan-delay-val');
  const timeoutSlider = container.querySelector('#scan-timeout-slider');
  const timeoutVal = container.querySelector('#scan-timeout-val');
  const crawlCheckbox = container.querySelector('#scan-crawl-checkbox');
  const allowRemoteCheckbox = container.querySelector('#scan-allow-remote-checkbox');
  const openapiInput = container.querySelector('#scan-openapi-path');
  const idorInput = container.querySelector('#scan-idor-endpoints');
  const authLoginInput = container.querySelector('#scan-auth-login-url');
  const authUserInput = container.querySelector('#scan-auth-user');
  const authPassInput = container.querySelector('#scan-auth-pass');
  const runBtn = container.querySelector('#scan-run-btn');
  const previewText = container.querySelector('#scan-preview-text');
  const cliPreview = container.querySelector('#scan-cli-preview');
  const copyCliBtn = container.querySelector('#copy-cli-btn');

  // Progress panel elements
  const progressPanel = container.querySelector('#scan-page-progress');
  const progressStatus = container.querySelector('#scan-progress-status');
  const progressPct = container.querySelector('#scan-progress-pct');
  const progressFill = container.querySelector('#scan-progress-fill');
  const perCheckList = container.querySelector('#scan-per-check-list');
  const cancelBtn = container.querySelector('#scan-cancel-btn');

  function getSelectedChecks() {
    return Array.from(container.querySelectorAll('.scan-check-box:checked')).map(cb => cb.value);
  }

  function updatePreviewAndCLI() {
    const url = urlInput.value.trim() || 'http://127.0.0.1:5000';
    const checks = getSelectedChecks();
    const delay = parseFloat(delaySlider.value);
    const timeout = parseFloat(timeoutSlider.value);
    const params = paramsInput.value.trim();
    const cookie = cookieInput.value.trim();
    const crawl = crawlCheckbox.checked;
    const openapi = openapiInput.value.trim();

    delayVal.textContent = `${delay.toFixed(2)}s`;
    timeoutVal.textContent = `${timeout.toFixed(1)}s`;

    // Host display for preview
    let hostDisplay = url;
    try {
      hostDisplay = new URL(url).host || url;
    } catch { /* keep raw */ }

    const estMin = Math.max(1, Math.round(checks.length * 0.4 + delay * 10));
    const estMax = estMin + 2;
    previewText.innerHTML = `This scan will run <strong>${checks.length} check${checks.length !== 1 ? 's' : ''}</strong> against <code>${hostDisplay}</code> in <strong>~${estMin}-${estMax}s</strong>`;

    // Build CLI command
    const parts = [`python run.py scan --url "${url}"`];
    if (params) parts.push(`--params "${params}"`);
    if (checks.length > 0 && checks.length < ALL_CHECK_IDS.length) {
      parts.push(`--checks ${checks.join(',')}`);
    }
    if (cookie) parts.push(`--cookie "${cookie}"`);
    if (delay !== 0.02) parts.push(`--delay ${delay}`);
    if (timeout !== 5.0) parts.push(`--timeout ${timeout}`);
    if (!crawl) parts.push(`--no-crawl`);
    if (openapi) parts.push(`--openapi "${openapi}"`);

    cliPreview.textContent = parts.join(' ');
  }

  // Wire live updates
  [urlInput, methodSelect, paramsInput, cookieInput, delaySlider, timeoutSlider, crawlCheckbox, openapiInput].forEach(el => {
    el.addEventListener('input', updatePreviewAndCLI);
    el.addEventListener('change', updatePreviewAndCLI);
  });
  container.querySelectorAll('.scan-check-box').forEach(cb => {
    cb.addEventListener('change', updatePreviewAndCLI);
  });

  container.querySelector('#checks-select-all').addEventListener('click', () => {
    container.querySelectorAll('.scan-check-box').forEach(cb => { cb.checked = true; });
    updatePreviewAndCLI();
  });
  container.querySelector('#checks-clear-all').addEventListener('click', () => {
    container.querySelectorAll('.scan-check-box').forEach(cb => { cb.checked = false; });
    updatePreviewAndCLI();
  });

  copyCliBtn.addEventListener('click', () => {
    navigator.clipboard?.writeText(cliPreview.textContent).then(() => {
      toast.success('CLI command copied to clipboard');
    }).catch(() => {
      toast.info('Copy failed — select command text manually');
    });
  });

  updatePreviewAndCLI();

  // === Per-check progress state ===
  function renderPerCheckStatus(checks, activeIndex = -1, completedSet = new Set()) {
    perCheckList.innerHTML = checks.map((chk, idx) => {
      const isDone = completedSet.has(chk) || (activeIndex > idx);
      const isActive = idx === activeIndex && !isDone;
      const cls = isDone ? 'done' : isActive ? 'active' : 'pending';
      const icon = isDone ? '✓' : isActive ? '⟳' : '○';
      return `
        <div class="scan-check-status-pill ${cls}">
          <span>${icon}</span>
          <span>${chk}</span>
        </div>
      `;
    }).join('');
  }

  // Cancel handler
  cancelBtn.addEventListener('click', () => {
    if (!isScanning) return;
    cancelled = true;
    isScanning = false;
    wsClient.disconnect();
    progressPanel.style.display = 'none';
    runBtn.disabled = false;
    runBtn.innerHTML = `<span>Run Scan</span>`;
    toast.warning('Scan cancelled by user');
  });

  // Form submit → Run Scan
  form.addEventListener('submit', async () => {
    if (isScanning) return;
    const url = urlInput.value.trim();
    const checks = getSelectedChecks();

    if (!url) {
      toast.warning('Please enter a Target URL');
      return;
    }
    if (checks.length === 0) {
      toast.warning('Please select at least one security check');
      return;
    }

    isScanning = true;
    cancelled = false;
    runBtn.disabled = true;
    runBtn.innerHTML = `<span class="status-dot" style="background:#FFF;"></span><span>Running Scan...</span>`;

    progressPanel.style.display = 'block';
    progressFill.style.width = '5%';
    progressPct.textContent = '5%';
    progressStatus.textContent = `Starting ${checks.length} analyzers against ${url}...`;

    const completedSet = new Set();
    let activeIdx = 0;
    renderPerCheckStatus(checks, activeIdx, completedSet);

    const payload = {
      url,
      params: paramsInput.value.trim(),
      checks_enabled: checks,
      cookie: cookieInput.value.trim() || null,
      delay: parseFloat(delaySlider.value),
      timeout: parseFloat(timeoutSlider.value),
      crawl: crawlCheckbox.checked,
      allow_remote: allowRemoteCheckbox ? allowRemoteCheckbox.checked : true,
      openapi_path: openapiInput.value.trim() || null,
    };

    // Optional Auth Profile
    if (authLoginInput.value.trim() && authUserInput.value.trim()) {
      payload.auth_profile = {
        login_url: authLoginInput.value.trim(),
        username: authUserInput.value.trim(),
        password: authPassInput.value,
      };
    }

    // Optional IDOR endpoints (requires auth, include only if auth provided)
    if (idorInput.value.trim() && payload.auth_profile) {
      const eps = idorInput.value.split(',').map(s => s.trim()).filter(Boolean);
      if (eps.length > 0) {
        payload.idor_profile = {
          user_a: payload.auth_profile,
          user_b: payload.auth_profile,
          test_endpoints: eps,
        };
      }
    }

    // Progressive timer while backend executes
    const timer = setInterval(() => {
      if (cancelled || !isScanning) return;
      if (activeIdx < checks.length - 1) {
        completedSet.add(checks[activeIdx]);
        activeIdx++;
        const pct = Math.min(90, Math.round(((activeIdx + 1) / checks.length) * 90));
        progressFill.style.width = `${pct}%`;
        progressPct.textContent = `${pct}%`;
        progressStatus.textContent = `Running ${checks[activeIdx]} check...`;
        renderPerCheckStatus(checks, activeIdx, completedSet);
      }
    }, 650);

    // WebSocket channel
    wsClient.connect('0', (data) => {
      if (cancelled) return;
      if (data.event === 'progress' || data.event === 'check_started') {
        if (data.pct) {
          progressFill.style.width = `${data.pct}%`;
          progressPct.textContent = `${data.pct}%`;
        }
        if (data.module) {
          progressStatus.textContent = `Analyzer: ${data.module} — ${data.message || 'Scanning...'}`;
          const foundIdx = checks.indexOf(data.module);
          if (foundIdx >= 0) {
            for (let i = 0; i < foundIdx; i++) completedSet.add(checks[i]);
            activeIdx = foundIdx;
            renderPerCheckStatus(checks, activeIdx, completedSet);
          }
        }
      }
    });

    try {
      const res = await api.scan(payload);
      if (cancelled) return;

      let fullScan = res;
      if (res?.status === 'queued' && res?.scan_id) {
        progressStatus.textContent = `Scan #${res.scan_id} queued — listening on /ws/scan/${res.scan_id}...`;
        fullScan = await new Promise((resolve, reject) => {
          let settled = false;
          const finish = async () => {
            if (settled || cancelled) return;
            settled = true;
            clearInterval(pollTimer);
            try {
              let detail = await api.getScan(res.scan_id);
              for (let i = 0; i < 4 && detail?.status !== 'completed' && !cancelled; i++) {
                await new Promise(r => setTimeout(r, 400));
                detail = await api.getScan(res.scan_id);
              }
              resolve(detail);
            } catch (e) {
              reject(e);
            }
          };

          wsClient.connect(String(res.scan_id), (wsData) => {
            if (cancelled) return;
            if (wsData.pct) {
              progressFill.style.width = `${wsData.pct}%`;
              progressPct.textContent = `${wsData.pct}%`;
            }
            if (wsData.module && wsData.module !== 'done') {
              progressStatus.textContent = `Analyzer: ${wsData.module} — ${wsData.message || 'Scanning...'}`;
            }
            if (wsData.event === 'completed' || wsData.event === 'scan_completed') {
              finish();
            } else if (wsData.event === 'failed') {
              settled = true;
              clearInterval(pollTimer);
              reject(new Error(wsData.message || 'Worker scan failed'));
            }
          });

          const pollTimer = setInterval(async () => {
            if (settled || cancelled) { clearInterval(pollTimer); return; }
            try {
              const check = await api.getScan(res.scan_id);
              if (check.status === 'completed') finish();
              else if (check.status === 'failed') {
                settled = true;
                clearInterval(pollTimer);
                reject(new Error('Background scan failed'));
              }
            } catch { /* retry next tick */ }
          }, 1200);
        });
      } else if (res?.scan_id) {
        try {
          fullScan = await api.getScan(res.scan_id);
        } catch { /* fallback to res */ }
      }

      clearInterval(timer);
      if (cancelled) return;

      checks.forEach(c => completedSet.add(c));
      renderPerCheckStatus(checks, checks.length, completedSet);
      progressFill.style.width = '100%';
      progressPct.textContent = '100%';
      progressStatus.textContent = `✅ Scan Complete! ${fullScan.total_findings ?? fullScan.findings?.length ?? 0} findings discovered.`;

      api.invalidateScanCache?.();
      const prevScans = store.getState().scans || [];
      const mergedScans = [
        fullScan,
        ...prevScans.filter(s => (s.scan_id ?? s.id) !== fullScan.scan_id),
      ];
      store.setState({ activeScan: fullScan, scans: mergedScans });
      toast.success(`Scan complete! Redirecting to Dashboard...`);

      setTimeout(() => {
        if (!cancelled) {
          router.navigate('#/overview');
        }
      }, 1100);
    } catch (err) {
      clearInterval(timer);
      if (cancelled) return;
      progressStatus.textContent = `✕ Scan failed: ${err.message}`;
      toast.error(`Scan failed: ${err.message}`);
    } finally {
      isScanning = false;
      wsClient.disconnect();
      runBtn.disabled = false;
      runBtn.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
          <polygon points="5 3 19 12 5 21 5 3"></polygon>
        </svg>
        <span>Run Scan</span>
      `;
    }
  });
}
