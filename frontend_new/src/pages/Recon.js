/**
 * WebShield — Passive Reconnaissance & Attack Surface Mapping Page
 */
import { api } from '../api.js';
import { store } from '../store.js';
import { renderFingerprintPanel } from '../components/FingerprintPanel.js';
import { renderSurfaceMapPanel } from '../components/SurfaceMapPanel.js';
import { toast } from '../components/Toast.js';

export function renderRecon(container) {
  const state = store.getState();
  const defaultUrl = state.activeScan?.target_url || 'http://127.0.0.1:5000';

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <h1 style="font-size: 22px; margin-bottom: 6px;">Passive Reconnaissance & Attack Surface</h1>
      <p style="color: var(--text-muted); font-size: 13px; margin: 0;">
        Passively fingerprint application technology stacks (web server, framework, language, database, CDN, WAF) and discover attack surfaces including HTML forms and client-side JavaScript endpoints.
      </p>
    </div>

    <!-- Shared URL Input Driving Both Panels -->
    <div class="card" style="margin-bottom: 24px;">
      <div style="display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap;">
        <div style="flex: 1; min-width: 280px;">
          <label style="display: block; font-weight: 700; font-size: 12px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 6px;">
            Target Hostname / Base URL
          </label>
          <input type="text" id="recon-target-input" class="input" value="${defaultUrl}" placeholder="http://127.0.0.1:5000" />
        </div>
        <button id="recon-analyze-btn" class="btn btn-primary" style="height: 40px; padding: 0 24px; font-size: 14px;">
          🛰️ Analyze Target
        </button>
      </div>
    </div>

    <div class="grid-12">
      <div class="col-6" id="recon-fp-mount"></div>
      <div class="col-6" id="recon-surface-mount"></div>
    </div>
  `;

  const input = container.querySelector('#recon-target-input');
  const btn = container.querySelector('#recon-analyze-btn');
  const fpMount = container.querySelector('#recon-fp-mount');
  const surfaceMount = container.querySelector('#recon-surface-mount');

  renderFingerprintPanel(fpMount, null);
  renderSurfaceMapPanel(surfaceMount, null);

  async function runRecon() {
    const url = input.value.trim();
    if (!url) {
      toast.warning('Please enter a target URL to begin reconnaissance.');
      return;
    }

    btn.disabled = true;
    btn.textContent = '⏳ Analyzing...';

    renderFingerprintPanel(fpMount, null, true);
    renderSurfaceMapPanel(surfaceMount, null, true);

    try {
      const [fpRes, surfaceRes] = await Promise.all([
        api.fingerprint(url),
        api.surface(url),
      ]);

      renderFingerprintPanel(fpMount, fpRes.fingerprint || fpRes);
      renderSurfaceMapPanel(surfaceMount, surfaceRes);
      toast.success(`Reconnaissance finished for ${url}`);
    } catch (err) {
      toast.error(`Recon failed: ${err.message}`);
      renderFingerprintPanel(fpMount, null, false, err.message);
      renderSurfaceMapPanel(surfaceMount, null, false, err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = '🛰️ Analyze Target';
    }
  }

  btn.addEventListener('click', runRecon);
}
