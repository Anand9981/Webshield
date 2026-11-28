/**
 * WebShield — Fingerprint Panel Component
 */
import { escapeHtml } from '../utils/format.js';

export function renderFingerprintPanel(container, fpData = null, loading = false, error = null) {
  if (loading) {
    container.innerHTML = `
      <div class="card">
        <h3 style="margin-bottom: 16px; font-size: 16px;">Technology Stack Fingerprint</h3>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px;">
          ${[1, 2, 3, 4, 5, 6].map(() => `
            <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md);">
              <div class="skeleton" style="height: 12px; width: 60px; margin-bottom: 8px;"></div>
              <div class="skeleton" style="height: 20px; width: 120px; margin-bottom: 6px;"></div>
              <div class="skeleton" style="height: 12px; width: 80px;"></div>
            </div>
          `).join('')}
        </div>
      </div>
    `;
    return;
  }

  if (error) {
    container.innerHTML = `
      <div class="card" style="border-left: 4px solid var(--sev-critical);">
        <h3 style="margin-bottom: 8px; font-size: 16px; color: var(--sev-critical);">Reconnaissance Failed</h3>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0;">
          Could not detect technology fingerprint — ${escapeHtml(error)}
        </p>
      </div>
    `;
    return;
  }

  if (!fpData) {
    container.innerHTML = `
      <div class="card empty-dashed">
        <h4 style="margin: 0 0 6px;">No fingerprint data yet</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0;">
          Enter a target URL and analyze to uncover passive server, framework, language, and database signatures.
        </p>
      </div>
    `;
    return;
  }

  const { server, language, framework, database, cdn, waf } = fpData;

  function confPill(conf = 'Low') {
    const c = String(conf).toLowerCase();
    const pillClass = c === 'high' ? 'pill-safe' : (c === 'medium' ? 'pill-warn' : 'pill-info');
    return `<span class="pill ${pillClass}" style="font-size: 10px;">${conf} Conf</span>`;
  }

  container.innerHTML = `
    <div class="card">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
        <h3 style="margin: 0; font-size: 16px;">Technology Stack Fingerprint</h3>
        <span class="pill pill-safe">Passive Detection</span>
      </div>

      <!-- 6-Grid Result Cards -->
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px;">
        <!-- Server -->
        <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md); border: 1px solid var(--border-soft);">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700; margin-bottom: 4px;">Web Server</div>
          <div style="font-size: 16px; font-weight: 700; color: var(--forest);">${escapeHtml(server?.name || 'Unknown')}</div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 6px;">
            <small style="color: var(--text-secondary); font-size: 11px;">${escapeHtml(server?.version || 'Default')}</small>
            ${confPill(server?.confidence || 'High')}
          </div>
        </div>

        <!-- Language -->
        <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md); border: 1px solid var(--border-soft);">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700; margin-bottom: 4px;">Language</div>
          <div style="font-size: 16px; font-weight: 700; color: var(--forest);">${escapeHtml(language?.name || 'Unknown')}</div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 6px;">
            <small style="color: var(--text-secondary); font-size: 11px;">Runtime</small>
            ${confPill(language?.confidence || 'Medium')}
          </div>
        </div>

        <!-- Framework -->
        <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md); border: 1px solid var(--border-soft);">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700; margin-bottom: 4px;">Framework</div>
          <div style="font-size: 16px; font-weight: 700; color: var(--forest);">${escapeHtml(framework?.name || 'Generic / None')}</div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 6px;">
            <small style="color: var(--text-secondary); font-size: 11px;">Web App</small>
            ${confPill(framework?.confidence || 'Medium')}
          </div>
        </div>

        <!-- Database -->
        <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md); border: 1px solid var(--border-soft);">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700; margin-bottom: 4px;">Database</div>
          <div style="font-size: 16px; font-weight: 700; color: var(--forest);">${escapeHtml(database?.name || 'None Inferred')}</div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 6px;">
            <small style="color: var(--text-secondary); font-size: 11px;">RDBMS</small>
            ${confPill(database?.confidence || 'Low')}
          </div>
        </div>

        <!-- CDN -->
        <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md); border: 1px solid var(--border-soft);">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700; margin-bottom: 4px;">CDN Edge</div>
          <div style="font-size: 16px; font-weight: 700; color: var(--text-primary);">${escapeHtml(cdn?.name || 'None detected')}</div>
          <div style="margin-top: 6px;">
            <small style="color: var(--text-muted); font-size: 11px;">Proxy / Cache</small>
          </div>
        </div>

        <!-- WAF -->
        <div style="background: var(--bg-subtle); padding: 14px; border-radius: var(--radius-md); border: 1px solid var(--border-soft);">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700; margin-bottom: 4px;">WAF Protection</div>
          <div style="font-size: 16px; font-weight: 700; color: var(--text-primary);">${escapeHtml(waf?.name || 'None detected')}</div>
          <div style="margin-top: 6px;">
            <small style="color: var(--text-muted); font-size: 11px;">App Firewall</small>
          </div>
        </div>
      </div>
    </div>
  `;
}
