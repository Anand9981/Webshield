/**
 * WebShield — Surface Map Panel Component
 */
import { escapeHtml } from '../utils/format.js';
import { toast } from './Toast.js';
import { router } from '../router.js';

export function renderSurfaceMapPanel(container, surfaceData = null, loading = false, error = null, baseUrl = '') {
  if (loading) {
    container.innerHTML = `
      <div class="card">
        <h3 style="margin-bottom: 16px; font-size: 16px;">Attack Surface Map</h3>
        <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px;">
          ${[1, 2, 3, 4].map(() => `<div class="skeleton" style="height: 60px;"></div>`).join('')}
        </div>
        <div class="skeleton" style="height: 180px;"></div>
      </div>
    `;
    return;
  }

  if (error) {
    container.innerHTML = `
      <div class="card" style="border-left: 4px solid var(--sev-critical);">
        <h3 style="margin-bottom: 8px; font-size: 16px; color: var(--sev-critical);">Surface Mapping Failed</h3>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0;">
          Could not map attack surface — ${escapeHtml(error)}
        </p>
      </div>
    `;
    return;
  }

  if (!surfaceData) {
    container.innerHTML = `
      <div class="card empty-dashed">
        <h4 style="margin: 0 0 6px;">Map surface first</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0;">
          Discover reachable endpoints, parsed HTML forms, and regex-harvested JavaScript routes.
        </p>
      </div>
    `;
    return;
  }

  const routes = surfaceData.routes || [];
  const forms = surfaceData.forms || [];
  const jsEndpoints = surfaceData.js_endpoints || [];

  // Count distinct methods
  const allMethods = new Set();
  routes.forEach(r => (r.methods || ['GET']).forEach(m => allMethods.add(m)));

  container.innerHTML = `
    <div class="card">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 8px;">
        <h3 style="margin: 0; font-size: 16px;">Attack Surface Map</h3>
        <div style="display: flex; gap: 8px;">
          <select id="surface-source-filter" class="select" style="width: auto; padding: 4px 10px; font-size: 12px;">
            <option value="all">All Sources</option>
            <option value="crawler">Crawler</option>
            <option value="form">HTML Forms</option>
            <option value="js">JavaScript</option>
            <option value="openapi">OpenAPI</option>
          </select>
          <button id="copy-surface-json-btn" class="btn btn-ghost" style="padding: 4px 10px; font-size: 12px;">
            📋 Copy JSON
          </button>
        </div>
      </div>

      <!-- 4 Mini KPIs -->
      <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px;">
        <div style="background: var(--bg-subtle); padding: 10px; border-radius: var(--radius-md); text-align: center;">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Routes</div>
          <div style="font-size: 20px; font-weight: 800; color: var(--forest);">${routes.length}</div>
        </div>
        <div style="background: var(--bg-subtle); padding: 10px; border-radius: var(--radius-md); text-align: center;">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Forms</div>
          <div style="font-size: 20px; font-weight: 800; color: var(--forest);">${forms.length}</div>
        </div>
        <div style="background: var(--bg-subtle); padding: 10px; border-radius: var(--radius-md); text-align: center;">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">JS Endpoints</div>
          <div style="font-size: 20px; font-weight: 800; color: var(--forest);">${jsEndpoints.length}</div>
        </div>
        <div style="background: var(--bg-subtle); padding: 10px; border-radius: var(--radius-md); text-align: center;">
          <div style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Methods</div>
          <div style="font-size: 20px; font-weight: 800; color: var(--forest);">${allMethods.size || 1}</div>
        </div>
      </div>

      <!-- Route Table -->
      <div style="max-height: 240px; overflow-y: auto; border: 1px solid var(--border-soft); border-radius: var(--radius-md); margin-bottom: 16px;">
        <table style="width: 100%; border-collapse: collapse; font-size: 12px;">
          <thead style="background: var(--bg-subtle); position: sticky; top: 0;">
            <tr style="text-align: left; border-bottom: 1px solid var(--border-soft);">
              <th style="padding: 8px 10px;">Method</th>
              <th style="padding: 8px 10px;">Path</th>
              <th style="padding: 8px 10px;">Params</th>
              <th style="padding: 8px 10px;">Source</th>
            </tr>
          </thead>
          <tbody id="surface-table-body">
            ${renderRouteRows(routes)}
          </tbody>
        </table>
      </div>

      <!-- Collapsible JS Endpoints -->
      ${jsEndpoints.length > 0 ? `
        <details style="background: var(--bg-subtle); border-radius: var(--radius-md); padding: 10px 14px; border: 1px solid var(--border-soft);">
          <summary style="font-size: 12px; font-weight: 700; cursor: pointer; color: var(--forest);">
            Discovered JS Endpoints (${jsEndpoints.length})
          </summary>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px;">
            ${jsEndpoints.map(ep => `<span class="pill pill-info js-ep-pill" data-ep="${escapeHtml(ep)}" style="font-family: var(--font-mono); font-size: 11px; cursor: pointer;" title="Click to copy">${escapeHtml(ep)}</span>`).join('')}
          </div>
        </details>
      ` : ''}
    </div>
  `;

  function renderRouteRows(routeList) {
    if (routeList.length === 0) {
      return `<tr><td colspan="4" style="text-align: center; padding: 16px; color: var(--text-muted);">No matching routes</td></tr>`;
    }
    return routeList.map(r => {
      const methods = r.methods || ['GET'];
      const params = Object.keys(r.params || {}).join(', ') || '—';
      const source = r.source || 'crawler';
      return `
        <tr class="surface-route-row" data-endpoint="${escapeHtml(r.endpoint)}" style="border-bottom: 1px solid var(--border-soft); cursor: pointer;" title="Click to scan this endpoint">
          <td style="padding: 8px 10px; width: 70px;">
            ${methods.map(m => `<span class="pill pill-info" style="font-size: 9px; padding: 1px 4px;">${m}</span>`).join(' ')}
          </td>
          <td style="padding: 8px 10px; font-family: var(--font-mono); font-weight: 600;">
            ${escapeHtml(r.endpoint)}
          </td>
          <td style="padding: 8px 10px; color: var(--text-muted); font-size: 11px;">
            ${escapeHtml(params)}
          </td>
          <td style="padding: 8px 10px;">
            <span class="pill pill-safe" style="font-size: 9px;">${escapeHtml(source)}</span>
          </td>
        </tr>
      `;
    }).join('');
  }

  // Route click → Scan & Analyze pre-filled with that endpoint
  function bindRouteClicks() {
    container.querySelectorAll('.surface-route-row').forEach(row => {
      row.addEventListener('click', () => {
        const ep = row.getAttribute('data-endpoint') || '/';
        let fullUrl = ep;
        if (baseUrl && !ep.startsWith('http')) {
          try {
            fullUrl = new URL(ep, baseUrl).href;
          } catch {
            fullUrl = `${baseUrl.replace(/\/$/, '')}${ep.startsWith('/') ? '' : '/'}${ep}`;
          }
        }
        router.navigate(`#/scan?url=${encodeURIComponent(fullUrl)}`);
      });
    });
  }
  bindRouteClicks();

  // JS endpoint click → copy to clipboard
  container.querySelectorAll('.js-ep-pill').forEach(pill => {
    pill.addEventListener('click', () => {
      const ep = pill.getAttribute('data-ep');
      navigator.clipboard?.writeText(ep).then(() => {
        toast.success(`Copied endpoint: ${ep}`);
      }).catch(() => {
        toast.info(ep);
      });
    });
  });

  // Filter routes by source
  const sourceFilter = container.querySelector('#surface-source-filter');
  const tableBody = container.querySelector('#surface-table-body');

  sourceFilter.addEventListener('change', (e) => {
    const val = e.target.value.toLowerCase();
    const filtered = val === 'all'
      ? routes
      : routes.filter(r => (r.source || 'crawler').toLowerCase().includes(val));
    tableBody.innerHTML = renderRouteRows(filtered);
    bindRouteClicks();
  });

  // Copy JSON
  container.querySelector('#copy-surface-json-btn').addEventListener('click', () => {
    navigator.clipboard.writeText(JSON.stringify(surfaceData, null, 2)).then(() => {
      toast.success('Attack surface map copied to clipboard!');
    }).catch(() => {
      toast.error('Failed to copy JSON.');
    });
  });
}
