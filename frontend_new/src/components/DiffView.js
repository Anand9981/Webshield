/**
 * WebShield — Scan Diff View Component
 */
import { escapeHtml } from '../utils/format.js';

export function renderDiffView(container, diffData = null, onSelectFinding = null) {
  if (!diffData) {
    container.innerHTML = `
      <div class="empty-dashed card">
        <h4 style="margin: 0 0 6px;">Select scans to generate differential report</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0;">
          Differential verification calculates patched vulnerabilities, persistent exposures, and regressions.
        </p>
      </div>
    `;
    return;
  }

  const { baseline, target, resolved = [], persistent = [], regressions = [] } = diffData;

  const scoreBefore = baseline?.score ?? 0;
  const scoreAfter = target?.score ?? 0;
  const gradeBefore = baseline?.grade ?? '—';
  const gradeAfter = target?.grade ?? '—';

  const scoreDiff = scoreAfter - scoreBefore;
  const scoreDiffSign = scoreDiff > 0 ? `+${scoreDiff}` : `${scoreDiff}`;
  const scoreDiffColor = scoreDiff > 0 ? 'var(--emerald)' : (scoreDiff < 0 ? 'var(--sev-critical)' : 'var(--text-muted)');

  container.innerHTML = `
    <!-- 1. Posture Transition Bar -->
    <div class="card" style="margin-bottom: 20px; background: var(--bg-surface); padding: 20px;">
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;">
        <!-- Left: Before -->
        <div style="display: flex; align-items: center; gap: 14px;">
          <div style="
            width: 52px; height: 52px; border-radius: 50%;
            border: 4px solid var(--sev-critical);
            display: flex; align-items: center; justify-content: center;
            font-size: 20px; font-weight: 800; color: var(--sev-critical);
          ">
            ${gradeBefore}
          </div>
          <div>
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Before (Scan #${baseline?.scan_id})</div>
            <strong style="font-size: 15px;">Score ${scoreBefore}/100</strong>
            <small style="display: block; color: var(--text-muted); font-size: 11px;">${baseline?.total_findings || 0} findings</small>
          </div>
        </div>

        <!-- Center: Arrow & Posture Delta -->
        <div style="text-align: center;">
          <div style="font-size: 24px; color: var(--forest); line-height: 1; margin-bottom: 4px;">➔</div>
          <div style="font-size: 12px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Posture Delta</div>
          <div style="font-size: 22px; font-weight: 800; color: ${scoreDiffColor};">
            ${scoreDiffSign} pts
          </div>
        </div>

        <!-- Right: After -->
        <div style="display: flex; align-items: center; gap: 14px; text-align: right;">
          <div>
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">After (Scan #${target?.scan_id})</div>
            <strong style="font-size: 15px;">Score ${scoreAfter}/100</strong>
            <small style="display: block; color: var(--text-muted); font-size: 11px;">${target?.total_findings || 0} findings</small>
          </div>
          <div style="
            width: 52px; height: 52px; border-radius: 50%;
            border: 4px solid var(--emerald);
            display: flex; align-items: center; justify-content: center;
            font-size: 20px; font-weight: 800; color: var(--emerald);
          ">
            ${gradeAfter}
          </div>
        </div>
      </div>
    </div>

    <!-- 2. 4 KPI Cards -->
    <div class="grid-12" style="margin-bottom: 20px;">
      <div class="col-3 card" style="text-align: center;">
        <span style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Posture Delta</span>
        <div style="font-size: 26px; font-weight: 800; color: ${scoreDiffColor}; margin-top: 4px;">
          ${scoreDiffSign}
        </div>
      </div>
      <div class="col-3 card" style="text-align: center; border-bottom: 3px solid var(--emerald);">
        <span style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Resolved (Fixed)</span>
        <div style="font-size: 26px; font-weight: 800; color: var(--emerald); margin-top: 4px;">
          ${resolved.length}
        </div>
      </div>
      <div class="col-3 card" style="text-align: center; border-bottom: 3px solid var(--sev-medium);">
        <span style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Persistent</span>
        <div style="font-size: 26px; font-weight: 800; color: var(--sev-medium); margin-top: 4px;">
          ${persistent.length}
        </div>
      </div>
      <div class="col-3 card" style="text-align: center; border-bottom: 3px solid var(--sev-critical);">
        <span style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Regressions</span>
        <div style="font-size: 26px; font-weight: 800; color: var(--sev-critical); margin-top: 4px;">
          ${regressions.length}
        </div>
      </div>
    </div>

    <!-- 3. 3-Tab Diff Inspection -->
    <div class="card" style="padding: 0; overflow: hidden;">
      <div style="padding: 14px 16px 0; border-bottom: 1px solid var(--border-soft); background: var(--bg-subtle);">
        <div class="ws-tabs" id="diff-tabs" style="margin: 0; border: none;">
          <button class="ws-tab-btn active" data-tab="diff-resolved">
            ✓ Resolved (${resolved.length})
          </button>
          <button class="ws-tab-btn" data-tab="diff-persistent">
            ⚠ Persistent (${persistent.length})
          </button>
          <button class="ws-tab-btn" data-tab="diff-regressions">
            🚨 Regressions (${regressions.length})
          </button>
        </div>
      </div>

      <!-- Tab Content 1: Resolved -->
      <div id="diff-resolved" class="diff-tab-content" style="display: block; padding: 16px;">
        ${resolved.length === 0
          ? '<div style="text-align: center; padding: 24px; color: var(--text-muted);">No resolved vulnerabilities in this comparison.</div>'
          : `
            <table style="width: 100%; border-collapse: collapse; font-size: 13px;">
              <thead>
                <tr style="border-bottom: 1px solid var(--border-soft); color: var(--text-muted); text-align: left;">
                  <th style="padding: 8px;">Status</th>
                  <th style="padding: 8px;">Severity</th>
                  <th style="padding: 8px;">Title</th>
                  <th style="padding: 8px;">Category</th>
                  <th style="padding: 8px;">Endpoint</th>
                </tr>
              </thead>
              <tbody>
                ${resolved.map(f => `
                  <tr style="border-bottom: 1px solid var(--border-soft);">
                    <td style="padding: 8px; color: var(--emerald); font-weight: bold;">✓ Patched</td>
                    <td style="padding: 8px;"><span class="pill pill-${(f.severity || 'info').toLowerCase()}">${f.severity}</span></td>
                    <td style="padding: 8px; font-weight: 600;">${escapeHtml(f.title)}</td>
                    <td style="padding: 8px;">${escapeHtml(f.category || 'General')}</td>
                    <td style="padding: 8px;"><code>${escapeHtml(f.endpoint || '/')}</code></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          `
        }
      </div>

      <!-- Tab Content 2: Persistent -->
      <div id="diff-persistent" class="diff-tab-content" style="display: none; padding: 16px;">
        ${persistent.length === 0
          ? '<div style="text-align: center; padding: 24px; color: var(--text-muted);">No persistent findings recorded.</div>'
          : `
            <table style="width: 100%; border-collapse: collapse; font-size: 13px;">
              <thead>
                <tr style="border-bottom: 1px solid var(--border-soft); color: var(--text-muted); text-align: left;">
                  <th style="padding: 8px;">Status</th>
                  <th style="padding: 8px;">Severity</th>
                  <th style="padding: 8px;">Title</th>
                  <th style="padding: 8px;">Category</th>
                  <th style="padding: 8px;">Endpoint</th>
                </tr>
              </thead>
              <tbody>
                ${persistent.map(f => `
                  <tr style="border-bottom: 1px solid var(--border-soft);">
                    <td style="padding: 8px; color: var(--sev-medium); font-weight: bold;">⚠ Unfixed</td>
                    <td style="padding: 8px;"><span class="pill pill-${(f.severity || 'info').toLowerCase()}">${f.severity}</span></td>
                    <td style="padding: 8px; font-weight: 600;">${escapeHtml(f.title)}</td>
                    <td style="padding: 8px;">${escapeHtml(f.category || 'General')}</td>
                    <td style="padding: 8px;"><code>${escapeHtml(f.endpoint || '/')}</code></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          `
        }
      </div>

      <!-- Tab Content 3: Regressions -->
      <div id="diff-regressions" class="diff-tab-content" style="display: none; padding: 16px;">
        ${regressions.length === 0
          ? '<div class="empty-dashed" style="padding: 32px;"><h4 style="color: var(--emerald); margin-bottom: 4px;">No regressions 🎉</h4><p style="font-size: 13px; margin: 0;">No newly introduced vulnerabilities were detected in this rescan.</p></div>'
          : `
            <table style="width: 100%; border-collapse: collapse; font-size: 13px;">
              <thead>
                <tr style="border-bottom: 1px solid var(--border-soft); color: var(--text-muted); text-align: left;">
                  <th style="padding: 8px;">Status</th>
                  <th style="padding: 8px;">Severity</th>
                  <th style="padding: 8px;">Title</th>
                  <th style="padding: 8px;">Category</th>
                  <th style="padding: 8px;">Endpoint</th>
                </tr>
              </thead>
              <tbody>
                ${regressions.map(f => `
                  <tr style="border-bottom: 1px solid var(--border-soft);">
                    <td style="padding: 8px; color: var(--sev-critical); font-weight: bold;">🚨 New Alert</td>
                    <td style="padding: 8px;"><span class="pill pill-${(f.severity || 'info').toLowerCase()}">${f.severity}</span></td>
                    <td style="padding: 8px; font-weight: 600;">${escapeHtml(f.title)}</td>
                    <td style="padding: 8px;">${escapeHtml(f.category || 'General')}</td>
                    <td style="padding: 8px;"><code>${escapeHtml(f.endpoint || '/')}</code></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          `
        }
      </div>
    </div>
  `;

  // Tab switching
  container.querySelectorAll('#diff-tabs .ws-tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      container.querySelectorAll('#diff-tabs .ws-tab-btn').forEach(b => b.classList.remove('active'));
      container.querySelectorAll('.diff-tab-content').forEach(c => c.style.display = 'none');

      btn.classList.add('active');
      const tabId = btn.getAttribute('data-tab');
      const content = container.querySelector(`#${tabId}`);
      if (content) content.style.display = 'block';
    });
  });
}
