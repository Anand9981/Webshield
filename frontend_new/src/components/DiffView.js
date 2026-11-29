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
      <div class="diff-posture-bar" style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;">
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
        <div class="diff-posture-delta" style="text-align: center;">
          <div class="diff-posture-arrow" style="font-size: 24px; color: var(--forest); line-height: 1; margin-bottom: 4px;">➔</div>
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

    <!-- 3. Fix Verification Certificate -->
    <div class="card diff-cert-card" style="margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; border-left: 4px solid ${regressions.length === 0 && resolved.length > 0 ? 'var(--emerald)' : 'var(--forest)'};">
      <div>
        <div style="font-size: 11px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); margin-bottom: 4px;">
          🏆 Fix Verification Certificate
        </div>
        <div style="font-size: 15px; font-weight: 700; color: var(--text-primary);">
          ${resolved.length > 0 && regressions.length === 0
            ? `Your fixes worked! ${resolved.length} finding${resolved.length !== 1 ? 's' : ''} resolved, 0 regressions.`
            : `${resolved.length} finding${resolved.length !== 1 ? 's' : ''} resolved, ${persistent.length} persistent, ${regressions.length} regression${regressions.length !== 1 ? 's' : ''}.`}
        </div>
        <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
          Baseline #${baseline?.scan_id} (Grade ${gradeBefore}) → Current #${target?.scan_id} (Grade ${gradeAfter}) · Target: <code>${escapeHtml(target?.target_url || baseline?.target_url || '')}</code>
        </div>
      </div>
      <button id="download-verify-cert-btn" class="btn btn-primary" style="font-size: 13px; padding: 8px 18px;">
        📜 Download Certificate (HTML)
      </button>
    </div>

    <!-- 4. 3-Tab Diff Inspection -->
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
                ${resolved.map((f, idx) => `
                  <tr class="diff-finding-row" data-group="resolved" data-idx="${idx}" style="border-bottom: 1px solid var(--border-soft); cursor: pointer;">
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
                ${persistent.map((f, idx) => `
                  <tr class="diff-finding-row" data-group="persistent" data-idx="${idx}" style="border-bottom: 1px solid var(--border-soft); cursor: pointer;">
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
                ${regressions.map((f, idx) => `
                  <tr class="diff-finding-row" data-group="regressions" data-idx="${idx}" style="border-bottom: 1px solid var(--border-soft); cursor: pointer;">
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

  // Row click → open Detail Inspector
  const groups = { resolved, persistent, regressions };
  container.querySelectorAll('.diff-finding-row').forEach(row => {
    row.addEventListener('click', () => {
      const grp = row.getAttribute('data-group');
      const idx = parseInt(row.getAttribute('data-idx'), 10);
      const finding = groups[grp]?.[idx];
      if (onSelectFinding && finding) {
        onSelectFinding(finding);
      }
    });
  });

  // Certificate Download (HTML)
  const certBtn = container.querySelector('#download-verify-cert-btn');
  if (certBtn) {
    certBtn.addEventListener('click', () => {
      const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>WebShield Fix Verification Certificate</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #F6F8F4; color: #122C21; padding: 40px; }
  .cert { max-width: 760px; margin: 0 auto; background: #FFFFFF; border: 2px solid #52B788; border-radius: 16px; padding: 36px; box-shadow: 0 12px 32px rgba(18,44,33,0.08); }
  .badge { display: inline-block; background: #E9F7EF; color: #1B4332; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 12px; }
  h1 { margin: 14px 0 6px; font-size: 26px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 24px 0; }
  .box { background: #F6F8F4; padding: 14px; border-radius: 10px; text-align: center; }
  .box .num { font-size: 24px; font-weight: 800; }
  .meta { font-size: 13px; color: #4A6356; border-top: 1px solid #DCE6DA; padding-top: 16px; margin-top: 20px; }
</style>
</head>
<body>
  <div class="cert">
    <span class="badge">🛡️ WEBSHIELD ENTERPRISE v3.0 · FIX VERIFICATION CERTIFICATE</span>
    <h1>${resolved.length > 0 && regressions.length === 0 ? 'Security Fixes Verified' : 'Differential Verification Report'}</h1>
    <p>Target: <strong>${escapeHtml(target?.target_url || baseline?.target_url || 'N/A')}</strong></p>
    <p>Transition: Baseline Scan #${baseline?.scan_id} (Grade ${gradeBefore}, ${scoreBefore}/100) ➔ Current Scan #${target?.scan_id} (Grade ${gradeAfter}, ${scoreAfter}/100)</p>
    <div class="grid">
      <div class="box"><div>Posture Delta</div><div class="num">${scoreDiffSign} pts</div></div>
      <div class="box"><div>Resolved</div><div class="num" style="color:#2D6A4F;">${resolved.length}</div></div>
      <div class="box"><div>Persistent</div><div class="num" style="color:#E76F51;">${persistent.length}</div></div>
      <div class="box"><div>Regressions</div><div class="num" style="color:#E63946;">${regressions.length}</div></div>
    </div>
    <div class="meta">Generated on ${new Date().toLocaleString()} by WebShield Differential Verification Engine.</div>
  </div>
</body>
</html>`;
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `webshield-verification-scan-${baseline?.scan_id}-vs-${target?.scan_id}.html`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
  }
}
