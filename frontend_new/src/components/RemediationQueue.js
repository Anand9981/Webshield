/**
 * WebShield — Remediation Queue Component (Top Priority Fix Candidates)
 */
import { escapeHtml, truncate } from '../utils/format.js';

const SEV_WEIGHT = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

export function renderRemediationQueue(container, findings = [], onSelectFinding = null) {
  if (!findings || findings.length === 0) {
    container.innerHTML = '';
    return;
  }

  // Sort by priority and take top 6
  const sorted = [...findings].sort((a, b) => {
    const wA = SEV_WEIGHT[(a.severity || '').toLowerCase()] || 0;
    const wB = SEV_WEIGHT[(b.severity || '').toLowerCase()] || 0;
    return wB - wA;
  });

  const priorityCandidates = sorted.slice(0, 6);

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
        <div>
          <h3 style="margin: 0; font-size: 16px;">Priority Remediation Queue</h3>
          <small style="color: var(--text-muted);">Top ${priorityCandidates.length} high-impact security remediations</small>
        </div>
        <a href="#/ledger" class="btn btn-ghost" style="font-size: 12px; padding: 4px 10px;">
          View All Findings →
        </a>
      </div>

      <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px;">
        ${priorityCandidates.map((f, i) => {
          const sev = (f.severity || 'info').toLowerCase();
          return `
            <div class="card card-lift remediation-card" data-idx="${i}" style="padding: 12px; cursor: pointer; background: var(--bg-subtle); display: flex; flex-direction: column; justify-content: space-between;">
              <div>
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                  <span class="pill pill-${sev}">${f.severity || 'Info'}</span>
                  <code style="font-size: 10px; color: var(--text-muted);">${f.finding_id || `#${i+1}`}</code>
                </div>
                <strong style="font-size: 13px; color: var(--text-primary); display: block; margin-bottom: 4px;">
                  ${escapeHtml(f.title)}
                </strong>
                <code style="font-size: 11px; color: var(--text-muted); display: block; word-break: break-all; margin-bottom: 8px;">
                  ${escapeHtml(truncate(f.endpoint || '/', 32))}
                </code>
              </div>
              <div style="font-size: 12px; color: var(--forest); font-weight: 600; border-top: 1px dashed var(--border-soft); padding-top: 6px;">
                Fix: ${escapeHtml(truncate(f.remediation || 'Apply patch guidance', 45))}
              </div>
            </div>
          `;
        }).join('')}
      </div>
    </div>
  `;

  container.querySelectorAll('.remediation-card').forEach(el => {
    el.addEventListener('click', () => {
      const idx = parseInt(el.getAttribute('data-idx'), 10);
      const selected = priorityCandidates[idx];
      if (onSelectFinding && selected) {
        onSelectFinding(selected);
      }
    });
  });
}
