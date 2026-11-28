/**
 * WebShield — Recent Scan Strip Component
 * Shows last 3 scans as mini cards. Click → jump to that scan's ledger.
 */
import { store } from '../store.js';
import { router } from '../router.js';
import { api } from '../api.js';
import { computePostureScore } from '../utils/chartHelpers.js';

export function renderRecentScanStrip(container) {
  const state = store.getState();
  const scans = state.scans || [];

  if (scans.length === 0) {
    container.innerHTML = '';
    return;
  }

  const recent = scans.slice(0, 3);

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
        <div>
          <h3 style="margin: 0; font-size: 16px; font-family: var(--font-heading); color: var(--text-primary);">Recent Scans</h3>
          <small style="color: var(--text-muted);">Last ${recent.length} scan${recent.length > 1 ? 's' : ''} — click to view findings</small>
        </div>
        <a href="#/history" class="btn btn-ghost" style="font-size: 12px; padding: 4px 10px;">
          View History →
        </a>
      </div>

      <div class="recent-scan-strip">
        ${recent.map((scan, i) => {
          const highCrit = scan.high_count ?? ((scan.counts?.critical || 0) + (scan.counts?.high || 0));
          const med = scan.medium_count ?? (scan.counts?.medium || 0);
          const lowInfo = scan.low_info_count ?? ((scan.counts?.low || 0) + (scan.counts?.info || 0));
          const total = scan.total_findings ?? scan.findings_count ?? (highCrit + med + lowInfo);

          // Compute grade from findings array if available, otherwise estimate from summary counts
          let grade = 'A';
          if (scan.findings && scan.findings.length > 0) {
            grade = computePostureScore(scan.findings).grade;
          } else {
            const score = Math.max(0, 100 - (highCrit * 15) - (med * 7) - (lowInfo * 2));
            if (score < 50) grade = 'F';
            else if (score < 65) grade = 'D';
            else if (score < 80) grade = 'C';
            else if (score < 90) grade = 'B';
          }

          const timeAgo = formatTimeAgo(scan.started_at || scan.timestamp);
          const gradeColor = grade === 'A' ? '#52B788'
                           : grade === 'B' ? '#74C69D'
                           : grade === 'C' ? '#F4A261'
                           : '#E63946';

          return `
            <div class="recent-scan-card card-lift" data-scan-idx="${i}" data-scan-id="${scan.scan_id}">
              <div class="recent-scan-card-head">
                <div class="recent-scan-grade" style="background: ${gradeColor}20; color: ${gradeColor}; border: 1px solid ${gradeColor}40;">
                  ${grade}
                </div>
                <div>
                  <div style="font-size: 13px; font-weight: 700; color: var(--text-primary);">Scan #${scan.scan_id}</div>
                  <div style="font-size: 11px; color: var(--text-muted);">${timeAgo}</div>
                </div>
              </div>

              <div class="recent-scan-url" title="${scan.target_url || ''}">
                <code>${scan.target_url || 'Unknown target'}</code>
              </div>

              <div class="recent-scan-stats">
                <span class="recent-scan-stat">
                  <span style="font-weight: 800; color: var(--text-primary);">${total}</span> findings
                </span>
                ${highCrit > 0 ? `
                  <span class="recent-scan-stat" style="color: var(--sev-critical);">
                    <span style="font-weight: 800;">${highCrit}</span> critical/high
                  </span>
                ` : `
                  <span class="recent-scan-stat" style="color: var(--emerald);">
                    ✓ clean
                  </span>
                `}
              </div>
            </div>
          `;
        }).join('')}
      </div>
    </div>
  `;

  // Click handlers → load scan and go to ledger
  container.querySelectorAll('.recent-scan-card').forEach(el => {
    el.style.cursor = 'pointer';
    el.addEventListener('click', async () => {
      const scanId = el.dataset.scanId;
      try {
        const fullScan = await api.getScan(scanId);
        store.setState({ activeScan: fullScan });
        router.navigate('#/ledger');
      } catch (err) {
        router.navigate('#/ledger');
      }
    });
  });
}

function formatTimeAgo(dateStr) {
  if (!dateStr) return 'Unknown';
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}
