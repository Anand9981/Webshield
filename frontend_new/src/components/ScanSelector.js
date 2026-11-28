/**
 * WebShield — Scan Selector Component for Fix Verification
 */
export function renderScanSelector(container, scans = [], selectedA = null, selectedB = null, onCompare = null) {
  if (!scans || scans.length < 2) {
    container.innerHTML = `
      <div class="card empty-dashed" style="margin-bottom: 20px;">
        <h4 style="margin: 0 0 6px;">Run at least two scans to compare — one before fix, one after</h4>
        <p style="font-size: 13px; color: var(--text-muted); margin: 0 0 12px;">
          Execute a baseline scan, apply your security remediations, and run a second verification scan to generate differential diff analysis.
        </p>
        <a href="#/scan" class="btn btn-primary" style="font-size: 13px;">Go to Scan &amp; Analyze →</a>
      </div>
    `;
    return;
  }

  const defaultA = selectedA || (scans.length >= 2 ? scans[1].scan_id : scans[0].scan_id);
  const defaultB = selectedB || scans[0].scan_id;

  container.innerHTML = `
    <div class="card" style="margin-bottom: 20px; background: var(--bg-surface);">
      <div class="grid-12" style="align-items: flex-end;">
        <div class="col-5">
          <label style="display: block; font-weight: 600; font-size: 13px; margin-bottom: 6px;">
            Baseline Audit Run (Scan A — Before Patch)
          </label>
          <select id="diff-select-a" class="select" style="width: 100%;">
            ${scans.map(s => {
              const count = s.total_findings !== undefined ? s.total_findings : (s.findings_count || 0);
              const selected = s.scan_id === defaultA ? 'selected' : '';
              return `<option value="${s.scan_id}" ${selected}>#${s.scan_id} — ${s.target_url} (${count} findings)</option>`;
            }).join('')}
          </select>
        </div>

        <div class="col-5">
          <label style="display: block; font-weight: 600; font-size: 13px; margin-bottom: 6px;">
            Target Audit Run (Scan B — After Patch)
          </label>
          <select id="diff-select-b" class="select" style="width: 100%;">
            ${scans.map(s => {
              const count = s.total_findings !== undefined ? s.total_findings : (s.findings_count || 0);
              const selected = s.scan_id === defaultB ? 'selected' : '';
              return `<option value="${s.scan_id}" ${selected}>#${s.scan_id} — ${s.target_url} (${count} findings)</option>`;
            }).join('')}
          </select>
        </div>

        <div class="col-2">
          <button id="trigger-diff-btn" class="btn btn-primary" style="width: 100%; height: 40px;">
            Compare
          </button>
        </div>
      </div>
    </div>
  `;

  const selA = container.querySelector('#diff-select-a');
  const selB = container.querySelector('#diff-select-b');
  const btn = container.querySelector('#trigger-diff-btn');

  function doCompare() {
    const valA = parseInt(selA.value, 10);
    const valB = parseInt(selB.value, 10);
    if (onCompare) {
      onCompare(valA, valB);
    }
  }

  btn.addEventListener('click', doCompare);
  selA.addEventListener('change', doCompare);
  selB.addEventListener('change', doCompare);
}
