/**
 * WebShield — Export Station Component
 */
import { formatBytes } from '../utils/format.js';
import { toast } from './Toast.js';

export function renderExportStation(container, activeScan = null) {
  if (!activeScan || !activeScan.scan_id) {
    container.innerHTML = `
      <div class="card" style="margin-bottom: 24px;">
        <h3 style="margin-bottom: 8px;">Compliance & Engineering Export Station</h3>
        <p style="color: var(--text-muted); font-size: 13px; margin-bottom: 16px;">
          Download executive audit reports and machine-readable data feeds.
        </p>
        <div class="grid-12">
          <div class="col-4 card" style="text-align: center; padding: 24px; opacity: 0.6;">
            <h4>JSON Report</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 8px 0 16px;">Run a scan first to enable</p>
            <button class="btn btn-secondary" disabled style="width: 100%;">Download JSON</button>
          </div>
          <div class="col-4 card" style="text-align: center; padding: 24px; opacity: 0.6;">
            <h4>HTML Report</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 8px 0 16px;">Run a scan first to enable</p>
            <button class="btn btn-secondary" disabled style="width: 100%;">Download HTML</button>
          </div>
          <div class="col-4 card" style="text-align: center; padding: 24px; opacity: 0.6;">
            <h4>CSV Report</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 8px 0 16px;">Run a scan first to enable</p>
            <button class="btn btn-secondary" disabled style="width: 100%;">Download CSV</button>
          </div>
        </div>
      </div>
    `;
    return;
  }

  const scanId = activeScan.scan_id;

  container.innerHTML = `
    <div class="card" style="margin-bottom: 24px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 8px;">
        <div>
          <h3 style="margin: 0; font-size: 16px;">Audit Report Export Station</h3>
          <small style="color: var(--text-muted);">Self-contained downloads generated from scan #${scanId}</small>
        </div>
        <span class="pill pill-safe">Audit #${scanId} Ready</span>
      </div>

      <div class="grid-12">
        <!-- JSON Card -->
        <div class="col-3 card card-lift" style="display: flex; flex-direction: column; justify-content: space-between;">
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <span style="font-size: 24px;">⚙️</span>
              <span id="size-json" class="pill pill-info skeleton" style="min-width: 48px; height: 18px;"></span>
            </div>
            <h4 style="margin: 0 0 6px;">JSON Data Feed</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 0 0 16px;">
              Machine-readable AST format for CI/CD gates, SIEM, and automated pipelines.
            </p>
          </div>
          <button class="btn btn-primary download-btn" data-fmt="json" style="width: 100%;">
            Download JSON
          </button>
        </div>

        <!-- HTML Card -->
        <div class="col-3 card card-lift" style="display: flex; flex-direction: column; justify-content: space-between;">
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <span style="font-size: 24px;">📄</span>
              <span id="size-html" class="pill pill-info skeleton" style="min-width: 48px; height: 18px;"></span>
            </div>
            <h4 style="margin: 0 0 6px;">Executive HTML Report</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 0 0 16px;">
              Self-contained interactive dashboard report for leadership, stakeholders, and clients.
            </p>
          </div>
          <button class="btn btn-primary download-btn" data-fmt="html" style="width: 100%;">
            Download HTML
          </button>
        </div>

        <!-- CSV Card -->
        <div class="col-3 card card-lift" style="display: flex; flex-direction: column; justify-content: space-between;">
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <span style="font-size: 24px;">📊</span>
              <span id="size-csv" class="pill pill-info skeleton" style="min-width: 48px; height: 18px;"></span>
            </div>
            <h4 style="margin: 0 0 6px;">Tabular CSV Matrix</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 0 0 16px;">
              Excel-ready spreadsheet for security backlogs, Jira ticket creation, and triage.
            </p>
          </div>
          <button class="btn btn-primary download-btn" data-fmt="csv" style="width: 100%;">
            Download CSV
          </button>
        </div>

        <!-- PDF Executive Report Card -->
        <div class="col-3 card card-lift" style="display: flex; flex-direction: column; justify-content: space-between;">
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <span style="font-size: 24px;">📕</span>
              <span id="size-pdf" class="pill pill-info skeleton" style="min-width: 48px; height: 18px;"></span>
            </div>
            <h4 style="margin: 0 0 6px;">PDF Executive Report</h4>
            <p style="font-size: 12px; color: var(--text-muted); margin: 0 0 16px;">
              Branded executive PDF summary ready for client sign-off and compliance archives.
            </p>
          </div>
          <button class="btn btn-primary download-btn" data-fmt="pdf" style="width: 100%;">
            Download PDF
          </button>
        </div>
      </div>
    </div>
  `;

  // Fetch HEAD sizes in background
  ['json', 'html', 'csv', 'pdf'].forEach(fmt => {
    const badge = container.querySelector(`#size-${fmt}`);
    fetch(`/api/scans/${scanId}/export/${fmt}`, { method: 'HEAD' })
      .then(res => {
        if (badge) {
          badge.classList.remove('skeleton');
          const len = res.headers.get('content-length');
          badge.textContent = len ? formatBytes(parseInt(len, 10)) : `${fmt.toUpperCase()}`;
        }
      })
      .catch(() => {
        if (badge) {
          badge.classList.remove('skeleton');
          badge.textContent = fmt.toUpperCase();
        }
      });
  });

  // Wire download buttons
  container.querySelectorAll('.download-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const fmt = e.currentTarget.getAttribute('data-fmt');
      const url = `/api/scans/${scanId}/export/${fmt}`;
      const a = document.createElement('a');
      a.href = url;
      a.download = `webshield-scan-${scanId}.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      toast.success(`Exporting ${fmt.toUpperCase()} report...`);
    });
  });
}
