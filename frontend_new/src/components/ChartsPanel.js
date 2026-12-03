/**
 * WebShield — Dashboard Charts Panel (Blueprint-Aligned)
 * Left:  Severity Donut (Findings by severity with center score)
 * Right: Category Stacked Bar (8 categories × severity breakdown)
 */
import Chart from 'chart.js/auto';
import { router } from '../router.js';
import { buildSeverityDonut, buildCategoryStacked, computePostureScore, SEVERITY_COLORS, ALL_CATEGORIES } from '../utils/chartHelpers.js';

let severityDonutInstance = null;
let categoryBarInstance = null;

export function renderChartsPanel(container, findings = []) {
  // Destroy existing instances
  if (severityDonutInstance) { severityDonutInstance.destroy(); severityDonutInstance = null; }
  if (categoryBarInstance)   { categoryBarInstance.destroy();   categoryBarInstance = null; }

  const posture = computePostureScore(findings);
  const totalFindings = findings.length;

  // Severity counts for legend (case-insensitive)
  const sevCounts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  findings.forEach(f => {
    const raw = String(f.severity || 'Info').trim();
    const s = raw.charAt(0).toUpperCase() + raw.slice(1).toLowerCase();
    if (sevCounts[s] !== undefined) sevCounts[s]++;
  });

  container.innerHTML = `
    <section class="middle-grid" aria-label="Security Analysis Charts">
      <!-- Left: Severity Donut -->
      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">🛡️</div>
            <div>
              <h3 class="card-title">Severity Distribution</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Findings grouped by severity level
              </span>
            </div>
          </div>
          <div class="chart-filter-pills">
            <button class="chart-tab-btn active" style="pointer-events: none;">Active Scan</button>
          </div>
        </div>

        <div class="donut-layout donut-layout-lg">
          <div class="donut-circle-wrap donut-circle-wrap-lg">
            <canvas id="dashSeverityDonut"></canvas>
            <div class="donut-center-stat">
              <div class="big">${posture.score}</div>
              <div class="small">Grade ${posture.grade}</div>
            </div>
          </div>

          <div class="legend-list">
            ${['Critical', 'High', 'Medium', 'Low', 'Info'].map(sev => `
              <div class="legend-item">
                <div class="legend-dot-label">
                  <span class="legend-dot" style="background: ${SEVERITY_COLORS[sev]}; box-shadow: 0 0 8px ${SEVERITY_COLORS[sev]}60;"></span>
                  ${sev}
                </div>
                <span class="legend-pct">${sevCounts[sev]}</span>
              </div>
            `).join('')}
            <div class="legend-item" style="border-top: 1px solid var(--border-soft); padding-top: 8px; margin-top: 4px;">
              <div class="legend-dot-label" style="font-weight: 800;">
                Total
              </div>
              <span class="legend-pct" style="font-size: 14px;">${totalFindings}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Right: Category Stacked Bar -->
      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">📊</div>
            <div>
              <h3 class="card-title">Category Breakdown</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Findings per security check category
              </span>
            </div>
          </div>
          <div class="chart-filter-pills" id="category-chart-filters" style="display: flex; gap: 6px; flex-wrap: wrap;">
            <button type="button" class="chart-tab-btn active" data-sev="all">All</button>
            <button type="button" class="chart-tab-btn" data-sev="high">Crit/High</button>
            <button type="button" class="chart-tab-btn" data-sev="medium">Medium</button>
            <button type="button" class="chart-tab-btn" data-sev="low">Low/Info</button>
          </div>
        </div>

        <div class="chart-canvas-wrap">
          <canvas id="dashCategoryBar" style="cursor: pointer;"></canvas>
        </div>

        <!-- Compact category legend -->
        <div style="display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px;">
          ${['Critical', 'High', 'Medium', 'Low', 'Info'].map(sev => `
            <span style="display: inline-flex; align-items: center; gap: 4px; font-size: 10.5px; font-weight: 700; color: var(--text-secondary);">
              <span style="width: 8px; height: 8px; border-radius: 2px; background: ${SEVERITY_COLORS[sev]};"></span>
              ${sev}
            </span>
          `).join('')}
        </div>
      </div>
    </section>
  `;

  // === Init Severity Donut ===
  const donutCanvas = container.querySelector('#dashSeverityDonut');
  if (donutCanvas) {
    const donutData = buildSeverityDonut(findings);
    severityDonutInstance = new Chart(donutCanvas.getContext('2d'), {
      type: 'doughnut',
      data: donutData,
      options: {
        animation: false,
        responsive: true,
        maintainAspectRatio: false,
        cutout: '76%',
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0E2419',
            padding: 10,
            cornerRadius: 8,
            titleFont: { family: 'Plus Jakarta Sans, sans-serif', size: 12, weight: '700' },
            bodyFont: { family: 'Plus Jakarta Sans, sans-serif', size: 12 },
            callbacks: {
              label: (ctx) => ` ${ctx.label}: ${ctx.raw} finding${ctx.raw !== 1 ? 's' : ''}`
            }
          }
        }
      }
    });
  }

  // === Init Category Stacked Bar (Vertical + Interactive Filters + Click to Ledger) ===
  const barCanvas = container.querySelector('#dashCategoryBar');
  function renderBar(filterMode = 'all') {
    if (categoryBarInstance) { categoryBarInstance.destroy(); categoryBarInstance = null; }
    if (!barCanvas) return;

    const filtered = findings.filter(f => {
      const s = String(f.severity || 'Info').toLowerCase();
      if (filterMode === 'high') return s === 'critical' || s === 'high';
      if (filterMode === 'medium') return s === 'medium';
      if (filterMode === 'low') return s === 'low' || s === 'info';
      return true;
    });

    const barData = buildCategoryStacked(filtered);
    categoryBarInstance = new Chart(barCanvas.getContext('2d'), {
      type: 'bar',
      data: barData,
      options: {
        animation: false,
        responsive: true,
        maintainAspectRatio: false,
        onClick: (_, elements) => {
          if (!elements.length) return;
          const label = barData.labels[elements[0].index];
          if (label && label !== 'No Findings') {
            router.navigate(`#/ledger?category=${encodeURIComponent(label)}`);
          }
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0E2419',
            padding: 10,
            cornerRadius: 8,
            titleFont: { family: 'Plus Jakarta Sans, sans-serif', size: 12, weight: '700' },
            bodyFont: { family: 'Plus Jakarta Sans, sans-serif', size: 12 },
            mode: 'index',
            intersect: false,
            filter: (item) => item.raw > 0,
            callbacks: {
              label: (ctx) => ` ${ctx.dataset.label}: ${ctx.raw}`,
              footer: (items) => {
                const total = items.reduce((s, it) => s + (it.raw || 0), 0);
                return total > 0 ? `Total: ${total} (Click bar to inspect)` : '';
              }
            }
          }
        },
        scales: {
          x: {
            stacked: true,
            grid: { display: false },
            ticks: {
              autoSkip: false,
              font: { family: 'Plus Jakarta Sans, sans-serif', size: 10.5, weight: '600' },
              color: '#52665C',
              maxRotation: barData.labels.length > 4 ? 28 : 0,
              minRotation: 0
            }
          },
          y: {
            stacked: true,
            beginAtZero: true,
            suggestedMax: 3,
            grid: { color: 'rgba(220, 230, 218, 0.5)' },
            ticks: {
              font: { family: 'Plus Jakarta Sans, sans-serif', size: 11 },
              color: '#81988A',
              stepSize: 1,
              precision: 0
            }
          }
        }
      }
    });
  }

  renderBar('all');

  container.querySelectorAll('#category-chart-filters .chart-tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      container.querySelectorAll('#category-chart-filters .chart-tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      renderBar(btn.dataset.sev || 'all');
    });
  });
}
