/**
 * WebShield — Charts Panel Component (Chart.js Severity Donut & Stacked Category Bar)
 */
import Chart from 'chart.js/auto';
import { buildSeverityDonut, buildCategoryStacked } from '../utils/chartHelpers.js';

let donutChartInstance = null;
let barChartInstance = null;

export function renderChartsPanel(container, findings = []) {
  // Destroy existing chart instances if any
  if (donutChartInstance) {
    donutChartInstance.destroy();
    donutChartInstance = null;
  }
  if (barChartInstance) {
    barChartInstance.destroy();
    barChartInstance = null;
  }

  if (!findings || findings.length === 0) {
    container.innerHTML = `
      <div class="empty-dashed">
        <h4 style="margin-bottom: 6px; color: var(--text-primary);">No findings recorded yet</h4>
        <p style="font-size: 13px;">Execute a vulnerability scan to generate real-time severity and category charts.</p>
      </div>
    `;
    return;
  }

  container.innerHTML = `
    <div class="grid-12">
      <!-- Left: Severity Donut -->
      <div class="col-6 card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <h3 style="font-size: 16px; margin: 0;">Severity Breakdown</h3>
          <span class="pill pill-info">${findings.length} Total</span>
        </div>
        <div style="position: relative; height: 260px; display: flex; align-items: center; justify-content: center;">
          <canvas id="donut-canvas"></canvas>
          <div id="donut-center-text" style="
            position: absolute;
            text-align: center;
            pointer-events: none;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
          ">
            <span style="font-size: 26px; font-weight: 800; color: var(--forest); line-height: 1;">${findings.length}</span>
            <small style="font-size: 10px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Findings</small>
          </div>
        </div>
      </div>

      <!-- Right: Category Stacked Bar -->
      <div class="col-6 card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <h3 style="font-size: 16px; margin: 0;">Findings by Category & Severity</h3>
          <small style="color: var(--text-muted); font-size: 11px;">8 Core Analyzers</small>
        </div>
        <div style="position: relative; height: 260px;">
          <canvas id="bar-canvas"></canvas>
        </div>
      </div>
    </div>
  `;

  const donutCanvas = container.querySelector('#donut-canvas');
  const barCanvas = container.querySelector('#bar-canvas');

  if (donutCanvas) {
    const donutData = buildSeverityDonut(findings);
    donutChartInstance = new Chart(donutCanvas, {
      type: 'doughnut',
      data: donutData,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '72%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              boxWidth: 12,
              padding: 12,
              font: { family: 'Inter, sans-serif', size: 11, weight: 600 },
              generateLabels: (chart) => {
                const data = chart.data;
                if (data.labels.length && data.datasets.length) {
                  return data.labels.map((label, i) => {
                    const count = data.datasets[0].data[i] || 0;
                    return {
                      text: `${label} (${count})`,
                      fillStyle: data.datasets[0].backgroundColor[i],
                      strokeStyle: 'transparent',
                      hidden: false,
                      index: i,
                    };
                  });
                }
                return [];
              },
            },
          },
          tooltip: {
            callbacks: {
              label: (ctx) => ` ${ctx.label}: ${ctx.raw} issues`,
            },
          },
        },
      },
    });
  }

  if (barCanvas) {
    const barData = buildCategoryStacked(findings);
    barChartInstance = new Chart(barCanvas, {
      type: 'bar',
      data: barData,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            stacked: true,
            grid: { display: false },
            ticks: { font: { size: 10, weight: 600 }, maxRotation: 45, minRotation: 0 },
          },
          y: {
            stacked: true,
            beginAtZero: true,
            ticks: { precision: 0, font: { size: 10 } },
            grid: { color: 'rgba(0,0,0,0.06)' },
          },
        },
        plugins: {
          legend: {
            position: 'bottom',
            labels: { boxWidth: 10, padding: 8, font: { size: 10, weight: 600 } },
          },
          tooltip: {
            callbacks: {
              label: (ctx) => ` ${ctx.dataset.label}: ${ctx.raw}`,
            },
          },
        },
      },
    });
  }
}
