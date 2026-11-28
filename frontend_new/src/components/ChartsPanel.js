/**
 * WebShield — Middle Charts Panel Component
 * Features:
 * 1. Threat & Scan Activity curved area chart with emerald gradient fill and interactive range toggles (24h, 7d, 30d).
 * 2. Security Overview circular donut gauge with center score (98.7% Safe) and clean legend items.
 */
import Chart from 'chart.js/auto';
import { toast } from './Toast.js';

let threatChartInstance = null;
let donutChartInstance = null;

export function renderChartsPanel(container, findings = []) {
  // Destroy existing chart instances if any
  if (threatChartInstance) {
    threatChartInstance.destroy();
    threatChartInstance = null;
  }
  if (donutChartInstance) {
    donutChartInstance.destroy();
    donutChartInstance = null;
  }

  // Calculate dynamic telemetry based on findings
  let safePct = 98.7;
  let suspPct = 0.8;
  let malPct = 0.5;

  if (findings && findings.length > 0) {
    let critHigh = 0;
    let medLow = 0;

    findings.forEach(f => {
      const sev = (f.severity || '').toLowerCase();
      if (sev === 'critical' || sev === 'high') critHigh++;
      else medLow++;
    });

    const malCalculated = Math.min(30, critHigh * 2.5 + 0.5);
    const suspCalculated = Math.min(25, medLow * 1.5 + 0.8);
    malPct = parseFloat(malCalculated.toFixed(1));
    suspPct = parseFloat(suspCalculated.toFixed(1));
    safePct = parseFloat(Math.max(10, 100 - malPct - suspPct).toFixed(1));
  }

  container.innerHTML = `
    <section class="middle-grid" aria-label="Security Telemetry and Activity Charts">
      <!-- Left: Threat & Scan Activity Area Chart -->
      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">📊</div>
            <div>
              <h3 class="card-title">Threat &amp; Scan Activity</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Real-time blocked payload spikes &amp; audit density
              </span>
            </div>
          </div>
          
          <div class="chart-filter-pills" id="chart-range-buttons">
            <button class="chart-tab-btn active" data-range="24h">24 Hours</button>
            <button class="chart-tab-btn" data-range="7d">7 Days</button>
            <button class="chart-tab-btn" data-range="30d">30 Days</button>
          </div>
        </div>

        <div class="chart-canvas-wrap">
          <canvas id="threatAreaCanvas"></canvas>
        </div>
      </div>

      <!-- Right: Security Overview Donut Gauge -->
      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">🛡️</div>
            <div>
              <h3 class="card-title">Security Overview</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Telemetry across target endpoints
              </span>
            </div>
          </div>

          <div class="chart-filter-pills">
            <button class="chart-tab-btn active" style="pointer-events: none;">This Week</button>
          </div>
        </div>

        <div class="donut-layout">
          <div class="donut-circle-wrap">
            <canvas id="securityDonutCanvas"></canvas>
            <div class="donut-center-stat">
              <div class="big" id="donutScoreVal">${safePct}%</div>
              <div class="small">Safe</div>
            </div>
          </div>

          <div class="legend-list">
            <div class="legend-item">
              <div class="legend-dot-label">
                <span class="legend-dot" style="background: #52B788; box-shadow: 0 0 8px rgba(82, 183, 136, 0.6);"></span>
                Safe Endpoints
              </div>
              <span class="legend-pct" id="legend-safe-pct">${safePct}%</span>
            </div>
            <div class="legend-item">
              <div class="legend-dot-label">
                <span class="legend-dot" style="background: #F4A261; box-shadow: 0 0 8px rgba(244, 162, 97, 0.6);"></span>
                Suspicious Probes
              </div>
              <span class="legend-pct" id="legend-susp-pct">${suspPct}%</span>
            </div>
            <div class="legend-item">
              <div class="legend-dot-label">
                <span class="legend-dot" style="background: #E76F51; box-shadow: 0 0 8px rgba(231, 111, 81, 0.6);"></span>
                Vulnerabilities
              </div>
              <span class="legend-pct" id="legend-mal-pct">${malPct}%</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  `;

  // Initialize Threat Area Chart
  const areaCanvas = container.querySelector('#threatAreaCanvas');
  if (areaCanvas) {
    const areaCtx = areaCanvas.getContext('2d');
    const gradient = areaCtx.createLinearGradient(0, 0, 0, 230);
    gradient.addColorStop(0, 'rgba(82, 183, 136, 0.45)');
    gradient.addColorStop(0.65, 'rgba(82, 183, 136, 0.08)');
    gradient.addColorStop(1, 'rgba(82, 183, 136, 0.00)');

    threatChartInstance = new Chart(areaCtx, {
      type: 'line',
      data: {
        labels: ['12 AM', '4 AM', '8 AM', '12 PM', '4 PM', '8 PM'],
        datasets: [{
          label: 'Threats Blocked',
          data: [32, 26, 44, 72, 87, 58],
          borderColor: '#1B4332',
          borderWidth: 2.8,
          fill: true,
          backgroundColor: gradient,
          tension: 0.45,
          pointBackgroundColor: '#FFFFFF',
          pointBorderColor: '#1B4332',
          pointBorderWidth: 2.5,
          pointRadius: 4.5,
          pointHoverRadius: 7,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0E2419',
            titleFont: { family: 'Plus Jakarta Sans, sans-serif', size: 12, weight: '700' },
            bodyFont: { family: 'Plus Jakarta Sans, sans-serif', size: 12 },
            padding: 12,
            cornerRadius: 10,
            displayColors: false,
            callbacks: {
              label: (ctx) => `🛡️ ${ctx.raw} threats intercepted at ${ctx.label}`
            }
          }
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: {
              font: { family: 'Plus Jakarta Sans, sans-serif', size: 11.5, weight: '600' },
              color: '#81988A'
            }
          },
          y: {
            beginAtZero: true,
            max: 140,
            grid: { color: 'rgba(220, 230, 218, 0.5)' },
            ticks: {
              font: { family: 'Plus Jakarta Sans, sans-serif', size: 11 },
              color: '#81988A',
              stepSize: 35
            }
          }
        }
      }
    });
  }

  // Range toggles handler
  const rangeBtns = container.querySelectorAll('#chart-range-buttons .chart-tab-btn');
  rangeBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      rangeBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');

      if (!threatChartInstance) return;

      const range = btn.dataset.range;
      if (range === '24h') {
        threatChartInstance.data.labels = ['12 AM', '4 AM', '8 AM', '12 PM', '4 PM', '8 PM'];
        threatChartInstance.data.datasets[0].data = [32, 26, 44, 72, 87, 58];
      } else if (range === '7d') {
        threatChartInstance.data.labels = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
        threatChartInstance.data.datasets[0].data = [120, 185, 140, 210, 165, 95, 130];
      } else if (range === '30d') {
        threatChartInstance.data.labels = ['Week 1', 'Week 2', 'Week 3', 'Week 4'];
        threatChartInstance.data.datasets[0].data = [650, 780, 890, 710];
      }

      threatChartInstance.update();
      toast.info(`Switched view to: ${btn.textContent}`);
    });
  });

  // Initialize Donut Chart
  const donutCanvas = container.querySelector('#securityDonutCanvas');
  if (donutCanvas) {
    const donutCtx = donutCanvas.getContext('2d');
    donutChartInstance = new Chart(donutCtx, {
      type: 'doughnut',
      data: {
        labels: ['Safe', 'Suspicious', 'Malicious'],
        datasets: [{
          data: [safePct, suspPct, malPct],
          backgroundColor: ['#52B788', '#F4A261', '#E76F51'],
          borderWidth: 3.5,
          borderColor: '#FFFFFF',
          hoverOffset: 5,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '76%',
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0E2419',
            padding: 10,
            cornerRadius: 8,
            callbacks: {
              label: (ctx) => ` ${ctx.label}: ${ctx.raw}%`
            }
          }
        }
      }
    });
  }
}
