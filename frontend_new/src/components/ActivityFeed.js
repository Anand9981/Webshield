/**
 * WebShield — Recent Security Activity & Stay Ahead Promo Card Component
 */
import { router } from '../router.js';
import { toast } from './Toast.js';

export function renderActivityFeed(container, scanData = null) {
  const findings = scanData?.findings || [];

  // Generate activities based on live scan data or baseline events
  let activities = [];

  if (findings.length > 0) {
    activities = findings.slice(0, 4).map((f, idx) => {
      const times = ['Just now', '12 min ago', '35 min ago', '1 hour ago'];
      const sev = (f.severity || '').toLowerCase();
      let dotColor = 'var(--mint-500)';
      if (sev === 'critical') dotColor = 'var(--sev-critical)';
      else if (sev === 'high') dotColor = 'var(--sev-high)';
      else if (sev === 'medium') dotColor = 'var(--sev-medium)';

      return {
        time: times[idx] || 'Recently',
        dot: dotColor,
        text: f.title || 'Vulnerability probe completed',
        badge: f.analyzer || f.category || (f.cve ? f.cve : 'Analyzer'),
      };
    });
  } else {
    activities = [
      {
        time: 'Just now',
        dot: 'var(--mint-500)',
        text: 'Automated crawl completed — Zero high-risk unauthenticated leaks',
        badge: 'HTTP 200',
      },
      {
        time: '15 min ago',
        dot: 'var(--forest-700)',
        text: 'Custom YAML rule applied: Django debug disclosure check',
        badge: 'rules/debug.yaml',
      },
      {
        time: '1 hour ago',
        dot: 'var(--amber-500)',
        text: 'Differential IDOR test flagged horizontal object reference',
        badge: '/api/orders/1',
      },
      {
        time: '2 hours ago',
        dot: 'var(--mint-500)',
        text: 'OpenAPI Swagger schema ingested (8 endpoints parsed & fuzzed)',
        badge: '/openapi.json',
      },
    ];
  }

  container.innerHTML = `
    <section class="bottom-grid" aria-label="Recent Security Activity and Protection Highlights">
      <!-- Left: Recent Security Feed -->
      <div class="chart-card">
        <div class="card-head">
          <div class="card-title-group">
            <div class="card-title-icon">⚡</div>
            <div>
              <h3 class="card-title">Recent Security Activity</h3>
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600;">
                Live events captured by automated engine
              </span>
            </div>
          </div>
          <a href="#/history" id="view-all-history-link" style="font-size: 12.5px; font-weight: 800; color: var(--forest-700); text-decoration: none; display: flex; align-items: center; gap: 4px;">
            View All Logs →
          </a>
        </div>

        <div class="activity-list">
          ${activities.map(a => `
            <div class="activity-row">
              <div class="act-left">
                <span class="act-time">${a.time}</span>
                <span class="act-dot" style="background: ${a.dot};"></span>
                <span class="act-text">${a.text}</span>
              </div>
              <span class="act-badge">${a.badge}</span>
            </div>
          `).join('')}
        </div>
      </div>

      <!-- Right: Advanced Threat Protection Promo Card (With Silk Waves & 3D Shield) -->
      <div class="promo-card">
        <!-- Fluid Wave Ribbon Background in Promo Card -->
        <svg class="promo-card-wave" viewBox="0 0 380 240" fill="none" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="promoWaveGrad1" x1="0" y1="240" x2="380" y2="0" gradientUnits="userSpaceOnUse">
              <stop stop-color="#95D5B2" stop-opacity="0.45"/>
              <stop offset="0.6" stop-color="#52B788" stop-opacity="0.25"/>
              <stop offset="1" stop-color="#D8F3DC" stop-opacity="0.0"/>
            </linearGradient>
            <linearGradient id="promoWaveGrad2" x1="100" y1="240" x2="380" y2="40" gradientUnits="userSpaceOnUse">
              <stop stop-color="#74C69D" stop-opacity="0.35"/>
              <stop offset="1" stop-color="#2D6A4F" stop-opacity="0.1"/>
            </linearGradient>
          </defs>
          <path d="M0 240 C140 180, 220 90, 380 40 L380 240 Z" fill="url(#promoWaveGrad1)"/>
          <path d="M60 240 C180 190, 260 120, 380 90 L380 240 Z" fill="url(#promoWaveGrad2)"/>
          <path d="M20 240 C150 185, 230 95, 380 45" stroke="rgba(255,255,255,0.7)" stroke-width="2" stroke-linecap="round"/>
        </svg>

        <div style="position: relative; z-index: 2;">
          <div class="badge-stay-ahead">⭐ STAY AHEAD</div>
          <h4>Advanced Threat Protection</h4>
          <p>Powered by AI-driven vulnerability heuristics, automated IDOR detection, and OpenAPI fuzzing.</p>
          <button class="btn-learn-more" id="btn-promo-learn-more">
            Learn More →
          </button>
        </div>

        <!-- Metallic Shield Graphic in Corner -->
        <div class="promo-corner-shield" aria-hidden="true">
          <svg viewBox="0 0 100 120" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M50 2L95 18V68C95 96 50 118 50 118C50 118 5 96 5 68V18L50 2Z" fill="url(#promoShieldBevel)" stroke="#74C69D" stroke-width="2"/>
            <path d="M50 8L89 22V66C89 91 50 110 50 110C50 110 11 91 11 66V22L50 8Z" fill="url(#promoShieldCore)"/>
            <path d="M42 46V38C42 33.58 45.58 30 50 30C54.42 30 58 33.58 58 38V46" stroke="#FFFFFF" stroke-width="4.5" stroke-linecap="round"/>
            <rect x="36" y="46" width="28" height="22" rx="5" fill="#FFFFFF"/>
            <circle cx="50" cy="55" r="2.5" fill="#122C21"/>
            <defs>
              <linearGradient id="promoShieldBevel" x1="50" y1="2" x2="50" y2="118" gradientUnits="userSpaceOnUse">
                <stop stop-color="#52B788"/>
                <stop offset="1" stop-color="#122C21"/>
              </linearGradient>
              <linearGradient id="promoShieldCore" x1="15" y1="10" x2="85" y2="105" gradientUnits="userSpaceOnUse">
                <stop stop-color="#2D6A4F"/>
                <stop offset="1" stop-color="#0E2419"/>
              </linearGradient>
            </defs>
          </svg>
        </div>
      </div>
    </section>
  `;

  const link = container.querySelector('#view-all-history-link');
  if (link) {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      router.navigate('#/history');
    });
  }

  const learnBtn = container.querySelector('#btn-promo-learn-more');
  if (learnBtn) {
    learnBtn.addEventListener('click', () => {
      toast.info('🛡️ WebShield Protection Active — Continuous CI/CD Quality Gate Engaged!');
    });
  }
}
