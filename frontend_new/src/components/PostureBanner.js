/**
 * WebShield — Executive Hero Welcome Banner & 3D Emerald Shield Component
 * Features soft silk abstract waves, greeting, live analyzers status, and floating 3D emerald shield.
 */
import { computePostureScore } from '../utils/chartHelpers.js';
import { store } from '../store.js';
import { escapeHtml } from '../utils/format.js';

export function renderPostureBanner(container, scanData = null) {
  const userName = store.getState().user?.name || 'Operator';
  const targetUrl = scanData?.target_url || scanData?.url || 'http://127.0.0.1:5000';
  const findings = scanData?.findings || [];
  const reqCount = scanData?.total_requests || (findings.length > 0 ? 18 : 0);
  const { score, grade, gradeLabel } = computePostureScore(findings);
  const timestamp = scanData?.finished_at || scanData?.started_at || scanData?.timestamp;
  const timeStr = timestamp ? new Date(timestamp).toLocaleString() : 'No scan yet';

  container.innerHTML = `
    <section class="hero-banner" style="padding: 16px 26px; min-height: auto; margin-top: -14px;">
      <!-- Abstract Silk Ribbon Waves Background Flow -->
      <div class="hero-abstract-wave-wrap" aria-hidden="true">
        <svg class="hero-abstract-wave-svg" viewBox="0 0 1200 260" fill="none" preserveAspectRatio="none">
          <defs>
            <!-- Multi-stop Silk Ribbon Gradients (Lightened & Soft Mint Green Tones) -->
            <linearGradient id="heroSilk1" x1="0" y1="130" x2="1200" y2="130" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#D8F3DC" stop-opacity="0.22"/>
              <stop offset="30%" stop-color="#A5E2BD" stop-opacity="0.38"/>
              <stop offset="65%" stop-color="#62C798" stop-opacity="0.25"/>
              <stop offset="100%" stop-color="#4EA87D" stop-opacity="0.12"/>
            </linearGradient>

            <linearGradient id="heroSilk2" x1="250" y1="0" x2="1150" y2="260" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#C8F2D5" stop-opacity="0.45"/>
              <stop offset="45%" stop-color="#88D8B0" stop-opacity="0.30"/>
              <stop offset="85%" stop-color="#62C798" stop-opacity="0.18"/>
              <stop offset="100%" stop-color="#D8F3DC" stop-opacity="0.05"/>
            </linearGradient>

            <linearGradient id="heroSilk3" x1="450" y1="20" x2="1200" y2="240" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.80"/>
              <stop offset="50%" stop-color="#B7E4C7" stop-opacity="0.42"/>
              <stop offset="100%" stop-color="#88D8B0" stop-opacity="0.12"/>
            </linearGradient>

            <filter id="heroWaveGlow" x="-5%" y="-5%" width="110%" height="110%">
              <feGaussianBlur stdDeviation="4" result="glow"/>
              <feComposite in="SourceGraphic" in2="glow" operator="over"/>
            </filter>
          </defs>

          <!-- Broad Silk Horizon Flow -->
          <path d="M0 180 C320 90, 520 220, 840 120 C1020 60, 1120 100, 1200 80 L1200 260 L0 260 Z" fill="url(#heroSilk1)"/>
          
          <!-- Main Sweeping Fluid Wave behind Shield -->
          <path d="M120 260 C380 140, 620 50, 890 140 C1040 190, 1140 130, 1200 110 L1200 260 Z" fill="url(#heroSilk2)"/>
          
          <!-- Foreground Silk Ribbon Curve with Crest Light -->
          <path d="M280 260 C520 180, 740 90, 970 160 C1080 190, 1160 170, 1200 150 L1200 260 Z" fill="url(#heroSilk3)"/>
          
          <!-- Specular Light Reflection along Wave Crest -->
          <path d="M240 230 C460 130, 680 50, 930 135 C1070 180, 1150 120, 1200 100" stroke="rgba(255,255,255,0.85)" stroke-width="2.5" stroke-linecap="round" fill="none" filter="url(#heroWaveGlow)"/>
          <path d="M140 260 C380 145, 620 55, 890 145" stroke="rgba(183, 228, 199, 0.7)" stroke-width="1.5" stroke-linecap="round" fill="none"/>
        </svg>
      </div>

      <div class="hero-text" style="max-width: 100%; flex: 1; min-width: 0;">
        <div class="hero-tag" style="margin-bottom: 10px;">🛡️ Defend &amp; Audit Engine</div>
        <div class="hero-greeting" style="font-size: 13px;">Welcome back,</div>
        <h1 class="hero-title" style="margin-bottom: 6px;">${escapeHtml(userName)} <span>👋</span></h1>
        <p class="hero-desc" style="margin-bottom: 14px;">
          Real-time vulnerability telemetry &amp; automated defense checks are <strong>active</strong>.
        </p>

        <div class="hero-pills-row" style="display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; overflow-x: auto;">
          <div class="status-pill" style="padding: 5px 11px; font-size: 11.5px; white-space: nowrap; flex-shrink: 0;">
            <span class="status-dot"></span>
            Posture: ${score}/100 (Grade ${grade})
          </div>
          <div class="meta-chip" style="font-family: var(--font-mono); font-size: 11px; padding: 5px 10px; white-space: nowrap; flex-shrink: 0;">
            <span>🎯</span> ${escapeHtml(targetUrl)}${reqCount > 0 ? ` (${reqCount})` : ''}
          </div>
          <div class="meta-chip" style="font-size: 11px; padding: 5px 10px; white-space: nowrap; flex-shrink: 0;">
            <span>🕒</span> ${timeStr}
          </div>
        </div>
      </div>

      <!-- 3D Holographic Shield + Tiered Platform -->
      <div class="hero-graphic-stage">
        <!-- Ambient Green Floor Glow -->
        <div class="stage-ambient-glow"></div>

        <!-- Bottom Pedestal Platform -->
        <div class="pedestal-tier-bottom"></div>
        <div class="pedestal-tier-top"></div>

        <!-- Floating 3D Emerald Shield Badge -->
        <div class="shield-float-anchor">
          <svg class="emerald-shield-svg" viewBox="0 0 100 120" fill="none" xmlns="http://www.w3.org/2000/svg">
            <!-- Outer Rim -->
            <path d="M50 2L95 18V68C95 96 50 118 50 118C50 118 5 96 5 68V18L50 2Z" fill="url(#heroShieldBevel)" stroke="url(#heroShieldEdge)" stroke-width="3"/>
            
            <!-- Inner Emerald Crystal Facet -->
            <path d="M50 8L89 22V66C89 91 50 110 50 110C50 110 11 91 11 66V22L50 8Z" fill="url(#heroShieldCore)"/>
            
            <!-- Center Glow Padlock -->
            <g filter="url(#heroPadlockGlow)">
              <!-- Lock Shackle -->
              <path d="M42 46V38C42 33.58 45.58 30 50 30C54.42 30 58 33.58 58 38V46" stroke="#FFFFFF" stroke-width="4.5" stroke-linecap="round"/>
              <!-- Lock Body -->
              <rect x="36" y="46" width="28" height="22" rx="5" fill="#FFFFFF"/>
              <!-- Keyhole -->
              <circle cx="50" cy="55" r="2.5" fill="#122C21"/>
              <path d="M49 55L48 62H52L51 55H49Z" fill="#122C21"/>
            </g>

            <!-- Radial Specular Light Arc -->
            <path d="M14 24C30 14 70 14 86 24" stroke="rgba(255,255,255,0.45)" stroke-width="2" stroke-linecap="round"/>

            <!-- Gradients & Filters Definition (Lightened Radiant Emerald) -->
            <defs>
              <linearGradient id="heroShieldBevel" x1="50" y1="2" x2="50" y2="118" gradientUnits="userSpaceOnUse">
                <stop stop-color="#4EA87D"/>
                <stop offset="0.6" stop-color="#2D6A4F"/>
                <stop offset="1" stop-color="#1B4332"/>
              </linearGradient>

              <linearGradient id="heroShieldEdge" x1="10" y1="10" x2="90" y2="110" gradientUnits="userSpaceOnUse">
                <stop stop-color="#D8F3DC"/>
                <stop offset="0.5" stop-color="#88D8B0"/>
                <stop offset="1" stop-color="#4EA87D"/>
              </linearGradient>

              <linearGradient id="heroShieldCore" x1="15" y1="10" x2="85" y2="105" gradientUnits="userSpaceOnUse">
                <stop stop-color="#3A8A61"/>
                <stop offset="0.5" stop-color="#276344"/>
                <stop offset="1" stop-color="#184830"/>
              </linearGradient>

              <filter id="heroPadlockGlow" x="25" y="20" width="50" height="58" filterUnits="userSpaceOnUse">
                <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#000000" flood-opacity="0.3"/>
              </filter>
            </defs>
          </svg>
          <div class="shield-light-sweep"></div>
        </div>
      </div>
    </section>
  `;
}
