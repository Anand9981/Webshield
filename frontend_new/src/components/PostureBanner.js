/**
 * WebShield — Executive Posture Banner Component
 * Displays SVG score ring (0-100), dynamic Grade Badge (A-F), target URL, and request metadata.
 */
export function renderPostureBanner(container, scanData = null) {
  const targetUrl = scanData?.target_url || scanData?.url || 'http://127.0.0.1:5000';
  const findings = scanData?.findings || [];
  const reqCount = scanData?.total_requests || (findings.length > 0 ? 18 : 6);
  const timestamp = scanData?.started_at ? new Date(scanData.started_at).toLocaleString() : new Date().toLocaleString();

  // Dynamic Posture Scoring Algorithm
  let deductions = 0;
  findings.forEach(f => {
    const sev = (f.severity || '').toLowerCase();
    if (sev === 'critical') deductions += 25;
    else if (sev === 'high') deductions += 15;
    else if (sev === 'medium') deductions += 7;
    else if (sev === 'low') deductions += 2;
  });

  const score = Math.max(0, Math.min(100, 100 - deductions));
  let grade = 'A';
  let gradeBg = '#ECFDF5';
  let gradeColor = '#059669';
  let ringColor = 'var(--emerald)';

  if (score < 50) {
    grade = 'F';
    gradeBg = '#FEE2E2';
    gradeColor = '#DC2626';
    ringColor = 'var(--sev-critical)';
  } else if (score < 70) {
    grade = 'D';
    gradeBg = '#FFEDD5';
    gradeColor = '#EA580C';
    ringColor = 'var(--sev-high)';
  } else if (score < 85) {
    grade = 'C';
    gradeBg = '#FEF9C3';
    gradeColor = '#CA8A04';
    ringColor = 'var(--sev-medium)';
  } else if (score < 95) {
    grade = 'B';
    gradeBg = '#E0F2FE';
    gradeColor = '#0284C7';
    ringColor = 'var(--sev-low)';
  }

  // SVG Ring calculation: r=36, circumference = 2 * pi * 36 ≈ 226.2
  const r = 36;
  const circumference = 2 * Math.PI * r;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  container.innerHTML = `
    <div class="card" style="
      background: var(--exec-bg);
      border-top: 3px solid var(--sage);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 20px;
      padding: 18px 24px;
      margin-bottom: 24px;
    ">
      <div>
        <div style="font-size: 11px; color: var(--text-muted); text-transform: uppercase; font-weight: 700; letter-spacing: 0.08em;">
          Executive Security Posture
        </div>
        <div style="font-size: 22px; font-weight: 800; color: var(--forest); font-family: var(--font-heading); margin: 4px 0;">
          ${targetUrl}
        </div>
        <div style="font-size: 13px; color: var(--text-secondary); display: flex; gap: 16px;">
          <span>🕒 Audited: <strong>${timestamp}</strong></span>
          <span>⚡ HTTP Requests: <strong>${reqCount}</strong></span>
        </div>
      </div>

      <div style="display: flex; align-items: center; gap: 24px;">
        <!-- SVG Score Ring -->
        <div style="position: relative; width: 88px; height: 88px; display: flex; align-items: center; justify-content: center;">
          <svg width="88" height="88" style="transform: rotate(-90deg);">
            <circle cx="44" cy="44" r="${r}" stroke="var(--border-soft)" stroke-width="8" fill="transparent" />
            <circle cx="44" cy="44" r="${r}" stroke="${ringColor}" stroke-width="8" fill="transparent"
                    stroke-dasharray="${circumference}" stroke-dashoffset="${strokeDashoffset}"
                    stroke-linecap="round" style="transition: stroke-dashoffset 0.8s ease;" />
          </svg>
          <div style="position: absolute; text-align: center;">
            <div style="font-size: 20px; font-weight: 800; color: var(--text-primary); line-height: 1;">${score}</div>
            <div style="font-size: 10px; color: var(--text-muted); text-transform: uppercase;">Score</div>
          </div>
        </div>

        <!-- Grade Badge -->
        <div style="
          min-width: 56px;
          height: 56px;
          border-radius: var(--radius-md);
          background: ${gradeBg};
          border: 2px solid ${gradeColor};
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          padding: 4px 8px;
        ">
          <span style="font-size: 22px; font-weight: 900; color: ${gradeColor}; line-height: 1;">${grade}</span>
          <span style="font-size: 9px; font-weight: 700; text-transform: uppercase; color: ${gradeColor};">Grade</span>
        </div>
      </div>
    </div>
  `;
}
