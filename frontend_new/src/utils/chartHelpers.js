/**
 * WebShield — Chart Data Preparation & Posture Calculation Helpers
 */

export const SEVERITY_COLORS = {
  Critical: '#E63946',
  High: '#E76F51',
  Medium: '#F4A261',
  Low: '#52B788',
  Info: '#457B9D',
};

export const ALL_CATEGORIES = [
  'Headers',
  'Cookies',
  'XSS',
  'SQLi',
  'InfoDisclosure',
  'CSRF',
  'OpenRedirect',
  'CORS',
  'SSL_TLS',
  'LFI',
  'SSRF',
  'DNSRecon',
];

export function groupFindings(findings = [], key = 'severity') {
  const counts = {};
  for (const f of findings) {
    const val = f[key] || 'Unknown';
    counts[val] = (counts[val] || 0) + 1;
  }
  return counts;
}

export function buildSeverityDonut(findings = []) {
  const counts = groupFindings(findings, 'severity');
  const labels = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const data = labels.map(l => counts[l] || 0);
  const backgroundColor = labels.map(l => SEVERITY_COLORS[l]);

  return {
    labels,
    datasets: [
      {
        data,
        backgroundColor,
        borderWidth: 2,
        borderColor: 'var(--bg-card, #FFFFFF)',
        hoverOffset: 6,
      },
    ],
  };
}

export function buildCategoryStacked(findings = []) {
  const severities = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const matrix = {};

  for (const f of findings) {
    const cat = f.category || 'Other';
    const rawSev = String(f.severity || 'Info').trim();
    const sev = rawSev.charAt(0).toUpperCase() + rawSev.slice(1).toLowerCase();
    if (!matrix[cat]) {
      matrix[cat] = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    }
    if (matrix[cat][sev] !== undefined) {
      matrix[cat][sev] += 1;
    }
  }

  const activeCategories = Object.keys(matrix).sort((a, b) => {
    const sumA = severities.reduce((acc, s) => acc + matrix[a][s], 0);
    const sumB = severities.reduce((acc, s) => acc + matrix[b][s], 0);
    return sumB - sumA;
  });

  const labels = activeCategories.length > 0 ? activeCategories : ['No Findings'];
  const datasets = severities.map(sev => ({
    label: sev,
    data: activeCategories.length > 0 ? activeCategories.map(cat => matrix[cat][sev] || 0) : [0],
    backgroundColor: SEVERITY_COLORS[sev],
    borderRadius: 4,
    maxBarThickness: 42,
  }));

  return {
    labels,
    datasets,
  };
}

export function computePostureScore(findings = []) {
  let score = 100;
  for (const f of findings) {
    const sev = (f.severity || '').toLowerCase();
    if (sev === 'critical') score -= 25;
    else if (sev === 'high') score -= 15;
    else if (sev === 'medium') score -= 7;
    else if (sev === 'low') score -= 2;
  }
  score = Math.max(0, Math.min(100, score));

  let grade = 'F';
  let gradeLabel = 'Critical Risk';

  if (score >= 90) {
    grade = 'A';
    gradeLabel = 'Hardened';
  } else if (score >= 80) {
    grade = 'B';
    gradeLabel = 'Satisfactory';
  } else if (score >= 65) {
    grade = 'C';
    gradeLabel = 'Needs Attention';
  } else if (score >= 50) {
    grade = 'D';
    gradeLabel = 'Elevated Risk';
  }

  return { score, grade, gradeLabel };
}
