/**
 * WebShield — String, HTML & Number Formatting Utilities
 */

export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatDuration(sec) {
  if (sec === null || sec === undefined) return '0.0s';
  const n = parseFloat(sec);
  if (isNaN(n)) return '0.0s';
  if (n < 1.0) {
    return `${Math.round(n * 1000)}ms`;
  }
  return `${n.toFixed(1)}s`;
}

export function truncate(str, maxLen = 40) {
  if (!str) return '';
  const s = String(str);
  if (s.length <= maxLen) return s;
  return s.slice(0, maxLen - 3) + '...';
}

export function formatBytes(bytes) {
  if (!bytes || isNaN(bytes)) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  let val = bytes;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(1)} ${units[i]}`;
}
