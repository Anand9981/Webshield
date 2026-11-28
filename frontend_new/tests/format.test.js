import { describe, it, expect } from 'vitest';
import {
  escapeHtml,
  formatDuration,
  truncate,
  formatBytes,
} from '../src/utils/format.js';

describe('format utilities', () => {
  it('escapes dangerous HTML characters', () => {
    const raw = '<script>alert("xss") & \'foo\'</script>';
    const escaped = escapeHtml(raw);
    expect(escaped).toBe('&lt;script&gt;alert(&quot;xss&quot;) &amp; &#39;foo&#39;&lt;/script&gt;');
  });

  it('handles null and undefined in escapeHtml', () => {
    expect(escapeHtml(null)).toBe('');
    expect(escapeHtml(undefined)).toBe('');
  });

  it('formats duration in milliseconds and seconds', () => {
    expect(formatDuration(0.35)).toBe('350ms');
    expect(formatDuration(2.456)).toBe('2.5s');
    expect(formatDuration(null)).toBe('0.0s');
  });

  it('truncates long strings with ellipsis', () => {
    const longStr = 'https://example.com/api/v1/users/profile/update';
    const truncated = truncate(longStr, 20);
    expect(truncated.length).toBe(20);
    expect(truncated.endsWith('...')).toBe(true);
  });

  it('leaves short strings untouched in truncate', () => {
    expect(truncate('/login', 20)).toBe('/login');
  });

  it('formats byte sizes into readable units', () => {
    expect(formatBytes(500)).toBe('500.0 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(1048576 * 3)).toBe('3.0 MB');
  });
});
