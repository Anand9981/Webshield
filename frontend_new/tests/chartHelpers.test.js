import { describe, it, expect } from 'vitest';
import {
  computePostureScore,
  groupFindings,
  buildSeverityDonut,
  buildCategoryStacked,
  ALL_CATEGORIES,
} from '../src/utils/chartHelpers.js';

describe('chartHelpers', () => {
  it('computes 100 Grade A for zero findings', () => {
    const res = computePostureScore([]);
    expect(res.score).toBe(100);
    expect(res.grade).toBe('A');
    expect(res.gradeLabel).toBe('Hardened');
  });

  it('deducts appropriately for critical and high findings', () => {
    const findings = [
      { severity: 'Critical' }, // -25
      { severity: 'High' },     // -15
      { severity: 'Medium' },   // -7
      { severity: 'Low' },      // -2
    ];
    const res = computePostureScore(findings);
    // 100 - 25 - 15 - 7 - 2 = 51
    expect(res.score).toBe(51);
    expect(res.grade).toBe('D');
  });

  it('floors score at 0 for overwhelming vulnerabilities', () => {
    const findings = Array(10).fill({ severity: 'Critical' });
    const res = computePostureScore(findings);
    expect(res.score).toBe(0);
    expect(res.grade).toBe('F');
  });

  it('groups findings by severity correctly', () => {
    const findings = [
      { severity: 'High' },
      { severity: 'High' },
      { severity: 'Medium' },
    ];
    const grouped = groupFindings(findings, 'severity');
    expect(grouped.High).toBe(2);
    expect(grouped.Medium).toBe(1);
    expect(grouped.Low).toBeUndefined();
  });

  it('builds severity donut chart dataset', () => {
    const findings = [{ severity: 'Critical' }, { severity: 'Low' }];
    const data = buildSeverityDonut(findings);
    expect(data.labels).toEqual(['Critical', 'High', 'Medium', 'Low', 'Info']);
    expect(data.datasets[0].data).toEqual([1, 0, 0, 1, 0]);
  });

  it('builds stacked category dataset containing all 8 categories', () => {
    const findings = [{ category: 'XSS', severity: 'High' }];
    const data = buildCategoryStacked(findings);
    expect(data.labels).toEqual(ALL_CATEGORIES);
    expect(data.datasets.length).toBe(5); // 5 severities
  });
});
