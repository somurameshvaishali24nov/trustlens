import { RiskLevel, ScanResponse } from '../models/scan.model';
import { dailySeries, periodDelta, summarize, toCsv, topFindings } from './scan-analytics';

const NOW = new Date(2026, 11, 26, 12, 0);

function scan(id: number, level: RiskLevel | null, daysAgo = 0, codes: string[] = []): ScanResponse {
  return {
    id,
    target: `https://site${id}.example`,
    normalized_url: null,
    scan_type: 'url',
    status: 'completed',
    risk_score: 0,
    risk_level: level,
    summary: null,
    created_at: new Date(NOW.getTime() - daysAgo * 86_400_000).toISOString(),
    scan_result: codes.length
      ? ({
          risk_assessment: {
            findings: codes.map(code => ({
              code, title: code, description: '', severity: 'low', points: 1
            }))
          }
        } as unknown as ScanResponse['scan_result'])
      : null
  };
}

describe('scan analytics', () => {
  it('summarizes risk levels and ignores unassessed scans in the low share', () => {
    const summary = summarize([
      scan(1, 'low'), scan(2, 'moderate'), scan(3, 'high'), scan(4, 'critical'), scan(5, null)
    ]);

    expect(summary.total).toBe(5);
    expect(summary.flagged).toBe(3);
    expect(summary.highRisk).toBe(2);
    expect(summary.lowShare).toBe(25);
    expect(summarize([]).lowShare).toBeNull();
  });

  it('buckets scans by day and drops those outside the window', () => {
    const series = dailySeries([scan(1, 'low'), scan(2, 'high', 1), scan(3, 'low', 40)], 7, NOW);

    expect(series).toHaveLength(7);
    expect(series[6].total).toBe(1);
    expect(series[5].highRisk).toBe(1);
    expect(series.reduce((n, day) => n + day.total, 0)).toBe(2);
  });

  it('reports no delta without a previous period', () => {
    expect(periodDelta([scan(1, 'low')], 30, undefined, NOW)).toBeNull();
    expect(periodDelta([scan(1, 'low'), scan(2, 'low'), scan(3, 'low', 40)], 30, undefined, NOW))
      .toBe(100);
  });

  it('ranks findings by frequency', () => {
    const top = topFindings([scan(1, 'low', 0, ['A', 'B']), scan(2, 'low', 0, ['B'])], 5);

    expect(top.map(f => f.code)).toEqual(['B', 'A']);
    expect(top[0].share).toBe(100);
  });

  it('neutralizes spreadsheet formulas and escapes quotes in CSV', () => {
    const csv = toCsv([{ ...scan(1, 'low'), target: '=HYPERLINK("x")' }]);

    expect(csv).toContain(`"'=HYPERLINK(""x"")"`);
  });
});
