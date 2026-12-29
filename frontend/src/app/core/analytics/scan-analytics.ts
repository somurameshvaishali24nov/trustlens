import { FindingSeverity, RiskFinding, RiskLevel, ScanResponse, ScanType } from '../models/scan.model';

export const RISK_LEVELS: RiskLevel[] = ['low', 'moderate', 'high', 'critical'];

export interface ScanSummary {
  total: number;
  /** Moderate risk or above. */
  flagged: number;
  /** High or critical. */
  highRisk: number;
  listed: number;
  /** Percentage of assessed scans rated low, or null when nothing was assessed. */
  lowShare: number | null;
  byLevel: Record<RiskLevel, number>;
}

export interface DayBucket {
  date: Date;
  total: number;
  flagged: number;
  highRisk: number;
  low: number;
}

export interface FindingCount {
  code: string;
  title: string;
  severity: FindingSeverity;
  count: number;
  /** Percentage of scans that raised this finding. */
  share: number;
}

export interface RecentFinding {
  scanId: number;
  target: string;
  createdAt: string;
  finding: RiskFinding;
}

export const isFlagged = (scan: ScanResponse): boolean =>
  !!scan.risk_level && scan.risk_level !== 'low';

export const isHighRisk = (scan: ScanResponse): boolean =>
  scan.risk_level === 'high' || scan.risk_level === 'critical';

export const findingsOf = (scan: ScanResponse): RiskFinding[] =>
  scan.scan_result?.risk_assessment?.findings ?? [];

export const countByType = (scans: ScanResponse[]): { type: ScanType; count: number }[] =>
  (['url', 'message', 'email', 'phone'] as ScanType[]).map(type => ({
    type,
    count: scans.filter(scan => scan.scan_type === type).length
  }));

export function summarize(scans: ScanResponse[]): ScanSummary {
  const byLevel: Record<RiskLevel, number> = { low: 0, moderate: 0, high: 0, critical: 0 };

  for (const scan of scans) {
    if (scan.risk_level) {
      byLevel[scan.risk_level]++;
    }
  }

  const assessed = RISK_LEVELS.reduce((sum, level) => sum + byLevel[level], 0);

  return {
    total: scans.length,
    flagged: scans.filter(isFlagged).length,
    highRisk: scans.filter(isHighRisk).length,
    listed: scans.filter(s => s.scan_result?.threat_intelligence?.status === 'listed').length,
    lowShare: assessed ? (byLevel.low / assessed) * 100 : null,
    byLevel
  };
}

const dayKey = (date: Date): string =>
  `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;

/** One bucket per local calendar day, oldest first, ending today. */
export function dailySeries(scans: ScanResponse[], days: number, now = new Date()): DayBucket[] {
  const buckets: DayBucket[] = [];
  const index = new Map<string, DayBucket>();

  for (let offset = days - 1; offset >= 0; offset--) {
    const date = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
    const bucket = { date, total: 0, flagged: 0, highRisk: 0, low: 0 };
    buckets.push(bucket);
    index.set(dayKey(date), bucket);
  }

  for (const scan of scans) {
    const bucket = index.get(dayKey(new Date(scan.created_at)));

    if (bucket) {
      bucket.total++;
      bucket.flagged += isFlagged(scan) ? 1 : 0;
      bucket.highRisk += isHighRisk(scan) ? 1 : 0;
      bucket.low += scan.risk_level === 'low' ? 1 : 0;
    }
  }

  return buckets;
}

/** Percentage change against the previous period; null when there is nothing to compare with. */
export function periodDelta(
  scans: ScanResponse[],
  days: number,
  matches: (scan: ScanResponse) => boolean = () => true,
  now = new Date()
): number | null {
  const span = days * 86_400_000;
  let current = 0;
  let previous = 0;

  for (const scan of scans.filter(matches)) {
    const age = now.getTime() - new Date(scan.created_at).getTime();

    if (age < span) {
      current++;
    } else if (age < span * 2) {
      previous++;
    }
  }

  return previous ? Math.round(((current - previous) / previous) * 100) : null;
}

export function topFindings(scans: ScanResponse[], limit: number): FindingCount[] {
  const counts = new Map<string, FindingCount>();

  for (const scan of scans) {
    for (const { code, title, severity } of findingsOf(scan)) {
      const entry = counts.get(code) ?? { code, title, severity, count: 0, share: 0 };
      entry.count++;
      counts.set(code, entry);
    }
  }

  return [...counts.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, limit)
    .map(entry => ({ ...entry, share: (entry.count / scans.length) * 100 }));
}

/** Expects scans newest first, as the API returns them. */
export function recentFindings(scans: ScanResponse[], limit: number): RecentFinding[] {
  return scans
    .flatMap(scan =>
      findingsOf(scan).map(finding => ({
        scanId: scan.id,
        target: scan.target,
        createdAt: scan.created_at,
        finding
      }))
    )
    .slice(0, limit);
}

export function timeAgo(iso: string, now = new Date()): string {
  const minutes = Math.floor((now.getTime() - new Date(iso).getTime()) / 60_000);

  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes}m ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h ago`;
  return `${Math.floor(minutes / 1440)}d ago`;
}

function csvCell(value: unknown): string {
  let text = String(value ?? '');

  // Scanned URLs are untrusted: stop spreadsheets from running them as formulas.
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }

  return `"${text.replace(/"/g, '""')}"`;
}

export function toCsv(scans: ScanResponse[]): string {
  const header = ['id', 'created_at', 'type', 'target', 'hostname', 'risk_score', 'risk_level',
    'status', 'threat_intelligence', 'findings'];

  const rows = scans.map(scan => [
    scan.id,
    scan.created_at,
    scan.scan_type,
    scan.target,
    scan.scan_result?.url_scan?.hostname,
    scan.risk_score,
    scan.risk_level,
    scan.status,
    scan.scan_result?.threat_intelligence?.status,
    findingsOf(scan).map(f => f.code).join(' ')
  ]);

  return [header, ...rows].map(row => row.map(csvCell).join(',')).join('\r\n');
}
