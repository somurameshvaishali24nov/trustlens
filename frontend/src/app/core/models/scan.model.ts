
export type ScanType = 'url' | 'message';

export type ScanStatus = 'pending' | 'completed' | 'failed';

export type RiskLevel = 'low' | 'moderate' | 'high' | 'critical';

export type FindingSeverity =
  | 'info'
  | 'low'
  | 'medium'
  | 'high'
  | 'critical';

export type ThreatIntelStatus =
  | 'listed'
  | 'not_listed'
  | 'unavailable';

export type AIExplanationStatus =
  | 'pending'
  | 'completed'
  | 'unavailable'
  | 'skipped';

export interface ScanRequest {
  target: string;
  scan_type: ScanType;
}

export interface DomainAnalysis {
  hostname: string;
  records: Record<string, string[]>;
  errors: Record<string, string>;
}

export interface URLScanResult {
  original_url: string;
  normalized_url: string;
  hostname: string;
  domain_analysis: DomainAnalysis;
}

export interface RiskFinding {
  code: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  points: number;
}

export interface RiskAssessment {
  score: number;
  level: RiskLevel;
  findings: RiskFinding[];
  summary: string;
}

export interface ThreatIntelResult {
  provider: string;
  status: ThreatIntelStatus;
  reference: string | null;
  url_status: string | null;
  threat: string | null;
  date_added: string | null;
  tags: string[];
  message: string;
}

export interface AIExplanation {
  status: AIExplanationStatus;
  model: string | null;
  explanation: string;
  key_observations: string[];
  potential_implications: string[];
  recommended_actions: string[];
  limitations: string[];
  finding_codes: string[];
}

export interface ScanResult {
  url_scan: URLScanResult;
  risk_assessment: RiskAssessment;
  threat_intelligence: ThreatIntelResult;
  ai_explanation: AIExplanation;
}

export interface ScanResponse {
  id: number;
  target: string;
  normalized_url: string | null;
  scan_type: ScanType;
  status: ScanStatus;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  summary: string | null;
  scan_result: ScanResult | null;
  created_at: string;
}
