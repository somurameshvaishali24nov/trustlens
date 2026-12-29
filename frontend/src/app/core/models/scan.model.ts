
export type ScanType = 'url' | 'message' | 'email' | 'phone';

export const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  url: 'URL',
  message: 'Message',
  email: 'Email',
  phone: 'Phone'
};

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

export interface PhoneScanRequest {
  number: string;
  default_region: string;
  claimed_organization: string | null;
  call_description: string | null;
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

export interface LinkAnalysis {
  url: string;
  hostname: string | null;
  status: 'analyzed' | 'rejected';
  note: string | null;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  findings: RiskFinding[];
  threat_intelligence: ThreatIntelResult | null;
}

export interface PhoneCheck {
  number: string;
  valid: boolean;
  region: string | null;
  location: string | null;
  number_type: string;
  carrier: string | null;
  reputation: { provider: string; status: ThreatIntelStatus; message: string };
  findings: RiskFinding[];
}

/** What a message and an email analysis have in common. */
export interface ContentAnalysis {
  links: LinkAnalysis[];
  links_not_checked: number;
  phone_numbers: string[];
  /** Absent on scans saved before phone checks existed. */
  phone_checks?: PhoneCheck[];
  amounts: string[];
  claimed_organizations: string[];
}

export interface MessageAnalysis extends ContentAnalysis {
  character_count: number;
}

export interface EmailAnalysis extends ContentAnalysis {
  sender: {
    domain: string | null;
    free_mail: boolean;
    published_spf: string;
    published_dmarc: string;
    domain_reputation: string;
  };
  authentication: { available: boolean; spf: string | null; dkim: string | null; dmarc: string | null };
  attachments: { extension: string; content_type: string; size: number }[];
}

export interface PhoneAnalysis {
  check: PhoneCheck;
  claimed_organizations: string[];
  spoofing_warning: string;
}

export interface ScanResult {
  url_scan?: URLScanResult;
  message_analysis?: MessageAnalysis;
  email_analysis?: EmailAnalysis;
  phone_analysis?: PhoneAnalysis;
  risk_assessment: RiskAssessment;
  threat_intelligence?: ThreatIntelResult;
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
