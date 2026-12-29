import { DatePipe } from '@angular/common';
import { Component, computed, input } from '@angular/core';
import {
  Database, FileSearch, Globe, ListChecks, LucideAngularModule, Network, Printer,
  ShieldAlert, ShieldCheck, Sparkles, TriangleAlert
} from 'lucide-angular';

import { ScanResponse, ThreatIntelStatus } from '../core/models/scan.model';
import { RiskGauge } from './risk-gauge';

const VERDICTS = {
  low: 'Low risk indicators',
  moderate: 'Use caution with this URL',
  high: 'This URL looks risky',
  critical: 'Treat this URL as dangerous'
};

const INTEL_LABELS: Record<ThreatIntelStatus, string> = {
  listed: 'Threat listed',
  not_listed: 'Not listed',
  unavailable: 'Lookup unavailable'
};

/** Full analysis report for one saved scan. Scanned URLs are never rendered as links. */
@Component({
  selector: 'app-scan-report',
  imports: [DatePipe, LucideAngularModule, RiskGauge],
  templateUrl: './scan-report.html',
  styleUrl: './scan-report.scss'
})
export class ScanReport {
  readonly scan = input.required<ScanResponse>();
  readonly pollingMessage = input('');

  protected readonly icons = {
    Database, FileSearch, Globe, ListChecks, Network, Printer,
    ShieldAlert, ShieldCheck, Sparkles, TriangleAlert
  };
  protected readonly intelLabels = INTEL_LABELS;

  protected readonly result = computed(() => this.scan().scan_result);
  protected readonly urlScan = computed(() => this.result()?.url_scan);
  protected readonly intel = computed(() => this.result()?.threat_intelligence);
  protected readonly assessment = computed(() => this.result()?.risk_assessment);
  protected readonly ai = computed(() => this.result()?.ai_explanation);

  protected readonly verdict = computed(() => {
    const level = this.scan().risk_level;
    return level ? VERDICTS[level] : 'Risk level unavailable';
  });

  protected readonly records = computed(() =>
    Object.entries(this.urlScan()?.domain_analysis?.records ?? {})
  );
  protected readonly dnsErrors = computed(() =>
    Object.entries(this.urlScan()?.domain_analysis?.errors ?? {})
  );

  protected print(): void {
    window.print();
  }
}
