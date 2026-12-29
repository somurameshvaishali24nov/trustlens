import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, afterNextRender, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  ArrowRight, ChartColumn, CircleAlert, CircleCheck, ClipboardList, LucideAngularModule,
  ScanSearch, ShieldAlert, TriangleAlert, Zap
} from 'lucide-angular';

import {
  countByType, dailySeries, findingsOf, isFlagged, isHighRisk, periodDelta, recentFindings,
  summarize, timeAgo, topFindings
} from '../../core/analytics/scan-analytics';
import { SCAN_TYPE_LABELS } from '../../core/models/scan.model';
import { PreferencesService } from '../../core/services/preferences.service';
import { ScanHistory } from '../../core/services/scan-history.service';
import { ScanRunner } from '../../core/services/scan-runner';
import { RiskDistribution } from '../../shared/risk-distribution';
import { RiskGauge } from '../../shared/risk-gauge';
import { TrendChart } from '../../shared/trend-chart';
import { UrlForm } from '../../shared/url-form';

const WINDOW_DAYS = 30;
const SPARK_DAYS = 14;

/** Points for a 100x32 sparkline of daily counts. */
function spark(values: number[]): string {
  const peak = Math.max(1, ...values);
  return values.map((v, i) => `${(i / (values.length - 1)) * 100},${30 - (v / peak) * 28}`).join(' ');
}

@Component({
  selector: 'app-dashboard',
  imports: [
    DatePipe, DecimalPipe, RouterLink, LucideAngularModule,
    RiskDistribution, RiskGauge, TrendChart, UrlForm
  ],
  providers: [ScanRunner],
  templateUrl: './dashboard.html',
  styleUrl: './dashboard.scss'
})
export class Dashboard {
  protected readonly history = inject(ScanHistory);
  protected readonly preferences = inject(PreferencesService);
  protected readonly runner = inject(ScanRunner);

  protected readonly icons = {
    ArrowRight, ChartColumn, CircleAlert, CircleCheck, ClipboardList,
    ShieldAlert, TriangleAlert, Zap
  };
  protected readonly timeAgo = timeAgo;
  protected readonly typeLabels = SCAN_TYPE_LABELS;
  protected readonly scannerPaths = {
    url: '/scanner', message: '/message-scanner', email: '/email-scanner', phone: '/phone-scanner'
  };
  protected readonly target = signal('');

  private readonly scans = this.history.scans;
  protected readonly summary = computed(() => summarize(this.scans()));
  protected readonly byType = computed(() => countByType(this.scans()));
  private readonly series = computed(() => dailySeries(this.scans(), WINDOW_DAYS));

  protected readonly trendDates = computed(() => this.series().map(day => day.date));
  protected readonly trend = computed(() => [
    { label: 'All scans', color: 'var(--tl-primary)', values: this.series().map(d => d.total) },
    { label: 'Threats', color: 'var(--tl-high)', values: this.series().map(d => d.flagged) }
  ]);

  protected readonly metrics = computed(() => {
    const summary = this.summary();
    const scans = this.scans();
    const recent = this.series().slice(-SPARK_DAYS);

    return [
      {
        label: 'Total scans', hint: 'All saved analyses', icon: ScanSearch, color: 'var(--tl-primary)',
        value: summary.total, percent: false,
        delta: periodDelta(scans, WINDOW_DAYS), points: spark(recent.map(d => d.total))
      },
      {
        label: 'Threats detected', hint: 'Moderate risk or above', icon: TriangleAlert, color: 'var(--tl-critical)',
        value: summary.flagged, percent: false,
        delta: periodDelta(scans, WINDOW_DAYS, isFlagged), points: spark(recent.map(d => d.flagged))
      },
      {
        label: 'High-risk results', hint: 'High or critical', icon: CircleAlert, color: 'var(--tl-high)',
        value: summary.highRisk, percent: false,
        delta: periodDelta(scans, WINDOW_DAYS, isHighRisk), points: spark(recent.map(d => d.highRisk))
      },
      {
        label: 'Low-risk share', hint: 'Not a guarantee of safety', icon: CircleCheck, color: 'var(--tl-low)',
        value: summary.lowShare, percent: true,
        delta: null, points: spark(recent.map(d => d.low))
      }
    ];
  });

  /** The scan just run here, otherwise the latest saved one. */
  protected readonly featured = computed(() =>
    this.runner.scan() ?? (this.runner.loading() ? null : this.scans()[0] ?? null)
  );
  protected readonly featuredFindings = computed(() => {
    const scan = this.featured();
    return scan ? findingsOf(scan).slice(0, 3) : [];
  });

  protected readonly recent = computed(() => this.scans().slice(0, 5));
  protected readonly threats = computed(() => topFindings(this.scans(), 5));
  protected readonly findings = computed(() => recentFindings(this.scans(), 5));

  constructor() {
    afterNextRender(() => this.history.refresh());
  }

  protected analyze(url: string): void {
    this.runner.submit(url, () => this.history.refresh());
  }
}
