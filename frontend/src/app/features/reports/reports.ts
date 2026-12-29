import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, afterNextRender, computed, inject, signal } from '@angular/core';
import { Download, LucideAngularModule, Printer } from 'lucide-angular';

import { countByType, dailySeries, summarize, toCsv, topFindings } from '../../core/analytics/scan-analytics';
import { SCAN_TYPE_LABELS } from '../../core/models/scan.model';
import { ScanHistory } from '../../core/services/scan-history.service';
import { RiskDistribution } from '../../shared/risk-distribution';
import { TrendChart } from '../../shared/trend-chart';

@Component({
  selector: 'app-reports',
  imports: [DatePipe, DecimalPipe, LucideAngularModule, RiskDistribution, TrendChart],
  templateUrl: './reports.html',
  styleUrl: './reports.scss'
})
export class Reports {
  protected readonly history = inject(ScanHistory);

  protected readonly icons = { Download, Printer };
  protected readonly ranges = [7, 30, 90];
  protected readonly typeLabels = SCAN_TYPE_LABELS;
  protected readonly days = signal(30);
  protected readonly generatedAt = signal(new Date());

  private readonly series = computed(() => dailySeries(this.history.scans(), this.days()));

  /** Scans inside the selected window; every figure on the page uses this set. */
  protected readonly scans = computed(() => {
    const start = this.series()[0].date.getTime();
    return this.history.scans().filter(scan => new Date(scan.created_at).getTime() >= start);
  });
  protected readonly from = computed(() => this.series()[0].date);

  protected readonly summary = computed(() => summarize(this.scans()));
  protected readonly byType = computed(() => countByType(this.scans()));
  protected readonly findings = computed(() => topFindings(this.scans(), 10));
  protected readonly dates = computed(() => this.series().map(day => day.date));
  protected readonly trend = computed(() => [
    { label: 'All scans', color: 'var(--tl-primary)', values: this.series().map(d => d.total) },
    { label: 'Threats', color: 'var(--tl-high)', values: this.series().map(d => d.flagged) }
  ]);
  protected readonly activeDays = computed(() => this.series().filter(day => day.total).reverse());

  constructor() {
    afterNextRender(() => this.history.refresh());
  }

  protected print(): void {
    this.generatedAt.set(new Date());
    // Let the timestamp render before the print dialog captures the page.
    setTimeout(() => window.print());
  }

  protected exportCsv(): void {
    const url = URL.createObjectURL(new Blob([toCsv(this.scans())], { type: 'text/csv;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `trustlens-scans-${this.days()}d.csv`;
    link.click();
    URL.revokeObjectURL(url);
  }
}
