import { Component, inject, input } from '@angular/core';

import { ScanRunner } from '../../core/services/scan-runner';
import { ScanReport } from '../../shared/scan-report';

/**
 * Page frame shared by the message, email and phone scanners. The scanner
 * projects its own input form and provides the ScanRunner.
 */
@Component({
  selector: 'app-analyzer-page',
  imports: [ScanReport],
  template: `
    <div class="page">
      <header class="page-head no-print">
        <div>
          <h1>{{ heading() }}</h1>
          <p>{{ intro() }}</p>
        </div>
      </header>

      <section class="panel no-print">
        <ng-content />
        <p class="muted small hint">{{ privacy() }}</p>
        @if (runner.error()) { <div class="alert" role="alert">{{ runner.error() }}</div> }
      </section>

      @if (runner.loading()) {
        <section class="panel empty" role="status"><span class="spinner"></span> Analyzing…</section>
      } @else if (runner.scan(); as scan) {
        <app-scan-report [scan]="scan" [pollingMessage]="runner.pollingMessage()" />
      }
    </div>
  `,
  styles: `
    :host { display: block; max-width: 1100px; margin: 0 auto; }
    .hint { margin: 10px 0 0; }
    .alert { margin-top: 12px; }
  `
})
export class AnalyzerPage {
  readonly heading = input.required<string>();
  readonly intro = input.required<string>();
  readonly privacy = input.required<string>();

  protected readonly runner = inject(ScanRunner);
}
