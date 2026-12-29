import { Component, inject, signal } from '@angular/core';
import { LucideAngularModule, ScanSearch } from 'lucide-angular';

import { ScanRunner } from '../../core/services/scan-runner';
import { ScanReport } from '../../shared/scan-report';
import { UrlForm } from '../../shared/url-form';

@Component({
  selector: 'app-scanner',
  imports: [LucideAngularModule, ScanReport, UrlForm],
  providers: [ScanRunner],
  template: `
    <div class="page">
      <header class="page-head no-print">
        <div>
          <h1>URL Scanner</h1>
          <p>Analyze a suspicious URL and review the evidence behind its risk rating.</p>
        </div>
      </header>

      <section class="panel no-print">
        <app-url-form [(target)]="target" [loading]="runner.loading()" [invalid]="!!runner.error()"
                      (analyze)="runner.submit($event)" />
        <p class="muted small hint">The scanner analyzes the address and its domain. It does not visit the website.</p>
        @if (runner.error()) { <div class="alert" role="alert">{{ runner.error() }}</div> }
      </section>

      @if (runner.loading()) {
        <section class="panel loading" role="status">
          <h2>Analyzing URL…</h2>
          <div class="progress" role="progressbar" aria-label="Scan in progress"><i></i></div>
          <ul class="muted small">
            <li>Validating and normalizing the address</li>
            <li>Looking up DNS records</li>
            <li>Applying risk rules and checking URLhaus</li>
          </ul>
        </section>
      } @else if (runner.scan(); as scan) {
        <app-scan-report [scan]="scan" [pollingMessage]="runner.pollingMessage()" />
      } @else if (!runner.error()) {
        <section class="panel empty">
          <lucide-icon [img]="ScanIcon" [size]="34" />
          <h2>Ready to investigate</h2>
          <p>Enter a URL above. The report will include a risk score, findings, threat intelligence, an explanation and limitations.</p>
        </section>
      }
    </div>
  `,
  styles: `
    :host { display: block; max-width: 1100px; margin: 0 auto; }
    .hint { margin: 10px 0 0; }
    .alert { margin-top: 12px; }
    h2 { margin: 8px 0; font-size: 17px; }
    .loading { text-align: center; padding: 32px 20px; }
    .loading ul { display: inline-block; margin: 0; padding: 0; list-style: none; }
    .progress {
      max-width: 360px; height: 6px; margin: 16px auto; overflow: hidden;
      border-radius: 3px; background: var(--tl-border);
    }
    .progress i {
      display: block; width: 40%; height: 100%; border-radius: 3px; background: var(--tl-primary);
      animation: slide 1.3s ease-in-out infinite;
    }
    @keyframes slide { from { transform: translateX(-100%); } to { transform: translateX(250%); } }
  `
})
export class Scanner {
  protected readonly runner = inject(ScanRunner);
  protected readonly target = signal('');
  protected readonly ScanIcon = ScanSearch;
}
