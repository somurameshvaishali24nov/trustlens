import { Component, DestroyRef, afterNextRender, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { ArrowLeft, LucideAngularModule } from 'lucide-angular';

import { ScanRunner } from '../../core/services/scan-runner';
import { ScanReport } from '../../shared/scan-report';

@Component({
  selector: 'app-investigation-detail',
  imports: [RouterLink, LucideAngularModule, ScanReport],
  providers: [ScanRunner],
  template: `
    <div class="page">
      <a class="link no-print" routerLink="/investigations">
        <lucide-icon [img]="BackIcon" [size]="15" /> All investigations
      </a>
      <header class="page-head"><div><h1>Investigation report</h1></div></header>

      @if (runner.error()) {
        <div class="alert" role="alert">{{ runner.error() }}</div>
      } @else if (runner.scan(); as scan) {
        <app-scan-report [scan]="scan" [pollingMessage]="runner.pollingMessage()" />
      } @else {
        <div class="panel empty" role="status"><span class="spinner"></span> Loading report…</div>
      }
    </div>
  `,
  styles: `
    :host { display: block; max-width: 1100px; margin: 0 auto; }
    a.link { align-self: flex-start; }
  `
})
export class InvestigationDetail {
  protected readonly runner = inject(ScanRunner);
  protected readonly BackIcon = ArrowLeft;

  constructor() {
    const route = inject(ActivatedRoute);
    const destroyRef = inject(DestroyRef);

    afterNextRender(() => {
      route.paramMap.pipe(takeUntilDestroyed(destroyRef)).subscribe(params => {
        const id = Number(params.get('id'));

        if (Number.isInteger(id) && id > 0) {
          this.runner.load(id);
        } else {
          this.runner.error.set('That scan could not be found.');
        }
      });
    });
  }
}
