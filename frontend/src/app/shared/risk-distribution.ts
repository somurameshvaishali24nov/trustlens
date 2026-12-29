import { Component, computed, input } from '@angular/core';

import { RISK_LEVELS } from '../core/analytics/scan-analytics';
import { RiskLevel } from '../core/models/scan.model';

const RADIUS = 48;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

/** Donut with a counted legend, so no level is identified by colour alone. */
@Component({
  selector: 'app-risk-distribution',
  template: `
    <div class="wrap">
      <div class="donut">
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle class="track" cx="60" cy="60" [attr.r]="radius" />
          @for (slice of slices(); track slice.level) {
            @if (slice.count) {
              <circle
                class="slice" cx="60" cy="60" [attr.r]="radius" [attr.data-level]="slice.level"
                [attr.stroke-dasharray]="slice.dash" [attr.stroke-dashoffset]="slice.offset" />
            }
          }
        </svg>
        <div class="centre"><strong>{{ total() }}</strong><span>assessed</span></div>
      </div>
      <ul>
        @for (slice of slices(); track slice.level) {
          <li [attr.data-level]="slice.level">
            <i></i><span>{{ slice.level }}</span>
            <b>{{ slice.count }}</b><em>{{ slice.percent }}%</em>
          </li>
        }
      </ul>
    </div>
  `,
  styles: `
    .wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 20px; }
    .donut { position: relative; width: 128px; height: 128px; flex-shrink: 0; }
    svg { width: 100%; height: 100%; transform: rotate(-90deg); }
    circle { fill: none; stroke-width: 14; }
    .track { stroke: var(--tl-border); }
    .slice { stroke: var(--level); }
    .centre {
      position: absolute; inset: 0;
      display: flex; flex-direction: column; align-items: center; justify-content: center;
    }
    .centre strong { font-size: 22px; line-height: 1.1; }
    .centre span { color: var(--tl-text-2); font-size: 12px; }
    ul { flex: 1; min-width: 150px; margin: 0; padding: 0; list-style: none; font-size: 13px; }
    li { display: flex; align-items: center; gap: 8px; padding: 4px 0; }
    i { width: 8px; height: 8px; border-radius: 50%; background: var(--level); }
    li span { flex: 1; text-transform: capitalize; }
    b { font-variant-numeric: tabular-nums; }
    em { width: 40px; color: var(--tl-text-2); font-style: normal; text-align: right; }
  `
})
export class RiskDistribution {
  readonly counts = input.required<Record<RiskLevel, number>>();

  protected readonly radius = RADIUS;
  protected readonly total = computed(() =>
    RISK_LEVELS.reduce((sum, level) => sum + this.counts()[level], 0)
  );

  protected readonly slices = computed(() => {
    const total = this.total();
    const gap = RISK_LEVELS.filter(level => this.counts()[level]).length > 1 ? 2 : 0;
    let start = 0;

    return RISK_LEVELS.map(level => {
      const count = this.counts()[level];
      const length = total ? (count / total) * CIRCUMFERENCE : 0;
      const slice = {
        level,
        count,
        percent: total ? Math.round((count / total) * 100) : 0,
        dash: `${Math.max(length - gap, 1)} ${CIRCUMFERENCE}`,
        offset: -start
      };
      start += length;
      return slice;
    });
  });
}
