import { Component, computed, input } from '@angular/core';

import { RiskLevel } from '../core/models/scan.model';

const RADIUS = 52;
const ARC = 2 * Math.PI * RADIUS * 0.75; // 270° sweep

@Component({
  selector: 'app-risk-gauge',
  template: `
    <div class="gauge" [attr.data-level]="level()" role="img" [attr.aria-label]="label()">
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle class="track" cx="60" cy="60" [attr.r]="radius" [attr.stroke-dasharray]="trackDash" />
        @if (score()) {
          <circle class="value" cx="60" cy="60" [attr.r]="radius" [attr.stroke-dasharray]="valueDash()" />
        }
      </svg>
      <div class="score"><strong>{{ score() ?? '—' }}</strong><span>/100</span></div>
    </div>
    <span class="badge" [attr.data-level]="level()">{{ level() ? level() + ' risk' : 'Not rated' }}</span>
  `,
  styles: `
    :host { display: flex; flex-direction: column; align-items: center; gap: 4px; }
    .gauge { position: relative; width: 140px; height: 140px; }
    svg { width: 100%; height: 100%; transform: rotate(135deg); }
    circle { fill: none; stroke-width: 9; stroke-linecap: round; }
    .track { stroke: var(--tl-border); }
    .value { stroke: var(--level, var(--tl-text-2)); }
    .score {
      position: absolute; inset: 0;
      display: flex; flex-direction: column; align-items: center; justify-content: center;
    }
    strong { font-size: 34px; line-height: 1; letter-spacing: -0.03em; }
    span { font-size: 12px; }
    .score span { color: var(--tl-text-2); }
  `
})
export class RiskGauge {
  readonly score = input<number | null>(null);
  readonly level = input<RiskLevel | null>(null);

  protected readonly radius = RADIUS;
  protected readonly trackDash = `${ARC} 999`;
  protected readonly valueDash = computed(() => `${(ARC * (this.score() ?? 0)) / 100} 999`);
  protected readonly label = computed(() =>
    this.score() === null
      ? 'Risk score unavailable'
      : `Risk score ${this.score()} out of 100, ${this.level() ?? 'unrated'} risk`
  );
}
