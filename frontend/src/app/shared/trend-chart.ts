import { DatePipe } from '@angular/common';
import { Component, computed, input, signal } from '@angular/core';

export interface TrendSeries {
  label: string;
  color: string;
  values: number[];
}

const WIDTH = 100;
const HEIGHT = 100;

/** Line chart on one shared count axis, with a per-day hover readout. */
@Component({
  selector: 'app-trend-chart',
  imports: [DatePipe],
  template: `
    @if (series().length > 1) {
      <ul class="legend">
        @for (line of series(); track line.label) {
          <li><i [style.background]="line.color"></i>{{ line.label }}</li>
        }
      </ul>
    }
    <div class="chart">
      <div class="y" aria-hidden="true"><span>{{ max() }}</span><span>{{ max() / 2 }}</span><span>0</span></div>
      <div class="plot" (pointerleave)="active.set(null)">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" [attr.aria-label]="summary()">
          <path class="grid" d="M0 0H100M0 50H100M0 100H100" />
          @for (line of paths(); track line.label; let first = $first) {
            @if (first) { <path class="area" [attr.d]="line.area" [attr.fill]="line.color" /> }
            <path class="line" [attr.d]="line.d" [attr.stroke]="line.color" />
          }
        </svg>
        <div class="hits">
          @for (date of dates(); track $index) {
            <span (pointerenter)="active.set($index)"></span>
          }
        </div>
        @if (active() !== null) {
          <div class="cursor" [style.left.%]="x(active()!)"></div>
          <div class="tip" [class.flip]="x(active()!) > 60" [style.left.%]="x(active()!)">
            <strong>{{ dates()[active()!] | date: 'MMM d' }}</strong>
            @for (line of series(); track line.label) {
              <span><i [style.background]="line.color"></i>{{ line.label }}: {{ line.values[active()!] }}</span>
            }
          </div>
        }
      </div>
    </div>
    <div class="x" aria-hidden="true">
      @for (date of ticks(); track $index) { <span>{{ date | date: 'MMM d' }}</span> }
    </div>
  `,
  styles: `
    :host { display: block; }
    .legend { display: flex; gap: 16px; margin: 0 0 12px; padding: 0; list-style: none; font-size: 12px; }
    .legend li, .tip span { display: flex; align-items: center; gap: 6px; }
    i { width: 8px; height: 8px; border-radius: 50%; }
    .chart { display: flex; gap: 8px; height: var(--chart-height, 170px); }
    .y {
      display: flex; flex-direction: column; justify-content: space-between;
      min-width: 24px; margin: -8px 0; text-align: right;
    }
    .y, .x { color: var(--tl-text-2); font-size: 12px; }
    .x { display: flex; justify-content: space-between; margin: 8px 0 0 32px; }
    .plot { position: relative; flex: 1; min-width: 0; }
    svg { display: block; width: 100%; height: 100%; overflow: visible; }
    path { fill: none; vector-effect: non-scaling-stroke; }
    .grid { stroke: var(--tl-border); }
    .line { stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
    .area { opacity: 0.1; }
    .hits { position: absolute; inset: 0; display: flex; }
    .hits span { flex: 1; }
    .cursor { position: absolute; top: 0; bottom: 0; width: 1px; background: var(--tl-border-strong); pointer-events: none; }
    .tip {
      position: absolute; top: 4px; z-index: 2; margin-left: 8px;
      display: flex; flex-direction: column; gap: 2px; padding: 7px 10px;
      background: var(--tl-surface-2); border: 1px solid var(--tl-border-strong); border-radius: 8px;
      font-size: 12px; white-space: nowrap; pointer-events: none;
    }
    .tip.flip { transform: translateX(calc(-100% - 16px)); }
  `
})
export class TrendChart {
  readonly dates = input.required<Date[]>();
  readonly series = input.required<TrendSeries[]>();

  protected readonly active = signal<number | null>(null);

  /** Even number so the midpoint label is a whole count. */
  protected readonly max = computed(() => {
    const peak = Math.max(1, ...this.series().flatMap(line => line.values));
    return Math.ceil(peak / 2) * 2;
  });

  protected readonly paths = computed(() =>
    this.series().map(line => {
      const d = line.values
        .map((value, i) => `${i ? 'L' : 'M'}${this.x(i)} ${HEIGHT - (value / this.max()) * HEIGHT}`)
        .join('');
      return { ...line, d, area: `${d}L${this.x(line.values.length - 1)} ${HEIGHT}L${this.x(0)} ${HEIGHT}Z` };
    })
  );

  protected readonly ticks = computed(() => {
    const dates = this.dates();
    const last = dates.length - 1;
    return [0, 0.25, 0.5, 0.75, 1].map(step => dates[Math.round(last * step)]).filter(Boolean);
  });

  protected readonly summary = computed(() =>
    this.series()
      .map(line => `${line.label}: ${line.values.reduce((a, b) => a + b, 0)} over ${line.values.length} days`)
      .join(', ')
  );

  /** Centre of a day's column, matching the hover targets. */
  protected x(index: number): number {
    return ((index + 0.5) / this.dates().length) * WIDTH;
  }
}
