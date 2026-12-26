
import { Component, inject } from '@angular/core';
import { ActivatedRoute } from '@angular/router';

@Component({
  selector: 'app-placeholder',
  standalone: true,
  template: `
    <section class="placeholder">
      <span class="eyebrow">TRUSTLENS WORKSPACE</span>
      <h1>{{ title }}</h1>
      <p>{{ description }}</p>
      <div class="placeholder-card">
        This section will be implemented in a future development step.
      </div>
    </section>
  `,
  styles: [`
    .placeholder {
      padding: 8px 0;
    }

    .eyebrow {
      color: var(--tl-primary);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 1px;
    }

    h1 {
      margin: 12px 0 8px;
      color: var(--tl-text-primary);
      font-size: 26px;
    }

    p {
      color: var(--tl-text-secondary);
      font-size: 13px;
    }

    .placeholder-card {
      margin-top: 28px;
      padding: 32px;
      background: white;
      border: 1px solid var(--tl-border);
      border-radius: 12px;
      color: var(--tl-text-secondary);
      font-size: 13px;
    }
  `]
})
export class Placeholder {
  private readonly route = inject(ActivatedRoute);

  protected readonly title = this.route.snapshot.data['title'];
  protected readonly description = this.route.snapshot.data['description'];
}
