import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { ScanRunner } from '../../core/services/scan-runner';
import { AnalyzerPage } from './analyzer-page';

const REGIONS = [
  ['CA', 'Canada'], ['US', 'United States'], ['GB', 'United Kingdom'],
  ['IN', 'India'], ['AU', 'Australia']
];

@Component({
  selector: 'app-phone-scanner',
  imports: [FormsModule, AnalyzerPage],
  providers: [ScanRunner],
  template: `
    <app-analyzer-page heading="Phone Scanner"
      intro="Check a phone number and what the caller asked for."
      privacy="Only a masked number is saved. No reputation provider is configured, so spam reports are not checked.">
      <form (ngSubmit)="submit()">
        <div class="row">
          <label>
            Phone number <small>Include + and the country code for other countries</small>
            <input class="field" name="number" type="tel" maxlength="40" required placeholder="+1 416 555 0100"
                   [ngModel]="number()" (ngModelChange)="number.set($event)" />
          </label>
          <label>
            Default country <small>Used when there is no country code</small>
            <select class="field" name="region" [ngModel]="region()" (ngModelChange)="region.set($event)">
              @for (option of regions; track option[0]) { <option [value]="option[0]">{{ option[1] }}</option> }
            </select>
          </label>
        </div>
        <label>
          Who did the caller claim to be? <small>Optional</small>
          <input class="field" name="claimed" maxlength="100"
                 [ngModel]="claimed()" (ngModelChange)="claimed.set($event)" />
        </label>
        <label>
          What did they say or ask for? <small>Optional. This is what allows a risk rating.</small>
          <textarea class="field" name="description" maxlength="2000"
                    [ngModel]="description()" (ngModelChange)="description.set($event)"></textarea>
        </label>
        <button type="submit" class="btn primary" [disabled]="runner.loading() || !number().trim()">
          Check number
        </button>
      </form>
    </app-analyzer-page>
  `,
  styleUrl: './form.scss'
})
export class PhoneScanner {
  protected readonly runner = inject(ScanRunner);
  protected readonly regions = REGIONS;
  protected readonly number = signal('');
  protected readonly region = signal('CA');
  protected readonly claimed = signal('');
  protected readonly description = signal('');

  protected submit(): void {
    const number = this.number().trim();

    if (number) {
      this.runner.analyze(api => api.scanPhone({
        number,
        default_region: this.region(),
        claimed_organization: this.claimed().trim() || null,
        call_description: this.description().trim() || null
      }));
    }
  }
}
