import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { ScanRunner } from '../../core/services/scan-runner';
import { AnalyzerPage } from './analyzer-page';

@Component({
  selector: 'app-message-scanner',
  imports: [FormsModule, AnalyzerPage],
  providers: [ScanRunner],
  template: `
    <app-analyzer-page heading="Message Scanner"
      intro="Paste an SMS, WhatsApp or chat message to check it for scam patterns."
      privacy="The message text is not saved. Links are checked without being visited.">
      <form (ngSubmit)="submit()">
        <label>
          Message
          <textarea class="field" name="text" maxlength="5000" required
                    placeholder="Paste the message here"
                    [ngModel]="text()" (ngModelChange)="text.set($event)"></textarea>
        </label>
        <button type="submit" class="btn primary" [disabled]="runner.loading() || !text().trim()">
          Analyze message
        </button>
      </form>
    </app-analyzer-page>
  `,
  styleUrl: './form.scss'
})
export class MessageScanner {
  protected readonly runner = inject(ScanRunner);
  protected readonly text = signal('');

  protected submit(): void {
    const text = this.text().trim();

    if (text) {
      this.runner.analyze(api => api.scanMessage(text));
    }
  }
}
