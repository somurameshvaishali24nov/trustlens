import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { ScanRunner } from '../../core/services/scan-runner';
import { AnalyzerPage } from './analyzer-page';

const MAX_FILE_BYTES = 10 * 1024 * 1024;

@Component({
  selector: 'app-email-scanner',
  imports: [FormsModule, AnalyzerPage],
  providers: [ScanRunner],
  template: `
    <app-analyzer-page heading="Email Scanner"
      intro="Paste an email or upload an .eml file to check the sender, links and attachments."
      privacy="Email content is not saved. Attachments are never opened and links are not visited.">
      <form (ngSubmit)="submit()">
        <div class="row">
          <label>
            Sender <small>Optional. For example: Support &lt;help&#64;example.com&gt;</small>
            <input class="field" name="sender" maxlength="500"
                   [ngModel]="sender()" (ngModelChange)="sender.set($event)" />
          </label>
          <label>
            Subject <small>Optional</small>
            <input class="field" name="subject" maxlength="500"
                   [ngModel]="subject()" (ngModelChange)="subject.set($event)" />
          </label>
        </div>
        <label>
          Email text
          <small>Paste the body, or the full source with headers to include SPF, DKIM and DMARC.</small>
          <textarea class="field" name="content" maxlength="200000"
                    [ngModel]="content()" (ngModelChange)="content.set($event)"></textarea>
        </label>
        <button type="submit" class="btn primary" [disabled]="runner.loading() || !content().trim()">
          Analyze email
        </button>
        <label>
          Or upload an .eml file <small>Up to 10 MB. It is analyzed as soon as you choose it.</small>
          <input type="file" accept=".eml,message/rfc822" [disabled]="runner.loading()" (change)="upload($event)" />
        </label>
      </form>
    </app-analyzer-page>
  `,
  styleUrl: './form.scss'
})
export class EmailScanner {
  protected readonly runner = inject(ScanRunner);
  protected readonly sender = signal('');
  protected readonly subject = signal('');
  protected readonly content = signal('');

  protected submit(): void {
    const content = this.content().trim();

    if (content) {
      this.runner.analyze(api => api.scanEmail(content, this.sender().trim(), this.subject().trim()));
    }
  }

  protected upload(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    // Allow choosing the same file again.
    input.value = '';

    if (!file) {
      return;
    }

    if (file.size > MAX_FILE_BYTES) {
      this.runner.error.set('File size exceeds the 10 MB limit.');
      return;
    }

    this.runner.analyze(api => api.uploadEmail(file));
  }
}
