import { Component, input, model, output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Link, LucideAngularModule, ScanSearch } from 'lucide-angular';

@Component({
  selector: 'app-url-form',
  imports: [FormsModule, LucideAngularModule],
  template: `
    <form (ngSubmit)="analyze.emit(target())" novalidate>
      <label for="url-input" class="sr">Website URL</label>
      <div class="input">
        <lucide-icon [img]="LinkIcon" [size]="17" />
        <input
          id="url-input" type="text" name="target" inputmode="url" autocomplete="url"
          spellcheck="false" autocapitalize="off" maxlength="2048"
          placeholder="Enter a URL, e.g. https://example.com"
          [ngModel]="target()" (ngModelChange)="target.set($event)"
          [disabled]="loading()" [attr.aria-invalid]="invalid()" />
      </div>
      <button type="submit" class="btn primary" [disabled]="loading() || !target().trim()">
        @if (loading()) {
          <span class="spinner"></span> Scanning…
        } @else {
          <lucide-icon [img]="ScanIcon" [size]="17" /> Analyze URL
        }
      </button>
    </form>
  `,
  styles: `
    form { display: flex; flex-wrap: wrap; gap: 10px; }
    .input {
      display: flex; flex: 1 1 280px; align-items: center; gap: 10px; height: 48px; padding: 0 14px;
      background: var(--tl-input); border: 1px solid var(--tl-border-strong); border-radius: 10px;
      color: var(--tl-text-2);
    }
    .input:focus-within { border-color: var(--tl-primary); box-shadow: 0 0 0 3px var(--tl-primary-soft); }
    input {
      width: 100%; min-width: 0; height: 100%; border: 0; outline: 0;
      background: transparent; color: var(--tl-text); font-size: 15px;
    }
    input::placeholder { color: var(--tl-text-2); }
    button { min-height: 48px; min-width: 150px; }
    .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
    @media (max-width: 560px) { button { flex: 1; } }
  `
})
export class UrlForm {
  readonly target = model('');
  readonly loading = input(false);
  readonly invalid = input(false);
  readonly analyze = output<string>();

  protected readonly LinkIcon = Link;
  protected readonly ScanIcon = ScanSearch;
}
