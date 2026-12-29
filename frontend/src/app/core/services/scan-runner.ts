import { HttpErrorResponse } from '@angular/common/http';
import { DestroyRef, Injectable, inject, signal } from '@angular/core';
import { Subscription, timer } from 'rxjs';
import { exhaustMap, takeWhile } from 'rxjs/operators';

import { ScanResponse } from '../models/scan.model';
import { PreferencesService } from './preferences.service';
import { ScanService } from './scan.service';

const isAiPending = (scan: ScanResponse): boolean =>
  scan.scan_result?.ai_explanation?.status === 'pending';

/**
 * State for one scan on screen: submit or load it, then poll until the AI
 * explanation settles. Provide it on the component that shows the scan.
 */
@Injectable()
export class ScanRunner {
  private readonly scanService = inject(ScanService);
  private readonly preferences = inject(PreferencesService);
  private request?: Subscription;
  private polling?: Subscription;

  readonly scan = signal<ScanResponse | null>(null);
  readonly loading = signal(false);
  readonly error = signal('');
  readonly pollingMessage = signal('');

  constructor() {
    inject(DestroyRef).onDestroy(() => this.stop());
  }

  submit(input: string, onSuccess?: () => void): void {
    if (this.loading()) {
      return;
    }

    this.reset();
    const target = input.trim();

    if (!target) {
      this.error.set('Please enter a URL to scan.');
      return;
    }

    let parsedUrl: URL;

    try {
      parsedUrl = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? target : `https://${target}`);
    } catch {
      this.error.set('Please enter a valid URL.');
      return;
    }

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      this.error.set('Only HTTP and HTTPS URLs are supported.');
      return;
    }

    this.run(this.scanService.scanUrl(parsedUrl.href), onSuccess);
  }

  /** Submit a message, email or phone analysis built by the caller. */
  analyze(source: (api: ScanService) => ReturnType<ScanService['getScanById']>): void {
    if (this.loading()) {
      return;
    }

    this.reset();
    this.run(source(this.scanService));
  }

  load(scanId: number): void {
    this.reset();
    this.run(this.scanService.getScanById(scanId));
  }

  private run(source: ReturnType<ScanService['getScanById']>, onSuccess?: () => void): void {
    this.loading.set(true);

    this.request = source.subscribe({
      next: scan => {
        this.scan.set(scan);
        this.loading.set(false);
        this.startPolling(scan);
        onSuccess?.();
      },
      error: (error: HttpErrorResponse) => {
        this.loading.set(false);
        this.error.set(describeError(error));
      }
    });
  }

  private startPolling(scan: ScanResponse): void {
    if (!isAiPending(scan)) {
      return;
    }

    const interval = this.preferences.value().aiRefreshSeconds * 1000;

    this.polling = timer(interval, interval)
      .pipe(
        exhaustMap(() => this.scanService.getScanById(scan.id)),
        takeWhile(isAiPending, true)
      )
      .subscribe({
        next: updated => this.scan.set(updated),
        error: () =>
          this.pollingMessage.set(
            'Unable to refresh the AI explanation. The scan results are still available.'
          )
      });
  }

  private reset(): void {
    this.stop();
    this.scan.set(null);
    this.loading.set(false);
    this.error.set('');
    this.pollingMessage.set('');
  }

  private stop(): void {
    this.request?.unsubscribe();
    this.polling?.unsubscribe();
  }
}

export function describeError(error: HttpErrorResponse): string {
  if (error.status === 0) {
    return 'Unable to connect to the TrustLens API. Check that the backend is running and the Angular proxy is configured correctly.';
  }

  if (error.status === 400 || error.status === 422) {
    const detail = error.error?.detail;

    if (typeof detail === 'string') {
      return detail;
    }

    if (Array.isArray(detail)) {
      return detail.map(item => item.msg ?? 'Invalid input').join(', ');
    }

    return 'The input could not be processed. Please check it and try again.';
  }

  if (error.status === 404) {
    return 'That scan could not be found.';
  }

  if (error.status >= 500) {
    return 'The TrustLens backend encountered an error while processing the request.';
  }

  return error.error?.detail || 'Something went wrong. Please try again.';
}
