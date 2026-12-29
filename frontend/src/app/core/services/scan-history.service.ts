import { Injectable, inject, signal } from '@angular/core';

import { ScanResponse } from '../models/scan.model';
import { ScanService } from './scan.service';

/** Shared, read-only view of the saved scans. */
@Injectable({ providedIn: 'root' })
export class ScanHistory {
  private readonly scanService = inject(ScanService);

  readonly scans = signal<ScanResponse[]>([]);
  readonly loading = signal(false);
  readonly loaded = signal(false);
  readonly error = signal('');

  refresh(): void {
    if (this.loading()) {
      return;
    }

    this.loading.set(true);
    this.error.set('');

    this.scanService.getScans().subscribe({
      next: scans => {
        this.scans.set(scans);
        this.loading.set(false);
        this.loaded.set(true);
      },
      error: () => {
        this.error.set('Unable to load scan history. Check that the TrustLens backend is running.');
        this.loading.set(false);
        this.loaded.set(true);
      }
    });
  }
}
