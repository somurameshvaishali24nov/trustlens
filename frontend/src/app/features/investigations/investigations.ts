import { DatePipe } from '@angular/common';
import { Component, afterNextRender, computed, inject, linkedSignal, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { ChevronLeft, ChevronRight, Eye, LucideAngularModule, RefreshCw, Search } from 'lucide-angular';
import { map } from 'rxjs/operators';

import { RISK_LEVELS, findingsOf } from '../../core/analytics/scan-analytics';
import { SCAN_TYPE_LABELS, ScanResponse } from '../../core/models/scan.model';
import { ScanHistory } from '../../core/services/scan-history.service';

const PAGE_SIZE = 15;

const INTEL = { listed: 'Listed', not_listed: 'Not listed', unavailable: 'Unavailable' };

@Component({
  selector: 'app-investigations',
  imports: [DatePipe, RouterLink, LucideAngularModule],
  templateUrl: './investigations.html',
  styleUrl: './investigations.scss'
})
export class Investigations {
  protected readonly history = inject(ScanHistory);

  protected readonly icons = { ChevronLeft, ChevronRight, Eye, RefreshCw, Search };
  protected readonly levels = RISK_LEVELS;
  protected readonly typeLabels = SCAN_TYPE_LABELS;
  protected readonly types = Object.entries(SCAN_TYPE_LABELS);

  private readonly queryParam = toSignal(
    inject(ActivatedRoute).queryParamMap.pipe(map(params => params.get('q') ?? '')),
    { initialValue: '' }
  );
  /** Follows the top-bar search, and stays editable here. */
  protected readonly query = linkedSignal(() => this.queryParam());
  protected readonly level = signal('');
  protected readonly type = signal('');

  protected readonly filtered = computed(() => {
    const query = this.query().trim().toLowerCase();
    const level = this.level();
    const type = this.type();

    return this.history.scans().filter(scan =>
      (!level || scan.risk_level === level) &&
      (!type || scan.scan_type === type) &&
      (!query || [scan.target, scan.normalized_url, this.hostname(scan)]
        .some(value => value?.toLowerCase().includes(query)))
    );
  });

  protected readonly pages = computed(() => Math.max(1, Math.ceil(this.filtered().length / PAGE_SIZE)));
  /** Back to the first page whenever the filters change. */
  protected readonly page = linkedSignal({
    source: () => [this.query(), this.level(), this.type()],
    computation: () => 0
  });
  protected readonly visible = computed(() =>
    this.filtered().slice(this.page() * PAGE_SIZE, (this.page() + 1) * PAGE_SIZE)
  );

  constructor() {
    afterNextRender(() => this.history.refresh());
  }

  protected hostname(scan: ScanResponse): string {
    return scan.scan_result?.url_scan?.hostname ?? '';
  }

  protected findingCount(scan: ScanResponse): number {
    return findingsOf(scan).length;
  }

  protected intel(scan: ScanResponse): string {
    const status = scan.scan_result?.threat_intelligence?.status;
    return status ? INTEL[status] : '—';
  }
}
