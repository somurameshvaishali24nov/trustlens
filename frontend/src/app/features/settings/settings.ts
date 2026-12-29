import { Component, afterNextRender, computed, inject } from '@angular/core';
import { Database, LucideAngularModule, ScanSearch, SlidersHorizontal, Sparkles } from 'lucide-angular';

import { PreferencesService } from '../../core/services/preferences.service';
import { ScanHistory } from '../../core/services/scan-history.service';

@Component({
  selector: 'app-settings',
  imports: [LucideAngularModule],
  templateUrl: './settings.html',
  styleUrl: './settings.scss'
})
export class Settings {
  protected readonly preferences = inject(PreferencesService);
  private readonly history = inject(ScanHistory);

  protected readonly icons = { Database, ScanSearch, SlidersHorizontal, Sparkles };

  /** The API exposes no configuration, so report what recent scans actually used. */
  protected readonly model = computed(() =>
    this.history.scans().map(s => s.scan_result?.ai_explanation?.model).find(Boolean) ?? null
  );
  protected readonly latestIntel = computed(
    () => this.history.scans()[0]?.scan_result?.threat_intelligence ?? null
  );

  constructor() {
    afterNextRender(() => this.history.refresh());
  }
}
