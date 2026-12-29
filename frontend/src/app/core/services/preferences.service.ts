import { Injectable, afterNextRender, computed, signal } from '@angular/core';

export interface Preferences {
  displayName: string;
  role: string;
  sidebarCollapsed: boolean;
  aiRefreshSeconds: number;
}

const STORAGE_KEY = 'trustlens.preferences';

const DEFAULTS: Preferences = {
  displayName: 'Vaishali Somu',
  role: 'Security Analyst',
  sidebarCollapsed: false,
  aiRefreshSeconds: 2
};

/** Browser-only preferences; the backend has no settings API. */
@Injectable({ providedIn: 'root' })
export class PreferencesService {
  readonly value = signal<Preferences>(DEFAULTS);

  readonly firstName = computed(() => this.value().displayName.trim().split(/\s+/)[0] ?? '');

  readonly initials = computed(() =>
    this.value()
      .displayName.trim()
      .split(/\s+/)
      .slice(0, 2)
      .map(word => word.charAt(0).toUpperCase())
      .join('') || 'TL'
  );

  constructor() {
    // Read after first render so server and client markup match.
    afterNextRender(() => {
      try {
        const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}');
        this.value.set({ ...DEFAULTS, ...stored });
      } catch {
        // Unreadable storage: keep the defaults.
      }
    });
  }

  update(changes: Partial<Preferences>): void {
    this.value.update(current => ({ ...current, ...changes }));

    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.value()));
    } catch {
      // Storage blocked: the change lasts for this session only.
    }
  }
}
