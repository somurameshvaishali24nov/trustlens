import { Component, DestroyRef, afterNextRender, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { HttpClient } from '@angular/common/http';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import {
  ChartColumn, ClipboardList, LayoutDashboard, LucideAngularModule, Mail, Menu, MessageSquare,
  PanelLeftClose, PanelLeftOpen, Phone, ScanSearch, Search, Settings, ShieldCheck
} from 'lucide-angular';
import { of, timer } from 'rxjs';
import { catchError, filter, map, switchMap } from 'rxjs/operators';

import { PreferencesService } from './core/services/preferences.service';
import { BrandMark } from './shared/brand-mark';

type ApiState = 'checking' | 'online' | 'offline';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, LucideAngularModule, BrandMark],
  templateUrl: './app.html',
  styleUrl: './app.scss'
})
export class App {
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);
  protected readonly preferences = inject(PreferencesService);

  protected readonly icons = {
    Menu, PanelLeftClose, PanelLeftOpen, Search, Settings, ShieldCheck
  };

  protected readonly navigation = [
    { heading: '', items: [{ path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard }] },
    {
      heading: 'Threat Analyzer',
      items: [
        { path: '/scanner', label: 'URL Scanner', icon: ScanSearch },
        { path: '/phone-scanner', label: 'Phone Scanner', icon: Phone },
        { path: '/email-scanner', label: 'Email Scanner', icon: Mail },
        { path: '/message-scanner', label: 'Message Scanner', icon: MessageSquare }
      ]
    },
    {
      heading: 'Workspace',
      items: [
        { path: '/investigations', label: 'Investigations', icon: ClipboardList },
        { path: '/reports', label: 'Reports & Analytics', icon: ChartColumn },
        { path: '/settings', label: 'Settings', icon: Settings }
      ]
    }
  ];

  protected readonly menuOpen = signal(false);
  protected readonly apiState = signal<ApiState>('checking');

  constructor() {
    const destroyRef = inject(DestroyRef);

    this.router.events
      .pipe(filter(event => event instanceof NavigationEnd), takeUntilDestroyed())
      .subscribe(() => this.menuOpen.set(false));

    afterNextRender(() => {
      timer(0, 30_000)
        .pipe(
          switchMap(() =>
            this.http.get('/api/v1/health').pipe(
              map((): ApiState => 'online'),
              catchError(() => of<ApiState>('offline'))
            )
          ),
          takeUntilDestroyed(destroyRef)
        )
        .subscribe(state => this.apiState.set(state));
    });
  }

  protected toggleSidebar(): void {
    this.preferences.update({ sidebarCollapsed: !this.preferences.value().sidebarCollapsed });
  }

  protected search(event: Event, term: string): void {
    event.preventDefault();
    this.router.navigate(['/investigations'], { queryParams: { q: term.trim() || null } });
  }
}
