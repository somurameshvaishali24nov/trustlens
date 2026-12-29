import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    pathMatch: 'full',
    redirectTo: 'dashboard'
  },
  {
    path: 'dashboard',
    title: 'Dashboard · TrustLens',
    loadComponent: () => import('./features/dashboard/dashboard').then(m => m.Dashboard)
  },
  {
    path: 'scanner',
    title: 'URL Scanner · TrustLens',
    loadComponent: () => import('./features/scanner/scanner').then(m => m.Scanner)
  },
  {
    path: 'investigations',
    title: 'Investigations · TrustLens',
    loadComponent: () =>
      import('./features/investigations/investigations').then(m => m.Investigations)
  },
  {
    path: 'investigations/:id',
    title: 'Investigation report · TrustLens',
    loadComponent: () =>
      import('./features/investigations/investigation-detail').then(m => m.InvestigationDetail)
  },
  {
    path: 'reports',
    title: 'Reports · TrustLens',
    loadComponent: () => import('./features/reports/reports').then(m => m.Reports)
  },
  {
    path: 'settings',
    title: 'Settings · TrustLens',
    loadComponent: () => import('./features/settings/settings').then(m => m.Settings)
  },
  {
    path: '**',
    redirectTo: 'dashboard'
  }
];
