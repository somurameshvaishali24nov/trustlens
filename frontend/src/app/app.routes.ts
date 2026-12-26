
import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    pathMatch: 'full',
    redirectTo: 'dashboard'
  },
  {
    path: 'dashboard',
    loadComponent: () =>
      import('./features/dashboard/dashboard').then(m => m.Dashboard)
  },
{
  path: 'scanner',
  loadComponent: () =>
    import('./features/scanner/scanner').then(m => m.Scanner)
},
  {
    path: 'investigations',
    loadComponent: () =>
      import('./features/placeholder/placeholder').then(m => m.Placeholder),
    data: {
      title: 'Investigations',
      description: 'Review and manage your security investigations.'
    }
  },
  {
    path: 'reports',
    loadComponent: () =>
      import('./features/placeholder/placeholder').then(m => m.Placeholder),
    data: {
      title: 'Reports',
      description: 'Review security reports and analysis results.'
    }
  },
  {
    path: 'settings',
    loadComponent: () =>
      import('./features/placeholder/placeholder').then(m => m.Placeholder),
    data: {
      title: 'Settings',
      description: 'Manage your TrustLens workspace settings.'
    }
  },
  {
    path: '**',
    redirectTo: 'dashboard'
  }
];
