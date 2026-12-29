import { Component } from '@angular/core';

/** TrustLens logo: a shield with a lens. */
@Component({
  selector: 'app-brand-mark',
  template: `
    <svg viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 2 4 6.5v9C4 23 9 28 16 30c7-2 12-7 12-14.500v-9L16 2Z" fill="#2563eb" />
      <path d="M7.5 15.500S10.500 10.500 16 10.500s8.5 5 8.500 5-3 5-8.500 5-8.500-5-8.500-5Z" fill="#fff" />
      <circle cx="16" cy="15.500" r="3.2" fill="#2563eb" />
      <circle cx="16" cy="15.500" r="1.2" fill="#06b6d4" />
    </svg>
  `,
  styles: `
    :host { display: inline-flex; width: 34px; height: 34px; flex-shrink: 0; }
    svg { width: 100%; height: 100%; }
  `
})
export class BrandMark {}
