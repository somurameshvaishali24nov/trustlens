import { TestBed } from '@angular/core/testing';

import { ScanResponse } from '../core/models/scan.model';
import { ScanReport } from './scan-report';

const ai = {
  status: 'skipped', model: null, explanation: 'Nothing to explain.', key_observations: [],
  potential_implications: [], recommended_actions: [], limitations: [], finding_codes: []
};

function render(scan: Partial<ScanResponse>): string {
  const fixture = TestBed.createComponent(ScanReport);
  fixture.componentRef.setInput('scan', {
    id: 1, target: 't', normalized_url: null, status: 'completed', summary: 's',
    created_at: '2026-12-29T00:00:00Z', ...scan
  });
  fixture.detectChanges();
  return (fixture.nativeElement as HTMLElement).textContent ?? '';
}

describe('ScanReport', () => {
  it('shows an unrated phone number as not enough information, never safe', () => {
    const text = render({
      scan_type: 'phone', risk_score: null, risk_level: null,
      scan_result: {
        phone_analysis: {
          check: {
            number: '+1 ••• ••• 2011', valid: true, region: 'CA', location: null,
            number_type: 'Landline or mobile', carrier: null, findings: [],
            reputation: { provider: 'none', status: 'unavailable', message: 'Reports were not checked.' }
          },
          claimed_organizations: [], spoofing_warning: ''
        },
        risk_assessment: { score: 0, level: 'low', findings: [], summary: 's' },
        ai_explanation: { ...ai, status: 'skipped' }
      }
    });

    expect(text).toContain('Not enough information to rate this number');
    expect(text).toContain('Reports were not checked.');
    expect(text).not.toContain('Low risk indicators');
    expect(text).not.toContain('Domain and DNS evidence');
  });

  it('renders message links as text, and tolerates scans without phone checks', () => {
    const text = render({
      scan_type: 'message', risk_score: 40, risk_level: 'high',
      scan_result: {
        message_analysis: {
          character_count: 10, links_not_checked: 0, phone_numbers: [], amounts: [],
          claimed_organizations: [],
          links: [{
            url: 'http://bad.example.com/pay', hostname: 'bad.example.com', status: 'analyzed',
            note: null, risk_score: 40, risk_level: 'high', findings: [], threat_intelligence: null
          }]
        },
        risk_assessment: { score: 40, level: 'high', findings: [], summary: 's' },
        ai_explanation: { ...ai, status: 'skipped' }
      }
    });

    expect(text).toContain('This message looks risky');
    expect(text).toContain('http://bad.example.com/pay');
    expect(document.querySelector('a[href*="bad.example.com"]')).toBeNull();
  });
});
