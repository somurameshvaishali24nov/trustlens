import { Component, computed, input } from '@angular/core';

import { PhoneCheck, ScanResult } from '../core/models/scan.model';

/**
 * Channel evidence for message, email and phone scans. Everything shown here
 * comes from untrusted content, so nothing is rendered as a link.
 */
@Component({
  selector: 'app-investigation-evidence',
  template: `
    @if (email(); as mail) {
      <section class="panel">
        <div class="panel-head"><h3>Sender and authentication</h3></div>
        <dl>
          <dt>Sender domain</dt><dd class="mono">{{ mail.sender.domain ?? 'Not available' }}</dd>
          <dt>Free mail service</dt><dd>{{ mail.sender.free_mail ? 'Yes' : 'No' }}</dd>
          <dt>Published SPF</dt><dd>{{ label(mail.sender.published_spf) }}</dd>
          <dt>Published DMARC</dt><dd>{{ label(mail.sender.published_dmarc) }}</dd>
          <dt>URLhaus (domain)</dt>
          <dd>{{ label(mail.sender.domain_reputation) }}
            @if (mail.sender.domain_reputation === 'listed') {
              <span class="muted small">Large shared domains are often listed, so this does not affect the score.</span>
            }
          </dd>
          @if (mail.authentication.available) {
            <dt>SPF result</dt><dd>{{ mail.authentication.spf ?? 'not reported' }}</dd>
            <dt>DKIM result</dt><dd>{{ mail.authentication.dkim ?? 'not reported' }}</dd>
            <dt>DMARC result</dt><dd>{{ mail.authentication.dmarc ?? 'not reported' }}</dd>
          }
        </dl>
        <p class="muted small">
          {{ mail.authentication.available
            ? 'These results are copied from the email headers. TrustLens did not verify them.'
            : 'No authentication headers were supplied, so SPF, DKIM and DMARC results are unavailable.' }}
        </p>
      </section>

      @if (mail.attachments.length) {
        <section class="panel">
          <div class="panel-head"><h3>Attachments (not opened)</h3></div>
          <ul>
            @for (file of mail.attachments; track $index) {
              <li>{{ file.extension ? '.' + file.extension : 'No extension' }} · {{ file.content_type }} · {{ file.size }} bytes</li>
            }
          </ul>
        </section>
      }
    }

    @if (content(); as data) {
      <section class="panel">
        <div class="panel-head">
          <h3>Links</h3>
          <span class="muted small">{{ data.links.length }} checked</span>
        </div>
        @for (link of data.links; track $index) {
          <div class="item">
            <code>{{ link.url }}</code>
            <span class="badge" [attr.data-level]="link.risk_level">{{ link.risk_level }} · {{ link.risk_score }}/100</span>
            <p class="muted small">
              @for (finding of link.findings; track finding.code) { {{ finding.title }}. }
              @empty { No configured risk indicators. }
              URLhaus: {{ label(link.threat_intelligence?.status ?? 'not_checked') }}.
            </p>
          </div>
        } @empty {
          <div class="empty">No links were found.</div>
        }
        @if (data.links_not_checked) {
          <p class="muted small">{{ data.links_not_checked }} more link(s) were not checked.</p>
        }
      </section>

      @if (data.amounts.length || data.claimed_organizations.length) {
        <section class="panel">
          <div class="panel-head"><h3>Extracted details</h3></div>
          <dl>
            @if (data.claimed_organizations.length) {
              <dt>Organizations named</dt><dd>{{ data.claimed_organizations.join(', ') }}</dd>
            }
            @if (data.amounts.length) { <dt>Amounts</dt><dd>{{ data.amounts.join(', ') }}</dd> }
          </dl>
        </section>
      }
    }

    @if (phones().length) {
      <section class="panel">
        <div class="panel-head"><h3>Phone numbers</h3></div>
        @for (phone of phones(); track $index) {
          <div class="item">
            <code>{{ phone.number }}</code>
            <dl>
              <dt>Valid format</dt><dd>{{ phone.valid ? 'Yes' : 'No' }}</dd>
              <dt>Type</dt><dd>{{ phone.number_type }}</dd>
              <dt>Area</dt><dd>{{ phone.location ?? phone.region ?? 'Unknown' }}</dd>
              @if (phone.carrier) { <dt>Original carrier</dt><dd>{{ phone.carrier }}</dd> }
              <dt>Reputation</dt><dd>{{ phone.reputation.message }}</dd>
            </dl>
          </div>
        }
        <p class="muted small">
          Caller ID can be faked. A valid number, or one belonging to a real organization, does not show who actually called.
        </p>
      </section>
    }
  `,
  styleUrl: './scan-report.scss',
  styles: `
    :host { display: flex; flex-direction: column; gap: 16px; }
    :host:empty { display: none; }
    .item { padding: 10px 0; border-bottom: 1px solid var(--tl-border); }
    .item code { margin-right: 10px; font-family: var(--tl-mono); overflow-wrap: anywhere; }
    .item p { margin: 6px 0 0; }
    .item dl { margin-top: 8px; }
  `
})
export class InvestigationEvidence {
  readonly result = input.required<ScanResult>();

  protected readonly email = computed(() => this.result().email_analysis);
  protected readonly content = computed(
    () => this.result().message_analysis ?? this.result().email_analysis
  );
  protected readonly phones = computed<PhoneCheck[]>(() => {
    const phone = this.result().phone_analysis;
    return phone ? [phone.check] : this.content()?.phone_checks ?? [];
  });

  protected label(value: string): string {
    return value.replace(/_/g, ' ');
  }
}
