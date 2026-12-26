

import {
  ChangeDetectorRef,
  Component,
  inject,
  OnDestroy
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpErrorResponse } from '@angular/common/http';
import { Subscription, timer } from 'rxjs';
import { switchMap, takeWhile } from 'rxjs/operators';

import { ScanService } from '../../core/services/scan.service';
import {
  ScanResponse,
  RiskLevel,
  FindingSeverity,
  AIExplanationStatus
} from '../../core/models/scan.model';


@Component({
  selector: 'app-scanner',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule
  ],
  template: `
    <div class="scanner-page">

      <!-- Page heading -->
      <div class="page-heading">
        <div>
          <span class="eyebrow">SECURITY ANALYSIS</span>
          <h1>URL Scanner</h1>
          <p class="page-description">
            Analyze suspicious URLs and identify potential security risks.
          </p>
        </div>

        <div class="scanner-status">
          <span class="status-dot"></span>
          Scanner ready
        </div>
      </div>

      <!-- Scanner input -->
      <section class="scanner-card">
        <div class="scanner-card-heading">
          <div class="scanner-icon">
            <span>⌕</span>
          </div>

          <div>
            <h2>Analyze a URL</h2>
            <p>
              Enter a website address to inspect its domain and security indicators.
            </p>
          </div>
        </div>

        <form (ngSubmit)="submitScan()" class="scan-form">
          <label for="url-input">Website URL</label>

          <div class="input-row">
            <div class="url-input-wrapper">
              <span class="input-prefix">https://</span>

              <input
                id="url-input"
                type="text"
                name="target"
                [(ngModel)]="target"
                placeholder="example.com"
                autocomplete="url"
                [disabled]="loading"
              />
            </div>

            <button
              type="submit"
              class="scan-button"
              [disabled]="loading || !target.trim()"
            >
              <span *ngIf="!loading">Analyze URL</span>

              <span *ngIf="loading" class="button-loading">
                <span class="spinner"></span>
                Scanning...
              </span>
            </button>
          </div>

          <p class="input-hint">
            <span>ⓘ</span>
            The scanner performs URL and domain analysis. It does not visit the submitted website.
          </p>
        </form>

        <!-- Error message -->
        <div *ngIf="errorMessage" class="error-message" role="alert">
          <span class="error-icon">!</span>
          <span>{{ errorMessage }}</span>
        </div>
      </section>

      <!-- Loading state -->
      <section *ngIf="loading" class="loading-card">
        <div class="large-spinner"></div>
        <h3>Analyzing URL</h3>
        <p>
          Checking domain information and available threat intelligence.
        </p>
      </section>

      <!-- Scan results -->
      <div *ngIf="!loading && scan as result" class="results-section">

        <!-- Result heading -->
        <div class="results-heading">
          <div>
            <span class="eyebrow">SCAN RESULTS</span>
            <h2>Security analysis</h2>
            <p class="scanned-url">{{ result.target }}</p>
          </div>

          <span class="scan-id">Scan #{{ result.id }}</span>
        </div>

        <!-- Risk overview -->
        <section class="risk-card">
          <div class="risk-score-section">
            <div class="risk-score-circle"
                 [class.low]="result.risk_level === 'low'"
                 [class.moderate]="result.risk_level === 'moderate'"
                 [class.high]="result.risk_level === 'high'"
                 [class.critical]="result.risk_level === 'critical'">

              <div class="score-value">
                {{ result.risk_score ?? '—' }}
                <span>/100</span>
              </div>
            </div>

            <div class="risk-label">Risk score</div>
          </div>

          <div class="risk-details">
            <span class="eyebrow">OVERALL ASSESSMENT</span>

            <h2
              class="risk-level"
              [class.low-text]="result.risk_level === 'low'"
              [class.moderate-text]="result.risk_level === 'moderate'"
              [class.high-text]="result.risk_level === 'high'"
              [class.critical-text]="result.risk_level === 'critical'"
            >
              {{ formatRiskLevel(result.risk_level) }}
            </h2>

            <p>
              {{ result.summary || 'No summary is available for this scan.' }}
            </p>

            <div class="result-meta">
              <span>
                <span class="meta-dot"></span>
                Scan completed
              </span>

              <span>
                {{ result.created_at | date:'medium' }}
              </span>
            </div>
          </div>
        </section>

        <!-- Main results grid -->
        <div class="results-grid">

          <!-- URL information -->
          <section class="result-card">
            <div class="section-heading">
              <div class="section-icon blue">◎</div>
              <div>
                <h3>URL information</h3>
                <p>Normalized URL and domain details</p>
              </div>
            </div>

            <ng-container *ngIf="result.scan_result?.url_scan as urlScan">
              <div class="detail-list">
                <div class="detail-row">
                  <span>Original URL</span>
                  <strong class="break-text">
                    {{ urlScan.original_url }}
                  </strong>
                </div>

                <div class="detail-row">
                  <span>Normalized URL</span>
                  <strong class="break-text">
                    {{ urlScan.normalized_url }}
                  </strong>
                </div>

                <div class="detail-row">
                  <span>Hostname</span>
                  <strong>{{ urlScan.hostname }}</strong>
                </div>

                <div class="detail-row">
                  <span>Domain analysis</span>
                  <span class="status-pill success">
                    Completed
                  </span>
                </div>
              </div>
            </ng-container>

            <div *ngIf="!result.scan_result?.url_scan" class="empty-state">
              URL information is unavailable.
            </div>
          </section>

          <!-- Threat intelligence -->
          <section class="result-card">
            <div class="section-heading">
              <div class="section-icon purple">⌕</div>
              <div>
                <h3>Threat intelligence</h3>
                <p>External threat database lookup</p>
              </div>
            </div>

            <ng-container *ngIf="result.scan_result?.threat_intelligence as intel">
              <div class="intel-status">
                <span
                  class="intel-indicator"
                  [class.listed]="intel.status === 'listed'"
                  [class.not-listed]="intel.status === 'not_listed'"
                  [class.unavailable]="intel.status === 'unavailable'"
                ></span>

                <strong>
                  {{ formatIntelStatus(intel.status) }}
                </strong>
              </div>

              <p class="intel-message">
                {{ intel.message }}
              </p>

              <div class="detail-list">
                <div class="detail-row">
                  <span>Provider</span>
                  <strong>{{ intel.provider }}</strong>
                </div>

                <div class="detail-row" *ngIf="intel.threat">
                  <span>Threat</span>
                  <strong>{{ intel.threat }}</strong>
                </div>

                <div class="detail-row" *ngIf="intel.url_status">
                  <span>URL status</span>
                  <strong>{{ intel.url_status }}</strong>
                </div>
              </div>

              <div *ngIf="intel.tags.length" class="tags-container">
                <span *ngFor="let tag of intel.tags" class="tag">
                  {{ tag }}
                </span>
              </div>
            </ng-container>

            <div *ngIf="!result.scan_result?.threat_intelligence" class="empty-state">
              Threat intelligence information is unavailable.
            </div>
          </section>

        </div>

        <!-- Risk findings -->
        <section class="result-card findings-card">
          <div class="section-heading">
            <div class="section-icon orange">⚑</div>
            <div>
              <h3>Risk findings</h3>
              <p>Indicators identified during the scan</p>
            </div>

            <span class="count-badge">
              {{ result.scan_result?.risk_assessment?.findings?.length ?? 0 }}
              findings
            </span>
          </div>

          <ng-container *ngIf="result.scan_result?.risk_assessment as assessment">

            <div *ngIf="assessment.findings.length > 0" class="findings-list">
              <div
                *ngFor="let finding of assessment.findings"
                class="finding-item"
              >
                <div class="finding-content">
                  <div class="finding-title-row">
                    <strong>{{ finding.title }}</strong>

                    <span
                      class="severity-badge"
                      [ngClass]="getSeverityClass(finding.severity)"
                    >
                      {{ finding.severity }}
                    </span>
                  </div>

                  <p>{{ finding.description }}</p>

                  <span class="finding-code">
                    {{ finding.code }}
                  </span>
                </div>

                <div class="finding-points">
                  +{{ finding.points }}
                </div>
              </div>
            </div>

            <div *ngIf="assessment.findings.length === 0" class="empty-findings">
              <div class="empty-check">✓</div>
              <div>
                <strong>No configured risk indicators detected</strong>
                <p>
                  The scanner did not identify any configured risk indicators.
                  This does not guarantee that the URL is safe.
                </p>
              </div>
            </div>

          </ng-container>

          <div *ngIf="!result.scan_result?.risk_assessment" class="empty-state">
            Risk assessment information is unavailable.
          </div>
        </section>

        <!-- DNS analysis -->
        <section class="result-card dns-card">
          <div class="section-heading">
            <div class="section-icon green">⌘</div>
            <div>
              <h3>Domain and DNS analysis</h3>
              <p>DNS records discovered for this hostname</p>
            </div>
          </div>

          <ng-container *ngIf="result.scan_result?.url_scan?.domain_analysis as dns">

            <div *ngIf="objectEntries(dns.records).length > 0"
                 class="dns-records">

              <div
                *ngFor="let record of objectEntries(dns.records)"
                class="dns-record"
              >
                <div class="dns-record-type">
                  {{ record[0] }}
                </div>

                <div class="dns-record-values">
                  <code *ngFor="let value of record[1]">
                    {{ value }}
                  </code>
                </div>
              </div>

            </div>

            <div *ngIf="objectEntries(dns.records).length === 0"
                 class="empty-state">
              No DNS records were returned.
            </div>

            <div *ngIf="objectEntries(dns.errors).length > 0"
                 class="dns-errors">
              <h4>DNS lookup errors</h4>

              <div
                *ngFor="let error of objectEntries(dns.errors)"
                class="dns-error-row"
              >
                <strong>{{ error[0] }}</strong>
                <span>{{ error[1] }}</span>
              </div>
            </div>

          </ng-container>

          <div *ngIf="!result.scan_result?.url_scan?.domain_analysis"
               class="empty-state">
            DNS analysis is unavailable.
          </div>
        </section>

        <!-- AI explanation -->
        <section class="result-card ai-card">
          <div class="section-heading">
            <div class="section-icon purple">✧</div>
            <div>
              <h3>AI security explanation</h3>
              <p>Evidence-based explanation of the scan results</p>
            </div>
          </div>

          <ng-container *ngIf="result.scan_result?.ai_explanation as ai">

            <div *ngIf="ai.status === 'pending'" class="ai-pending">
              <span class="spinner purple-spinner"></span>

              <div>
                <strong>Generating AI explanation</strong>
<p>
  The scan is complete. The AI explanation is being generated
  in the background. Results refresh automatically.
</p>

<p *ngIf="pollingMessage">
  {{ pollingMessage }}
</p>
              </div>
            </div>

            <div *ngIf="ai.status === 'completed'" class="ai-content">

            <div *ngIf="ai.key_observations.length > 0"
                 class="ai-subsection">
              <h4>Key observations</h4>
              <ul>
                <li *ngFor="let observation of ai.key_observations">
                  {{ observation }}
                </li>
              </ul>
            </div>

            <div *ngIf="ai.potential_implications.length > 0"
                 class="ai-subsection implications">
              <h4>Potential implications</h4>
              <ul>
                <li *ngFor="let implication of ai.potential_implications">
                  {{ implication }}
                </li>
              </ul>
            </div>

              <div *ngIf="ai.recommended_actions.length > 0"
                   class="ai-subsection">
                <h4>Recommended actions</h4>
                <ul>
                  <li *ngFor="let action of ai.recommended_actions">
                    {{ action }}
                  </li>
                </ul>
              </div>

              <div *ngIf="ai.limitations.length > 0"
                   class="ai-subsection limitations">
                <h4>Limitations</h4>
                <ul>
                  <li *ngFor="let limitation of ai.limitations">
                    {{ limitation }}
                  </li>
                </ul>
              </div>

              <span *ngIf="ai.model" class="model-label">
                Model: {{ ai.model }}
              </span>
            </div>

            <div *ngIf="ai.status === 'unavailable' || ai.status === 'skipped'"
                 class="ai-unavailable">
              <strong>AI explanation unavailable</strong>
              <p>{{ ai.explanation }}</p>
            </div>

          </ng-container>

          <div *ngIf="!result.scan_result?.ai_explanation"
               class="empty-state">
            No AI explanation is available for this scan.
          </div>
        </section>

        <!-- Important limitation -->
        <div class="disclaimer">
          <span class="disclaimer-icon">ⓘ</span>
          <p>
            <strong>Important:</strong>
            A low risk score or absence from a threat intelligence database
            does not guarantee that a URL is safe. This scanner currently
            analyzes URL structure, domain information, configured risk
            indicators, and available threat intelligence. It does not
            perform a full website security inspection.
          </p>
        </div>

      </div>

      <!-- Initial empty state -->
      <section *ngIf="!loading && !scan && !errorMessage"
               class="initial-state">
        <div class="initial-icon">⌕</div>
        <h3>Ready to investigate?</h3>
        <p>
          Enter a URL above to start your first security analysis.
        </p>
      </section>

    </div>
  `,
  styles: [`
    :host {
      display: block;
      color: #172033;
    }

    * {
      box-sizing: border-box;
    }

    .scanner-page {
      max-width: 1200px;
      margin: 0 auto;
      padding: 32px;
    }

    .page-heading,
    .results-heading {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      margin-bottom: 28px;
    }

    .eyebrow {
      display: block;
      margin-bottom: 8px;
      color: #64748b;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 1.2px;
    }

    h1 {
      margin: 0;
      color: #111827;
      font-size: 30px;
      font-weight: 750;
      letter-spacing: -0.8px;
    }

    .page-description,
    .scanner-card-heading p,
    .section-heading p {
      margin: 7px 0 0;
      color: #64748b;
      font-size: 14px;
      line-height: 1.6;
    }

    .scanner-status {
      display: flex;
      align-items: center;
      gap: 9px;
      padding: 9px 13px;
      border: 1px solid #dbece3;
      border-radius: 20px;
      background: #f0fdf4;
      color: #15803d;
      font-size: 12px;
      font-weight: 600;
    }

    .status-dot,
    .meta-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #22c55e;
    }

    .scanner-card,
    .result-card,
    .risk-card,
    .loading-card {
      border: 1px solid #e5eaf1;
      border-radius: 14px;
      background: #fff;
      box-shadow: 0 2px 8px rgba(15, 23, 42, 0.025);
    }

    .scanner-card {
      padding: 25px;
      margin-bottom: 30px;
    }

    .scanner-card-heading,
    .section-heading {
      display: flex;
      align-items: center;
      gap: 13px;
    }

    .scanner-card-heading {
      margin-bottom: 24px;
    }

    .scanner-icon,
    .section-icon {
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      border-radius: 11px;
      font-size: 22px;
    }

    .scanner-icon {
      width: 45px;
      height: 45px;
      background: #eff6ff;
      color: #2563eb;
      font-size: 28px;
    }

    .scanner-card-heading h2,
    .section-heading h3 {
      margin: 0;
      color: #172033;
      font-size: 16px;
      font-weight: 700;
    }

    .scan-form label {
      display: block;
      margin-bottom: 9px;
      color: #334155;
      font-size: 13px;
      font-weight: 650;
    }

    .input-row {
      display: flex;
      gap: 12px;
    }

    .url-input-wrapper {
      display: flex;
      flex: 1;
      align-items: center;
      min-width: 0;
      height: 48px;
      padding: 0 14px;
      border: 1px solid #dce3ed;
      border-radius: 9px;
      background: #fff;
      transition: border-color 0.2s, box-shadow 0.2s;
    }

    .url-input-wrapper:focus-within {
      border-color: #3b82f6;
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.1);
    }

    .input-prefix {
      color: #94a3b8;
      font-size: 13px;
      white-space: nowrap;
    }

    .url-input-wrapper input {
      width: 100%;
      min-width: 0;
      height: 100%;
      padding: 0 0 0 5px;
      border: 0;
      outline: 0;
      background: transparent;
      color: #172033;
      font: inherit;
      font-size: 14px;
    }

    .scan-button {
      display: flex;
      align-items: center;
      justify-content: center;
      min-width: 145px;
      padding: 0 20px;
      border: 0;
      border-radius: 9px;
      background: #2563eb;
      color: #fff;
      font-size: 13px;
      font-weight: 650;
      cursor: pointer;
      transition: background 0.2s;
    }

    .scan-button:hover:not(:disabled) {
      background: #1d4ed8;
    }

    .scan-button:disabled {
      cursor: not-allowed;
      opacity: 0.65;
    }

    .button-loading {
      display: flex;
      align-items: center;
      gap: 9px;
    }

    .input-hint {
      display: flex;
      align-items: center;
      gap: 7px;
      margin: 12px 0 0;
      color: #94a3b8;
      font-size: 12px;
    }

    .error-message {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-top: 18px;
      padding: 13px 15px;
      border: 1px solid #fecaca;
      border-radius: 9px;
      background: #fef2f2;
      color: #b91c1c;
      font-size: 13px;
    }

    .error-icon {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 19px;
      height: 19px;
      flex-shrink: 0;
      border-radius: 50%;
      background: #fee2e2;
      font-weight: 800;
    }

    .loading-card {
      padding: 45px 20px;
      text-align: center;
    }

    .loading-card h3 {
      margin: 16px 0 6px;
      font-size: 17px;
    }

    .loading-card p {
      margin: 0;
      color: #64748b;
      font-size: 13px;
    }

    .spinner,
    .large-spinner {
      display: inline-block;
      border: 2px solid #dbeafe;
      border-top-color: #2563eb;
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
    }

    .spinner {
      width: 15px;
      height: 15px;
    }

    .large-spinner {
      width: 35px;
      height: 35px;
      border-width: 3px;
    }

    .purple-spinner {
      border-color: #ede9fe;
      border-top-color: #7c3aed;
      flex-shrink: 0;
    }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }

    .results-section {
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    .results-heading {
      margin-bottom: 0;
    }

    .results-heading h2 {
      margin: 0;
      font-size: 21px;
      font-weight: 750;
    }

    .scanned-url {
      margin: 6px 0 0;
      color: #64748b;
      font-size: 13px;
      overflow-wrap: anywhere;
    }

    .scan-id {
      padding: 7px 11px;
      border: 1px solid #e2e8f0;
      border-radius: 7px;
      color: #64748b;
      font-size: 12px;
      white-space: nowrap;
    }

    .risk-card {
      display: flex;
      align-items: center;
      gap: 30px;
      padding: 26px;
    }

    .risk-score-section {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 10px;
      min-width: 130px;
    }

    .risk-score-circle {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 112px;
      height: 112px;
      border: 7px solid #dbeafe;
      border-radius: 50%;
      background: #f8fbff;
    }

    .risk-score-circle.low {
      border-color: #86efac;
      background: #f0fdf4;
    }

    .risk-score-circle.moderate {
      border-color: #fcd34d;
      background: #fffbeb;
    }

    .risk-score-circle.high {
      border-color: #fdba74;
      background: #fff7ed;
    }

    .risk-score-circle.critical {
      border-color: #fca5a5;
      background: #fef2f2;
    }

    .score-value {
      color: #172033;
      font-size: 29px;
      font-weight: 750;
    }

    .score-value span {
      color: #94a3b8;
      font-size: 12px;
      font-weight: 500;
    }

    .risk-label {
      color: #64748b;
      font-size: 12px;
      font-weight: 600;
    }

    .risk-details {
      flex: 1;
      min-width: 0;
    }

    .risk-level {
      margin: 0 0 8px;
      font-size: 23px;
      font-weight: 750;
      text-transform: capitalize;
    }

    .low-text { color: #16a34a; }
    .moderate-text { color: #d97706; }
    .high-text { color: #ea580c; }
    .critical-text { color: #dc2626; }

    .risk-details > p {
      margin: 0;
      color: #64748b;
      font-size: 13px;
      line-height: 1.65;
    }

    .result-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 15px;
      margin-top: 17px;
      color: #94a3b8;
      font-size: 11px;
    }

    .result-meta > span:first-child {
      display: flex;
      align-items: center;
      gap: 7px;
      color: #16a34a;
      font-weight: 600;
    }

    .results-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 18px;
    }

    .result-card {
      min-width: 0;
      padding: 22px;
    }

    .section-heading {
      margin-bottom: 21px;
    }

    .section-icon {
      width: 39px;
      height: 39px;
      font-size: 19px;
    }

    .section-icon.blue {
      background: #eff6ff;
      color: #2563eb;
    }

    .section-icon.purple {
      background: #f5f3ff;
      color: #7c3aed;
    }

    .section-icon.orange {
      background: #fff7ed;
      color: #ea580c;
    }

    .section-icon.green {
      background: #f0fdf4;
      color: #16a34a;
    }

    .detail-list {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .detail-row {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 15px;
      padding-bottom: 12px;
      border-bottom: 1px solid #f1f5f9;
      font-size: 12px;
    }

    .detail-row:last-child {
      padding-bottom: 0;
      border-bottom: 0;
    }

    .detail-row > span:first-child {
      flex-shrink: 0;
      color: #94a3b8;
    }

    .detail-row strong {
      color: #334155;
      font-size: 12px;
      font-weight: 600;
      text-align: right;
    }

    .break-text {
      max-width: 65%;
      overflow-wrap: anywhere;
    }

    .status-pill {
      padding: 4px 8px;
      border-radius: 20px;
      font-size: 10px;
      font-weight: 650;
    }

    .status-pill.success {
      background: #f0fdf4;
      color: #15803d;
    }

    .intel-status {
      display: flex;
      align-items: center;
      gap: 9px;
      margin-bottom: 12px;
      color: #334155;
      font-size: 14px;
    }

    .intel-indicator {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: #94a3b8;
    }

    .intel-indicator.listed {
      background: #dc2626;
    }

    .intel-indicator.not-listed {
      background: #16a34a;
    }

    .intel-indicator.unavailable {
      background: #d97706;
    }

    .intel-message {
      margin: 0 0 17px;
      color: #64748b;
      font-size: 12px;
      line-height: 1.6;
    }

    .tags-container {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
      margin-top: 15px;
    }

    .tag {
      padding: 5px 9px;
      border-radius: 6px;
      background: #f1f5f9;
      color: #475569;
      font-size: 11px;
    }

    .findings-card,
    .dns-card,
    .ai-card {
      width: 100%;
    }

    .count-badge {
      margin-left: auto;
      padding: 6px 9px;
      border-radius: 7px;
      background: #f1f5f9;
      color: #64748b;
      font-size: 11px;
      white-space: nowrap;
    }

    .findings-list {
      display: flex;
      flex-direction: column;
    }

    .finding-item {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 20px;
      padding: 16px 0;
      border-top: 1px solid #f1f5f9;
    }

    .finding-content {
      min-width: 0;
    }

    .finding-title-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 9px;
    }

    .finding-title-row strong {
      color: #334155;
      font-size: 13px;
    }

    .severity-badge {
      padding: 4px 7px;
      border-radius: 5px;
      font-size: 10px;
      font-weight: 650;
      text-transform: uppercase;
    }

    .severity-info,
    .severity-low {
      background: #eff6ff;
      color: #2563eb;
    }

    .severity-medium {
      background: #fffbeb;
      color: #b45309;
    }

    .severity-high {
      background: #fff7ed;
      color: #c2410c;
    }

    .severity-critical {
      background: #fef2f2;
      color: #b91c1c;
    }

    .finding-content p {
      margin: 8px 0;
      color: #64748b;
      font-size: 12px;
      line-height: 1.6;
    }

    .finding-code {
      color: #94a3b8;
      font-family: monospace;
      font-size: 11px;
    }

    .finding-points {
      color: #64748b;
      font-size: 12px;
      font-weight: 650;
      white-space: nowrap;
    }

    .empty-findings {
      display: flex;
      align-items: flex-start;
      gap: 13px;
      padding: 17px;
      border: 1px solid #dcfce7;
      border-radius: 9px;
      background: #f0fdf4;
    }

    .empty-check {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 25px;
      height: 25px;
      flex-shrink: 0;
      border-radius: 50%;
      background: #dcfce7;
      color: #15803d;
      font-weight: 800;
    }

    .empty-findings strong {
      color: #166534;
      font-size: 13px;
    }

    .empty-findings p {
      margin: 5px 0 0;
      color: #4b7b5b;
      font-size: 12px;
      line-height: 1.6;
    }

    .dns-records {
      display: flex;
      flex-direction: column;
      gap: 0;
    }

    .dns-record {
      display: grid;
      grid-template-columns: 65px minmax(0, 1fr);
      gap: 13px;
      padding: 12px 0;
      border-top: 1px solid #f1f5f9;
    }

    .dns-record-type {
      color: #2563eb;
      font-size: 12px;
      font-weight: 700;
    }

    .dns-record-values {
      display: flex;
      flex-direction: column;
      gap: 7px;
      min-width: 0;
    }

    .dns-record-values code {
      color: #475569;
      font-family: monospace;
      font-size: 11px;
      overflow-wrap: anywhere;
    }

    .dns-errors {
      margin-top: 18px;
      padding: 13px;
      border-radius: 8px;
      background: #fff7ed;
    }

    .dns-errors h4 {
      margin: 0 0 10px;
      color: #9a3412;
      font-size: 12px;
    }

    .dns-error-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 7px;
      color: #9a3412;
      font-size: 11px;
    }

    .ai-pending {
      display: flex;
      align-items: flex-start;
      gap: 13px;
      padding: 17px;
      border: 1px solid #ede9fe;
      border-radius: 9px;
      background: #faf8ff;
    }

    .ai-pending strong {
      color: #5b21b6;
      font-size: 13px;
    }

    .ai-pending p {
      margin: 5px 0 0;
      color: #7c6a9d;
      font-size: 12px;
      line-height: 1.6;
    }

    .ai-explanation {
      color: #475569;
      font-size: 13px;
      line-height: 1.75;
      white-space: pre-line;
    }

    .ai-subsection {
      margin-top: 20px;
    }

    .ai-subsection h4 {
      margin: 0 0 9px;
      color: #334155;
      font-size: 13px;
    }

    .ai-subsection ul {
      margin: 0;
      padding-left: 19px;
      color: #64748b;
      font-size: 12px;
      line-height: 1.8;
    }

    .limitations {
      padding: 13px;
      border-radius: 8px;
      background: #f8fafc;
    }

    .model-label {
      display: inline-block;
      margin-top: 17px;
      color: #94a3b8;
      font-size: 11px;
    }

    .ai-unavailable {
      padding: 15px;
      border-radius: 8px;
      background: #f8fafc;
      color: #64748b;
      font-size: 12px;
    }

    .ai-unavailable strong {
      color: #475569;
    }

    .ai-unavailable p {
      margin-bottom: 0;
      line-height: 1.6;
    }

    .empty-state {
      color: #94a3b8;
      font-size: 12px;
    }

    .disclaimer {
      display: flex;
      align-items: flex-start;
      gap: 12px;
      padding: 16px;
      border: 1px solid #e2e8f0;
      border-radius: 10px;
      background: #f8fafc;
    }

    .disclaimer-icon {
      color: #64748b;
      font-size: 17px;
    }

    .disclaimer p {
      margin: 0;
      color: #64748b;
      font-size: 11px;
      line-height: 1.7;
    }

    .disclaimer strong {
      color: #334155;
    }

    .initial-state {
      padding: 50px 20px;
      text-align: center;
    }

    .initial-icon {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 55px;
      height: 55px;
      margin: 0 auto 17px;
      border-radius: 15px;
      background: #eff6ff;
      color: #2563eb;
      font-size: 32px;
    }

    .initial-state h3 {
      margin: 0;
      color: #334155;
      font-size: 17px;
    }

    .initial-state p {
      margin: 8px 0 0;
      color: #94a3b8;
      font-size: 13px;
    }

    @media (max-width: 760px) {
      .scanner-page {
        padding: 22px 16px;
      }

      .results-grid {
        grid-template-columns: 1fr;
      }

      .risk-card {
        align-items: flex-start;
        gap: 20px;
        padding: 20px;
      }

      .risk-score-section {
        min-width: 100px;
      }

      .risk-score-circle {
        width: 95px;
        height: 95px;
      }

      .score-value {
        font-size: 24px;
      }
    }

    @media (max-width: 520px) {
      .page-heading {
        align-items: flex-start;
        flex-direction: column;
      }

      h1 {
        font-size: 25px;
      }

      .scanner-card {
        padding: 18px;
      }

      .input-row {
        flex-direction: column;
      }

      .url-input-wrapper {
        flex: none;
        width: 100%;
      }

      .scan-button {
        min-height: 46px;
        width: 100%;
      }

      .risk-card {
        flex-direction: column;
      }

      .risk-score-section {
        flex-direction: row;
      }

      .results-heading {
        align-items: flex-start;
        flex-direction: column;
      }

      .result-card {
        padding: 18px;
      }

      .section-heading {
        flex-wrap: wrap;
      }

      .count-badge {
        margin-left: 0;
      }
    }
  `]
})
export class Scanner implements OnDestroy {
  private readonly scanService = inject(ScanService);
  private readonly cdr = inject(ChangeDetectorRef);
  private pollingSubscription?: Subscription;

  pollingMessage = '';

  target = '';
  loading = false;
  errorMessage = '';
  scan: ScanResponse | null = null;

  submitScan(): void {
    const target = this.target.trim();
    this.stopAiPolling();
    this.pollingMessage = '';

    this.errorMessage = '';
    this.scan = null;

    if (!target) {
      this.errorMessage = 'Please enter a URL to scan.';
      return;
    }

    let parsedUrl: URL;

    try {
      const normalizedInput = /^https?:\/\//i.test(target)
        ? target
        : `https://${target}`;

      parsedUrl = new URL(normalizedInput);
    } catch {
      this.errorMessage = 'Please enter a valid URL.';
      return;
    }

    if (
      parsedUrl.protocol !== 'http:' &&
      parsedUrl.protocol !== 'https:'
    ) {
      this.errorMessage = 'Only HTTP and HTTPS URLs are supported.';
      return;
    }

    this.loading = true;
    this.cdr.markForCheck();

    this.scanService.scanUrl(parsedUrl.href).subscribe({
next: (response: ScanResponse) => {
  this.scan = response;
  this.loading = false;

  this.startAiPolling(response);

  this.cdr.markForCheck();
},

      error: (error: HttpErrorResponse) => {
        this.loading = false;
        this.errorMessage = this.getErrorMessage(error);
        this.cdr.markForCheck();
      }
    });
  }


private getAIStatus(
  scan: ScanResponse
): AIExplanationStatus | null {
  return scan.scan_result?.ai_explanation?.status ?? null;
}

private startAiPolling(scan: ScanResponse): void {
  if (this.getAIStatus(scan) !== 'pending') {
    return;
  }

  this.pollingSubscription = timer(2000, 2000)
    .pipe(
      switchMap(() => this.scanService.getScanById(scan.id)),
      takeWhile(
        response => this.getAIStatus(response) === 'pending',
        true
      )
    )
    .subscribe({
      next: (updatedScan: ScanResponse) => {
        this.scan = updatedScan;
        this.cdr.markForCheck();

        if (this.getAIStatus(updatedScan) !== 'pending') {
          this.stopAiPolling();
        }
      },
      error: () => {
        this.pollingMessage =
          'Unable to refresh the AI explanation. The scan results are still available.';
        this.cdr.markForCheck();
      }
    });
}

private stopAiPolling(): void {
  this.pollingSubscription?.unsubscribe();
  this.pollingSubscription = undefined;
}

ngOnDestroy(): void {
  this.stopAiPolling();
}


  formatRiskLevel(level: RiskLevel | null): string {
    if (!level) {
      return 'Unknown';
    }

    return level.charAt(0).toUpperCase() + level.slice(1);
  }

  formatIntelStatus(
    status: 'listed' | 'not_listed' | 'unavailable'
  ): string {
    switch (status) {
      case 'listed':
        return 'Threat listed';
      case 'not_listed':
        return 'Not listed';
      case 'unavailable':
        return 'Lookup unavailable';
      default:
        return 'Unknown';
    }
  }

  getSeverityClass(severity: FindingSeverity): string {
    return `severity-${severity}`;
  }

  objectEntries<T>(
    value: Record<string, T> | null | undefined
  ): [string, T][] {
    return Object.entries(value ?? {}) as [string, T][];
  }

  private getErrorMessage(error: HttpErrorResponse): string {
    if (error.status === 0) {
      return 'Unable to connect to the TrustLens API. Check that the backend is running and the Angular proxy is configured correctly.';
    }

    if (error.status === 400 || error.status === 422) {
      const detail = error.error?.detail;

      if (typeof detail === 'string') {
        return detail;
      }

      if (Array.isArray(detail)) {
        return detail
          .map(item => item.msg ?? 'Invalid input')
          .join(', ');
      }

      return 'The URL could not be processed. Please check the input.';
    }

    if (error.status === 404) {
      return 'The requested scanning endpoint was not found.';
    }

    if (error.status >= 500) {
      return 'The TrustLens backend encountered an error while processing the scan.';
    }

    return error.error?.detail ||
      'Something went wrong while scanning the URL. Please try again.';
  }
}
