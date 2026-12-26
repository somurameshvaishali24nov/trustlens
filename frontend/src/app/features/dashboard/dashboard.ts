
import { Component } from '@angular/core';
import { RouterLink } from '@angular/router';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [RouterLink],
  template: `
    <section class="dashboard">

      <!-- Page heading -->
      <header class="page-heading">
        <div>
          <span class="eyebrow">SECURITY CENTER</span>
          <h1>Dashboard</h1>
          <p>
            Monitor threats, analyze suspicious URLs, and track
            your security investigations.
          </p>
        </div>

        <a routerLink="/scanner" class="primary-button">
          <span>+</span> New scan
        </a>
      </header>

      <!-- Welcome banner -->
      <section class="welcome-card">
        <div class="welcome-content">
          <span class="welcome-label">
            <span class="status-dot"></span>
            TRUSTLENS SECURITY INTELLIGENCE
          </span>

          <h2>Stay ahead of online threats.</h2>

          <p>
            Identify suspicious URLs, investigate potential phishing
            attempts, and make informed security decisions using
            evidence-based threat analysis.
          </p>

          <a routerLink="/scanner" class="welcome-action">
            Analyze a URL
            <span>→</span>
          </a>
        </div>

        <div class="welcome-visual" aria-hidden="true">
          <div class="visual-ring ring-one"></div>
          <div class="visual-ring ring-two"></div>
          <div class="visual-shield">◆</div>
          <span class="visual-node node-one"></span>
          <span class="visual-node node-two"></span>
          <span class="visual-node node-three"></span>
        </div>
      </section>

      <!-- Metrics -->
      <section class="overview-section">
        <div class="section-heading">
          <div>
            <h2>Security overview</h2>
            <p>Your workspace activity at a glance.</p>
          </div>
        </div>

        <div class="stats-grid">

          <article class="stat-card">
            <div class="stat-top">
              <span class="stat-label">Total scans</span>
              <span class="stat-icon blue">⌕</span>
            </div>
            <strong>—</strong>
            <span class="stat-description">URL analysis history</span>
          </article>

          <article class="stat-card">
            <div class="stat-top">
              <span class="stat-label">Threats detected</span>
              <span class="stat-icon red">!</span>
            </div>
            <strong>—</strong>
            <span class="stat-description">Identified security threats</span>
          </article>

          <article class="stat-card">
            <div class="stat-top">
              <span class="stat-label">Investigations</span>
              <span class="stat-icon purple">◎</span>
            </div>
            <strong>—</strong>
            <span class="stat-description">Tracked investigations</span>
          </article>

          <article class="stat-card">
            <div class="stat-top">
              <span class="stat-label">Knowledge documents</span>
              <span class="stat-icon cyan">▤</span>
            </div>
            <strong>—</strong>
            <span class="stat-description">Indexed security references</span>
          </article>

        </div>
      </section>

      <!-- Main dashboard grid -->
      <div class="content-grid">

        <!-- Quick scan -->
        <section class="panel scan-panel">
          <div class="panel-heading">
            <div>
              <h2>Quick URL scan</h2>
              <p>Check a URL for potential security risks.</p>
            </div>
            <span class="panel-icon">⌕</span>
          </div>

          <div class="scan-illustration">
            <div class="scan-symbol">↗</div>
            <div>
              <strong>Investigate a suspicious link</strong>
              <span>Start with a URL you want to verify.</span>
            </div>
          </div>

          <a routerLink="/scanner" class="scan-action">
            Open URL scanner
            <span>→</span>
          </a>
        </section>

        <!-- Risk distribution -->
        <section class="panel risk-panel">
          <div class="panel-heading">
            <div>
              <h2>Risk distribution</h2>
              <p>Overview of analyzed URL risk levels.</p>
            </div>
          </div>

          <div class="risk-empty">
            <div class="risk-placeholder">
              <div class="risk-placeholder-inner">
                <span>—</span>
                <small>NO DATA</small>
              </div>
            </div>

            <p>Risk insights will appear after your first URL scan.</p>
          </div>

          <div class="risk-legend">
            <span><i class="risk-dot low"></i> Low</span>
            <span><i class="risk-dot medium"></i> Medium</span>
            <span><i class="risk-dot high"></i> High</span>
            <span><i class="risk-dot critical"></i> Critical</span>
          </div>
        </section>

      </div>

      <!-- Recent activity -->
      <section class="panel activity-panel">
        <div class="activity-heading">
          <div>
            <h2>Recent activity</h2>
            <p>Latest scans and investigation updates.</p>
          </div>

          <a routerLink="/investigations" class="text-link">
            View investigations →
          </a>
        </div>

        <div class="activity-empty">
          <div class="activity-icon">⌕</div>
          <h3>No activity recorded yet</h3>
          <p>
            Your URL scans and security investigations
            will appear here.
          </p>
          <a routerLink="/scanner">Start your first scan</a>
        </div>
      </section>

    </section>
  `,
  styles: [`
    :host {
      display: block;
      width: 100%;
    }

    .dashboard {
      max-width: 1500px;
      margin: 0 auto;
      color: var(--tl-text-primary);
    }

    .page-heading {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      gap: 20px;
      margin-bottom: 26px;
    }

    .eyebrow {
      color: var(--tl-primary);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 1.3px;
    }

    h1 {
      margin: 8px 0;
      font-size: 27px;
      font-weight: 700;
      letter-spacing: -0.8px;
    }

    .page-heading p,
    .section-heading p,
    .panel-heading p,
    .activity-heading p {
      margin: 0;
      color: var(--tl-text-secondary);
      font-size: 12px;
      line-height: 1.7;
    }

    .primary-button {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 11px 17px;
      background: var(--tl-primary);
      color: white;
      border-radius: 8px;
      text-decoration: none;
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
      transition: background 0.2s, transform 0.2s;
    }

    .primary-button:hover {
      background: #1d4ed8;
      transform: translateY(-1px);
    }

    .primary-button span {
      font-size: 17px;
    }

    /* Welcome banner */

    .welcome-card {
      position: relative;
      overflow: hidden;
      display: flex;
      justify-content: space-between;
      align-items: center;
      min-height: 195px;
      padding: 30px 36px;
      margin-bottom: 34px;
      border: 1px solid #dbeafe;
      border-radius: 14px;
      background:
        radial-gradient(circle at 85% 50%, #dbeafe 0, transparent 34%),
        linear-gradient(110deg, #eff6ff, #f8fafc);
    }

    .welcome-content {
      position: relative;
      z-index: 2;
      max-width: 660px;
    }

    .welcome-label {
      display: flex;
      align-items: center;
      gap: 8px;
      color: var(--tl-primary);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 1.1px;
    }

    .status-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #2563eb;
    }

    .welcome-card h2 {
      margin: 14px 0 9px;
      font-size: 23px;
      letter-spacing: -0.7px;
    }

    .welcome-card p {
      max-width: 600px;
      margin: 0;
      color: #64748b;
      font-size: 12px;
      line-height: 1.8;
    }

    .welcome-action {
      display: inline-flex;
      align-items: center;
      gap: 9px;
      margin-top: 17px;
      color: var(--tl-primary);
      font-size: 12px;
      font-weight: 700;
      text-decoration: none;
    }

    .welcome-action:hover,
    .text-link:hover {
      text-decoration: underline;
    }

    .welcome-visual {
      position: relative;
      width: 170px;
      height: 150px;
      flex-shrink: 0;
      display: grid;
      place-items: center;
    }

    .visual-ring {
      position: absolute;
      border: 1px solid #bfdbfe;
      border-radius: 50%;
    }

    .ring-one {
      width: 125px;
      height: 125px;
    }

    .ring-two {
      width: 95px;
      height: 95px;
    }

    .visual-shield {
      display: grid;
      place-items: center;
      width: 58px;
      height: 58px;
      border-radius: 17px;
      background: #2563eb;
      color: white;
      font-size: 30px;
      box-shadow: 0 8px 25px #2563eb40;
    }

    .visual-node {
      position: absolute;
      width: 9px;
      height: 9px;
      border: 2px solid white;
      border-radius: 50%;
      background: #06b6d4;
    }

    .node-one {
      top: 13px;
      right: 42px;
    }

    .node-two {
      bottom: 22px;
      left: 19px;
    }

    .node-three {
      right: 8px;
      bottom: 40px;
      background: #8b5cf6;
    }

    /* Section headings */

    .overview-section {
      margin-bottom: 34px;
    }

    .section-heading {
      margin-bottom: 16px;
    }

    .section-heading h2,
    .panel-heading h2,
    .activity-heading h2 {
      margin: 0 0 5px;
      font-size: 15px;
      font-weight: 700;
      letter-spacing: -0.2px;
    }

    /* Statistics */

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 15px;
    }

    .stat-card {
      display: flex;
      flex-direction: column;
      gap: 12px;
      min-width: 0;
      padding: 19px;
      border: 1px solid var(--tl-border);
      border-radius: 11px;
      background: white;
      transition: box-shadow 0.2s, transform 0.2s;
    }

    .stat-card:hover {
      transform: translateY(-2px);
      box-shadow: 0 5px 18px #0f172a0a;
    }

    .stat-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .stat-label {
      color: var(--tl-text-secondary);
      font-size: 11px;
      font-weight: 500;
    }

    .stat-card strong {
      font-size: 27px;
      line-height: 1;
      letter-spacing: -1px;
    }

    .stat-description {
      color: var(--tl-text-muted);
      font-size: 10px;
    }

    .stat-icon {
      display: grid;
      place-items: center;
      width: 32px;
      height: 32px;
      border-radius: 9px;
      font-size: 18px;
      font-weight: 700;
    }

    .blue {
      color: #2563eb;
      background: #eff6ff;
    }

    .red {
      color: #dc2626;
      background: #fef2f2;
    }

    .purple {
      color: #7c3aed;
      background: #f5f3ff;
    }

    .cyan {
      color: #0891b2;
      background: #ecfeff;
    }

    /* Main content panels */

    .content-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
      margin-bottom: 20px;
    }

    .panel {
      min-width: 0;
      border: 1px solid var(--tl-border);
      border-radius: 12px;
      background: white;
    }

    .scan-panel,
    .risk-panel {
      padding: 21px;
    }

    .panel-heading {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
    }

    .panel-icon {
      display: grid;
      place-items: center;
      width: 34px;
      height: 34px;
      border-radius: 9px;
      background: #eff6ff;
      color: #2563eb;
      font-size: 20px;
    }

    .scan-illustration {
      display: flex;
      align-items: center;
      gap: 13px;
      margin: 24px 0 19px;
      padding: 16px;
      border: 1px solid var(--tl-border);
      border-radius: 9px;
      background: #f8fafc;
    }

    .scan-symbol {
      display: grid;
      place-items: center;
      width: 38px;
      height: 38px;
      flex-shrink: 0;
      border-radius: 10px;
      background: #dbeafe;
      color: #2563eb;
      font-size: 22px;
    }

    .scan-illustration strong,
    .scan-illustration span {
      display: block;
    }

    .scan-illustration strong {
      font-size: 11px;
      margin-bottom: 5px;
    }

    .scan-illustration span {
      color: var(--tl-text-secondary);
      font-size: 10px;
    }

    .scan-action {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 11px 13px;
      border: 1px solid #bfdbfe;
      border-radius: 8px;
      color: var(--tl-primary);
      font-size: 11px;
      font-weight: 700;
      text-decoration: none;
      transition: background 0.2s;
    }

    .scan-action:hover {
      background: #eff6ff;
    }

    /* Risk distribution */

    .risk-empty {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 20px;
      min-height: 145px;
    }

    .risk-placeholder {
      width: 105px;
      height: 105px;
      flex-shrink: 0;
      display: grid;
      place-items: center;
      border-radius: 50%;
      background: conic-gradient(
        #e2e8f0 0deg 360deg
      );
    }

    .risk-placeholder-inner {
      width: 77px;
      height: 77px;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      border-radius: 50%;
      background: white;
    }

    .risk-placeholder-inner span {
      font-size: 22px;
      font-weight: 700;
    }

    .risk-placeholder-inner small {
      color: var(--tl-text-muted);
      font-size: 8px;
      letter-spacing: 0.7px;
    }

    .risk-empty > p {
      max-width: 145px;
      color: var(--tl-text-secondary);
      font-size: 10px;
      line-height: 1.7;
    }

    .risk-legend {
      display: flex;
      flex-wrap: wrap;
      gap: 15px;
      padding-top: 13px;
      border-top: 1px solid var(--tl-border);
    }

    .risk-legend span {
      display: flex;
      align-items: center;
      gap: 6px;
      color: var(--tl-text-secondary);
      font-size: 10px;
    }

    .risk-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
    }

    .low {
      background: #16a34a;
    }

    .medium {
      background: #eab308;
    }

    .high {
      background: #f97316;
    }

    .critical {
      background: #dc2626;
    }

    /* Activity */

    .activity-panel {
      margin-bottom: 25px;
    }

    .activity-heading {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 20px 21px;
      border-bottom: 1px solid var(--tl-border);
    }

    .text-link {
      color: var(--tl-primary);
      font-size: 10px;
      font-weight: 600;
      text-decoration: none;
      white-space: nowrap;
    }

    .activity-empty {
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 34px 20px;
      text-align: center;
    }

    .activity-icon {
      display: grid;
      place-items: center;
      width: 44px;
      height: 44px;
      margin-bottom: 12px;
      border-radius: 12px;
      background: #f1f5f9;
      color: #64748b;
      font-size: 25px;
    }

    .activity-empty h3 {
      margin: 0 0 7px;
      font-size: 12px;
    }

    .activity-empty p {
      margin: 0 0 13px;
      color: var(--tl-text-secondary);
      font-size: 10px;
      line-height: 1.7;
    }

    .activity-empty a {
      color: var(--tl-primary);
      font-size: 11px;
      font-weight: 700;
      text-decoration: none;
    }

    /* Responsive */

    @media (max-width: 1050px) {
      .stats-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    @media (max-width: 700px) {
      .welcome-card {
        padding: 24px;
      }

      .welcome-visual {
        display: none;
      }

      .content-grid {
        grid-template-columns: 1fr;
      }
    }

    @media (max-width: 520px) {
      .page-heading {
        align-items: flex-start;
        flex-direction: column;
      }

      .stats-grid {
        grid-template-columns: 1fr 1fr;
        gap: 10px;
      }

      .stat-card {
        padding: 14px;
      }

      .stat-label {
        font-size: 10px;
      }

      .stat-card strong {
        font-size: 23px;
      }

      .welcome-card {
        padding: 20px;
      }

      .welcome-card h2 {
        font-size: 20px;
      }

      .activity-heading {
        align-items: flex-start;
        flex-direction: column;
      }
    }
  `]
})
export class Dashboard {}
