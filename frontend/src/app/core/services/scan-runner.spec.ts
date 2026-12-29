import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { ScanRunner } from './scan-runner';

describe('ScanRunner', () => {
  let runner: ScanRunner;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [ScanRunner, provideHttpClient(), provideHttpClientTesting()]
    });
    runner = TestBed.inject(ScanRunner);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('adds https:// to a bare host and posts the unchanged contract', () => {
    runner.submit('  example.com ');

    const request = http.expectOne('/api/v1/scans/');
    expect(request.request.body).toEqual({ target: 'https://example.com/', scan_type: 'url' });
    request.flush({ id: 1, scan_result: null });
    expect(runner.scan()?.id).toBe(1);
  });

  it('rejects empty input and non-web protocols without calling the API', () => {
    runner.submit('   ');
    expect(runner.error()).toBe('Please enter a URL to scan.');

    runner.submit('ftp://example.com');
    expect(runner.error()).toBe('Only HTTP and HTTPS URLs are supported.');
  });

  it('shows the API validation message', () => {
    runner.submit('http://localhost');
    http.expectOne('/api/v1/scans/')
      .flush({ detail: 'Private hosts are not allowed.' }, { status: 422, statusText: 'Invalid' });

    expect(runner.error()).toBe('Private hosts are not allowed.');
    expect(runner.loading()).toBe(false);
  });
});
