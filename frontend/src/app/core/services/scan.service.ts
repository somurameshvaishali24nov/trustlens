
import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

import {
  ScanRequest,
  ScanResponse
} from '../models/scan.model';

@Injectable({
  providedIn: 'root'
})
export class ScanService {
  private readonly http = inject(HttpClient);
  private readonly apiUrl = '/api/v1/scans/';

  scanUrl(target: string): Observable<ScanResponse> {
    const request: ScanRequest = {
      target,
      scan_type: 'url'
    };

    return this.http.post<ScanResponse>(
      this.apiUrl,
      request
    );
  }

  getScans(): Observable<ScanResponse[]> {
    return this.http.get<ScanResponse[]>(this.apiUrl);
  }

  getScanById(scanId: number): Observable<ScanResponse> {
    return this.http.get<ScanResponse>(
      `${this.apiUrl}${scanId}`
    );
  }
}
