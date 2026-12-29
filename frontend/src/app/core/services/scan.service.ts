
import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

import {
  PhoneScanRequest,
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

  scanMessage(text: string): Observable<ScanResponse> {
    return this.http.post<ScanResponse>(`${this.apiUrl}message`, { text });
  }

  scanEmail(content: string, sender: string, subject: string): Observable<ScanResponse> {
    return this.http.post<ScanResponse>(`${this.apiUrl}email`, {
      content,
      sender: sender || null,
      subject: subject || null
    });
  }

  uploadEmail(file: File): Observable<ScanResponse> {
    const form = new FormData();
    form.append('file', file);
    return this.http.post<ScanResponse>(`${this.apiUrl}email/upload`, form);
  }

  scanPhone(request: PhoneScanRequest): Observable<ScanResponse> {
    return this.http.post<ScanResponse>(`${this.apiUrl}phone`, request);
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
