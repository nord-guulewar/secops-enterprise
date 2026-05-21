import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';

@Injectable({ providedIn: 'root' })
export class ApiService {
  constructor(private http: HttpClient) {}
  getGhosts() { return this.http.get<any[]>('/api/v1/ghostidentity/identities'); }
  revokeGhost(keyId: string) { return this.http.post(`/api/v1/ghostidentity/revoke/${keyId}`, {}); }
  checkDomains(domains: string[]) { return this.http.post<any[]>('/api/v1/playwright/check-domains', { domains }); }
  checkDomain(domain: string) { return this.http.get<any>(`/api/v1/playwright/check-domain/${domain}`); }
}