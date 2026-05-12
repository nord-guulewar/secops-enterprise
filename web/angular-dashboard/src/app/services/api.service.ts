import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';

@Injectable({ providedIn: 'root' })
export class ApiService {
  constructor(private http: HttpClient) {}
  getGhosts() { return this.http.get<any[]>('/api/v1/ghostidentity/identities'); }
  revokeGhost(keyId: string) { return this.http.post(`/api/v1/ghostidentity/revoke/${keyId}`, {}); }
}