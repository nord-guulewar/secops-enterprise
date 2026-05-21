import { Component, OnInit } from '@angular/core';
import { ApiService } from './services/api.service';

@Component({
  selector: 'app-root',
  template: `
    <div class="container mt-4">
      <h1>SecOps Dashboard</h1>
      <div class="row">
        <div class="col-md-6">
          <div class="card">
            <div class="card-header">LogLens Latency</div>
            <div class="card-body">
              <canvas id="latencyChart"></canvas>
            </div>
          </div>
        </div>
        <div class="col-md-6">
          <div class="card">
            <div class="card-header">Ghost Identities</div>
            <div class="card-body p-0">
              <table class="table table-sm mb-0">
                <thead>
                  <tr>
                    <th>Key ID</th>
                    <th>User</th>
                    <th>Last Used (days)</th>
                    <th>Status</th>
                    <th>Compliance</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  <tr *ngFor="let g of ghosts">
                    <td><code>{{ g.keyId }}</code></td>
                    <td>{{ g.userName }}</td>
                    <td>{{ g.lastUsedDays != null ? g.lastUsedDays : 'N/A' }}</td>
                    <td>
                      <span [class]="'badge ' + (g.status === 'active' ? 'bg-warning text-dark' : 'bg-secondary')">
                        {{ g.status || 'unknown' }}
                      </span>
                    </td>
                    <td>
                      <span *ngIf="g.lastUsedDays > 90" class="badge bg-danger"
                            title="CBN: Stale key; PCI-DSS: Dormant credential">Non-Compliant</span>
                      <span *ngIf="g.lastUsedDays != null && g.lastUsedDays <= 90" class="badge bg-success">Compliant</span>
                    </td>
                    <td>
                      <button class="btn btn-sm btn-danger" (click)="revoke(g.keyId)">Revoke</button>
                    </td>
                  </tr>
                  <tr *ngIf="!ghosts.length">
                    <td colspan="6" class="text-center text-muted">No ghost identities found</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>

      <!-- Domain & SSL Compliance Section -->
      <div class="row mt-3">
        <div class="col-12">
          <div class="card">
            <div class="card-header">Domain &amp; SSL Compliance</div>
            <div class="card-body">
              <div class="input-group mb-3">
                <input type="text" class="form-control"
                       placeholder="e.g. example.com, bank.com.ng"
                       [(ngModel)]="domainInput"
                       (keydown.enter)="checkDomains()" />
                <button class="btn btn-primary" (click)="checkDomains()" [disabled]="domainLoading">
                  {{ domainLoading ? 'Checking...' : 'Check Compliance' }}
                </button>
              </div>

              <div *ngIf="domainError" class="alert alert-danger py-2">{{ domainError }}</div>

              <div *ngFor="let r of domainResults" class="mb-4">
                <h5>
                  {{ r.domain }}
                  <span *ngIf="r.error" class="badge bg-warning text-dark">Error</span>
                  <span *ngIf="!r.error && r.overall_compliant" class="badge bg-success">Compliant</span>
                  <span *ngIf="!r.error && !r.overall_compliant" class="badge bg-danger">Non-Compliant</span>
                </h5>

                <div *ngIf="r.error" class="alert alert-warning py-2">{{ r.error }}</div>

                <div *ngIf="!r.error">
                  <table class="table table-sm table-bordered mb-3">
                    <tbody>
                      <tr><th style="width:30%">IP Address</th><td>{{ r.ip || 'N/A' }}</td></tr>
                      <tr><th>Subject</th><td>{{ r.subject || 'N/A' }}</td></tr>
                      <tr><th>Issuer</th><td>{{ r.issuer || 'N/A' }}</td></tr>
                      <tr><th>TLS Version</th><td>{{ r.tls_version || 'N/A' }}</td></tr>
                      <tr><th>Cipher Suite</th><td>{{ r.cipher_suite || 'N/A' }}</td></tr>
                      <tr><th>Key Size</th><td>{{ r.cipher_bits ? r.cipher_bits + ' bits' : 'N/A' }}</td></tr>
                      <tr><th>Signature Algorithm</th><td>{{ r.signature_algorithm || 'N/A' }}</td></tr>
                      <tr><th>Valid From</th><td>{{ r.valid_from || 'N/A' }}</td></tr>
                      <tr><th>Valid To</th><td>{{ r.valid_to || 'N/A' }}</td></tr>
                      <tr>
                        <th>Days Until Expiry</th>
                        <td>
                          <span [class.text-danger]="r.days_until_expiry < 30" [class.fw-bold]="r.days_until_expiry < 30">
                            {{ r.days_until_expiry != null ? r.days_until_expiry + ' days' : 'N/A' }}
                          </span>
                        </td>
                      </tr>
                      <tr><th>HSTS</th><td>{{ r.hsts_enabled ? 'Enabled (max-age=' + r.hsts_max_age + ')' : 'Not Enabled' }}</td></tr>
                      <tr><th>SAN Domains</th><td>{{ r.san_domains?.length ? r.san_domains.join(', ') : 'N/A' }}</td></tr>
                    </tbody>
                  </table>

                  <h6>Standards Compliance</h6>
                  <div *ngFor="let std of r.standards" class="card mb-2">
                    <div class="card-header d-flex justify-content-between align-items-center py-2">
                      <strong>{{ std.standard }}</strong>
                      <span [class]="'badge ' + (std.passed ? 'bg-success' : 'bg-danger')">
                        {{ std.passed ? 'PASS' : 'FAIL' }}
                      </span>
                    </div>
                    <ul class="list-group list-group-flush">
                      <li *ngFor="let chk of std.checks"
                          class="list-group-item d-flex justify-content-between align-items-start py-1 px-3">
                        <div>
                          <small class="fw-semibold">{{ chk.name }}</small><br />
                          <small class="text-muted">{{ chk.detail }}</small>
                        </div>
                        <span [class]="'badge ' + (chk.passed ? 'bg-success' : 'bg-danger')">
                          {{ chk.passed ? 'PASS' : 'FAIL' }}
                        </span>
                      </li>
                    </ul>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class AppComponent implements OnInit {
  ghosts: any[] = [];
  domainInput = '';
  domainResults: any[] = [];
  domainLoading = false;
  domainError: string | null = null;

  constructor(private api: ApiService) {}

  ngOnInit() {
    this.api.getGhosts().subscribe(data => this.ghosts = data);
  }

  revoke(keyId: string) {
    this.api.revokeGhost(keyId).subscribe(() => this.ngOnInit());
  }

  checkDomains() {
    const domains = this.domainInput.split(',').map(d => d.trim()).filter(Boolean);
    if (!domains.length) return;
    this.domainLoading = true;
    this.domainError = null;
    this.api.checkDomains(domains).subscribe({
      next: data => { this.domainResults = data; this.domainLoading = false; },
      error: err => { this.domainError = err.error?.detail || 'Check failed'; this.domainLoading = false; }
    });
  }
}