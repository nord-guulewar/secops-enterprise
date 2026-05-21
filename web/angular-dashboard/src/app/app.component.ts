import { Component, OnInit } from '@angular/core';
import { ApiService } from './services/api.service';

@Component({
  selector: 'app-root',
  template: `
    <div class="container-fluid mt-4">
      <h1>SecOps Dashboard</h1>

      <div class="row">
        <div class="col-md-4">
          <div class="card">
            <div class="card-header">LogLens Latency</div>
            <div class="card-body">
              <canvas id="latencyChart"></canvas>
            </div>
          </div>
        </div>
        <div class="col-md-8">
          <div class="card">
            <div class="card-header d-flex justify-content-between">
              <span>Ghost Identities</span>
              <span class="badge bg-secondary">{{ ghosts.length }} found</span>
            </div>
            <div class="card-body p-0">
              <div class="table-responsive">
                <table class="table table-hover table-sm mb-0">
                  <thead>
                    <tr>
                      <th>Key ID</th>
                      <th>User</th>
                      <th>Idle Days</th>
                      <th>CBN</th>
                      <th>NIST</th>
                      <th>ISO 27001</th>
                      <th>PCI-DSS</th>
                      <th>NDPR</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    <ng-container *ngFor="let g of ghosts">
                      <tr (click)="toggleExpand(g.keyId)" style="cursor: pointer"
                          [class.table-warning]="getFailedCount(g.compliance) > 0">
                        <td><code>{{ g.keyId }}</code></td>
                        <td>{{ g.userName }}</td>
                        <td>{{ g.lastUsedDays || 'N/A' }}</td>
                        <td>
                          <span *ngIf="g.compliance?.cbn"
                                [class]="'badge ' + (g.compliance.cbn.passed ? 'bg-success' : 'bg-danger')">
                            {{ g.compliance.cbn.passed ? 'PASS' : 'FAIL' }}
                          </span>
                          <span *ngIf="!g.compliance?.cbn">-</span>
                        </td>
                        <td>
                          <span *ngIf="g.compliance?.nist"
                                [class]="'badge ' + (g.compliance.nist.passed ? 'bg-success' : 'bg-danger')">
                            {{ g.compliance.nist.passed ? 'PASS' : 'FAIL' }}
                          </span>
                          <span *ngIf="!g.compliance?.nist">-</span>
                        </td>
                        <td>
                          <span *ngIf="g.compliance?.iso27001"
                                [class]="'badge ' + (g.compliance.iso27001.passed ? 'bg-success' : 'bg-danger')">
                            {{ g.compliance.iso27001.passed ? 'PASS' : 'FAIL' }}
                          </span>
                          <span *ngIf="!g.compliance?.iso27001">-</span>
                        </td>
                        <td>
                          <span *ngIf="g.compliance?.pciDss"
                                [class]="'badge ' + (g.compliance.pciDss.passed ? 'bg-success' : 'bg-danger')">
                            {{ g.compliance.pciDss.passed ? 'PASS' : 'FAIL' }}
                          </span>
                          <span *ngIf="!g.compliance?.pciDss">-</span>
                        </td>
                        <td>
                          <span *ngIf="g.compliance?.ndpr"
                                [class]="'badge ' + (g.compliance.ndpr.passed ? 'bg-success' : 'bg-danger')">
                            {{ g.compliance.ndpr.passed ? 'PASS' : 'FAIL' }}
                          </span>
                          <span *ngIf="!g.compliance?.ndpr">-</span>
                        </td>
                        <td>
                          <button class="btn btn-sm btn-danger" (click)="revoke(g.keyId); $event.stopPropagation()">Revoke</button>
                        </td>
                      </tr>
                      <tr *ngIf="expandedRow === g.keyId && g.compliance">
                        <td colspan="9" class="bg-light">
                          <div class="p-2">
                            <strong>Compliance Details</strong>
                            <table class="table table-sm table-bordered mt-2 mb-0">
                              <thead>
                                <tr><th>Standard</th><th>Status</th><th>Detail</th></tr>
                              </thead>
                              <tbody>
                                <tr *ngFor="let entry of getComplianceEntries(g.compliance)"
                                    [class.table-danger]="!entry.value.passed">
                                  <td>{{ entry.value.standard }}</td>
                                  <td>
                                    <span [class]="'badge ' + (entry.value.passed ? 'bg-success' : 'bg-danger')">
                                      {{ entry.value.passed ? 'PASS' : 'FAIL' }}
                                    </span>
                                  </td>
                                  <td>{{ entry.value.detail }}</td>
                                </tr>
                              </tbody>
                            </table>
                          </div>
                        </td>
                      </tr>
                    </ng-container>
                  </tbody>
                </table>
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
  expandedRow: string | null = null;

  constructor(private api: ApiService) {}

  ngOnInit() {
    this.api.getGhosts().subscribe(data => this.ghosts = data);
  }

  revoke(keyId: string) {
    this.api.revokeGhost(keyId).subscribe(() => this.ngOnInit());
  }

  toggleExpand(keyId: string) {
    this.expandedRow = this.expandedRow === keyId ? null : keyId;
  }

  getFailedCount(compliance: any): number {
    if (!compliance) return 0;
    return Object.values(compliance).filter((c: any) => !c.passed).length;
  }

  getComplianceEntries(compliance: any): { key: string; value: any }[] {
    if (!compliance) return [];
    return Object.entries(compliance).map(([key, value]) => ({ key, value }));
  }
}