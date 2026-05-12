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
            <div class="card-body">
              <ul class="list-group">
                <li *ngFor="let g of ghosts" class="list-group-item">
                  {{ g.keyId }} - {{ g.userName }}
                  <button class="btn btn-sm btn-danger float-end" (click)="revoke(g.keyId)">Revoke</button>
                </li>
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class AppComponent implements OnInit {
  ghosts: any[] = [];
  constructor(private api: ApiService) {}
  ngOnInit() {
    this.api.getGhosts().subscribe(data => this.ghosts = data);
  }
  revoke(keyId: string) {
    this.api.revokeGhost(keyId).subscribe(() => this.ngOnInit());
  }
}