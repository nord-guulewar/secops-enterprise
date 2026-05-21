import React, { useEffect, useState } from 'react';
import axios from 'axios';
import GhostList from './components/GhostList';
import DomainCompliance from './components/DomainCompliance';
import { Line } from 'react-chartjs-2';
import 'bootstrap/dist/css/bootstrap.min.css';

function App() {
  const [latencyData, setLatencyData] = useState({ labels: [], values: [] });

  useEffect(() => {
    axios.get('/api/v1/loglens/dashboard?source=cloudtrail&hours=24')
      .then(res => setLatencyData({
        labels: ['now', '6h ago', '12h ago', '24h ago'],
        values: [res.data.p99_latency_ms, 45, 67, 89]
      }));
  }, []);

  return (
    <div className="container mt-4">
      <h1>SecOps Analytics</h1>
      <div className="row">
        <div className="col-md-6">
          <div className="card">
            <div className="card-header">Log Latency (p99)</div>
            <div className="card-body">
              <Line data={{ labels: latencyData.labels, datasets: [{ label: 'ms', data: latencyData.values }] }} />
            </div>
          </div>
        </div>
        <div className="col-md-6">
          <GhostList />
        </div>
      </div>
      <div className="row mt-3">
        <div className="col-12">
          <DomainCompliance />
        </div>
      </div>
    </div>
  );
}

export default App;