import React, { useEffect, useState } from 'react';
import axios from 'axios';
import GhostList from './components/GhostList';
import { Line } from 'react-chartjs-2';
import 'bootstrap/dist/css/bootstrap.min.css';

function App() {
  const [latencyData, setLatencyData] = useState({ labels: [], values: [] });
  const [logCompliance, setLogCompliance] = useState(null);
  const [complianceSummary, setComplianceSummary] = useState(null);

  useEffect(() => {
    axios.get('/api/v1/loglens/dashboard?source=cloudtrail&hours=24')
      .then(res => {
        setLatencyData({
          labels: ['now', '6h ago', '12h ago', '24h ago'],
          values: [res.data.p99_latency_ms, 45, 67, 89]
        });
        if (res.data.compliance) {
          setLogCompliance(res.data.compliance);
        }
        if (res.data.compliance_summary) {
          setComplianceSummary(res.data.compliance_summary);
        }
      });
  }, []);

  return (
    <div className="container-fluid mt-4">
      <h1>SecOps Analytics</h1>
      <div className="row">
        <div className="col-md-4">
          <div className="card mb-3">
            <div className="card-header">Log Latency (p99)</div>
            <div className="card-body">
              <Line data={{ labels: latencyData.labels, datasets: [{ label: 'ms', data: latencyData.values }] }} />
            </div>
          </div>
          {logCompliance && (
            <div className="card mb-3">
              <div className="card-header d-flex justify-content-between align-items-center">
                <span>Log Pipeline Compliance</span>
                {complianceSummary && (
                  <span className={`badge ${complianceSummary.overall_compliant ? 'bg-success' : 'bg-danger'}`}>
                    {complianceSummary.passed}/{complianceSummary.total_standards} Passed
                  </span>
                )}
              </div>
              <div className="card-body p-0">
                <table className="table table-sm mb-0">
                  <thead>
                    <tr><th>Standard</th><th>Status</th><th>Detail</th></tr>
                  </thead>
                  <tbody>
                    {Object.entries(logCompliance).map(([key, val]) => (
                      <tr key={key} className={val.passed ? '' : 'table-danger'}>
                        <td>{val.standard}</td>
                        <td>
                          <span className={`badge ${val.passed ? 'bg-success' : 'bg-danger'}`}>
                            {val.passed ? 'PASS' : 'FAIL'}
                          </span>
                        </td>
                        <td><small>{val.detail}</small></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
        <div className="col-md-8">
          <GhostList />
        </div>
      </div>
    </div>
  );
}

export default App;