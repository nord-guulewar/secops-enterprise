import React, { useEffect, useState } from 'react';
import axios from 'axios';

const ComplianceBadge = ({ passed, label }) => (
  <span
    className={`badge ${passed ? 'bg-success' : 'bg-danger'} me-1 mb-1`}
    title={label}
    style={{ fontSize: '0.7rem' }}
  >
    {passed ? 'PASS' : 'FAIL'} {label}
  </span>
);

const GhostList = () => {
  const [ghosts, setGhosts] = useState([]);
  const [expandedRow, setExpandedRow] = useState(null);

  useEffect(() => {
    axios.get('/api/v1/ghostidentity/identities').then(res => setGhosts(res.data));
  }, []);

  const revoke = (keyId) => {
    axios.post(`/api/v1/ghostidentity/revoke/${keyId}`, { reason: 'Manual revoke' })
      .then(() => setGhosts(ghosts.filter(g => g.keyId !== keyId)));
  };

  const toggleExpand = (keyId) => {
    setExpandedRow(expandedRow === keyId ? null : keyId);
  };

  const getFailedCount = (compliance) => {
    if (!compliance) return 0;
    return Object.values(compliance).filter(c => !c.passed).length;
  };

  return (
    <div className="card">
      <div className="card-header d-flex justify-content-between align-items-center">
        <span>Ghost Identities</span>
        <span className="badge bg-secondary">{ghosts.length} found</span>
      </div>
      <div className="card-body p-0">
        <table className="table table-hover mb-0">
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
            {ghosts.map(g => (
              <React.Fragment key={g.keyId}>
                <tr
                  onClick={() => toggleExpand(g.keyId)}
                  style={{ cursor: 'pointer' }}
                  className={getFailedCount(g.compliance) > 0 ? 'table-warning' : ''}
                >
                  <td><code>{g.keyId}</code></td>
                  <td>{g.userName}</td>
                  <td>{g.lastUsedDays || 'N/A'}</td>
                  <td>
                    {g.compliance?.cbn ? (
                      <span className={`badge ${g.compliance.cbn.passed ? 'bg-success' : 'bg-danger'}`}>
                        {g.compliance.cbn.passed ? 'PASS' : 'FAIL'}
                      </span>
                    ) : '-'}
                  </td>
                  <td>
                    {g.compliance?.nist ? (
                      <span className={`badge ${g.compliance.nist.passed ? 'bg-success' : 'bg-danger'}`}>
                        {g.compliance.nist.passed ? 'PASS' : 'FAIL'}
                      </span>
                    ) : '-'}
                  </td>
                  <td>
                    {g.compliance?.iso27001 ? (
                      <span className={`badge ${g.compliance.iso27001.passed ? 'bg-success' : 'bg-danger'}`}>
                        {g.compliance.iso27001.passed ? 'PASS' : 'FAIL'}
                      </span>
                    ) : '-'}
                  </td>
                  <td>
                    {g.compliance?.pciDss ? (
                      <span className={`badge ${g.compliance.pciDss.passed ? 'bg-success' : 'bg-danger'}`}>
                        {g.compliance.pciDss.passed ? 'PASS' : 'FAIL'}
                      </span>
                    ) : '-'}
                  </td>
                  <td>
                    {g.compliance?.ndpr ? (
                      <span className={`badge ${g.compliance.ndpr.passed ? 'bg-success' : 'bg-danger'}`}>
                        {g.compliance.ndpr.passed ? 'PASS' : 'FAIL'}
                      </span>
                    ) : '-'}
                  </td>
                  <td>
                    <button className="btn btn-danger btn-sm" onClick={(e) => { e.stopPropagation(); revoke(g.keyId); }}>Revoke</button>
                  </td>
                </tr>
                {expandedRow === g.keyId && g.compliance && (
                  <tr>
                    <td colSpan="9" className="bg-light">
                      <div className="p-2">
                        <strong>Compliance Details</strong>
                        <table className="table table-sm table-bordered mt-2 mb-0">
                          <thead>
                            <tr>
                              <th>Standard</th>
                              <th>Status</th>
                              <th>Detail</th>
                            </tr>
                          </thead>
                          <tbody>
                            {Object.entries(g.compliance).map(([key, val]) => (
                              <tr key={key} className={val.passed ? '' : 'table-danger'}>
                                <td>{val.standard}</td>
                                <td>
                                  <span className={`badge ${val.passed ? 'bg-success' : 'bg-danger'}`}>
                                    {val.passed ? 'PASS' : 'FAIL'}
                                  </span>
                                </td>
                                <td>{val.detail}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
export default GhostList;