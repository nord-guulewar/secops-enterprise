import React, { useEffect, useState } from 'react';
import axios from 'axios';

const IAM_MAX_KEY_AGE_DAYS = 90;

const complianceTag = (lastUsedDays) => {
  if (lastUsedDays == null) return null;
  const violations = [];
  if (lastUsedDays > IAM_MAX_KEY_AGE_DAYS) violations.push('CBN: Stale key (>90 days)');
  if (lastUsedDays > 180) violations.push('PCI-DSS: Dormant credential');
  if (lastUsedDays > 365) violations.push('NIST: Key rotation overdue');
  if (!violations.length) return <span className="badge bg-success ms-1">Compliant</span>;
  return (
    <span className="badge bg-danger ms-1" title={violations.join('; ')}>
      Non-Compliant
    </span>
  );
};

const GhostList = () => {
  const [ghosts, setGhosts] = useState([]);
  useEffect(() => {
    axios.get('/api/v1/ghostidentity/identities').then(res => setGhosts(res.data));
  }, []);
  const revoke = (keyId) => {
    axios.post(`/api/v1/ghostidentity/revoke/${keyId}`, { reason: 'Manual revoke' })
      .then(() => setGhosts(ghosts.filter(g => g.keyId !== keyId)));
  };
  return (
    <div className="card">
      <div className="card-header">Ghost Identities</div>
      <table className="table table-sm mb-0">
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
          {ghosts.map(g => (
            <tr key={g.keyId}>
              <td><code>{g.keyId}</code></td>
              <td>{g.userName}</td>
              <td>{g.lastUsedDays != null ? g.lastUsedDays : 'N/A'}</td>
              <td>
                <span className={`badge ${g.status === 'active' ? 'bg-warning text-dark' : 'bg-secondary'}`}>
                  {g.status || 'unknown'}
                </span>
              </td>
              <td>{complianceTag(g.lastUsedDays)}</td>
              <td>
                <button className="btn btn-danger btn-sm" onClick={() => revoke(g.keyId)}>
                  Revoke
                </button>
              </td>
            </tr>
          ))}
          {!ghosts.length && (
            <tr><td colSpan="6" className="text-center text-muted">No ghost identities found</td></tr>
          )}
        </tbody>
      </table>
    </div>
  );
};
export default GhostList;