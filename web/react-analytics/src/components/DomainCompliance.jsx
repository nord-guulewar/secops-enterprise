import React, { useState } from 'react';
import axios from 'axios';

const StatusBadge = ({ passed }) => (
  <span className={`badge ${passed ? 'bg-success' : 'bg-danger'} me-1`}>
    {passed ? 'PASS' : 'FAIL'}
  </span>
);

const StandardCard = ({ standard }) => (
  <div className="card mb-2">
    <div className="card-header d-flex justify-content-between align-items-center py-2">
      <strong>{standard.standard}</strong>
      <StatusBadge passed={standard.passed} />
    </div>
    <ul className="list-group list-group-flush">
      {standard.checks.map((check, idx) => (
        <li key={idx} className="list-group-item d-flex justify-content-between align-items-start py-1 px-3">
          <div>
            <small className="fw-semibold">{check.name}</small>
            <br />
            <small className="text-muted">{check.detail}</small>
          </div>
          <StatusBadge passed={check.passed} />
        </li>
      ))}
    </ul>
  </div>
);

const DomainCompliance = () => {
  const [domain, setDomain] = useState('');
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleCheck = () => {
    if (!domain.trim()) return;
    setLoading(true);
    setError(null);
    const domains = domain.split(',').map(d => d.trim()).filter(Boolean);
    axios
      .post('/api/v1/playwright/check-domains', { domains })
      .then(res => setResults(res.data))
      .catch(err => setError(err.response?.data?.detail || 'Check failed'))
      .finally(() => setLoading(false));
  };

  return (
    <div className="card mt-3">
      <div className="card-header">Domain &amp; SSL Compliance</div>
      <div className="card-body">
        <div className="input-group mb-3">
          <input
            type="text"
            className="form-control"
            placeholder="e.g. example.com, bank.com.ng"
            value={domain}
            onChange={e => setDomain(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleCheck()}
          />
          <button
            className="btn btn-primary"
            onClick={handleCheck}
            disabled={loading}
          >
            {loading ? 'Checking...' : 'Check Compliance'}
          </button>
        </div>

        {error && <div className="alert alert-danger py-2">{error}</div>}

        {results.map((r, i) => (
          <div key={i} className="mb-4">
            <h5>
              {r.domain}{' '}
              {r.error ? (
                <span className="badge bg-warning text-dark">Error</span>
              ) : r.overall_compliant ? (
                <span className="badge bg-success">Compliant</span>
              ) : (
                <span className="badge bg-danger">Non-Compliant</span>
              )}
            </h5>

            {r.error && (
              <div className="alert alert-warning py-2">{r.error}</div>
            )}

            {!r.error && (
              <>
                <table className="table table-sm table-bordered mb-3">
                  <tbody>
                    <tr>
                      <th style={{ width: '30%' }}>IP Address</th>
                      <td>{r.ip || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Subject</th>
                      <td>{r.subject || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Issuer</th>
                      <td>{r.issuer || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>TLS Version</th>
                      <td>{r.tls_version || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Cipher Suite</th>
                      <td>{r.cipher_suite || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Key Size</th>
                      <td>{r.cipher_bits ? `${r.cipher_bits} bits` : 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Signature Algorithm</th>
                      <td>{r.signature_algorithm || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Valid From</th>
                      <td>{r.valid_from || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Valid To</th>
                      <td>{r.valid_to || 'N/A'}</td>
                    </tr>
                    <tr>
                      <th>Days Until Expiry</th>
                      <td>
                        {r.days_until_expiry != null ? (
                          <span className={r.days_until_expiry < 30 ? 'text-danger fw-bold' : ''}>
                            {r.days_until_expiry} days
                          </span>
                        ) : 'N/A'}
                      </td>
                    </tr>
                    <tr>
                      <th>HSTS</th>
                      <td>{r.hsts_enabled ? `Enabled (max-age=${r.hsts_max_age})` : 'Not Enabled'}</td>
                    </tr>
                    <tr>
                      <th>SAN Domains</th>
                      <td>{r.san_domains?.length ? r.san_domains.join(', ') : 'N/A'}</td>
                    </tr>
                  </tbody>
                </table>

                <h6>Standards Compliance</h6>
                {r.standards?.map((std, j) => (
                  <StandardCard key={j} standard={std} />
                ))}
              </>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};

export default DomainCompliance;
