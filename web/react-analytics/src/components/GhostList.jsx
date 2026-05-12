import React, { useEffect, useState } from 'react';
import axios from 'axios';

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
    <table className="table">
      <thead><tr><th>Key ID</th><th>User</th><th>Action</th></tr></thead>
      <tbody>
        {ghosts.map(g => (
          <tr key={g.keyId}><td>{g.keyId}</td><td>{g.userName}</td><td><button className="btn btn-danger btn-sm" onClick={() => revoke(g.keyId)}>Revoke</button></td></tr>
        ))}
      </tbody>
    </table>
  );
};
export default GhostList;