import React, { useEffect, useState } from 'react';
import { api } from './api';

export function PolicyHistory({ active, onRestore }) {
  const [revisions, setRevisions] = useState([]);
  const [status, setStatus] = useState('');
  const [pending, setPending] = useState(false);

  useEffect(() => {
    let obsolete = false;
    api('policies/history')
      .then(items => { if (!obsolete) setRevisions(items); })
      .catch(error => { if (!obsolete) setStatus(error.message); });
    return () => { obsolete = true; };
  }, [active]);

  async function restore(revision) {
    if (!window.confirm(`Restore revision ${revision} as a new published policy?`)) return;
    setPending(true);
    try {
      const policy = await api(`policies/${revision}/restore`, { body: {}, revision: active });
      onRestore(policy);
      setStatus(`Restored revision ${revision} as revision ${policy.revision}.`);
    } catch (error) {
      setStatus(error.message);
    } finally {
      setPending(false);
    }
  }

  return <section className="panel">
    <h2>Policy history</h2>
    <p>Restoring a revision publishes a new version. Use Load published to update your draft.</p>
    <ul className="revision-list">
      {revisions.map(({ revision, rule_count: ruleCount }) =>
        <li className="bar" key={revision}>
          <span>Revision {revision} · {ruleCount} rules</span>
          {revision === active ? <strong>Active</strong> :
            <button disabled={pending || !active} onClick={() => restore(revision)}>Restore</button>}
        </li>
      )}
    </ul>
    <output role="status">{status}</output>
  </section>;
}
