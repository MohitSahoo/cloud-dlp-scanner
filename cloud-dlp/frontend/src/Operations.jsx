import React, { useEffect, useState } from 'react';
import { api } from './api';

export function Operations() {
  const [runs, setRuns] = useState([]);
  const [findings, setFindings] = useState([]);
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState(null);
  const [audit, setAudit] = useState(null);
  const [filter, setFilter] = useState('');
  const visibleFindings = filter ? findings.filter(finding => finding.state === filter) : findings;
  async function refresh() {
    const [nextRuns, nextFindings] = await Promise.all([api('runs'), api('findings')]);
    setRuns(nextRuns);
    setFindings(nextFindings);
  }
  useEffect(() => { refresh().catch(error => setStatus(error.message)); }, []);
  async function perform(action) {
    setBusy(true);
    setAudit(null);
    try {
      const message = await action();
      await refresh();
      setStatus(message);
    } catch (error) {
      setStatus(error.message);
    } finally {
      setBusy(false);
    }
  }
  function upload(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const body = new FormData(form);
    return perform(async () => {
      await api('objects', { body });
      form.reset();
      return 'File added to the scan queue.';
    });
  }
  function decide(event, finding) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const action = data.get('action');
    if (action === 'delete' && !window.confirm('Permanently remove these bytes from quarantine?')) return;
    return perform(async () => {
      const result = await api('findings/' + finding.id + '/decisions', {
        body: {action, reason: data.get('reason'), version: finding.version}
      });
      setHistory(null);
      return 'Review saved · ' + result.state;
    });
  }
  function startScan(dryRun) {
    return perform(async () => {
      const run = await api('runs', { body: { dry_run: dryRun } });
      return `${dryRun ? 'Dry run' : 'Scan'} · ${run.status} · ${run.counts.flagged} flagged`;
    });
  }
  function verifyAudit() {
    return perform(async () => {
      const result = await api('audit/verify');
      setAudit(result);
      return result.valid ? 'Audit chain verified.' : 'Audit integrity check failed.';
    });
  }
  return <><section className="panel"><div className="bar"><h2>Scan runs</h2>
    <div className="bar">
      <button disabled={busy} onClick={() => startScan(true)}>Dry run</button>
      <button disabled={busy} className="primary" onClick={() => startScan(false)}>Run scan</button>
    </div></div>
    <p>A dry run counts matches without moving files or creating findings.</p>
    <form onSubmit={upload}><label htmlFor="file">Add a file to the local source</label>
      <input id="file" name="file" type="file" required accept=".txt,.csv,.json,.pdf,.docx"/>
      <button disabled={busy}>Upload</button>
    </form>
    <output role="status">{busy ? 'Working…' : status}</output>
    {runs.length === 0 && <p>No scans yet.</p>}
    {runs.slice(0, 10).map(run => <article className="rule" key={run.id}>
      <strong>{run.status} · {run.mode.replaceAll('_', ' ')} · policy {run.revision}</strong><br/>
      <small>{new Date(run.started).toLocaleString()} · {Object.entries(run.counts).map(([k,v]) => k+' '+v).join(' · ')}</small>
    </article>)}
    <div className="bar"><button disabled={busy} onClick={verifyAudit}>Verify audit chain</button></div>
    {audit && <p role="status">{audit.valid ? `${audit.event_count} events verified` :
      `Mismatch at event ${audit.first_invalid}`}<br/><code>Head {audit.head}</code></p>}
  </section><section className="panel"><h2>Findings and quarantine</h2>
    <label htmlFor="finding-state">Filter by status</label>
    <select id="finding-state" value={filter} onChange={event => setFilter(event.target.value)}>
      <option value="">All statuses</option>
      {[...new Set(findings.map(finding => finding.state))].sort().map(state =>
        <option key={state} value={state}>{state.replaceAll('_', ' ')}</option>
      )}
    </select>
    {visibleFindings.length === 0 && <p>No findings in this view.</p>}
    {visibleFindings.map(finding => <article className="rule" key={finding.id}>
      <h3>{finding.state} · {finding.matches.length} matches · policy {finding.revision}</h3>
      <code>SHA-256 {finding.digest}</code>
      <small>{[...new Set(finding.matches.map(match => match.rule + ' · ' + match.reason))].join(', ')}</small>
      <div><button disabled={busy} onClick={() => perform(async () => {
        setHistory({ id: finding.id, events: await api('findings/' + finding.id + '/events') });
        return 'History loaded.';
      })}>View history</button></div>
      {history?.id === finding.id && <ul>{history.events.map(event =>
        <li key={event.hash}>{event.action} · {event.actor} · {new Date(event.time).toLocaleString()}</li>
      )}</ul>}
      {['quarantined','released_pending','deleted_pending'].includes(finding.state) &&
        <form onSubmit={event => decide(event,finding)}>
          <label htmlFor={'action-'+finding.id}>Decision</label>
          <select id={'action-'+finding.id} name="action">
            <option value="release">Release to private storage</option>
            <option value="delete">Delete from quarantine</option>
          </select>
          <label htmlFor={'reason-'+finding.id}>Reason</label>
          <select id={'reason-'+finding.id} name="reason" required defaultValue={finding.reason || ''}>
            <option value="" disabled>Select a reason</option>
            <option value="approved">Approved release</option><option value="false_positive">False positive</option>
            <option value="retention">Retention policy</option><option value="confirmed_sensitive">Confirmed sensitive</option>
          </select><br/><button disabled={busy}>Save decision</button>
        </form>}
    </article>)}
  </section></>;
}
