import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { checkPolicy, customPattern, seeds, storageKey } from './policy';
import { api } from './api';
import { Operations } from './Operations';
import { PolicyHistory } from './PolicyHistory';
import './style.css';

const validators = {
  luhn: 'Luhn checksum', verhoeff: 'Verhoeff checksum',
  pan_entity: 'PAN entity code', format: 'Format check'
};

function readPolicy() {
  try {
    const saved = localStorage.getItem(storageKey);
    const rules = saved === null ? seeds : JSON.parse(saved);
    checkPolicy(rules);
    return { rules };
  } catch {
    return { error: 'Your saved policy could not be read. Restore browser storage to continue.' };
  }
}

function RuleEditor({ onAdd }) {
  const [error, setError] = useState('');
  function submit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    try {
      onAdd(data.get('name').trim(), data.get('pattern'));
      form.reset();
      setError('');
    } catch (err) {
      setError(err.message || 'Could not save the rule.');
    }
  }
  return <section className="panel"><h2>Add a check</h2><form onSubmit={submit}>
    <label htmlFor="name">Rule name</label><input id="name" name="name" required maxLength={60} placeholder="Employee ID"/>
    <label htmlFor="pattern">Regex pattern</label><textarea id="pattern" name="pattern" required maxLength={256} rows={2} spellCheck={false} placeholder="EMP-[0-9]{6}"/>
    <small>Use ASCII literals, character classes and quantifiers.</small><br/>
    <button className="primary">Add rule</button><output role="status">{error}</output>
  </form></section>;
}

function Preview({ rules }) {
  const [sample, setSample] = useState('');
  const [job, setJob] = useState(null);
  const [result, setResult] = useState('');
  useEffect(() => {
    if (!job) return;
    let worker;
    let timer;
    function finish(message) {
      setResult(message);
      setJob(null);
    }
    try {
      worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
      worker.onmessage = ({ data }) => finish(data.join('\n') || 'No matches.');
      worker.onerror = () => finish('Preview unavailable.');
      timer = setTimeout(() => finish('Preview timed out. Shorten the sample or simplify the rule.'), 1000);
      worker.postMessage(job);
    } catch {
      finish('Preview unavailable.');
    }
    return () => { clearTimeout(timer); worker?.terminate(); };
  }, [job]);
  return <section className="panel"><h2>Test active checks</h2>
    <label htmlFor="sample">Synthetic text</label><textarea id="sample" rows={4} maxLength={4096} value={sample} disabled={!!job} onChange={e => { setSample(e.target.value); setResult(''); }} placeholder="Enter a fictional record"/>
    <button id="test" disabled={!!job || !sample.trim()} onClick={() => setJob({rules, sample})}>Run checks</button>
    <output role="status">{job ? 'Testing…' : result}</output></section>;
}

function exportPolicy(rules) {
  const file = new Blob([JSON.stringify({ schema_version: 1, rules }, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(file);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'policy.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function App() {
  const [policy, setPolicy] = useState(readPolicy);
  const [status, setStatus] = useState('');
  const [active, setActive] = useState(null);
  const [publishing, setPublishing] = useState(false);
  async function loadPublished(useAsDraft = false) {
    const current = await api('policies/current');
    setActive(current);
    if (useAsDraft) save(current.rules, 'Published revision loaded.');
    return current;
  }
  useEffect(() => { loadPublished(localStorage.getItem(storageKey) === null).catch(e => setStatus(e.message)); }, []);
  async function publish() {
    setPublishing(true);
    try {
      const next = await api('policies/current', { body: {schema_version: 1, rules: policy.rules}, revision: active.revision });
      setActive(next);
      setStatus('Published revision ' + next.revision + '.');
    } catch (error) {
      setStatus(error.message);
    } finally {
      setPublishing(false);
    }
  }
  useEffect(() => {
    function refresh(event) {
      if (event.key === null || event.key === storageKey) setPolicy(readPolicy());
    }
    window.addEventListener('storage', refresh);
    return () => window.removeEventListener('storage', refresh);
  }, []);
  function save(rules, notice) {
    checkPolicy(rules);
    localStorage.setItem(storageKey, JSON.stringify(rules));
    setPolicy({ rules });
    setStatus(notice);
  }
  function add(name, pattern) {
    if (!name) throw Error('Enter a rule name.');
    if (policy.rules.length >= 100) throw Error('The policy limit is 100 rules.');
    if (policy.rules.some(r => r.name.toLowerCase() === name.toLowerCase() || r.pattern === pattern)) {
      throw Error('This name or pattern already exists.');
    }
    customPattern(pattern);
    save([...policy.rules, { id: 'custom-' + crypto.randomUUID(), name, pattern, validator: 'format' }], name + ' added.');
  }
  function remove(rule) {
    if (!window.confirm('Remove ' + rule.name + ' from this policy?')) return;
    try { save(policy.rules.filter(r => r.id !== rule.id), rule.name + ' removed.'); }
    catch { setStatus('Unable to save the removal. Check browser storage.'); }
  }
  return <><header><b>Cloud DLP</b><span>Policy workspace</span></header><main>
    <h1>Detection rules</h1><p>Edit regex checks and publish a revision for the next scan.</p>
    {policy.error ? <p role="alert">{policy.error}</p> : <div className="layout">
      <section className="panel"><div className="bar"><h2>Rule library <small>({policy.rules.length})</small></h2><button onClick={() => exportPolicy(policy.rules)}>Export JSON</button></div>
        <div className="bar"><small>{active ? 'Scanner revision ' + active.revision : 'Scanner policy unavailable'}</small>
          <button onClick={() => loadPublished(true).catch(e => setStatus(e.message))}>Load published</button>
          <button className="primary" disabled={!active || publishing || !policy.rules.length} onClick={publish}>Publish policy</button>
        </div>
        {policy.rules.length === 0 && <p>Add a check to start a policy.</p>}
        {policy.rules.map(rule => <article className="rule" key={rule.id}>
          <div className="rowtop"><h3>{rule.name}</h3><button aria-label={'Remove ' + rule.name} onClick={() => remove(rule)}>Remove</button></div>
          <code>{rule.pattern}</code><small>{validators[rule.validator]}</small>
        </article>)}<output role="status">{status}</output></section>
      <div><RuleEditor onAdd={add}/><Preview key={JSON.stringify(policy.rules)} rules={policy.rules}/></div>
    </div>}<PolicyHistory active={active?.revision} onRestore={setActive}/><Operations/></main></>;
}
createRoot(document.getElementById('root')).render(<App/>);
