// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { createHash, randomUUID } = require('node:crypto');
const { compile, describe, exact, label, requirements } = require('./compiler');

const time = value => Number.isSafeInteger(value) && value >= 0;
const deny = code => ({ decision: 'deny', code });

// Use a dedicated, host-owned synchronous SQLite connection. The only
// committed effect is a state change and an entry for the host to deliver.
// No provider call or arbitrary agent input runs inside the transaction.
function createRuntime({ db, definition, tenantId, clock = Date.now, guard, guardRevision = 'standalone', isCurrent }) {
  const machine = compile(definition);
  if (!label(tenantId) || !label(guardRevision) || typeof clock !== 'function' ||
      (guardRevision === 'standalone' ? guard !== undefined : typeof guard !== 'function') ||
      (isCurrent !== undefined && typeof isCurrent !== 'function')) {
    throw new TypeError('Invalid runtime configuration');
  }
  const revision = createHash('sha256').update(JSON.stringify([machine, guardRevision])).digest('hex');
  const scope = [tenantId, machine.id];
  const run = (sql, ...args) => db.prepare(sql).run(...scope, ...args);
  const get = (sql, ...args) => db.prepare(sql).get(...scope, ...args);
  db.exec(`
    CREATE TABLE IF NOT EXISTS envelope_policy (
      tenant TEXT, workflow TEXT, revision TEXT NOT NULL, epoch INTEGER NOT NULL, PRIMARY KEY(tenant, workflow));
    CREATE TABLE IF NOT EXISTS envelope_case (
      tenant TEXT, workflow TEXT, subject TEXT, request TEXT, policy TEXT, state TEXT,
      epoch INTEGER, version INTEGER, agent TEXT, service TEXT, source TEXT, entered INTEGER, expires INTEGER,
      PRIMARY KEY(tenant, workflow, request), UNIQUE(tenant, workflow, subject));
    CREATE TABLE IF NOT EXISTS envelope_event (
      tenant TEXT, workflow TEXT, subject TEXT, request TEXT, version INTEGER, action TEXT,
      kind TEXT, event TEXT, occurred INTEGER, spent INTEGER DEFAULT 0, observed INTEGER, source TEXT, commit_id TEXT,
      PRIMARY KEY(tenant, event));
    CREATE TABLE IF NOT EXISTS envelope_commit (
      tenant TEXT, workflow TEXT, subject TEXT, request TEXT, version INTEGER, action TEXT,
      actor TEXT, prior TEXT, next TEXT, event TEXT, policy TEXT, at INTEGER, id TEXT UNIQUE,
      PRIMARY KEY(tenant, workflow, request, version));`);
  // Older unspent events have no trusted observation time. Keep the history,
  // but require fresh evidence for any pending transition.
  if (!db.prepare('PRAGMA table_info(envelope_event)').all().some(column => column.name === 'observed'))
    db.exec('ALTER TABLE envelope_event ADD COLUMN observed INTEGER');
  const columns = db.prepare('PRAGMA table_info(envelope_event)').all().map(c=>c.name);
  if (!columns.includes('source')) db.exec('ALTER TABLE envelope_event ADD COLUMN source TEXT');
  if (!columns.includes('commit_id')) db.exec('ALTER TABLE envelope_event ADD COLUMN commit_id TEXT');
  run('INSERT OR IGNORE INTO envelope_policy VALUES (?,?,?,1)', revision);
  const active = () => get('SELECT revision,epoch FROM envelope_policy WHERE tenant=? AND workflow=?');
  const lookup = request => get('SELECT * FROM envelope_case WHERE tenant=? AND workflow=? AND request=?', request);

  // The host can bind the current plan to an external version in this same
  // transaction. The callback is synchronous and must positively confirm it.
  const current = () => isCurrent === undefined || isCurrent() === true;
  function transact(operation, expected = revision) {
    let locked = false;
    try {
      db.exec('BEGIN IMMEDIATE');
      locked = true;
      const now = clock();
      const policy = active();
      const outcome = !time(now) ? deny('CLOCK_UNAVAILABLE') :
        policy.revision !== expected || !current() ? deny('POLICY_CHANGED') : operation(now, policy.epoch);
      // Keep the freshness bounds internal. A slow guard or a host revision
      // change must roll back the state, proof spend and delivery record.
      const { expires, validFrom = now, validThrough, ...provisional } = outcome;
      let result = provisional;
      if (result.decision === 'allow') {
        const next = active();
        const epoch = policy.epoch + (expected === revision ? 0 : 1);
        if (next.revision !== revision || next.epoch !== epoch || !current()) result = deny('POLICY_CHANGED');
        else {
          const end = clock();
          if (!time(end) || end < validFrom) result = deny('CLOCK_UNAVAILABLE');
          else if (expires !== undefined && end >= expires) result = deny('EXPIRED');
          else if (validThrough !== undefined && end > validThrough) result = deny('EVENT_TIME');
        }
      }
      db.exec(result.decision === 'allow' ? 'COMMIT' : 'ROLLBACK');
      return result;
    } catch {
      if (locked) {
        try { db.exec('ROLLBACK'); } catch { throw new Error('Discard unavailable workflow connection'); }
      }
      return deny('STATE_UNAVAILABLE');
    }
  }

  // Recompute from the actual immutable bytes at each trusted boundary.
  // The subject identifies the case. Never take the request from agent input.
  function bindOperation(subject, bytes) {
    if (!label(subject) || !Buffer.isBuffer(bytes) || !bytes.length)
      throw new TypeError('Provide a case identifier and nonempty operation bytes.');
    const request = createHash('sha256').update(JSON.stringify([tenantId,revision,subject]))
      .update(bytes).digest('hex');
    return Object.freeze({subject,request});
  }

  // Only the host provisions identities, subject and expiry. Request IDs
  // represent a single immutable operation, including its original parameters.
  function start(input) {
    if (!exact(input, ['subject','request','agent','service','source','expires']) ||
        ![input.subject,input.request,input.agent,input.service,input.source].every(label) ||
        new Set([input.agent,input.service,input.source]).size !== 3 || !time(input.expires)) return deny('INVALID_CASE');
    return transact((now, epoch) => {
      if (now >= input.expires) return deny('EXPIRED');
      if (lookup(input.request)) return deny('DUPLICATE_REQUEST');
      if (get('SELECT 1 FROM envelope_case WHERE tenant=? AND workflow=? AND subject=?',input.subject))
        return deny('DUPLICATE_SUBJECT');
      const inserted = run('INSERT INTO envelope_case VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
        input.subject, input.request, revision, machine.initial, epoch, 0, input.agent, input.service, input.source, now, input.expires);
      if (inserted.changes !== 1) return deny('STATE_UNAVAILABLE');
      return { decision: 'allow', state: machine.initial, version: 0, expires: input.expires };
    });
  }

  function apply(principal, input, observing) {
    const keys = ['subject', 'request', 'version', 'action'];
    if (observing) keys.push('event', 'kind', 'occurred');
    if (!label(principal) || !exact(input, keys) || ![input.subject,input.request,input.action].every(label) ||
        !time(input.version) || (observing && (!label(input.event) || !label(input.kind) || !time(input.occurred)))) {
      return deny('INVALID_INPUT');
    }
    const { subject, request, version, action, event, kind, occurred } = input;
    return transact((now, epoch) => {
      const row = lookup(request);
      if (!row || row.subject !== subject) return deny('UNKNOWN_CASE');
      if (row.policy !== revision || row.epoch !== epoch) return deny('POLICY_CHANGED');
      if (row.version !== version) return deny('STALE_VERSION');
      if (!time(row.entered) || !time(row.expires)) return deny('STATE_UNAVAILABLE');
      if (now < row.entered || now >= row.expires) return deny('EXPIRED');
      const edge = machine.envelopes.find(e => e.state === row.state)?.actions.find(a => a.action === action);
      if (!edge) return deny('OUTSIDE_ENVELOPE');
      const need = edge.requires;
      const required = need ? requirements(need,row.source) : [];
      if (observing) {
        if (principal === row.agent || principal === row.service ||
            (need ? !required.some(item=>item.source===principal) : principal!==row.source)) return deny('WRONG_SOURCE');
        if (!required.some(item=>item.source===principal && item.event===kind)) return deny('WRONG_EVENT');
        if (occurred <= row.entered || occurred > now || now - occurred > need.maxAgeMs) return deny('EVENT_TIME');
        const inserted = run(`INSERT INTO envelope_event
          (tenant,workflow,subject,request,version,action,kind,event,occurred,observed,source)
          VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant,event) DO NOTHING`,
        subject, request, version, action, kind, event, occurred, now, principal);
        if (inserted.changes !== 1) return deny('DUPLICATE_EVENT');
        return { decision: 'allow', code: 'OBSERVED', expires: row.expires, validThrough: occurred + need.maxAgeMs };
      }
      if (principal !== (edge.actor === 'agent' ? row.agent : row.service)) return deny('WRONG_ACTOR');
      const proofs = [];
      let expired = false;
      for (const part of required) {
        const proof = get(`SELECT event,kind,occurred,observed,source FROM envelope_event WHERE tenant=? AND workflow=?
          AND subject=? AND request=? AND version=? AND action=? AND kind=? AND source=? AND spent=0 AND commit_id IS NULL AND observed IS NOT NULL
          ORDER BY occurred DESC, event LIMIT 1`,subject,request,version,action,part.event,part.source);
        if (!proof) continue;
        if (!time(proof.occurred) || !time(proof.observed) || proof.occurred <= row.entered ||
            proof.occurred > proof.observed || proof.observed > now || now - proof.occurred > need.maxAgeMs) {
          expired = true;
          continue;
        }
        proofs.push({...proof});
        if (need.anyOf) break;
      }
      if (need && proofs.length !== (need.anyOf ? 1 : required.length))
        return deny(expired ? 'EVENT_TIME' : 'EVIDENCE_REQUIRED');
      const id = randomUUID();
      if (guard && guard({ id, action, subject, request, version, actor: edge.actor, now }) !== true)
        return deny('POLICY_DENIED');
      // Events for the next state must follow authorisation, even when a
      // successful guard took time to decide.
      const authorised = guard ? clock() : now;
      if (!time(authorised) || authorised < now) return deny('CLOCK_UNAVAILABLE');
      for (const proof of proofs) {
        const saved = db.prepare(`UPDATE envelope_event SET spent=1,commit_id=?
          WHERE tenant=? AND workflow=? AND event=? AND source=? AND subject=? AND request=?
          AND version=? AND action=? AND kind=? AND occurred=? AND observed=? AND spent=0 AND commit_id IS NULL`)
          .run(id,...scope,proof.event,proof.source,subject,request,version,action,proof.kind,proof.occurred,proof.observed);
        if (saved.changes !== 1) return deny('ALREADY_USED');
      }
      const changed = db.prepare(`UPDATE envelope_case SET state=?,version=version+1,entered=?
        WHERE tenant=? AND workflow=? AND subject=? AND request=? AND version=?`)
        .run(edge.to, authorised, ...scope, subject, request, version);
      if (changed.changes !== 1) return deny('STALE_VERSION');
      const inserted = run('INSERT INTO envelope_commit VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
        subject, request, version, action, principal, row.state, edge.to, proofs[0]?.event ?? null, revision, authorised, id);
      if (inserted.changes !== 1) return deny('STATE_UNAVAILABLE');
      return { decision: 'allow', code: 'COMMITTED', id, state: edge.to, version: version + 1,
        ...(proofs.length ? {evidence:proofs} : {}),
        expires: row.expires, validFrom: authorised, validThrough: need ? Math.min(...proofs.map(p=>p.occurred)) + need.maxAgeMs : undefined };
    });
  }

  return Object.freeze({
    machine, revision, start, bindOperation,
    observe: (source, event) => apply(source, event, true),
    execute: (actor, call) => apply(actor, call, false),
    activate(expected) {
      if (!label(expected) || expected === revision) return false;
      return transact(() => {
        const update = db.prepare('UPDATE envelope_policy SET revision=?,epoch=epoch+1 WHERE tenant=? AND workflow=? AND revision=?')
          .run(revision, ...scope, expected);
        return update.changes === 1 ? { decision: 'allow' } : deny('POLICY_CHANGED');
      }, expected).decision === 'allow';
    },
  });
}
module.exports = Object.freeze({ compile, describe, createRuntime });
