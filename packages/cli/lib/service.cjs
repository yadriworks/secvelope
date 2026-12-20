// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { createGate, loadPolicy, receipts } = require('@yadriworks/ringwall-core');
const { loadState, status, readRuntime, writeRuntime, clearRuntime, policyChanged, rewritePolicy, TALLY, readTallyFile, writeTallyFile, removeTallyFile } = require('./state.cjs');
const decisionClass = require('./decision-class.cjs');
const otlpExporter = require('./otlp-exporter.cjs');
const { buildId } = require('./build-id.cjs');
const approvals = require('./approvals.cjs');
const { holderGone, holderProven, holderFields, holderFieldsValid, removeOwnFile } = require('./lock-holder.cjs');
const { redactErrorText } = require('./redact-error.cjs');
// 256 KiB of tool call plus the request envelope: a normal Write of a large file must reach the gate.
const MAX_BODY = 270336;
// SIGUSR1 opens Node's inspector, which can read the receipt signing key out of the
// service's memory. Node 22.14 and later accept --disable-sigusr1, which turns that
// off; every node process the CLI starts for the service and its gate helpers gets it
// when the running Node knows the flag. An older Node would refuse to start with an
// unknown flag, so there it is left out and the gate's SIGUSR1 command checks are
// the only layer. `supports` is the capability check, injectable for tests.
const DISABLE_SIGUSR1 = '--disable-sigusr1';
function nodeSupports(flag) { return process.allowedNodeEnvironmentFlags.has(flag); }
function nodeArgv(script, args, { supports = nodeSupports } = {}) {
  return [...(supports(DISABLE_SIGUSR1) ? [DISABLE_SIGUSR1] : []), script, ...args];
}
function failure(code) { const error = new Error(code); error.code = code; return error; }
// A service exits on its own after this long without a request (ringwall serve reads
// RINGWALL_SERVE_IDLE_MS through serveIdleMs). The next hook call or ringwall check starts it
// again. Only whole milliseconds from 1 second to 24 hours are accepted: no value turns it off.
const SERVE_IDLE_MS_DEFAULT = 1800000;
const SERVE_IDLE_MS_MIN = 1000;
const SERVE_IDLE_MS_MAX = 86400000;
function idleInRange(value) { return Number.isSafeInteger(value) && value >= SERVE_IDLE_MS_MIN && value <= SERVE_IDLE_MS_MAX; }
function serveIdleMs(env) {
  const raw = env ? env.RINGWALL_SERVE_IDLE_MS : undefined;
  if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) return SERVE_IDLE_MS_DEFAULT;
  const value = Number(raw);
  return idleInRange(value) ? value : SERVE_IDLE_MS_DEFAULT;
}
function reply(response, code, body) {
  if (response.destroyed || response.writableEnded) return;
  response.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', connection: 'close' });
  response.end(`${JSON.stringify(body)}\n`);
}
function bodyJSON(request) {
  return new Promise((resolve, reject) => {
    const chunks = []; let length = 0, settled = false;
    const timer = setTimeout(() => finish(failure('RINGWALL_REQUEST_TIMEOUT')), 3000);
    function finish(error, value) {
      if (settled) return; settled = true; clearTimeout(timer);
      if (error) reject(error); else resolve(value);
    }
    request.on('data', chunk => { length += chunk.length; if (length > MAX_BODY) finish(failure('RINGWALL_REQUEST_TOO_LARGE')); else chunks.push(chunk); });
    request.on('end', () => {
      if (settled) return;
      try {
        const bytes = Buffer.concat(chunks), text = bytes.toString('utf8');
        if (!Buffer.from(text).equals(bytes)) throw failure('RINGWALL_INPUT_INVALID');
        const value = JSON.parse(text);
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw failure('RINGWALL_INPUT_INVALID');
        finish(null, value);
      } catch (_) { finish(failure('RINGWALL_INPUT_INVALID')); }
    });
    request.on('aborted', () => finish(failure('RINGWALL_REQUEST_ABORTED')));
    request.on('error', () => finish(failure('RINGWALL_REQUEST_ABORTED')));
  });
}
function committed(ack, record) {
  return ack && Object.keys(ack).length === 6 && ack.committed === true && ack.eventId === record.decisionId &&
    typeof ack.duplicate === 'boolean' && typeof ack.hash === 'string' && /^[0-9a-f]{64}$/.test(ack.hash) &&
    typeof ack.fileKey === 'string' && /^events-\d{4}-\d{2}-\d{2}\.jsonl$/.test(ack.fileKey) && Number.isSafeInteger(ack.ordinal) && ack.ordinal >= 0;
}
function releaseLock(lock, bootId) {
  try {
    const stat = fs.lstatSync(lock);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (process.platform !== 'win32' && (stat.mode & 0o777) !== 0o600)) return;
    const value = JSON.parse(fs.readFileSync(lock, 'utf8'));
    if (value.bootId === bootId && value.pid === process.pid) fs.unlinkSync(lock);
  } catch (_) { /* Preserve state whose ownership cannot be established. */ }
}
// service.lock as this installation writes it: a private regular file of at most 4096
// bytes holding one JSON object. Anything else (empty or torn by a full disk or a crash,
// another owner, another enrollment) is RINGWALL_SERVICE_LOCK_UNSAFE, never reclaimed.
// Version 1 stays: readers check named keys only, so host and process are additive.
const LOCK_MAX_BYTES = 4096;
function readLockFile(lock) {
  const stat = fs.lstatSync(lock);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (process.platform !== 'win32' && (stat.mode & 0o777) !== 0o600) || stat.size > LOCK_MAX_BYTES ||
      (typeof process.getuid === 'function' && stat.uid !== process.getuid())) throw failure('RINGWALL_SERVICE_LOCK_UNSAFE');
  const fd = fs.openSync(lock, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== stat.dev || opened.ino !== stat.ino) throw failure('RINGWALL_SERVICE_LOCK_UNSAFE');
    const buffer = Buffer.alloc(LOCK_MAX_BYTES + 1);
    let length = 0;
    for (;;) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
      if (length > LOCK_MAX_BYTES) throw failure('RINGWALL_SERVICE_LOCK_UNSAFE');
    }
    return { stat, bytes: Buffer.from(buffer.subarray(0, length)) };
  } finally { fs.closeSync(fd); }
}
function lockValue(state, bytes) {
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch (_) { throw failure('RINGWALL_SERVICE_LOCK_UNSAFE'); }
  if (!value || typeof value !== 'object' || Array.isArray(value) || value.version !== 1 || value.owner !== 'ringwall-cli' || value.enrollmentId !== state.config.enrollmentId ||
      !Number.isInteger(value.pid) || value.pid < 1 || typeof value.bootId !== 'string' || !holderFieldsValid(value)) throw failure('RINGWALL_SERVICE_LOCK_UNSAFE');
  return value;
}
function inspectServiceLock(state) {
  const lock = path.join(state.stateDir, 'service.lock'), { stat, bytes } = readLockFile(lock);
  return { lock, stat, bytes, value: lockValue(state, bytes) };
}
// The lock's record, or null when there is none or it is not one this installation wrote.
function readServiceLock(state) {
  try { return inspectServiceLock(state).value; } catch (_) { return null; }
}
// Who a runtime.json names: the lock's host and identity when the lock names the same boot and pid.
function runtimeHolder(state, runtime) {
  const lock = readServiceLock(state);
  if (lock && lock.bootId === runtime.bootId && lock.pid === runtime.pid) return { pid: runtime.pid, host: lock.host, process: lock.process };
  return { pid: runtime.pid };
}
// Whether a client may send runtime.json's token to its port: the lock names the record's boot and
// pid, and that holder (with the lock's host and identity) is not proven gone.
function runtimeTrusted(state, runtime) {
  const lock = readServiceLock(state);
  if (!lock || lock.bootId !== runtime.bootId || lock.pid !== runtime.pid) return false;
  return !holderGone({ pid: runtime.pid, host: lock.host, process: lock.process });
}
// The same inode and the same bytes: inode numbers are reused right after an unlink.
function sameLock(current, observed) {
  return current.stat.dev === observed.stat.dev && current.stat.ino === observed.stat.ino && current.bytes.equals(observed.bytes);
}
function unchangedLock(observed) {
  try { return sameLock(readLockFile(observed.lock), observed); } catch (_) { return false; }
}
function acquireLock(state, bootId) {
  const lock = path.join(state.stateDir, 'service.lock');
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let fd;
    try { fd = fs.openSync(lock, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600); }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      // A lock released in the meantime is simply tried again.
      let observed, current;
      try { observed = inspectServiceLock(state); } catch (inspection) { if (inspection.code === 'ENOENT') continue; throw inspection; }
      if (!holderGone(observed.value)) throw failure('RINGWALL_SERVICE_ALREADY_RUNNING');
      // The holder is gone: remove exactly the lock that was read, then try again.
      try { current = readLockFile(lock); } catch (inspection) { if (inspection.code === 'ENOENT') continue; throw inspection; }
      if (!sameLock(current, observed)) throw failure('RINGWALL_SERVICE_LOCK_UNSAFE');
      try { fs.unlinkSync(lock); } catch (removal) { if (removal.code !== 'ENOENT') throw removal; }
      continue;
    }
    try {
      fs.writeFileSync(fd, `${JSON.stringify({ version: 1, owner: 'ringwall-cli', enrollmentId: state.config.enrollmentId, bootId, pid: process.pid, ...holderFields() })}\n`);
      fs.fsyncSync(fd);
    } catch (error) {
      // A full disk or a failed sync must not leave an empty or partial lock behind.
      removeOwnFile(fd, lock);
      try { fs.closeSync(fd); } catch (_) { /* the original error is reported */ }
      throw error;
    }
    fs.closeSync(fd);
    return lock;
  }
  throw failure('RINGWALL_SERVICE_ALREADY_RUNNING');
}
// The per-session counts in .ringwall/tally.json (plan D-8). The receipts stay the source of truth:
// a tally.json that is missing, unreadable or not marked complete is rebuilt from the receipt store
// when the service starts, and a write that fails removes the file, so the Stop hook counts from the
// receipts instead of showing numbers that stopped moving. `complete` is false when the rebuild read
// only the newest receipt segments (sessions older than those are not counted).
// A rebuild never holds up readiness: it reads the receipts on a worker thread, through the lock-free
// reader (every segment verified and every record explained, runs.cjs readGateDecisionsLive), so a
// large store neither delays the first /health nor stalls the calls decided meanwhile. Those calls are
// kept in commit order and counted after the rebuilt records, each once (a rebuilt record with the same
// decisionId is the same call). Until the rebuild is done nothing is written, so the Stop hook counts
// from the receipts.
// A read that keeps racing the service's own commits (RECEIPT_LOCK_BUSY: the lock-free reader saw the
// store change on every attempt) is tried again after a pause, up to TALLY_RETRY_MS; any other failure,
// or the last busy one, leaves the tally incomplete for this service's lifetime and writes one line to
// the service log.
async function openTally(loaded, { readDecisions = readDecisionsOffThread, retryMs = TALLY_RETRY_MS, log = logLine } = {}) {
  let saved = null;
  try { saved = readTallyFile(loaded.stateDir, TALLY); } catch (_) { saved = null; }
  let counter = null, complete = false, broken = false, closed = false, pending = null, ready = Promise.resolve(), recorded = 0;
  const save = () => {
    if (broken || closed) return;
    try { writeTallyFile(loaded.stateDir, TALLY, { ...counter.snapshot(), complete }); }
    catch (_) { broken = true; try { removeTallyFile(loaded.stateDir, TALLY); } catch (_) { /* the Stop hook reads the receipts */ } }
  };
  const stop = new AbortController();
  // A pause that a close ends at once.
  const pause = ms => new Promise(resolve => {
    if (stop.signal.aborted) return resolve();
    const timer = setTimeout(done, ms);
    function done() { clearTimeout(timer); stop.signal.removeEventListener('abort', done); resolve(); }
    stop.signal.addEventListener('abort', done, { once: true });
  });
  async function read() {
    for (let attempt = 0; ; attempt += 1) {
      try { return await readDecisions(loaded, { signal: stop.signal }); }
      catch (error) {
        if (closed) return null;
        const code = error && typeof error.code === 'string' ? error.code : 'RECEIPT_UNAVAILABLE';
        if (code !== 'RECEIPT_LOCK_BUSY' || attempt >= retryMs.length) {
          log({ tally: 'incomplete', code, next: 'the Stop hook counts this session from the receipts; the next service start rebuilds the tally' });
          return null;
        }
        await pause(retryMs.at(attempt));
        if (closed) return null;
      }
    }
  }
  if (saved && saved.version === 1 && saved.complete === true) { counter = decisionClass.createCounter(saved); complete = true; save(); }
  else {
    pending = [];
    ready = (async () => {
      const result = await read();
      if (closed) { pending = null; return; }
      try {
        const records = result && Array.isArray(result.records) ? result.records : [];
        counter = decisionClass.countRecords(records); complete = Boolean(result) && result.scope === 'all';
        const rebuilt = new Set(records.map(record => record && record.decisionId));
        for (const record of pending) if (!rebuilt.has(record.decisionId)) counter.add(record);
      } catch (_) {
        // Counts that could not be rebuilt are never written as complete: the Stop hook ignores them.
        counter = decisionClass.createCounter(); complete = false;
      } finally { pending = null; }
      save();
    })().catch(() => { pending = null; });
  }
  return {
    // Settles once a rebuild is done (or at once when tally.json was complete); never rejects.
    ready,
    // Called after the receipt committed; a duplicate acknowledgement is a call already counted.
    record(record, ack) {
      if (closed || (ack && ack.duplicate === true)) return;
      recorded += 1;
      if (pending) { pending.push(record); return; }
      if (!counter) return;
      counter.add(record); save();
    },
    // How many receipts this service has counted (the upload trigger reads it, below).
    recorded: () => recorded,
    // A rebuild still reading gets up to TALLY_CLOSE_WAIT_MS to finish, so its counts are kept; one that
    // takes longer, or any rebuild when `wait` is false (a start that failed), is stopped, and the next
    // start rebuilds again. Nothing is written after this.
    async close({ wait = true } = {}) {
      if (wait && !closed && pending) {
        let timer = null;
        await Promise.race([ready, new Promise(resolve => { timer = setTimeout(resolve, TALLY_CLOSE_WAIT_MS); })]);
        clearTimeout(timer);
      }
      closed = true; stop.abort(); await ready;
    },
  };
}
const TALLY_CLOSE_WAIT_MS = 2000;
// About a minute in all: an agent's calls come in bursts, and a quiet moment lets the read finish.
const TALLY_RETRY_MS = Object.freeze([250, 500, 1000, 2000, 4000, 8000, 15000, 30000]);
// One JSON line on the service's stderr, which `ringwall init` points at .ringwall/service.log.
function logLine(value) { try { process.stderr.write(`${JSON.stringify(value)}\n`); } catch (_) { /* never fails a decision */ } }
// runs.cjs readGateDecisionsLive on a worker thread (lib/tally-worker.cjs). The worker is unreferenced, so
// it never keeps a closing service alive, and an abort terminates it.
const TALLY_WORKER = path.join(__dirname, 'tally-worker.cjs');
function readDecisionsOffThread(loaded, { signal } = {}) {
  return new Promise((resolve, reject) => {
    const { Worker } = require('node:worker_threads');
    let settled = false, worker = null;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener('abort', abort);
      if (worker) worker.terminate().catch(() => {});
      fn(value);
    };
    const abort = () => settle(reject, new Error('the tally rebuild was stopped'));
    if (signal && signal.aborted) return abort();
    worker = new Worker(TALLY_WORKER, { execArgv: [], workerData: { storeDir: loaded.storeDir, streamId: loaded.config.streamId } });
    worker.unref();
    worker.once('message', message => (message && message.ok === true ? settle(resolve, message.value)
      : settle(reject, Object.assign(new Error('the tally rebuild could not read the receipts'), { code: message && typeof message.code === 'string' ? message.code : undefined }))));
    worker.once('error', error => settle(reject, error));
    worker.once('exit', () => settle(reject, new Error('the tally rebuild stopped before it answered')));
    if (signal) signal.addEventListener('abort', abort, { once: true });
  });
}
// ------------------------------------------------------------- upload trigger
// A connected project's service starts a detached `ringwall sync --quiet` (lib/upload.cjs flushDetached)
// at most once every SYNC_INTERVAL_MS, and only while events are pending. It runs on its own timer, every
// SYNC_CHECK_MS, never inside a request: /evaluate signs and answers without touching the uploader, the
// network or a child process. The pending count (lib/upload.cjs uploadStatus) is read only when this
// service has signed something since the last time nothing was pending, and once at start (events left
// from an earlier session); after a start it is read again only once the interval has passed, so a sync
// that could not reach the control plane is retried once a minute, not in a loop. A count that could not
// be made (too many unread segments) is read as pending; an unreadable checkpoint is not (ringwall
// status names it, and a sync would fail the same way).
const SYNC_INTERVAL_MS = 60000;
const SYNC_CHECK_MS = 5000;
function createSyncTrigger(loaded, { recorded = () => 0, intervalMs = SYNC_INTERVAL_MS, now = Date.now,
  connected = () => fs.existsSync(path.join(loaded.stateDir, 'remote.json')),
  pending = async () => {
    const upload = await require('./upload.cjs').uploadStatus(loaded);
    return upload.pending === null ? (upload.state === 'unreadable' ? 0 : Infinity) : upload.pending;
  },
  start = () => require('./upload.cjs').flushDetached(loaded.project) } = {}) {
  let lastStart = null, seen = -1, running = false, starts = 0;
  async function tick() {
    if (running || (lastStart !== null && now() - lastStart < intervalMs) || !connected()) return false;
    const count = recorded();
    if (count === seen) return false;
    running = true;
    try {
      if (!(await pending() > 0)) { seen = count; return false; }
      lastStart = now(); starts += 1;
      return start() === true;
    } catch (_) { return false; } finally { running = false; }
  }
  return { tick, starts: () => starts };
}
// onIdle(error) runs after an idle shutdown's close() has finished (error is null when it succeeded).
async function startService(project, { idleMs = SERVE_IDLE_MS_DEFAULT, onIdle, sync = {} } = {}) {
  const idleLimit = idleInRange(idleMs) ? idleMs : SERVE_IDLE_MS_DEFAULT;
  // The build this service decides with, fixed at start: runtime.json and /health report it.
  const build = buildId();
  const state = await loadState(project), bootId = crypto.randomUUID(), token = crypto.randomBytes(32).toString('hex');
  const priorRuntime = await readRuntime(project);
  if (priorRuntime && !holderGone(runtimeHolder(state, priorRuntime))) throw failure('RINGWALL_SERVICE_ALREADY_RUNNING');
  const lock = acquireLock(state, bootId);
  let writer, server, tally = null, closing = false, closePromise, idleTimer = null, syncTimer = null, lastActivity = Date.now(), readyAt = performance.now();
  const inFlight = new Set();
  try {
    const authority = await receipts.keys.open({ root: state.storeDir, streamId: state.config.streamId });
    writer = receipts.createWriter(authority);
    // Opening alone does not establish that initialized self-test history survived,
    // and readiness must not outrun the writer: check the seals as a commit would.
    // loadState() + writer.check() (not the full status() pipeline) is that same
    // guarantee plus the local state/policy read a commit also depends on;
    // status()'s extra export/verify pass adds no additional safety here.
    await loadState(project); await writer.check();
    tally = await openTally(state);
    const otlp = otlpExporter.createOtlpExporter({ env: process.env });
    async function close() {
      if (closePromise) return closePromise;
      closing = true;
      if (idleTimer) { clearInterval(idleTimer); idleTimer = null; }
      if (syncTimer) { clearInterval(syncTimer); syncTimer = null; }
      closePromise = (async () => {
        const stopped = new Promise(resolve => server.close(resolve));
        server.closeIdleConnections();
        await Promise.allSettled(Array.from(inFlight));
        await otlp.shutdown().catch(() => {});
        await tally.close();
        await writer.close();
        server.closeAllConnections();
        await stopped;
        // Keep runtime published until the old boot has released its lock.
        // startService rejects that live boot, making disappearance the final
        // completion fence for an immediately following init.
        releaseLock(lock, bootId);
        await clearRuntime(project, bootId);
      })();
      return closePromise;
    }
    server = http.createServer((request, response) => {
      let authorized = false;
      const operation = (async () => {
        try {
          const port = server.address().port;
          if (request.headers.host !== `127.0.0.1:${port}` || request.headers.origin !== undefined) return reply(response, 403, { error: 'RINGWALL_ORIGIN_DENIED' });
          const supplied = request.headers.authorization;
          const expected = `Bearer ${token}`;
          if (typeof supplied !== 'string' || supplied.length !== expected.length ||
              !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) return reply(response, 401, { error: 'RINGWALL_AUTH_REQUIRED' });
          authorized = true; lastActivity = Date.now();
          if (closing) return reply(response, 503, { error: 'RINGWALL_SERVICE_STOPPING' });
          if (request.method === 'GET' && request.url === '/health') {
            // The same local-state/policy read and seal-chain rollback check a
            // commit performs, not the full status() pipeline: /health must stay
            // cheap as the open segment grows, and a long-lived writer's own
            // check cache makes a repeat call near-free once nothing has changed.
            await loadState(project); await writer.check();
            // build, and uptimeMs on a monotonic clock from the moment runtime.json named this boot:
            // what a client of another build needs to decide whether to replace this service.
            return reply(response, 200, { ready: true, bootId, enrollmentId: state.config.enrollmentId, streamId: state.config.streamId,
              build, uptimeMs: Math.max(0, Math.floor(performance.now() - readyAt)) });
          }
          if (request.method === 'GET' && request.url === '/status') return reply(response, 200, await status(project, { check: writer.check }));
          if (request.method === 'POST' && request.url === '/stop') {
            reply(response, 200, { stopping: true, bootId });
            setImmediate(() => { close().catch(() => { process.exitCode = 1; }); });
            return;
          }
          if (request.method === 'GET' && request.url === '/export') {
            const bundle = await receipts.exportBundle(authority);
            const verification = receipts.verifyBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId: authority.streamId } });
            if (!verification.valid || !verification.chainVerified) throw failure('RINGWALL_RECEIPTS_INVALID');
            return reply(response, 200, { bundleBase64: bundle.toString('base64'), publicKeys: authority.publicKeys, streamId: authority.streamId, verification });
          }
          if (request.method !== 'POST' || request.url !== '/evaluate') return reply(response, 404, { error: 'RINGWALL_ROUTE_NOT_FOUND' });
          if (request.headers['content-type'] !== 'application/json') return reply(response, 415, { error: 'RINGWALL_CONTENT_TYPE_REQUIRED' });
          const call = await bodyJSON(request);
          if (request.aborted || response.destroyed || closing) return;
          let current = await loadState(project);
          // The policy file must be the one the ringwall CLI last wrote or a person accepted
          // (ringwall policy accept). Any other change, or no usable record, denies every call.
          if (policyChanged(current)) throw failure('POLICY_CHANGED_OUTSIDE_RINGWALL');
          // A rule ringwall allow --for wrote is gone once its time has passed (see expireGrants).
          current = await expireGrants(current);
          const rawToken = typeof request.headers['x-ringwall-approval-token'] === 'string' ? request.headers['x-ringwall-approval-token'].trim() : '';
          const gateInstance = createGate({ policy: current.policy, root: current.project });
          let result = gateInstance.evaluate(call);
          if (result.record.effectiveDecision === 'approval-required' && rawToken) {
            const verified = approvals.verifyAndConsumeToken(current.stateDir, rawToken, { gateTool: call.toolName, inputDigest: result.record.inputDigest });
            if (verified.ok) result = gateInstance.evaluate(call, { approvalGranted: true });
          }
          const ack = await writer.writeDecision(result.record);
          if (!committed(ack, result.record)) throw failure('RINGWALL_COMMIT_FAILED');
          let approval = null;
          if (result.record.effectiveDecision === 'approval-required') {
            const ttlSeconds = current.policy && current.policy.approvals ? current.policy.approvals.ttlSeconds : undefined;
            approval = approvals.recordPending(current.stateDir, {
              decisionId: result.record.decisionId,
              gateTool: result.record.toolName,
              inputDigest: result.record.inputDigest,
              ruleId: result.record.ruleId,
              reason: result.reason,
              receipt: ack.hash,
              ttlSeconds,
            });
            approvals.notifyApprover(current.policy && current.policy.approvals, {
              approvalId: approval.approvalId,
              expiresAt: approval.expiresAt,
              gateTool: result.record.toolName,
              reason: result.reason,
              receipt: ack.hash,
              project: current.project,
            });
          }
          // Best effort: the journal never changes the decision that was just signed.
          try { recordDenial(current.stateDir, journalEntry({ call, record: result.record, ack, policy: current.policy, project: current.project })); } catch (_) { /* not journaled */ }
          tally.record(result.record, ack);
          if (otlp.enabled) {
            otlp.enqueue({
              decision: result.record.effectiveDecision,
              code: (Array.isArray(result.record.reasonCodes) && result.record.reasonCodes[0]) || null,
              ruleId: result.record.ruleId || null,
              receipt: ack.hash,
              owasp: Array.isArray(result.record.owasp) ? result.record.owasp : [],
              session: result.record.sessionId || null,
              agent: result.record.agentId || 'unknown',
              tool: result.record.toolName || null,
              layer: result.record.layer || null,
              mode: result.record.mode || null,
              project: current.project,
              decisionId: result.record.decisionId || null,
              timestamp: result.record.occurredAt || new Date().toISOString(),
            });
          }
          if (!closing) reply(response, 200, { record: result.record, reason: result.reason, receipt: ack, ...(approval ? { approval } : {}) });
        } catch (error) {
          const code = error.code && /^(RINGWALL_|RECEIPT_|GATE_|POLICY_)[A-Z0-9_]+$/.test(error.code) ? error.code : 'RINGWALL_SERVICE_UNAVAILABLE';
          reply(response, code === 'RINGWALL_REQUEST_TOO_LARGE' ? 413 : code === 'POLICY_CHANGED_OUTSIDE_RINGWALL' ? 409 : code === 'RINGWALL_INPUT_INVALID' || code === 'GATE_INPUT_INVALID' ? 400 : 503, { error: code });
        }
      })();
      inFlight.add(operation); operation.finally(() => { inFlight.delete(operation); if (authorized) lastActivity = Date.now(); });
    });
    server.requestTimeout = 5000; server.headersTimeout = 5000; server.keepAliveTimeout = 1000; server.timeout = 5000; server.maxRequestsPerSocket = 100;
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const address = server.address();
    await writeRuntime(project, { port: address.port, pid: process.pid, bootId, token, build });
    readyAt = performance.now();
    // The idle clock starts once the service is reachable. The check runs at least every second (a
    // quarter of the limit when that is shorter), so an idle service closes within idleMs + 1 s.
    lastActivity = Date.now();
    idleTimer = setInterval(() => {
      if (closing || inFlight.size > 0 || Date.now() - lastActivity < idleLimit) return;
      close().then(() => { if (onIdle) onIdle(null); }, error => { if (onIdle) onIdle(error); });
    }, Math.min(1000, Math.max(100, Math.floor(idleLimit / 4))));
    idleTimer.unref();
    // The upload trigger (above): its own timer, unref'd, so it neither keeps the service up nor counts as activity.
    const trigger = createSyncTrigger(state, { ...sync, recorded: tally.recorded });
    syncTimer = setInterval(() => { if (!closing) trigger.tick().catch(() => {}); }, Number.isSafeInteger(sync.checkMs) && sync.checkMs > 0 ? sync.checkMs : SYNC_CHECK_MS);
    syncTimer.unref();
    return { server, close, address: `http://127.0.0.1:${address.port}`, bootId, idleMs: idleLimit };
  } catch (error) {
    if (server && server.listening) await new Promise(resolve => server.close(resolve));
    if (tally) await tally.close({ wait: false });
    if (writer) await writer.close();
    releaseLock(lock, bootId); throw error;
  }
}
// ------------------------------------------------------------- denial journal
// A receipt records the tool, the decision, the rule and an input digest, never the path, command or
// URL, so `ringwall allow RECEIPT` could not tell what a denied call targeted. The service therefore
// keeps a small, redacted journal of its own denials (and audit-mode would-denies), keyed by receipt
// hash: .ringwall/reports/denials.json, a private 0600 file in a 0700 folder, at most JOURNAL_MAX_ENTRIES
// entries and JOURNAL_MAX_BYTES bytes, none older than 7 days. It lives under .ringwall, which every
// shipped policy denies to agents for reads and writes. An entry holds only what a proposal needs: the
// tool, the rule (reason code, rule id, pointer and the pattern there) and the canonical target: a
// project-relative path (or, outside the project, the canonical absolute path, which allow needs to name
// the folder that holds it), a command, scheme://host/path of a URL (no query, no user information), or
// the tool name. A command the redactor would change (a credential in it), or a target longer than
// TARGET_MAX, is kept only redacted and flagged, so allow can explain it but never turns it into a rule.
// Control and bidirectional characters are kept as they are: every display shows them as visible escapes
// (lib/render-safe.cjs) and allow refuses to name such a target in a rule. Ringwall's own probe sessions
// are not recorded.
// Writing it is best effort: a journal that cannot be written never changes a decision.
const REPORTS = 'reports';
const JOURNAL_FILE = 'denials.json';
const GRANTS_FILE = 'allow-grants.json';
const JOURNAL_MAX_ENTRIES = 256;
const JOURNAL_MAX_BYTES = 262144;
const GRANTS_MAX_BYTES = 65536;
const JOURNAL_RETENTION_MS = 7 * 86400000;
const TARGET_MAX = 1024;
const RECEIPT_HASH = /^[0-9a-f]{64}$/;
const FILE_TOOLS = new Map([['Read', ['file_path', 'read']], ['Write', ['file_path', 'write']], ['Edit', ['file_path', 'write']], ['MultiEdit', ['file_path', 'write']], ['NotebookEdit', ['notebook_path', 'write']]]);
const CONTROL_RUNS = new RegExp('[\\u0000-\\u001f\\u007f]+', 'g');
function isPlainObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function ownUid() { return typeof process.getuid === 'function' ? process.getuid() : null; }
function privateDirectory(stateDir, { create = false } = {}) {
  const directory = path.join(stateDir, REPORTS);
  if (create) { try { fs.mkdirSync(directory, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; } }
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || (ownUid() !== null && stat.uid !== ownUid()) || (process.platform !== 'win32' && (stat.mode & 0o077) !== 0)) throw failure('RINGWALL_STATE_UNSAFE');
  return directory;
}
// Where the denial journal is kept (ringwall remove deletes it).
function journalFile(stateDir) { return path.join(stateDir, REPORTS, JOURNAL_FILE); }
// The parsed file, null when there is none, or RINGWALL_STATE_UNSAFE / RINGWALL_STATE_INVALID.
function readPrivateJSON(file, maximum) {
  let stat;
  try { stat = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (ownUid() !== null && stat.uid !== ownUid()) || (process.platform !== 'win32' && (stat.mode & 0o077) !== 0)) throw failure('RINGWALL_STATE_UNSAFE');
  if (stat.size > maximum) throw failure('RINGWALL_STATE_INVALID');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== stat.dev || opened.ino !== stat.ino) throw failure('RINGWALL_STATE_UNSAFE');
    const buffer = Buffer.alloc(maximum + 1); let length = 0;
    for (;;) { const count = fs.readSync(fd, buffer, length, buffer.length - length, null); if (count === 0) break; length += count; if (length > maximum) throw failure('RINGWALL_STATE_INVALID'); }
    try { return JSON.parse(buffer.subarray(0, length).toString('utf8')); } catch (_) { throw failure('RINGWALL_STATE_INVALID'); }
  } finally { fs.closeSync(fd); }
}
// Written whole to a private temporary name and renamed over the file: a reader sees the old or the new file.
function writePrivateJSON(directory, name, value) {
  const file = path.join(directory, name), temporary = path.join(directory, `.${name}.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, `${JSON.stringify(value)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try { fs.renameSync(temporary, file); } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}
function pathTarget(value, project, access, search = false) {
  const absolute = path.resolve(project, value);
  let resolved;
  try { resolved = fs.realpathSync.native(absolute); }
  catch (_) { try { resolved = path.join(fs.realpathSync.native(path.dirname(absolute)), path.basename(absolute)); } catch (__) { resolved = absolute; } }
  const relative = path.relative(project, resolved);
  if (relative === '' && !search) return { kind: 'path', access, value: null, outside: false, redacted: true };
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    if (resolved.length > TARGET_MAX) return { kind: 'path', access, value: null, outside: true, redacted: true };
    return { kind: 'path', access, value: resolved, outside: true, ...(search ? { search: true } : {}) };
  }
  const shown = relative === '' ? '.' : relative.split(path.sep).join('/');
  if (shown.length > TARGET_MAX) return { kind: 'path', access, value: null, outside: false, redacted: true };
  return { kind: 'path', access, value: shown, ...(search ? { search: true } : {}) };
}
function commandTarget(command) {
  // The redactor also turns control characters into spaces; only a credential it masks makes the command redacted.
  const redacted = redactErrorText(command, { maxLen: TARGET_MAX + 1 });
  if (command.length > TARGET_MAX || redacted !== command.replace(CONTROL_RUNS, ' ')) return { kind: 'command', value: redactErrorText(command, { maxLen: 160 }), redacted: true };
  return { kind: 'command', value: command };
}
function urlTarget(value) {
  let url;
  try { url = new URL(value); } catch (_) { return { kind: 'url', value: null, redacted: true }; }
  if (!['http:', 'https:'].includes(url.protocol) || !url.host) return { kind: 'url', value: null, redacted: true };
  const shown = `${url.protocol}//${url.host}${url.pathname}`;
  if (shown.length > TARGET_MAX || redactErrorText(shown, { maxLen: TARGET_MAX + 1 }) !== shown.replace(CONTROL_RUNS, ' ')) return { kind: 'url', value: null, redacted: true };
  return { kind: 'url', value: shown, asWritten: shown === value, ...(url.search || url.hash ? { query: true } : {}), ...(url.username || url.password ? { userinfo: true } : {}) };
}
// What a denied call targeted, as the proposer needs it; null when the input has no usable target.
function journalTarget(call, project) {
  const input = new Map(Object.entries(isPlainObject(call.toolInput) ? call.toolInput : {}));
  const text = key => { const value = input.get(key); return typeof value === 'string' && value ? value : null; };
  const file = FILE_TOOLS.get(call.toolName);
  if (file) return text(file.at(0)) === null ? null : pathTarget(text(file.at(0)), project, file.at(1));
  if (call.toolName === 'Grep' || call.toolName === 'Glob') return pathTarget(text('path') || project, project, 'read', true);
  if (call.toolName === 'Bash') return text('command') === null ? null : commandTarget(text('command'));
  if (call.toolName === 'WebFetch') return text('url') === null ? null : urlTarget(text('url'));
  return { kind: 'tool', value: call.toolName };
}
// The string a JSON pointer names in the policy, or null.
function policyString(policy, pointer) {
  if (typeof pointer !== 'string' || !pointer.startsWith('/')) return null;
  let value = policy;
  for (const part of pointer.split('/').slice(1)) {
    if (value === null || typeof value !== 'object') return null;
    value = new Map(Object.entries(value)).get(part.replaceAll('~1', '/').replaceAll('~0', '~'));
  }
  return typeof value === 'string' ? value : null;
}
function freshEntries(journal, now) {
  const entries = isPlainObject(journal) && journal.version === 1 && Array.isArray(journal.entries) ? journal.entries : [];
  return entries.filter(entry => isPlainObject(entry) && typeof entry.receipt === 'string' && RECEIPT_HASH.test(entry.receipt) &&
    typeof entry.at === 'string' && now - Date.parse(entry.at) < JOURNAL_RETENTION_MS && now - Date.parse(entry.at) > -JOURNAL_RETENTION_MS);
}
// Newest last; the oldest entries go first when the journal is over either bound.
function boundedJournal(entries) {
  let kept = entries.slice(-JOURNAL_MAX_ENTRIES);
  while (kept.length > 1 && Buffer.byteLength(JSON.stringify({ version: 1, entries: kept })) > JOURNAL_MAX_BYTES - 1024) kept = kept.slice(Math.ceil(kept.length / 8));
  return { version: 1, entries: kept };
}
function journalEntry({ call, record, ack, policy, project, now = Date.now() }) {
  if (!record || record.originalDecision !== 'deny' || !ack || !RECEIPT_HASH.test(String(ack.hash))) return null;
  if (typeof record.sessionId === 'string' && record.sessionId.startsWith('ringwall-')) return null;
  const reasonCodes = Array.isArray(record.reasonCodes) ? record.reasonCodes.filter(code => typeof code === 'string') : [];
  return { receipt: ack.hash, decisionId: record.decisionId, sessionId: record.sessionId, at: new Date(now).toISOString(), toolName: record.toolName,
    mode: record.mode, effectiveDecision: record.effectiveDecision, reasonCode: reasonCodes.at(0) || null, ruleId: record.ruleId, layer: record.layer,
    policyPointer: record.policyPointer, pattern: policyString(policy, record.policyPointer), policyDigest: record.policyDigest, target: journalTarget(call, project) };
}
function recordDenial(stateDir, entry, now = Date.now()) {
  if (!entry) return false;
  const directory = privateDirectory(stateDir, { create: true }), file = path.join(directory, JOURNAL_FILE);
  let journal = null;
  try { journal = readPrivateJSON(file, JOURNAL_MAX_BYTES); } catch (error) { if (error.code !== 'RINGWALL_STATE_INVALID') throw error; }
  const entries = freshEntries(journal, now).filter(item => item.receipt !== entry.receipt);
  writePrivateJSON(directory, JOURNAL_FILE, boundedJournal([...entries, entry]));
  return true;
}
// The entries whose receipt hash starts with `prefix` (lower-case hex), newest first.
function findDenials(stateDir, prefix, now = Date.now()) {
  let journal;
  try { journal = readPrivateJSON(path.join(privateDirectory(stateDir), JOURNAL_FILE), JOURNAL_MAX_BYTES); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  return freshEntries(journal, now).filter(entry => entry.receipt.startsWith(prefix)).reverse();
}
// Marks one entry lifted (ringwall allow accepted a rule for it), so a second allow says so.
function markDenialLifted(stateDir, receipt, liftedAt, now = Date.now()) {
  const directory = privateDirectory(stateDir), journal = readPrivateJSON(path.join(directory, JOURNAL_FILE), JOURNAL_MAX_BYTES);
  const entries = freshEntries(journal, now).map(entry => entry.receipt === receipt ? { ...entry, liftedAt } : entry);
  writePrivateJSON(directory, JOURNAL_FILE, boundedJournal(entries));
}

// --------------------------------------------------------------- allow grants
// A rule `ringwall allow --for DURATION` writes is listed in .ringwall/reports/allow-grants.json with its
// expiry: the policy edits it made, as { op: 'add' | 'remove', pointer, value } on a list of rule strings.
// Every /evaluate builds its gate from the policy with the edits of each grant whose time has passed
// undone (an added entry is removed, a removed deny entry is put back), so an expired rule never decides a
// call. It also removes them from the file through the same policy rewrite the CLI uses; undoing only
// tightens the policy, so no person is needed. When the file cannot be rewritten right now (another
// command holds the policy lock), the gate still decides without the expired rules and the next call
// tries the rewrite again. A grants file that cannot be read refuses the call.
function partsOf(pointer) { return pointer.split('/').slice(1).map(part => part.replaceAll('~1', '/').replaceAll('~0', '~')); }
function valueAt(value, parts) {
  let current = value;
  for (const part of parts) { if (!isPlainObject(current)) return undefined; current = new Map(Object.entries(current)).get(part); }
  return current;
}
function withValueAt(value, parts, leaf) {
  if (!parts.length) return leaf;
  const entries = new Map(Object.entries(isPlainObject(value) ? value : {}));
  entries.set(parts.at(0), withValueAt(entries.get(parts.at(0)), parts.slice(1), leaf));
  return Object.fromEntries(entries);
}
// The policy (as written in the file) with each edit applied; a list a pointer names is created when missing.
function applyPolicyEdits(policy, edits) {
  let next = policy;
  for (const edit of edits) {
    const parts = partsOf(edit.pointer), current = valueAt(next, parts);
    if (current !== undefined && !Array.isArray(current)) throw failure('RINGWALL_STATE_INVALID');
    const list = Array.isArray(current) ? current : [];
    if (edit.op === 'add' && !list.includes(edit.value)) next = withValueAt(next, parts, [...list, edit.value]);
    if (edit.op === 'remove' && list.includes(edit.value)) next = withValueAt(next, parts, list.filter(item => item !== edit.value));
  }
  return next;
}
function undoEdits(edits) { return edits.slice().reverse().map(edit => ({ ...edit, op: edit.op === 'add' ? 'remove' : 'add' })); }
function validEdit(edit) {
  return isPlainObject(edit) && ['add', 'remove'].includes(edit.op) && typeof edit.pointer === 'string' && /^(\/[A-Za-z]+){2,3}$/.test(edit.pointer) && typeof edit.value === 'string';
}
function readGrants(stateDir) {
  // Every /evaluate asks: with no grants file (the usual case) nothing else is read or checked.
  try { fs.lstatSync(path.join(stateDir, REPORTS, GRANTS_FILE)); } catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  let grants;
  try { grants = readPrivateJSON(path.join(privateDirectory(stateDir), GRANTS_FILE), GRANTS_MAX_BYTES); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  if (grants === null) return [];
  if (!isPlainObject(grants) || grants.version !== 1 || !Array.isArray(grants.grants)) throw failure('RINGWALL_STATE_INVALID');
  return grants.grants.filter(grant => isPlainObject(grant) && typeof grant.expiresAt === 'string' && Number.isFinite(Date.parse(grant.expiresAt)) &&
    Array.isArray(grant.edits) && grant.edits.every(validEdit));
}
function addGrant(stateDir, grant) {
  const directory = privateDirectory(stateDir, { create: true });
  const grants = [...readGrants(stateDir), grant];
  if (Buffer.byteLength(JSON.stringify({ version: 1, grants })) > GRANTS_MAX_BYTES) throw failure('RINGWALL_STATE_INVALID');
  writePrivateJSON(directory, GRANTS_FILE, { version: 1, grants });
}
// Undoes every grant whose expiry has passed; returns the state to decide with (reloaded after a rewrite).
async function expireGrants(loaded, now = Date.now(), { rewrite = rewritePolicy } = {}) {
  const grants = readGrants(loaded.stateDir), due = grants.filter(grant => Date.parse(grant.expiresAt) <= now);
  if (!due.length) return loaded;
  const undo = due.flatMap(grant => undoEdits(grant.edits));
  try {
    rewrite(loaded, policy => {
      const next = applyPolicyEdits(policy, undo);
      return JSON.stringify(next) === JSON.stringify(policy) ? null : next;
    }, 'allow-expired');
  } catch (error) {
    if (error.code !== 'RINGWALL_POLICY_LOCK_BUSY') throw error;
    return { ...loaded, policy: withoutExpired(loaded, undo) };
  }
  writePrivateJSON(privateDirectory(loaded.stateDir), GRANTS_FILE, { version: 1, grants: grants.filter(grant => !due.includes(grant)) });
  return loadState(loaded.project);
}
// The loaded policy with the expired edits undone in memory (the file is left as it is).
function withoutExpired(loaded, undo) {
  const raw = JSON.parse(fs.readFileSync(path.join(loaded.stateDir, 'policy.json'), 'utf8'));
  return loadPolicy(applyPolicyEdits(raw, undo));
}

// A decision is asked only of a service of this process's own build: /evaluate refuses, before
// anything is sent, when runtime.json names another build or none (a service from before builds
// were reported). The caller replaces that service (bin/ringwall.cjs ensureService) and asks again.
async function requestService(project, route, { method = 'GET', body, headers: extraHeaders, timeoutMs = 8000 } = {}) {
  if (!['/health', '/status', '/evaluate', '/export', '/stop'].includes(route)) throw failure('RINGWALL_ROUTE_NOT_FOUND');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 8000) throw failure('RINGWALL_REQUEST_TIMEOUT_INVALID');
  const runtime = await readRuntime(project);
  if (!runtime) throw failure('RINGWALL_SERVICE_NOT_RUNNING');
  // A runtime.json is asked only while service.lock names its boot and pid: a service takes the lock
  // before it writes runtime.json and releases it only after its server has closed, so a record the
  // lock does not name is no running service's. That is also the state while a fresh service replaces
  // a stale record: it has already replaced the stale lock but not yet runtime.json, and the stale
  // record's PID alone (another container's numbering) can name a live process here. A record whose
  // holder is proven gone (its process no longer exists, or it was written in another container: an
  // image built after `ringwall init`) is not running either. In both cases the token is never sent
  // anywhere, since whatever listens on that port now is not that service, and the next start
  // replaces the record (startService). The error is marked, so ringwall stop keeps its own contract
  // for such a record (stopService, below).
  if (!runtimeTrusted(await loadState(project, { requirePolicy: false }), runtime)) { const gone = failure('RINGWALL_SERVICE_NOT_RUNNING'); gone.holderGone = true; throw gone; }
  if (route === '/evaluate' && runtime.build !== buildId()) throw failure('RINGWALL_SERVICE_BUILD_MISMATCH');
  return new Promise((resolve, reject) => {
    const encoded = body === undefined ? null : Buffer.from(JSON.stringify(body));
    if (encoded && encoded.length > MAX_BODY) return reject(failure('RINGWALL_REQUEST_TOO_LARGE'));
    const headers = { authorization: `Bearer ${runtime.token}`, host: `127.0.0.1:${runtime.port}`, ...(extraHeaders && typeof extraHeaders === 'object' ? extraHeaders : {}) };
    if (encoded) { headers['content-type'] = 'application/json'; headers['content-length'] = encoded.length; }
    let timer, request, settled = false;
    function finish(error, value) {
      if (settled) return; settled = true; clearTimeout(timer);
      if (error) { if (request) request.destroy(); reject(error); } else resolve(value);
    }
    request = http.request({ host: '127.0.0.1', port: runtime.port, path: route, method, headers, agent: false }, response => {
      const chunks = []; let length = 0;
      response.on('data', chunk => {
        length += chunk.length;
        if (length > 16777216) { finish(failure('RINGWALL_RESPONSE_TOO_LARGE')); response.destroy(); } else chunks.push(chunk);
      });
      response.on('end', () => {
        if (settled) return;
        try {
          const bytes = Buffer.concat(chunks), text = bytes.toString('utf8');
          if (!Buffer.from(text).equals(bytes)) throw failure('RINGWALL_RESPONSE_INVALID');
          const value = JSON.parse(text);
          if (!value || typeof value !== 'object' || Array.isArray(value)) throw failure('RINGWALL_RESPONSE_INVALID');
          if (response.statusCode !== 200) throw failure(value.error && /^(RINGWALL_|RECEIPT_|GATE_|POLICY_)[A-Z0-9_]+$/.test(value.error) ? value.error : 'RINGWALL_SERVICE_UNAVAILABLE');
          // A format 1 runtime.json comes from a service that reports no build; any other pairing is not the service runtime.json names.
          if (route === '/health' && (value.bootId !== runtime.bootId || value.enrollmentId !== runtime.enrollmentId ||
              (value.build === undefined ? null : value.build) !== runtime.build)) throw failure('RINGWALL_SERVICE_IDENTITY_MISMATCH');
          finish(null, value);
        } catch (error) { finish(error.code ? error : failure('RINGWALL_RESPONSE_INVALID')); }
      });
      response.on('error', () => finish(failure('RINGWALL_SERVICE_UNAVAILABLE')));
      response.on('aborted', () => finish(failure('RINGWALL_SERVICE_UNAVAILABLE')));
    });
    timer = setTimeout(() => finish(failure('RINGWALL_SERVICE_TIMEOUT')), timeoutMs);
    request.on('error', () => finish(failure('RINGWALL_SERVICE_UNAVAILABLE')));
    request.end(encoded);
  });
}
// When a client of build `own` may replace the running service its /health describes:
//   'keep'    the service runs this build;
//   'replace' it reports no build (it predates build reporting), or another build and has been ready
//             for at least minAgeMs;
//   'busy'    another build, ready for less than minAgeMs: the call is refused as recoverable
//             (RINGWALL_SERVICE_BUILD_BUSY) and the service is left running.
// Two installs of different builds calling into one project therefore replace each other at most once
// per minAgeMs, never on every call, and neither waits on the other's restart. A client restarts the
// service at most once per call: a fresh service that still reports another build (another client
// started its own first) refuses the call with RINGWALL_SERVICE_BUILD_MISMATCH instead of looping.
const REPLACE_MIN_AGE_MS = 2000;
function replacement(health, own, { minAgeMs = REPLACE_MIN_AGE_MS } = {}) {
  const build = health && typeof health.build === 'string' ? health.build : null;
  if (build === own) return 'keep';
  if (build === null) return 'replace';
  return Number.isSafeInteger(health.uptimeMs) && health.uptimeMs >= minAgeMs ? 'replace' : 'busy';
}
// A service whose /stop cannot be reached may be one that was killed (kill -9, OOM, power
// loss). Its runtime.json and service.lock are cleared only when the lock names the same boot
// and pid and records an identity on this host that is proven gone: never a live, hung
// service, never one in another PID namespace or on another host, never a legacy lock.
// With { unrecorded: true } (relocate) a lock that recorded no identity, on this host or
// naming none, is cleared too when its PID no longer exists (see holderGone).
// Returns { bootId } when it cleared that service, else null.
async function clearStaleService(project, runtime, { unrecorded = false } = {}) {
  try {
    const state = await loadState(project, { requirePolicy: false });
    const observed = inspectServiceLock(state);
    if (observed.value.bootId !== runtime.bootId || observed.value.pid !== runtime.pid) return null;
    if (!holderGone({ pid: runtime.pid, host: observed.value.host, process: observed.value.process }, { strict: true, unrecorded })) return null;
    await clearRuntime(project, runtime.bootId);
    try { if (unchangedLock(observed)) fs.unlinkSync(observed.lock); } catch (_) { /* removed or replaced meanwhile: not this lock */ }
    return { bootId: runtime.bootId };
  } catch (_) { return null; }
}
// Stops the running service the way `ringwall stop` always has: an authenticated POST /stop, then a
// wait until that boot has removed its runtime.json. A boot whose process exited without removing it
// (an older CLI generation can) has the record removed here, by its bootId only. With bootId, only
// that boot is stopped: if runtime.json already names another one, nothing is sent. Once the record is
// gone the process has released its lock as well; a short, bounded wait for its exit follows, so a
// replacement does not overlap it, and a process slow to exit holds nothing a new service needs.
// A service whose lock names the same boot and pid as runtime.json and whose recorded identity shows
// that PID is still the process that wrote the lock (see holderProven); false whenever this is unknown.
async function serviceProven(project, runtime) {
  try {
    const state = await loadState(project, { requirePolicy: false });
    const lock = inspectServiceLock(state).value;
    return lock.bootId === runtime.bootId && lock.pid === runtime.pid && holderProven({ pid: lock.pid, host: lock.host, process: lock.process });
  } catch (_) { return false; }
}
async function stopService(project, { bootId, deadlineMs = 8000, unrecorded = false } = {}) {
  const before = await readRuntime(project);
  if (!before) throw failure('RINGWALL_SERVICE_NOT_RUNNING');
  if (bootId !== undefined && before.bootId !== bootId) return { stopped: false, bootId: before.bootId };
  const state = await loadState(project, { requirePolicy: false });
  // Read while the service still holds its lock, so the wait below can use its identity.
  const holder = runtimeHolder(state, before);
  let stopped;
  try { stopped = await requestService(project, '/stop', { method: 'POST', body: {} }); }
  catch (error) {
    const stale = await clearStaleService(project, before, { unrecorded });
    if (stale) return { stopped: true, bootId: stale.bootId, stale: true };
    // A record whose holder is gone but that stop may not clear (another PID namespace or another
    // host: the strict rule of clearStaleService) is left as it is and reported unavailable, as when
    // its port does not answer; stop never disowns it. Its token was not sent anywhere.
    if (error.holderGone) throw failure('RINGWALL_SERVICE_UNAVAILABLE');
    throw error;
  }
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    const runtime = await readRuntime(project);
    if (!runtime || runtime.bootId !== stopped.bootId) {
      const exitBy = Math.min(deadline, Date.now() + 2000);
      while (before.bootId === stopped.bootId && Date.now() < exitBy) {
        if (holderGone(holder)) break;
        await new Promise(resolve => setTimeout(resolve, 20));
      }
      return { stopped: true, bootId: stopped.bootId };
    }
    // A previous CLI generation can finish shutdown but fail to remove newer
    // state metadata. Reclaim only the authenticated boot after its process is gone.
    if (holderGone(runtimeHolder(state, runtime))) { await clearRuntime(project, stopped.bootId); continue; }
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw failure('E_SERVICE_STOP');
}
module.exports = { startService, openTally, createSyncTrigger, SYNC_INTERVAL_MS, SYNC_CHECK_MS, requestService, stopService, clearStaleService, serviceProven, readServiceLock, runtimeHolder, runtimeTrusted, replacement, REPLACE_MIN_AGE_MS, nodeArgv, serveIdleMs, SERVE_IDLE_MS_DEFAULT, DISABLE_SIGUSR1, MAX_BODY,
  journalEntry, journalTarget, recordDenial, findDenials, markDenialLifted, applyPolicyEdits, undoEdits, readGrants, addGrant, expireGrants,
  journalFile, JOURNAL_FILE, GRANTS_FILE, JOURNAL_MAX_ENTRIES, JOURNAL_MAX_BYTES, JOURNAL_RETENTION_MS };
