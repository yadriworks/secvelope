// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The decision uploader behind `ringwall sync`: metadata about the project's signed gate decisions
// (event 'ringwall.decision.v1') is sent to the connected control plane through POST /v1/audit.
//
// What leaves the machine is built field by field from the verified decision record (an allow-list
// mapper, mapDecision below): ids, the tool name, the decision, mode, rule, layer, up to three reason
// codes, hash prefixes and display labels. The record's inputDigest is never read, and tool arguments,
// paths, commands, URLs, file contents and reason text are never in a record to begin with.
// The one place a record's inputDigest is read is the proxy and hook pairing in stage (below): the
// digest is compared in memory, to send one event per MCP call, and is never copied into an event.
//
// How a flush runs (one at a time per project: .ringwall/upload/flush.lock):
//   1. stage   read the signed receipts after the checkpoint's read position (receipts.readSegment,
//              verified rows only), map each new decision to an event and roll the allows up per
//              (sessionId, toolName); the new events and the new read position are written to
//              .ringwall/upload/checkpoint.json in one atomic replace, so a rollup's count is frozen
//              before it is ever sent and a resend is always byte-for-byte the same event.
//   2. deliver send the pending events in batches; the queue advances only over the contiguous prefix
//              the server acknowledged (committed, or duplicate: already stored with the same fields).
//              Events the server refuses for good (retryable:false) are parked in
//              .ringwall/upload/parked.jsonl and counted, never retried. Everything else is retried
//              with exponential backoff, jitter and Retry-After, within a bounded number of attempts;
//              what is left stays pending for the next sync. Nothing pending is ever dropped.
// The hook never waits for any of this: flushDetached starts `ringwall sync --quiet` as a detached
// process with its output ignored.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { receipts } = require('@yadriworks/ringwall-core');
const state = require('./state.cjs');
const lockHolder = require('./lock-holder.cjs');
const decisionClass = require('./decision-class.cjs');

const OWNER = 'ringwall-cli';
const UPLOAD_DIR = 'upload';
const CHECKPOINT = 'checkpoint.json';
const PARKED = 'parked.jsonl';
const LOCK = 'flush.lock';
const SHOWN_FILES = Object.freeze({ checkpoint: '.ringwall/upload/checkpoint.json', parked: '.ringwall/upload/parked.jsonl' });
const TOOL_INPUT_MAX = 480;
const BATCH_MIN = 25, BATCH_MAX = 50;
// At most this many staged, unacknowledged events; staging waits while the queue is full, so an
// outage of any length costs a bounded checkpoint, and the receipts themselves stay in the store.
const PENDING_MAX = 500;
const STAGE_ROWS_MAX = 5000;
const ROUNDS_MAX = 20;
// A per-event retryable error the server keeps returning parks the event after this many tries.
// Transport failures (the server unreachable) never count towards it.
const EVENT_RETRY_LIMIT = 20;
const CHECKPOINT_MAX = 4 * 1024 * 1024;
const STALE_UNREADABLE_LOCK_MS = 10 * 60 * 1000;
const DEFAULT_RETRY = Object.freeze({ attempts: 5, baseMs: 500, maxMs: 8000, deadlineMs: 30000 });
const ROLLUP_TOOL = 'ringwall.session';
const DECISIONS = new Set(['allow', 'deny', 'would-deny', 'refused', 'policy-change', 'lifecycle', 'rollup']);
const LIFECYCLE_TYPES = new Set(['connected', 'disconnected', 'removed', 'session-start']);
const RECORD_DECISIONS = new Set(['allow', 'deny']);
const MODES = new Set(['frozen', 'enforce', 'audit', 'shadow', 'dry-run']);
const EVENT_KEYS = ['eventId', 'agentId', 'toolName', 'decision', 'sessionId', 'timestamp', 'toolInput'];
const TOOL_INPUT_ORDER = ['v', 'k', 'od', 'ed', 'm', 'r', 'l', 'c', 'rc', 'pd', 'dev', 'dvc', 'prj', 'n', 't'];
// Dropped in this order if a toolInput would ever exceed TOOL_INPUT_MAX bytes (the fields' own bounds
// keep every real record well under it; this is the guarantee, not the expected path).
const TOOL_INPUT_SHED = ['c', 'l', 'r', 'pd', 'rc'];
const EVENT_ID_RE = /^[a-zA-Z0-9_.:-]{1,128}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const CODE_RE = /^[A-Z][A-Z0-9_]{0,47}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const LABEL_RE = /^[A-Za-z0-9._-]{1,32}$/;
const AGENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}[a-zA-Z0-9]$/;

function failure(code) { const error = new Error(code); error.code = code; return error; }
function sha256(text) { return crypto.createHash('sha256').update(text).digest('hex'); }
function delay(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

// ------------------------------------------------------------------ mapping

function idOf(value, max) { return typeof value === 'string' && value.length <= max && ID_RE.test(value) ? value : undefined; }
function memberOf(value, set) { return typeof value === 'string' && set.has(value) ? value : undefined; }
function hexPrefix(value, length) { return typeof value === 'string' && HEX64_RE.test(value) ? value.slice(0, length) : undefined; }
function labelOf(value) { return typeof value === 'string' && LABEL_RE.test(value) ? value : undefined; }
function isTimestamp(value) {
  if (typeof value !== 'string' || value.length > 40) return false;
  const at = new Date(value);
  return !Number.isNaN(at.getTime()) && at.toISOString() === value;
}
function isToolName(value) {
  return typeof value === 'string' && value.length >= 1 && value.length <= 128 && value.isWellFormed() && !/[\x00-\x1f\x7f-\x9f]/.test(value);
}

// The labels every event carries: the developer alias stored with the connection (omitted when the
// connection has none), and device and project labels that default to short hashes, never to the
// host name or the folder path themselves.
function resolveLabels(labels, projectRoot, hostname = os.hostname()) {
  const given = labels && typeof labels === 'object' ? labels : {};
  return Object.freeze({
    developer: labelOf(given.developer),
    device: labelOf(given.device) || `device-${sha256(hostname).slice(0, 8)}`,
    project: labelOf(given.project) || `project-${sha256(projectRoot).slice(0, 8)}`,
  });
}

// toolInput: compact JSON, keys in TOOL_INPUT_ORDER, absent fields omitted, at most 480 bytes.
function compactToolInput(fields) {
  const shed = new Set(), given = new Map(Object.entries(fields));
  const render = () => JSON.stringify(Object.fromEntries(TOOL_INPUT_ORDER
    .filter(key => !shed.has(key) && given.get(key) !== undefined).map(key => [key, given.get(key)])));
  let text = render();
  for (const key of TOOL_INPUT_SHED) {
    if (Buffer.byteLength(text, 'utf8') <= TOOL_INPUT_MAX) break;
    shed.add(key);
    text = render();
  }
  return text;
}

// Ringwall's own session ids (self-tests). Required here, not at the top: claude-hook.cjs is the one
// place that lists them, and a hook that later requires this module must not form a require cycle.
function isSelfTestSession(sessionId) { return require('./claude-hook.cjs').isSelfTestSession(sessionId); }

// What a verified decision record becomes: an event decision string, 'allow' (rolled up) or null
// (not uploaded: Ringwall's own self-test probes).
//   layer 'cli'                   policy-change (a record Ringwall's CLI writes about the project's
//                                 own state, such as `ringwall relocate` rewriting the policy grants)
//   effective deny, mode audit    refused (a hard denial that audit mode does not downgrade)
//   effective deny, other modes   deny
//   original deny, effective allow  would-deny (audit records it; the call went ahead)
//   allow / allow                 allow, rolled up per (sessionId, toolName)
function classify(record) {
  if (record.layer === 'cli') return 'policy-change';
  if (isSelfTestSession(record.sessionId)) return null;
  if (record.effectiveDecision === 'deny') return record.mode === 'audit' ? 'refused' : 'deny';
  if (record.originalDecision === 'deny') return 'would-deny';
  return 'allow';
}

// The allow-list mapper. Every event field is read by name from the record; no other property of the
// record (inputDigest included) is ever read, copied or spread.
function mapDecision(record, receiptHash, decision, context) {
  const eventId = record.decisionId, sessionId = record.sessionId, toolName = record.toolName, timestamp = record.occurredAt;
  if (typeof eventId !== 'string' || !EVENT_ID_RE.test(eventId) || !idOf(sessionId, 128) || !isToolName(toolName) ||
      !isTimestamp(timestamp) || !DECISIONS.has(decision)) return null;
  const codes = Array.isArray(record.reasonCodes) ? record.reasonCodes.slice(0, 3).filter(code => typeof code === 'string' && CODE_RE.test(code)) : [];
  return {
    eventId, agentId: context.agentId, toolName, decision, sessionId, timestamp,
    toolInput: compactToolInput({ v: 1, k: 'decision',
      od: memberOf(record.originalDecision, RECORD_DECISIONS), ed: memberOf(record.effectiveDecision, RECORD_DECISIONS),
      m: memberOf(record.mode, MODES), r: idOf(record.ruleId, 64), l: idOf(record.layer, 32), c: codes.length ? codes : undefined,
      rc: hexPrefix(receiptHash, 16), pd: hexPrefix(record.policyDigest, 12),
      dev: context.labels.developer, dvc: context.labels.device, prj: context.labels.project }),
  };
}

// One rollup event per (sessionId, toolName) group of allows staged together. Its id is derived from
// the group itself, so the same group always yields the same event.
function mapRollup(group, context) {
  const { sessionId, toolName, first, last, count, modes, digests } = group;
  const eventId = `rw-rollup.${sha256(['ringwall.rollup.v1', context.streamId, sessionId, toolName, first, last.decisionId, String(count)].join('\n')).slice(0, 40)}`;
  return {
    eventId, agentId: context.agentId, toolName: ROLLUP_TOOL, decision: 'rollup', sessionId, timestamp: last.occurredAt,
    toolInput: compactToolInput({ v: 1, k: 'rollup', od: 'allow', ed: 'allow',
      m: modes.size === 1 ? memberOf([...modes][0], MODES) : undefined,
      rc: hexPrefix(last.receiptHash, 16), pd: digests.size === 1 ? hexPrefix([...digests][0], 12) : undefined,
      dev: context.labels.developer, dvc: context.labels.device, prj: context.labels.project, n: count }),
  };
}

// A lifecycle event (connected, disconnected, removed, session-start), for the lanes that send them.
function lifecycleEvent({ agentId, labels, type, sessionId, at = new Date().toISOString(), eventId }) {
  if (!LIFECYCLE_TYPES.has(type) || !AGENT_RE.test(agentId || '') || !idOf(sessionId, 128) || !isTimestamp(at)) throw failure('RINGWALL_UPLOAD_EVENT_INVALID');
  const id = eventId || `rw-lifecycle.${type}.${sha256([agentId, sessionId, at, type].join('\n')).slice(0, 32)}`;
  if (!EVENT_ID_RE.test(id)) throw failure('RINGWALL_UPLOAD_EVENT_INVALID');
  const shown = labels || {};
  return { eventId: id, agentId, toolName: ROLLUP_TOOL, decision: 'lifecycle', sessionId, timestamp: at,
    toolInput: compactToolInput({ v: 1, k: 'lifecycle', dev: labelOf(shown.developer), dvc: labelOf(shown.device), prj: labelOf(shown.project), t: type }) };
}

// An event as it goes on the wire: exactly the seven contract fields, copied by name.
function wireEvent(event) {
  return { eventId: event.eventId, agentId: event.agentId, toolName: event.toolName, decision: event.decision,
    sessionId: event.sessionId, timestamp: event.timestamp, toolInput: event.toolInput };
}
function validEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return false;
  const keys = Object.keys(event);
  if (keys.length !== EVENT_KEYS.length || EVENT_KEYS.some(key => !Object.hasOwn(event, key))) return false;
  if (typeof event.eventId !== 'string' || !EVENT_ID_RE.test(event.eventId) || typeof event.agentId !== 'string' || !AGENT_RE.test(event.agentId) ||
      !isToolName(event.toolName) || !DECISIONS.has(event.decision) || !idOf(event.sessionId, 128) || !isTimestamp(event.timestamp) ||
      typeof event.toolInput !== 'string' || Buffer.byteLength(event.toolInput, 'utf8') > TOOL_INPUT_MAX) return false;
  try {
    const body = JSON.parse(event.toolInput);
    return Boolean(body) && typeof body === 'object' && !Array.isArray(body) && body.v === 1 && Object.keys(body).every(key => TOOL_INPUT_ORDER.includes(key));
  } catch (_) { return false; }
}

// ------------------------------------------------------------ private files

function uid() { return typeof process.getuid === 'function' ? process.getuid() : null; }
function privateStat(stat, directory) {
  return !stat.isSymbolicLink() && (directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1) &&
    (uid() === null || stat.uid === uid()) && (process.platform === 'win32' || (stat.mode & 0o777) === (directory ? 0o700 : 0o600));
}
function syncDirectory(folder) { if (process.platform === 'win32') return; const fd = fs.openSync(folder, fs.constants.O_RDONLY); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); } }
function uploadDir(stateDir) {
  const dir = path.join(stateDir, UPLOAD_DIR);
  try { fs.mkdirSync(dir, { mode: 0o700 }); syncDirectory(stateDir); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  if (!privateStat(fs.lstatSync(dir), true)) throw failure('RINGWALL_STATE_UNSAFE');
  return dir;
}
// The bytes of a private file (owned by you, 0600, one link, not a link), or null when it is absent.
function readPrivate(file, maximum) {
  let before;
  try { before = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (!privateStat(before, false)) throw failure('RINGWALL_STATE_UNSAFE');
  if (before.size > maximum) throw failure('RINGWALL_UPLOAD_STATE_INVALID');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== before.dev || opened.ino !== before.ino) throw failure('RINGWALL_STATE_UNSAFE');
    const buffer = Buffer.alloc(maximum + 1);
    let length = 0;
    for (;;) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
      if (length > maximum) throw failure('RINGWALL_UPLOAD_STATE_INVALID');
    }
    return Buffer.from(buffer.subarray(0, length));
  } finally { fs.closeSync(fd); }
}
function writePrivateAtomic(file, text) {
  const temporary = `${file}.${crypto.randomUUID()}.tmp`;
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    try { fs.writeFileSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(temporary, file);
    syncDirectory(path.dirname(file));
  } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}
function appendPrivate(file, text) {
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW, 0o600);
  try {
    if (!privateStat(fs.fstatSync(fd), false)) throw failure('RINGWALL_STATE_UNSAFE');
    fs.writeFileSync(fd, text);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

// ---------------------------------------------------------------- checkpoint

const COUNT_KEYS = ['delivered', 'duplicates', 'parked', 'skipped', 'allowsRolledUp'];
const CHECKPOINT_KEYS = ['version', 'owner', 'streamId', 'read', 'pending', 'tries', 'counts', 'lastAttemptAt', 'lastSuccessAt', 'lastError'];
function startPosition() { return { segment: 0, consumed: 0, eventId: null, hash: null }; }
function emptyCheckpoint(streamId) {
  return { version: 1, owner: OWNER, streamId, read: startPosition(), pending: [], tries: {},
    counts: Object.fromEntries(COUNT_KEYS.map(key => [key, 0])), lastAttemptAt: null, lastSuccessAt: null, lastError: null };
}
function closed(value, keys) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function count(value) { return Number.isSafeInteger(value) && value >= 0; }
function admitCheckpoint(raw) {
  const invalid = () => failure('RINGWALL_UPLOAD_STATE_INVALID');
  if (!closed(raw, CHECKPOINT_KEYS) || raw.version !== 1 || raw.owner !== OWNER || !idOf(raw.streamId, 128)) throw invalid();
  const read = raw.read;
  if (!closed(read, ['segment', 'consumed', 'eventId', 'hash']) || !count(read.segment) || !count(read.consumed) ||
      (read.consumed > 0 ? !idOf(read.eventId, 128) || !HEX64_RE.test(read.hash || '') || read.segment < 1 : read.eventId !== null || read.hash !== null)) throw invalid();
  if (!Array.isArray(raw.pending) || raw.pending.length > PENDING_MAX || !raw.pending.every(validEvent)) throw invalid();
  if (new Set(raw.pending.map(event => event.eventId)).size !== raw.pending.length) throw invalid();
  const pendingIds = new Set(raw.pending.map(event => event.eventId));
  if (!raw.tries || typeof raw.tries !== 'object' || Array.isArray(raw.tries) ||
      Object.entries(raw.tries).some(([id, tries]) => !pendingIds.has(id) || !count(tries))) throw invalid();
  const counts = closed(raw.counts, COUNT_KEYS) ? new Map(Object.entries(raw.counts)) : null;
  if (!counts || !COUNT_KEYS.every(key => count(counts.get(key)))) throw invalid();
  for (const at of [raw.lastAttemptAt, raw.lastSuccessAt]) if (at !== null && !isTimestamp(at)) throw invalid();
  if (raw.lastError !== null && !(typeof raw.lastError === 'string' && /^[A-Z][A-Z0-9_]{1,80}$/.test(raw.lastError))) throw invalid();
  return raw;
}
function readCheckpoint(dir) {
  const bytes = readPrivate(path.join(dir, CHECKPOINT), CHECKPOINT_MAX);
  if (bytes === null) return null;
  let raw;
  try { raw = JSON.parse(bytes.toString('utf8')); } catch (_) { throw failure('RINGWALL_UPLOAD_STATE_INVALID'); }
  return admitCheckpoint(raw);
}
function writeCheckpoint(dir, checkpoint) {
  const pendingIds = new Set(checkpoint.pending.map(event => event.eventId));
  checkpoint.tries = Object.fromEntries(Object.entries(checkpoint.tries).filter(([id]) => pendingIds.has(id)));
  writePrivateAtomic(path.join(dir, CHECKPOINT), `${JSON.stringify(checkpoint)}\n`);
}

// ---------------------------------------------------------------------- lock

// One flush per project. A lock whose holder is proven gone (lib/lock-holder.cjs) is reclaimed once;
// an unreadable lock is reclaimed only when it is older than STALE_UNREADABLE_LOCK_MS. Returns
// { release } or null when another flush holds it.
function acquireLock(dir, now = Date.now) {
  const file = path.join(dir, LOCK);
  const record = JSON.stringify({ owner: OWNER, pid: process.pid, ...lockHolder.holderFields() });
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let fd = null;
    try { fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    if (fd !== null) {
      let mine;
      try { fs.writeFileSync(fd, record); fs.fsyncSync(fd); mine = fs.fstatSync(fd); }
      catch (error) { lockHolder.removeOwnFile(fd, file); throw error; }
      finally { fs.closeSync(fd); }
      return { release() { try { const now2 = fs.lstatSync(file); if (now2.dev === mine.dev && now2.ino === mine.ino) fs.unlinkSync(file); } catch (_) { /* already gone */ } } };
    }
    let before, holder;
    try {
      before = fs.lstatSync(file);
      const bytes = readPrivate(file, 4096);
      holder = bytes === null ? null : lockHolder.policyLockValue(bytes, OWNER);
    } catch (error) { if (error.code === 'ENOENT') continue; return null; }
    const gone = holder ? lockHolder.holderGone(holder) : now() - before.mtimeMs > STALE_UNREADABLE_LOCK_MS;
    if (!gone) return null;
    try {
      const current = fs.lstatSync(file);
      if (current.dev !== before.dev || current.ino !== before.ino) return null;
      fs.unlinkSync(file);
    } catch (error) { if (error.code !== 'ENOENT') return null; }
  }
  return null;
}

// ------------------------------------------------------------------- staging

async function segmentAt(store, index) {
  for (let tries = 1; ; tries += 1) {
    try { return await receipts.readSegment(store, index); }
    catch (error) {
      if (!error || error.code !== 'RECEIPT_LOCK_BUSY' || tries >= 10) throw error;
      await delay(100);
    }
  }
}

// ------------------------------------------------------------- proxy and hook pairs
// An MCP call through a protected server is checked twice: by the Claude Code PreToolUse hook and by the
// gateway (ringwall mcp proxy), which signs under an mcp- session id. Both receipts carry the same input
// digest. Before upload the pair is de-duplicated (plan D-1, the same window as the session tally in
// lib/decision-class.cjs): a gateway receipt whose digest equals that of a hook receipt signed at most
// PAIR_WINDOW_MS (5 s) earlier, and not yet paired, is not uploaded. When the gateway decided more
// strictly (it blocked what the hook let through) its event replaces the hook's if that one is still in
// this staging pass; when the hook's event was staged by an earlier sync, both are kept, so a stricter
// decision is never lost. A server profile's deny (ringwall-profile__ tools) is its own event. The
// digests are compared here, in memory, and dropped with the pass: none is written to the checkpoint
// or put in an event (mapDecision never reads one).
const PAIR_WINDOW_MS = decisionClass.PAIR_WINDOW_MS;
// Rows already staged that are read back, at most, so a pair split across two syncs is still found.
const PAIR_LOOKBACK_ROWS = 64;
const STRICTNESS = new Map([['allow', 0], ['advisory', 0], ['would-deny', 1], ['ran-unchecked', 2], ['blocked', 3]]);
function strictness(record) { const value = STRICTNESS.get(decisionClass.classify(record)); return value === undefined ? 0 : value; }
function digestOf(record) { const value = record.inputDigest; return typeof value === 'string' && HEX64_RE.test(value) ? value : null; }
function occurredMs(record) { const ms = Date.parse(record.occurredAt); return Number.isFinite(ms) ? ms : null; }
function isGatewayCall(record) {
  return decisionClass.isMcpSession(record.sessionId) && typeof record.toolName === 'string' && !record.toolName.startsWith(decisionClass.PROFILE_TOOL_PREFIX);
}
function isHookCall(record) { return typeof record.sessionId === 'string' && !decisionClass.isMcpSession(record.sessionId) && !decisionClass.isOwnSession(record.sessionId); }
// The hook receipts a gateway receipt may pair with: { digest, at, strict, ref, paired }, oldest first. ref
// says where the hook's upload is in this pass ({ event } or { group }), or null once it was staged before.
function createPairs() {
  const recent = [];
  return {
    remember(record, ref) {
      const digest = digestOf(record), at = occurredMs(record);
      if (!digest || at === null || !isHookCall(record)) return;
      recent.push({ digest, at, strict: strictness(record), ref, paired: false });
      if (recent.length > STAGE_ROWS_MAX) recent.shift();
    },
    // The unpaired hook receipt this gateway receipt duplicates, marked paired; null when there is none.
    match(record) {
      const digest = digestOf(record), at = occurredMs(record);
      if (!digest || at === null || !isGatewayCall(record)) return null;
      const entry = recent.find(item => !item.paired && item.digest === digest && at - item.at <= PAIR_WINDOW_MS && at - item.at >= -PAIR_WINDOW_MS);
      if (!entry) return null;
      entry.paired = true;
      return entry;
    },
  };
}

// Reads the verified rows after checkpoint.read, maps them, and appends the new events to
// checkpoint.pending (mutated in place, written by the caller). The read position moves only past
// rows whose events are now staged. Returns { events, rows, more }.
async function stage(loaded, checkpoint, context) {
  const streamId = loaded.config.streamId;
  // A new enrollment (ringwall init after the old .ringwall was moved aside) is a new stream: read it
  // from its start. Events already staged for the old stream stay pending and are still delivered.
  if (checkpoint.streamId !== streamId) { checkpoint.streamId = streamId; checkpoint.read = startPosition(); }
  const room = PENDING_MAX - checkpoint.pending.length;
  if (room <= 0) return { events: 0, rows: 0, more: true };
  const store = { root: loaded.storeDir, streamId };
  const read = checkpoint.read;
  let index = Math.max(1, read.segment), offset = read.segment >= 1 ? read.consumed : 0, position = read, rows = 0, more = false;
  const decisions = [], groups = new Map(), pairs = createPairs();
  let skipped = 0, allows = 0, paired = 0;
  const full = extra => decisions.length + groups.size + extra > room;
  const verified = (segment, row) => {
    const explained = receipts.explain(row.raw, { publicKeys: segment.publicKeys, expectedStreamId: streamId });
    return explained && explained.valid ? explained.record : null;
  };
  scan: for (;;) {
    let segment;
    try { segment = await segmentAt(store, index); }
    catch (error) { if (error && error.code === 'RECEIPT_INPUT_INVALID' && index === read.segment) throw failure('RINGWALL_UPLOAD_CURSOR_INVALID'); throw error; }
    // The row the checkpoint stopped at must still be exactly where it was: a store that was rolled
    // back or rewritten is not silently re-read from some other point.
    if (index === read.segment && read.consumed > 0) {
      const anchor = segment.rows.at(read.consumed - 1);
      if (segment.index !== index || !anchor || anchor.eventId !== read.eventId || anchor.hash !== read.hash) throw failure('RINGWALL_UPLOAD_CURSOR_INVALID');
      // The newest rows an earlier sync staged: their hook receipts can still pair with a gateway receipt
      // below (their events are already staged, so they are never replaced).
      for (let back = Math.max(0, read.consumed - PAIR_LOOKBACK_ROWS); back < read.consumed; back += 1) {
        const record = verified(segment, segment.rows.at(back));
        if (record) pairs.remember(record, null);
      }
    }
    for (let at = offset; at < segment.rows.length; at += 1) {
      if (rows >= STAGE_ROWS_MAX) { more = true; break scan; }
      const row = segment.rows.at(at);
      const record = verified(segment, row);
      const kind = record ? classify(record) : null;
      const twin = kind ? pairs.match(record) : null;
      if (twin) {
        // A gateway receipt of a call the hook already checked is not sent, unless it decided more
        // strictly: then it is sent, and the hook's event is withdrawn while it is still in this pass.
        if (strictness(record) <= twin.strict) {
          paired += 1; skipped += 1; rows += 1;
          position = { segment: segment.index, consumed: at + 1, eventId: row.eventId, hash: row.hash };
          continue;
        }
        if (twin.ref && twin.ref.event) {
          const where = decisions.indexOf(twin.ref.event);
          if (where !== -1) { decisions.splice(where, 1); paired += 1; }
        } else if (twin.ref && twin.ref.group) {
          const group = groups.get(twin.ref.group);
          if (group) { group.count -= 1; allows -= 1; paired += 1; if (group.count <= 0) groups.delete(twin.ref.group); }
        }
      }
      if (kind === 'allow') {
        const key = JSON.stringify([record.sessionId, record.toolName]);
        if (!groups.has(key) && full(1)) { more = true; break scan; }
        if (idOf(record.sessionId, 128) && isToolName(record.toolName) && isTimestamp(record.occurredAt)) {
          const group = groups.get(key) || { sessionId: record.sessionId, toolName: record.toolName, first: record.decisionId, count: 0, modes: new Set(), digests: new Set(), last: null };
          group.count += 1;
          group.modes.add(record.mode);
          group.digests.add(record.policyDigest);
          group.last = { decisionId: record.decisionId, occurredAt: record.occurredAt, receiptHash: row.hash };
          groups.set(key, group);
          allows += 1;
          pairs.remember(record, { group: key });
        } else skipped += 1;
      } else if (kind) {
        if (full(1)) { more = true; break scan; }
        const event = mapDecision(record, row.hash, kind, context);
        if (event) { decisions.push(event); pairs.remember(record, { event }); } else skipped += 1;
      } else skipped += 1;
      rows += 1;
      position = { segment: segment.index, consumed: at + 1, eventId: row.eventId, hash: row.hash };
    }
    if (segment.latest) break;
    index = segment.index + 1;
    offset = 0;
  }
  const staged = [...decisions, ...Array.from(groups.values(), group => mapRollup(group, context))];
  const known = new Set(checkpoint.pending.map(event => event.eventId));
  for (const event of staged) if (!known.has(event.eventId)) { known.add(event.eventId); checkpoint.pending.push(event); }
  checkpoint.read = position;
  checkpoint.counts.skipped += skipped;
  checkpoint.counts.allowsRolledUp += allows;
  return { events: staged.length, rows, more, paired };
}

// ------------------------------------------------------------------ delivery

function errorText(value) {
  return typeof value === 'string' ? value.replace(/[^A-Za-z0-9 _.:-]/g, '').slice(0, 120) : null;
}
// Per-event outcome of one batch response: committed, duplicate, park (refused for good) or retry
// (a retryable error, or no word about the event at all).
function settle(batch, response) {
  const acknowledged = new Map(), refused = new Map();
  for (const entry of response.receipts) if (entry && typeof entry === 'object' && typeof entry.eventId === 'string') acknowledged.set(entry.eventId, entry);
  for (const entry of response.errors) {
    if (!entry || typeof entry !== 'object') continue;
    const id = typeof entry.eventId === 'string' ? entry.eventId
      : Number.isSafeInteger(entry.index) && entry.index >= 0 && entry.index < batch.length ? batch.at(entry.index).eventId : null;
    if (id !== null && !refused.has(id)) refused.set(id, entry);
  }
  return batch.map(event => {
    const receipt = acknowledged.get(event.eventId);
    if (receipt && receipt.duplicate === true) return { event, state: 'duplicate' };
    if (receipt && receipt.committed === true) return { event, state: 'committed' };
    const error = refused.get(event.eventId);
    if (error && error.retryable === false) return { event, state: 'park', error: errorText(error.error) || 'rejected' };
    return { event, state: 'retry', error: error ? errorText(error.error) : null };
  });
}

function retryCode(error) { return error && typeof error.code === 'string' && /^REMOTE_[A-Z_]+$/.test(error.code) ? error.code : 'REMOTE_UNAVAILABLE'; }

async function deliver(dir, checkpoint, options, report) {
  const { post, batchSize, retry, sleep, random, now } = options;
  const started = now();
  let attempt = 0, single = 0;
  // Waits before the next try; false when the attempts or the time budget are used up.
  const backoff = async hintMs => {
    attempt += 1;
    if (attempt >= retry.attempts) return false;
    const ceiling = Math.min(retry.maxMs, retry.baseMs * 2 ** (attempt - 1));
    let wait = ceiling / 2 + random() * (ceiling / 2);
    if (Number.isFinite(hintMs) && hintMs > wait) wait = hintMs;
    if (now() - started + wait > retry.deadlineMs) { report.retryAfterMs = Math.ceil(wait); return false; }
    await sleep(wait);
    return true;
  };
  while (checkpoint.pending.length) {
    const batch = checkpoint.pending.slice(0, single > 0 ? 1 : batchSize);
    let results;
    report.requests += 1;
    try {
      const response = await post(batch.map(wireEvent));
      if (!response || !Array.isArray(response.receipts) || !Array.isArray(response.errors)) throw Object.assign(failure('REMOTE_RESPONSE_INVALID'), { retryable: true });
      results = settle(batch, response);
    } catch (error) {
      const code = retryCode(error);
      if (error && error.batchRejected && !error.fatal) {
        // Refused as a whole: send these events one at a time, and park one that is refused alone.
        if (batch.length > 1) { single = batch.length; continue; }
        results = [{ event: batch[0], state: 'park', error: code }];
      } else if (error && error.retryable) {
        report.lastError = code;
        if (await backoff(error.retryAfterMs)) continue;
        break;
      } else { report.lastError = code; report.fatal = true; break; }
    }
    // A retryable refusal of one event counts towards that event's limit; at the limit it is parked.
    const tries = new Map(Object.entries(checkpoint.tries));
    for (const result of results) {
      if (result.state !== 'retry') continue;
      const tried = (tries.get(result.event.eventId) || 0) + 1;
      tries.set(result.event.eventId, tried);
      if (tried >= EVENT_RETRY_LIMIT) { result.state = 'park'; result.error = 'retry-limit'; }
    }
    checkpoint.tries = Object.fromEntries(tries);
    const parked = results.filter(result => result.state === 'park');
    if (parked.length) {
      const at = new Date(now()).toISOString();
      appendPrivate(path.join(dir, PARKED), parked.map(result => `${JSON.stringify({ parkedAt: at, error: result.error, event: wireEvent(result.event) })}\n`).join(''));
    }
    // The queue moves over the contiguous acknowledged prefix only; a parked event leaves it wherever
    // it is (it is recorded in parked.jsonl). Acknowledged events behind a retry stay queued and are
    // acknowledged again, as duplicates, when they are resent.
    let prefix = 0;
    while (prefix < results.length && results.at(prefix).state !== 'retry') prefix += 1;
    const leaving = new Set(results.filter((result, at) => result.state === 'park' || at < prefix).map(result => result.event.eventId));
    checkpoint.pending = checkpoint.pending.filter((event, at) => at >= batch.length || !leaving.has(event.eventId));
    for (const result of results.slice(0, prefix)) {
      if (result.state === 'committed') { report.committed += 1; checkpoint.counts.delivered += 1; }
      if (result.state === 'duplicate') { report.duplicates += 1; checkpoint.counts.delivered += 1; checkpoint.counts.duplicates += 1; }
    }
    report.parked += parked.length;
    checkpoint.counts.parked += parked.length;
    writeCheckpoint(dir, checkpoint);
    if (single > 0 && prefix > 0) single -= 1;
    if (prefix === results.length) { attempt = 0; continue; }
    const first = results.at(prefix);
    report.lastError = 'REMOTE_UNAVAILABLE';
    if (first.error) report.lastErrorText = first.error;
    if (!await backoff()) break;
  }
}

// ---------------------------------------------------------------------- flush

function retryOptions(given) {
  const value = new Map(Object.entries({ ...DEFAULT_RETRY, ...(given || {}) }));
  for (const key of Object.keys(DEFAULT_RETRY)) if (!Number.isFinite(value.get(key)) || value.get(key) < 0) throw failure('RINGWALL_UPLOAD_EVENT_INVALID');
  return { attempts: value.get('attempts'), baseMs: value.get('baseMs'), maxMs: value.get('maxMs'), deadlineMs: value.get('deadlineMs') };
}
function newReport() {
  return { status: 'ok', connected: true, staged: 0, paired: 0, committed: 0, duplicates: 0, parked: 0, parkedTotal: 0, pending: 0, skipped: 0,
    requests: 0, lastError: null, files: SHOWN_FILES };
}

// Stages and delivers now. options: { post, connection: { agentId, labels? }, batchSize (25-50),
// retry: { attempts, baseMs, maxMs, deadlineMs }, sleep, random, now } (the last four for tests).
async function flushNow(projectRoot, options = {}) {
  const { post, connection } = options;
  if (typeof post !== 'function') throw failure('RINGWALL_UPLOAD_NOT_CONNECTED');
  if (!connection || typeof connection.agentId !== 'string' || !AGENT_RE.test(connection.agentId)) throw failure('REMOTE_CONNECTION_INVALID');
  const batchSize = options.batchSize === undefined ? BATCH_MAX : options.batchSize;
  if (!Number.isSafeInteger(batchSize) || batchSize < BATCH_MIN || batchSize > BATCH_MAX) throw failure('RINGWALL_UPLOAD_EVENT_INVALID');
  const settings = { post, batchSize, retry: retryOptions(options.retry), sleep: options.sleep || delay, random: options.random || Math.random, now: options.now || Date.now };
  const loaded = await state.loadState(projectRoot, { requirePolicy: false });
  const dir = uploadDir(loaded.stateDir);
  const report = newReport();
  const lock = acquireLock(dir, settings.now);
  if (!lock) return { ...report, status: 'busy' };
  try {
    const checkpoint = readCheckpoint(dir) || emptyCheckpoint(loaded.config.streamId);
    const context = { agentId: connection.agentId, labels: resolveLabels(connection.labels, loaded.project), streamId: loaded.config.streamId };
    const skippedBefore = checkpoint.counts.skipped;
    for (let round = 0; round < ROUNDS_MAX; round += 1) {
      const staged = await stage(loaded, checkpoint, context);
      report.staged += staged.events;
      report.paired += staged.paired;
      if (staged.rows) writeCheckpoint(dir, checkpoint);
      await deliver(dir, checkpoint, settings, report);
      if (checkpoint.pending.length || !staged.more || report.fatal) break;
    }
    const at = new Date(settings.now()).toISOString();
    checkpoint.lastAttemptAt = at;
    if (!checkpoint.pending.length) { checkpoint.lastSuccessAt = at; checkpoint.lastError = null; }
    else checkpoint.lastError = report.lastError || 'REMOTE_UNAVAILABLE';
    writeCheckpoint(dir, checkpoint);
    report.pending = checkpoint.pending.length;
    report.parkedTotal = checkpoint.counts.parked;
    report.skipped = checkpoint.counts.skipped - skippedBefore;
    if (report.pending) { report.status = 'failed'; report.lastError = checkpoint.lastError; }
    else { report.lastError = null; delete report.lastErrorText; if (report.parked) report.status = 'parked'; }
    delete report.fatal;
    return report;
  } finally { lock.release(); }
}

// What `ringwall status` shows about the upload, read without writing anything or touching the network:
//   pending       events staged and not yet acknowledged, plus decisions recorded after the uploader's
//                 read position (not yet staged); unread is null when it could not be counted
//   lastUploadAt  when a sync last left nothing pending (null: never)
//   parked        events the server refused for good, in total
// state is 'absent' (no sync has run yet), 'read' or 'unreadable' (the checkpoint is not valid).
const STATUS_SEGMENTS_MAX = 8;
async function uploadStatus(loaded) {
  const dir = path.join(loaded.stateDir, UPLOAD_DIR);
  let checkpoint = null;
  try { checkpoint = readCheckpoint(dir); } catch (_) { return { state: 'unreadable', pending: null, staged: null, unread: null, lastUploadAt: null, parked: null }; }
  const streamId = loaded.config.streamId;
  const read = checkpoint && checkpoint.streamId === streamId ? checkpoint.read : startPosition();
  let unread = 0;
  try {
    const store = { root: loaded.storeDir, streamId };
    let index = Math.max(1, read.segment), offset = read.segment >= 1 ? read.consumed : 0;
    for (let walked = 0; ; walked += 1) {
      if (walked >= STATUS_SEGMENTS_MAX) { unread = null; break; }
      let segment;
      try { segment = await segmentAt(store, index); }
      catch (error) { if (error && error.code === 'RECEIPT_INPUT_INVALID' && index === 1 && !read.segment) break; throw error; }
      unread += Math.max(0, segment.rows.length - offset);
      if (segment.latest) break;
      index = segment.index + 1;
      offset = 0;
    }
  } catch (_) { unread = null; }
  const staged = checkpoint ? checkpoint.pending.length : 0;
  return { state: checkpoint ? 'read' : 'absent', pending: unread === null ? null : staged + unread, staged, unread,
    lastUploadAt: checkpoint ? checkpoint.lastSuccessAt : null, parked: checkpoint ? checkpoint.counts.parked : 0 };
}

// What `ringwall sync` reports for a project that has no connection; nothing is read or sent.
function notConnectedReport() { return { ...newReport(), status: 'not-connected', connected: false }; }

// Starts `ringwall sync --quiet` for the project as a detached process with every stdio ignored, and
// returns at once: true when a sync was started, false when the project is not connected or the
// process could not be started. Never throws, so a hook can call it and carry on.
function flushDetached(projectRoot, { execPath = process.execPath, binPath = path.join(__dirname, '..', 'bin', 'ringwall.cjs'), env = process.env } = {}) {
  try {
    const root = path.resolve(projectRoot);
    if (!fs.existsSync(path.join(root, '.ringwall', 'remote.json'))) return false;
    const child = spawn(execPath, [binPath, 'sync', '--quiet', '--project', root], { cwd: root, env, detached: true, stdio: 'ignore', windowsHide: true });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch (_) { return false; }
}

// ------------------------------------------------------------------ output

const ESC = String.fromCharCode(27);
function mark(kind, color) {
  const text = kind === 'ok' ? 'ok' : kind === 'warn' ? '!' : 'x';
  if (!color) return text;
  return `${ESC}[${kind === 'ok' ? 32 : kind === 'warn' ? 33 : 31}m${text}${ESC}[0m`;
}
function plural(n, word) { return `${n} ${word}${n === 1 ? '' : 's'}`; }
const FAILURE_TEXT = new Map([
  ['REMOTE_UNAVAILABLE', ['the control plane could not be reached or answered with an error', 'Check the network; the next ringwall sync (or the next session) sends them, and nothing is lost.']],
  ['REMOTE_TIMEOUT', ['the control plane did not answer in time', 'Check the network; the next ringwall sync sends them, and nothing is lost.']],
  ['REMOTE_RATE_LIMITED', ['the control plane asked Ringwall to slow down', 'Run ringwall sync again later; nothing is lost.']],
  ['REMOTE_AUTH_REJECTED', ['the control plane rejected the credential', 'Check the agent credential and tenant, then run ringwall connect again; the pending events are kept.']],
  ['REMOTE_TENANT_KEY_REFUSED', ['the connection holds a tenant key (sok_), which Ringwall never sends from a desktop', 'Run ringwall connect again with an agent-role credential; the pending events are kept.']],
  ['REMOTE_REDIRECT_REJECTED', ['the control plane answered with a redirect, which Ringwall does not follow', 'Run ringwall connect again with the final address; the pending events are kept.']],
  ['REMOTE_UPLOAD_REJECTED', ['the control plane does not accept uploads at /v1/audit', 'Check that the connection points at the control plane itself; the pending events are kept.']],
  ['REMOTE_RESPONSE_INVALID', ['the control plane answered with something other than the expected batch result', 'Check that the connection points at the control plane itself, not a proxy; the pending events are kept.']],
  ['REMOTE_RESPONSE_TOO_LARGE', ['the control plane answered with more than 1 MiB', 'Check that the connection points at the control plane itself; the pending events are kept.']],
]);
function renderSync(report, { color = false } = {}) {
  const lines = [];
  if (report.status === 'not-connected') {
    lines.push(`${mark('fail', color)} sync: this project is not connected to a control plane; nothing was uploaded`);
    lines.push('next: ringwall connect --url URL --tenant TENANT --agent ID --token-stdin');
    return lines.join('\n');
  }
  if (report.status === 'busy') {
    lines.push(`${mark('warn', color)} sync: another ringwall sync is uploading this project's decisions right now; it sends these too`);
    return lines.join('\n');
  }
  const sent = report.committed + report.duplicates;
  const acknowledged = report.duplicates ? ` (${report.duplicates} already on the server)` : '';
  if (report.status === 'failed') {
    const [why, next] = FAILURE_TEXT.get(report.lastError) || FAILURE_TEXT.get('REMOTE_UNAVAILABLE');
    lines.push(`${mark('fail', color)} sync: ${plural(report.pending, 'event')} still pending: ${why} (${report.lastError})${sent ? `; ${plural(sent, 'event')} uploaded${acknowledged}` : ''}`);
    if (report.retryAfterMs) lines.push(`  the server asked to wait ${Math.ceil(report.retryAfterMs / 1000)}s`);
    lines.push(`next: ${next}`);
  } else {
    lines.push(`${mark('ok', color)} sync: ${sent ? `${plural(sent, 'event')} uploaded${acknowledged}` : 'nothing new to upload'}; nothing pending (metadata only: no arguments, paths or commands)`);
  }
  if (report.parkedTotal > 0) {
    lines.push(`${mark('warn', color)} sync: ${plural(report.parkedTotal, 'event')} parked in total${report.parked ? ` (${report.parked} now)` : ''}: the server refused ${report.parkedTotal === 1 ? 'it' : 'them'} for good, so ${report.parkedTotal === 1 ? 'it is' : 'they are'} not retried (${SHOWN_FILES.parked})`);
    if (report.status !== 'failed') lines.push(`next: read ${SHOWN_FILES.parked} for the server's reason; the decisions themselves stay in the signed local history (ringwall runs).`);
  }
  return lines.join('\n');
}
function syncExitCode(report) { return report.status === 'failed' || report.status === 'not-connected' ? 1 : 0; }

module.exports = Object.freeze({
  flushNow, flushDetached, notConnectedReport, renderSync, syncExitCode, uploadStatus,
  mapDecision, mapRollup, lifecycleEvent, compactToolInput, classify, resolveLabels, wireEvent, validEvent, settle,
  acquireLock, PENDING_MAX, TOOL_INPUT_MAX, BATCH_MIN, BATCH_MAX, EVENT_RETRY_LIMIT, ROLLUP_TOOL,
});
