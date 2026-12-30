// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
// Reads .secvelope/runs (kernel run reports and their event streams) and the
// signed gate receipt history (Claude Code hook sessions and `secvelope check`
// sessions from any agent), for `secvelope runs` and `secvelope runs show`.
// Landlock never reports what it denies, so a kernel run's own EACCES/EROFS
// output is the only signal a "blocked by kernel" line can ever be built
// from; every such line says "(inferred)" and is never treated as a
// complete list. Gate receipts carry the tool, the decision and the rule —
// never a path or a command — and this module never claims otherwise.
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const claudeHook = require('./claude-hook.cjs');
const { redactErrorText } = require('./redact-error.cjs');

const RUN_FILE_RE = /^([0-9a-f]{32})\.(json|ndjson)$/;
// The fallback signal is the workload's own error text. Landlock
// ABI 3-5 writes no denial record, and the launcher sees nothing after it
// hands the process to the kernel, so a refused open() is only visible when
// the workload prints the errno it got (EACCES for a Landlock denial, EROFS
// for the read-only project mount, EPERM for a refused operation). ENOENT is
// not counted: nothing in the sandbox hides a path by making it vanish, and
// an ordinary missing file prints the same text.
const INFERRED_RE = /\bEACCES\b|\bEROFS\b|\bEPERM\b|Permission denied|Read-only file system|Operation not permitted/i;
const DENIED_PATH_RE = /(?:^|[\s'"`(=:])(\/(?:workspace|run|usr|etc|home|tmp|root|proc|dev|opt|var|lib|bin)(?:\/[^\s'"`),:]*)?)/;
const MAX_DENIAL_LINE = 4096;
const EVENT_TYPES = new Set(['kernel.ruleset', 'workload.stdout', 'workload.stderr', 'run.finished']);
const MAX_SEGMENTS_READ = 4;
const RUN_NOTE = 'Landlock does not report denied access. "Blocked by kernel" is inferred from the workload\'s own EACCES/EPERM/EROFS errors; it is not a complete list.';

const REFUSAL_CODE_RE = /^[A-Z][A-Z0-9_]{1,80}$/;
const EVENTS_REFUSAL = 'No run report was written; the events stream recorded this refusal code.';

function isInferredKernelBlock(text) { return INFERRED_RE.test(String(text)); }
// Counts the workload's output lines that report a refused file access,
// across chunk boundaries, and keeps the first path named. A line longer
// than MAX_DENIAL_LINE is checked in pieces so memory stays bounded.
// The quoted fallback keeps only a path-like token (a slash, or a file name
// with an extension; never '='), and every value is redacted the way the
// events stream is: the counter reads the raw chunk, before emit redacts it.
const QUOTED_PATH_RE = /['"`]([^'"`\s]{1,200})['"`]/;
const FILE_NAME_RE = /^[\w@+~-][\w.@+~-]*\.[A-Za-z0-9]{1,10}$/;
function pathLike(token) { return !token.includes('=') && !/\s/.test(token) && (token.includes('/') || FILE_NAME_RE.test(token)); }
function safeDenied(text) {
  if (typeof text !== 'string' || !text) return null;
  return printable(redactErrorText(text, { keys: true, maxLen: 200 })).slice(0, 200);
}
function deniedPathIn(line) {
  const direct = DENIED_PATH_RE.exec(line);
  if (direct) return safeDenied(direct.at(1));
  const quoted = QUOTED_PATH_RE.exec(line);
  return quoted && pathLike(quoted.at(1)) ? safeDenied(quoted.at(1)) : null;
}
function createDenialCounter() {
  let pending = '', count = 0, first = null, firstLine = null;
  const scan = line => {
    if (!INFERRED_RE.test(line)) return;
    count += 1;
    if (first === null) { first = deniedPathIn(line); if (firstLine === null) firstLine = safeDenied(printable(line).trim()); }
  };
  return {
    push(text) {
      pending += String(text);
      const parts = pending.split('\n');
      pending = parts.pop();
      for (const line of parts) scan(line);
      while (pending.length > MAX_DENIAL_LINE) { scan(pending.slice(0, MAX_DENIAL_LINE)); pending = pending.slice(MAX_DENIAL_LINE); }
    },
    result() {
      if (pending) { scan(pending); pending = ''; }
      return { count, first, firstLine, signal: 'workload-output', complete: false };
    },
  };
}
function countDeniedLines(texts) {
  const counter = createDenialCounter();
  for (const text of texts) counter.push(text);
  return counter.result();
}
function openObservation(denials) {
  if (!plainObject(denials) || denials.signal !== 'kernel-native' || denials.coverage !== 'openat' || counter(denials.count) === null) return null;
  return { observedOpenFailures: denials.count, inferredKernelBlocks: counter(denials.outputCount), denialComplete: false };
}
function openPhrase(count) {
  return count + ' openat permission errors · OS counter · partial coverage · includes startup';
}
function denialPhrase(denials) {
  if (openObservation(denials)) return openPhrase(denials.count);
  if (!denials || !Number.isInteger(denials.count) || denials.count <= 0) return null;
  const noun = denials.count === 1 ? 'permission error hint' : 'permission error hints';
  const first = safeDenied(denials.first), firstLine = safeDenied(denials.firstLine);
  const where = first ? ` (first: ${first})` : (firstLine ? ` (first: "${firstLine}")` : '');
  return `${denials.count} ${noun} in workload output${where}`;
}
function structuredPhrase(info) {
  const layers = info.breakdown ? ` (fs ${info.breakdown.fs}, syscall ${info.breakdown.syscall}, egress ${info.breakdown.egress})` : '';
  return `${info.count} denial${info.count === 1 ? '' : 's'} recorded by ${info.signal}${layers}${info.complete ? '' : ', not a complete list'}`;
}
function printable(text) { return String(text).replace(/[\x00-\x1f\x7f-\x9f]/g, ' '); }

// ---------------------------------------------------------------- reading

function statOrNull(file) {
  try { return fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}
// Regular file, not a symlink, owned by the current uid, private mode, one
// link. Opened O_NOFOLLOW and the fstat identity must match the lstat: a
// file that fails any of this is "unreadable (not a private file)", and its
// contents are never used.
function readPrivateFile(file, max) {
  const before = statOrNull(file);
  if (!before) return { ok: false, present: false };
  if (!before.isFile() || before.isSymbolicLink() || !privateFs.privateAccess(before) || before.nlink !== 1) return { ok: false, present: true };
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); } catch (_) { return { ok: false, present: true }; }
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== before.dev || opened.ino !== before.ino || before.size > max) return { ok: false, present: true };
    const buffer = Buffer.alloc(max + 1);
    let length = 0;
    for (;;) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
      length += count;
      if (length > max) return { ok: false, present: true };
      if (count === 0) break;
    }
    return { ok: true, present: true, bytes: buffer.subarray(0, length), stat: before };
  } catch (_) { return { ok: false, present: true }; }
  finally { fs.closeSync(fd); }
}
function runIdsIn(runsDir) {
  let names;
  try { names = fs.readdirSync(runsDir); } catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  const ids = new Set();
  for (const name of names) { const match = RUN_FILE_RE.exec(name); if (match) ids.add(match.at(1)); }
  return Array.from(ids);
}
function readReport(runsDir, runId) {
  const read = readPrivateFile(path.join(runsDir, `${runId}.json`), 65536);
  if (!read.present) return { present: false, unreadable: false, report: null };
  if (!read.ok) return { present: true, unreadable: true, report: null };
  let value;
  try { value = JSON.parse(read.bytes.toString('utf8')); } catch (_) { return { present: true, unreadable: true, report: null }; }
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.at !== 'string' || value.runId !== runId) return { present: true, unreadable: true, report: null };
  return { present: true, unreadable: false, report: value };
}
function parseEventLine(line) {
  let value;
  try { value = JSON.parse(line); } catch (_) { return null; }
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.type !== 'string' || !EVENT_TYPES.has(value.type)) return null;
  if ((value.type === 'workload.stdout' || value.type === 'workload.stderr') && typeof value.text !== 'string') return null;
  if (value.type === 'kernel.ruleset' && !Array.isArray(value.rules)) return null;
  if (value.type === 'run.finished' && !Object.hasOwn(value, 'exitCode')) return null;
  return value;
}
function readEvents(runsDir, runId) {
  const read = readPrivateFile(path.join(runsDir, `${runId}.ndjson`), 16 * 1024 * 1024);
  if (!read.present) return { present: false, unreadable: false, events: [], malformed: 0 };
  if (!read.ok) return { present: true, unreadable: true, events: [], malformed: 0 };
  const lines = read.bytes.toString('utf8').split('\n').filter(Boolean);
  const events = []; let malformed = 0;
  for (const line of lines) { const event = parseEventLine(line); if (event) events.push(event); else malformed += 1; }
  return { present: true, unreadable: false, events, malformed };
}
function fileMtimeIso(file) { const stat = statOrNull(file); return stat ? stat.mtime.toISOString() : null; }
// What a run.finished event says when no readable report exists: the refusal
// code of a refused launch, and the run's own denial count. A readable report
// always wins over both.
function plainObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function eventRefusal(finished) {
  const refused = finished && plainObject(finished.refused) ? finished.refused : null;
  return refused && typeof refused.code === 'string' && REFUSAL_CODE_RE.test(refused.code) ? { code: refused.code, message: EVENTS_REFUSAL } : null;
}
function eventDenials(finished) {
  const denials = finished && plainObject(finished.denials) ? finished.denials : null;
  return denials && Number.isSafeInteger(denials.count) && denials.count >= 0 ? denials : null;
}
// Structured telemetry (supervisor or egress proxy) is the primary source of a denial count. Only
// 'kernel-native' and 'proxy-authoritative' name such a source; every other value, including the
// legacy 'workload-output', is the output-scraping fallback and is always reported as incomplete.
const AUTHORITATIVE_SIGNALS = new Set(['kernel-native', 'proxy-authoritative']);
const MAX_DENIAL_TOTAL = 2147483647;
function counter(value) { return Number.isSafeInteger(value) && value >= 0 && value <= MAX_DENIAL_TOTAL ? value : null; }
// A recorded denials object reduced to bounded, fixed fields: no path, host or text is carried over here.
function denialTelemetry(denials) {
  if (!plainObject(denials) || counter(denials.count) === null) return null;
  if (openObservation(denials)) return { count: denials.count, signal: denials.signal, complete: false, breakdown: null };
  const authoritative = AUTHORITATIVE_SIGNALS.has(denials.signal);
  const signal = authoritative ? denials.signal : 'workload-output-inferred';
  let breakdown = null;
  if (authoritative && plainObject(denials.breakdown)) {
    const fsCount = counter(denials.breakdown.fs), syscall = counter(denials.breakdown.syscall), egress = counter(denials.breakdown.egress);
    if (fsCount !== null && syscall !== null && egress !== null && fsCount + syscall + egress === denials.count) breakdown = { fs: fsCount, syscall, egress };
  }
  // Complete only when the recorder claims it, names an authoritative source and the layers add up.
  const complete = authoritative && denials.complete === true && breakdown !== null;
  return { count: denials.count, signal, complete, breakdown };
}
// A recorded event is one line (or one chunk) of output as the event
// writer stored it, so each is counted on its own: joining them could merge
// two lines into one.
function countInferred(events) {
  let count = 0, first = null, firstLine = null;
  for (const event of events) {
    if (event.type !== 'workload.stdout' && event.type !== 'workload.stderr') continue;
    const one = countDeniedLines([event.text]);
    count += one.count;
    if (one.count && first === null) first = one.first;
    if (one.count && firstLine === null) firstLine = one.firstLine;
  }
  return { count, first, firstLine };
}
function buildRunSummary(runsDir, runId) {
  const reportInfo = readReport(runsDir, runId);
  const eventsInfo = readEvents(runsDir, runId);
  const report = reportInfo.unreadable ? null : reportInfo.report;
  const complete = Boolean(report);
  const eventsRecorded = eventsInfo.present && !eventsInfo.unreadable;
  const inferred = eventsRecorded ? countInferred(eventsInfo.events) : null;
  const finished = !report && eventsRecorded ? eventsInfo.events.find(event => event.type === 'run.finished') || null : null;
  // The report's own count (taken live while the run streamed) wins. Without
  // a readable report, the same count carried by run.finished is used; the
  // event lines are the fallback for streams written before either existed.
  const reportDenials = report && report.denials && Number.isInteger(report.denials.count) ? report.denials : null;
  const runDenials = reportDenials || eventDenials(finished);
  const inferredKernelBlocks = runDenials ? runDenials.count : (inferred ? inferred.count : null);
  const telemetry = denialTelemetry(runDenials) || (inferred ? { count: inferred.count, signal: 'workload-output-inferred', complete: false, breakdown: null } : null);
  const firstDenied = safeDenied(runDenials ? runDenials.first : (inferred ? inferred.first : null));
  const refused = report && report.refused && typeof report.refused.code === 'string' ? report.refused : eventRefusal(finished);
  let at = null;
  if (report) at = report.at;
  else if (eventsRecorded && eventsInfo.events.length) { const first = eventsInfo.events.at(0); at = typeof first.at === 'string' ? first.at : null; }
  if (!at) at = fileMtimeIso(path.join(runsDir, `${runId}.ndjson`)) || fileMtimeIso(path.join(runsDir, `${runId}.json`));
  return {
    runId, at: at || new Date(0).toISOString(),
    exitCode: report && Number.isInteger(report.exitCode) ? report.exitCode : null,
    signal: report ? (report.signal ?? null) : null,
    complete, eventsRecorded, inferredKernelBlocks, firstDenied, refused, ...openObservation(runDenials),
    denialSignal: telemetry ? telemetry.signal : null, denialComplete: telemetry ? telemetry.complete : null, denialBreakdown: telemetry ? telemetry.breakdown : null,
    policySha256: report ? (report.policySha256 ?? null) : null,
    policySource: report ? (report.policySource ?? null) : null,
    unreadable: (reportInfo.present && reportInfo.unreadable) || eventsInfo.unreadable,
  };
}
function listRuns(stateDir, { limit = 20 } = {}) {
  const runsDir = path.join(stateDir, 'runs');
  const summaries = runIdsIn(runsDir).map(runId => buildRunSummary(runsDir, runId));
  summaries.sort((a, b) => { const left = Date.parse(a.at) || 0, right = Date.parse(b.at) || 0; return right - left; });
  return summaries.slice(0, limit);
}
function readRun(stateDir, runId) {
  const runsDir = path.join(stateDir, 'runs');
  const reportInfo = readReport(runsDir, runId);
  const eventsInfo = readEvents(runsDir, runId);
  const report = reportInfo.unreadable ? null : reportInfo.report;
  const ruleset = eventsInfo.events.find(event => event.type === 'kernel.ruleset') || null;
  const finished = eventsInfo.events.find(event => event.type === 'run.finished') || null;
  const events = eventsInfo.events.filter(event => event.type === 'workload.stdout' || event.type === 'workload.stderr')
    .map(event => ({ type: event.type, text: event.text }));
  const inferredKernelBlocks = events.filter(event => isInferredKernelBlock(event.text));
  const recorded = report && plainObject(report.denials) ? report.denials : eventDenials(finished);
  const denialInfo = denialTelemetry(recorded) || { count: null, signal: 'workload-output-inferred', complete: false, breakdown: null };
  return {
    kind: 'kernel-run', runId, report,
    ...(openObservation(recorded) ? { observedOpenFailures: recorded.count } : {}),
    denialSignal: denialInfo.signal, denialComplete: denialInfo.complete, denialBreakdown: denialInfo.breakdown,
    reportUnreadable: reportInfo.present && reportInfo.unreadable,
    ruleset, finished,
    eventsRecorded: eventsInfo.present && !eventsInfo.unreadable,
    eventsUnreadable: eventsInfo.unreadable,
    events, malformed: eventsInfo.malformed,
    inferredKernelBlocks, deniedPathsObservable: false, note: RUN_NOTE,
    gate: { linked: false },
  };
}

// ------------------------------------------------------------- receipts

// Reads the newest MAX_SEGMENTS_READ segments (newest first, then reverses
// to chronological order), verifying each independently. Any RECEIPT_*/
// SECVELOPE_* failure is surfaced to the caller as a thrown error with that
// `code`, never a crash: the CLI turns it into "gate history unavailable
// (<code>)". `state.status` reads this same store while the service runs.
async function readGateDecisions(loaded) {
  const streamId = loaded.config.streamId;
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId });
  const hasSegments = typeof receipts.exportSegment === 'function';
  const records = [];
  let scope = 'all';
  if (hasSegments) {
    const newestBundle = await receipts.exportSegment(authority);
    const newestManifest = JSON.parse(newestBundle.toString('utf8')).manifest;
    const newestIndex = newestManifest.segment;
    let readCount = 0;
    for (let index = newestIndex; index >= 1 && readCount < MAX_SEGMENTS_READ; index -= 1, readCount += 1) {
      const bundle = index === newestIndex ? newestBundle : await receipts.exportSegment(authority, index);
      const verification = receipts.verifySegmentBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId } });
      if (!verification.valid) { const error = new Error(verification.errorCode || 'RECEIPT_SEGMENT_INVALID'); error.code = verification.errorCode || 'RECEIPT_SEGMENT_INVALID'; throw error; }
      const manifest = JSON.parse(bundle.toString('utf8')).manifest;
      for (const file of manifest.files) for (const row of file.records) {
        const explained = receipts.explain(Buffer.from(row.rawBytes, 'base64'), { publicKeys: authority.publicKeys, expectedStreamId: streamId });
        if (explained?.valid && explained.record) records.push(explained.record);
      }
    }
    if (newestIndex > MAX_SEGMENTS_READ) scope = 'recent-segments';
  } else {
    const bundle = await receipts.exportBundle(authority);
    const verification = receipts.verifyBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId } });
    if (!verification.valid) { const error = new Error(verification.errorCode || 'RECEIPT_INVALID'); error.code = verification.errorCode || 'RECEIPT_INVALID'; throw error; }
    const manifest = JSON.parse(bundle.toString('utf8')).manifest;
    for (const file of manifest.files) for (const row of file.records) {
      const explained = receipts.explain(Buffer.from(row.rawBytes, 'base64'), { publicKeys: authority.publicKeys, expectedStreamId: streamId });
      if (explained?.valid && explained.record) records.push(explained.record);
    }
  }
  records.sort((a, b) => (a.occurredAt < b.occurredAt ? -1 : a.occurredAt > b.occurredAt ? 1 : 0));
  return { records, scope };
}
// The same records through the core's lock-free reader (receipts.readSegment, which verifies every
// row with the checks a segment export uses and retries a read that raced a write), for a reader that
// runs while the service keeps writing: the service's tally rebuild (tally-worker.cjs). It takes no
// writer lock, so it never holds up a commit or a /health check. An empty store is no fault here: its
// tally is complete and empty.
async function readGateDecisionsLive(loaded) {
  const streamId = loaded.config.streamId, store = { root: loaded.storeDir, streamId };
  const newest = await receipts.readSegment(store);
  const records = [];
  for (let index = newest.index, readCount = 0; index >= 1 && readCount < MAX_SEGMENTS_READ; index -= 1, readCount += 1) {
    const segment = index === newest.index ? newest : await receipts.readSegment(store, index);
    for (const row of segment.rows) {
      const explained = receipts.explain(row.raw, { publicKeys: segment.publicKeys, expectedStreamId: streamId });
      if (explained?.valid && explained.record) records.push(explained.record);
    }
  }
  records.sort((a, b) => (a.occurredAt < b.occurredAt ? -1 : a.occurredAt > b.occurredAt ? 1 : 0));
  return { records, scope: newest.index > MAX_SEGMENTS_READ ? 'recent-segments' : 'all' };
}
// Shared with selftest.cjs (claude-hook.cjs is the one place this predicate
// is defined): every session id a self-test writes, including `secvelope
// init`'s own hook-answer probe (session id 'secvelope-init-self-test'), not
// only the ones this module's own callers write.
const isSelfTestSession = claudeHook.isSelfTestSession;
// A `secvelope check` session named by default is <agent>-<12 hex>, so its
// agent label is read back from the id. A Claude Code session id is a UUID
// (whose last group is also 12 hex digits) and a self-test session is
// labelled self-test: neither ever gets an agent label, and neither does any
// other id (one passed with --session or SECVELOPE_SESSION).
const DEFAULT_AGENT_SESSION_RE = /^([A-Za-z0-9][A-Za-z0-9._-]{0,31})-[0-9a-f]{12}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function agentOf(sessionId) {
  if (typeof sessionId !== 'string' || UUID_RE.test(sessionId) || isSelfTestSession(sessionId)) return null;
  const match = DEFAULT_AGENT_SESSION_RE.exec(sessionId);
  return match ? match.at(1) : null;
}
function summarizeSessions(records, { limit = 10 } = {}) {
  const bySession = new Map();
  for (const record of records) {
    const id = record.sessionId;
    if (!bySession.has(id)) bySession.set(id, { sessionId: id, firstAt: record.occurredAt, lastAt: record.occurredAt, decisions: 0, blocked: 0, wouldBlock: 0, selfTest: isSelfTestSession(id), agent: agentOf(id) });
    const entry = bySession.get(id);
    entry.decisions += 1;
    if (record.effectiveDecision === 'deny') entry.blocked += 1;
    if (record.originalDecision === 'deny' && record.effectiveDecision === 'allow') entry.wouldBlock += 1;
    if (record.occurredAt < entry.firstAt) entry.firstAt = record.occurredAt;
    if (record.occurredAt > entry.lastAt) entry.lastAt = record.occurredAt;
  }
  const sessions = Array.from(bySession.values());
  sessions.sort((a, b) => (a.lastAt < b.lastAt ? 1 : a.lastAt > b.lastAt ? -1 : 0));
  // Self-test sessions (every `secvelope test` run adds one) must not crowd
  // real Claude Code sessions out of the newest-`limit` window: they never
  // count against the limit, though they still appear in lastAt order.
  const kept = [];
  let realCount = 0;
  for (const session of sessions) {
    if (session.selfTest) { kept.push(session); continue; }
    if (realCount >= limit) continue;
    kept.push(session); realCount += 1;
  }
  return kept;
}

// ---------------------------------------------------------------- render

function formatUtc(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  const pad = value => String(value).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}Z`;
}
const RULE_LETTER_LABEL = new Map([['r', 'read'], ['w', 'write'], ['b', 'read+write'], ['d', 'read subtree'], ['c', 'create/write'], ['x', 'exec']]);
function stripWorkspacePrefix(value) { return value.startsWith('/workspace/') ? value.slice('/workspace/'.length) : value; }
function groupRules(rules) {
  const order = [], groups = new Map();
  for (const rule of rules) {
    const tab = rule.indexOf('\t');
    if (tab === -1) continue;
    const letter = rule.slice(0, tab), rest = printable(stripWorkspacePrefix(rule.slice(tab + 1)));
    if (!groups.has(letter)) { groups.set(letter, []); order.push(letter); }
    groups.get(letter).push(rest);
  }
  return order.map(letter => ({ label: RULE_LETTER_LABEL.get(letter) || letter, paths: groups.get(letter) }));
}
function joinCapped(paths, cap = 20) {
  if (paths.length <= cap) return paths.join(', ');
  return `${paths.slice(0, cap).join(', ')}, … and ${paths.length - cap} more`;
}
function finishedLine(report, finished, inferredCount) {
  if (report && report.refused && typeof report.refused.code === 'string') {
    return `refused (${printable(report.refused.code)}): ${printable(report.refused.message || '')} Next: ${printable(report.refused.next || '')}`;
  }
  const streamRefusal = report ? null : eventRefusal(finished);
  if (streamRefusal) return `refused (${streamRefusal.code}): ${streamRefusal.message}`;
  const exitCode = report ? report.exitCode : (finished ? finished.exitCode : undefined);
  const signal = report ? report.signal : (finished ? finished.signal : null);
  if (exitCode === undefined || exitCode === null) {
    if (signal) return `stopped by ${signal} (deadline or output limit)`;
    return 'incomplete — no finish recorded';
  }
  const parts = [`exit ${exitCode}`];
  const denials = report ? (report.denials && Number.isInteger(report.denials.count) ? report.denials : null) : eventDenials(finished);
  if (openObservation(denials)) return parts.concat(openPhrase(denials.count)).join(' · ');
  const structured = denialTelemetry(denials);
  const phrase = structured && structured.signal !== 'workload-output-inferred' && structured.count > 0
    ? structuredPhrase(structured) : denialPhrase(denials);
  if (phrase) parts.push(`${phrase} — check the output; a test runner may have run nothing`);
  else if (inferredCount > 0) parts.push(`${inferredCount} line${inferredCount === 1 ? '' : 's'} permission error hint (inferred)`);
  return parts.join(' · ');
}
function renderRun(view) {
  const lines = [`Run ${view.runId}`];
  const report = view.report;
  const at = report ? report.at : (view.ruleset ? view.ruleset.at : null);
  const policyBit = report ? `${printable(report.policySource || 'local')} policy ${String(report.policySha256 || '').slice(0, 8)}` : null;
  lines.push(`  started   ${at ? formatUtc(at) : 'unknown'}${policyBit ? ` · ${policyBit}` : ''}`);
  const kernel = report ? report.kernel : null;
  if (kernel) lines.push(`  kernel    Landlock ABI ${kernel.abi} · ${printable(kernel.backend)} · network ${kernel.network === 'container-none' ? 'none' : printable(kernel.network)} · qualified:${kernel.qualified === true}`);
  if (view.ruleset) {
    const groups = groupRules(view.ruleset.rules || []);
    lines.push(`  ruleset   ${(view.ruleset.rules || []).length} rules · ${view.ruleset.entriesExamined} entries examined · creation: ${printable(view.ruleset.creation)}`);
    for (const group of groups) lines.push(`            ${group.label.padEnd(14)}${joinCapped(group.paths)}`);
  } else {
    lines.push('  ruleset: not recorded in .secvelope/runs (events went elsewhere or were off)');
  }
  if (view.eventsRecorded) {
    lines.push('  output    (redacted as recorded)');
    const shown = view.events.slice(0, 200);
    for (const event of shown) {
      const label = event.type === 'workload.stdout' ? 'stdout' : 'stderr';
      const inferred = isInferredKernelBlock(event.text);
      lines.push(`            ${label}  ${printable(event.text)}${inferred ? '   ← permission error hint (inferred)' : ''}`);
    }
    if (view.events.length > 200) lines.push(`            … ${view.events.length - 200} more lines in .secvelope/runs/${view.runId}.ndjson`);
    if (view.malformed > 0) lines.push(`            ${view.malformed} malformed line${view.malformed === 1 ? '' : 's'} skipped`);
  } else if (view.eventsUnreadable) {
    lines.push('  output    unreadable (not a private file)');
  }
  lines.push(`  finished  ${finishedLine(report, view.finished, view.inferredKernelBlocks.length)}`);
  lines.push(`  note      ${view.note}`);
  lines.push('  gate      No tool-call session is linked to this run — kernel runs do not pass through the tool-call gate.');
  return lines.join('\n');
}
function decisionLine(record, currentPolicy, currentDigest) {
  const time = formatUtc(record.occurredAt);
  if (record.effectiveDecision === 'allow' && record.originalDecision === 'allow') return `${time}  ${record.toolName}  allowed`;
  const reasonCode = (record.reasonCodes && record.reasonCodes.at(0)) || 'POLICY_DENY';
  const ruleBit = record.ruleId ? ` · rule ${shortRuleId(record.ruleId)}` : '';
  let pointerBit = '';
  if (record.policyPointer) {
    const dotted = humanPointer(record.policyPointer);
    if (currentDigest && record.policyDigest === currentDigest) {
      const pattern = claudeHook.resolvePattern(currentPolicy, record.policyPointer);
      pointerBit = ` · ${dotted}${pattern !== null ? ` "${pattern}"` : ''}`;
    } else pointerBit = ` · ${dotted} (policy has changed since)`;
  }
  const suffix = `${reasonCode}${ruleBit}${pointerBit}`;
  // 'audit mode' is only ever true of record.mode === 'audit': an enforce-mode
  // advisory decision (a deny recorded but not blocking, for reasons other
  // than audit mode, e.g. subprocess policy) is a different thing and must
  // not be mislabelled as audit mode.
  if (record.originalDecision === 'deny' && record.effectiveDecision === 'allow') {
    return record.mode === 'audit'
      ? `${time}  ${record.toolName}  would be blocked (audit mode: allowed): ${suffix}`
      : `${time}  ${record.toolName}  recorded, not blocked (advisory: ${suffix})`;
  }
  return `${time}  ${record.toolName}  blocked by gate: ${suffix}`;
}
function humanPointer(pointer) {
  if (typeof pointer !== 'string' || !pointer) return String(pointer);
  let out = '';
  for (const part of pointer.split('/').filter(Boolean)) out += /^\d+$/.test(part) ? `[${part}]` : (out ? `.${part}` : part);
  return out;
}
function shortRuleId(ruleId) {
  if (typeof ruleId !== 'string') return ruleId;
  const match = /^(R-[A-Za-z0-9]+-)([0-9a-f]+)$/.exec(ruleId);
  return match ? `${match.at(1)}${match.at(2).slice(0, 8)}` : ruleId;
}
function renderSession(view) {
  const lines = [`Gate session ${view.sessionId}${view.agent ? ` (agent ${view.agent})` : ''}${view.selfTest ? ' (self-test)' : ''}`];
  for (const record of view.decisions) lines.push(`  ${decisionLine(record, view.currentPolicy, view.currentPolicyDigest)}`);
  lines.push(`  ${view.decisions.length} decision${view.decisions.length === 1 ? '' : 's'} · ${view.blocked} blocked by gate · signatures verified`);
  lines.push('  Receipts record the tool, the decision and the rule — not the path or command.');
  return lines.join('\n');
}
function runListLine(run) {
  const time = formatUtc(run.at);
  const shortId = run.runId.slice(0, 12);
  if (run.refused) {
    return `${time}  refused (${printable(run.refused.code)})  ${shortId}  ${printable(run.refused.message || 'the kernel did not start the workload')}`;
  }
  const exitLabel = run.complete ? (Number.isInteger(run.exitCode) ? `exit ${run.exitCode}` : (run.signal ? `stopped by ${run.signal}` : 'incomplete')) : 'incomplete';
  let detail;
  // An unsafe run file (a symlink, or group/world-readable) is never read,
  // so its 'incomplete' state must not be explained as an ordinary "no
  // finish recorded" — that would name the wrong cause.
  if (run.unreadable) detail = 'unreadable (not a private file)';
  else if (Number.isSafeInteger(run.observedOpenFailures)) detail = openPhrase(run.observedOpenFailures);
  else if (run.complete && run.denialSignal && run.denialSignal !== 'workload-output-inferred' && run.inferredKernelBlocks !== null) {
    const layers = run.denialBreakdown ? ` (fs ${run.denialBreakdown.fs}, syscall ${run.denialBreakdown.syscall}, egress ${run.denialBreakdown.egress})` : '';
    detail = `${run.inferredKernelBlocks} denial${run.inferredKernelBlocks === 1 ? '' : 's'} recorded by ${run.denialSignal}${layers}${run.denialComplete ? '' : ', not a complete list'}`;
  } else if (run.complete && run.inferredKernelBlocks > 0 && !run.eventsRecorded) {
    detail = `${denialPhrase({ count: run.inferredKernelBlocks, first: run.firstDenied })} (inferred from output)`;
  } else if (!run.eventsRecorded) detail = 'events not recorded here (sent elsewhere or turned off)';
  else if (!run.complete) detail = 'no finish recorded (interrupted or still running)';
  else if (run.inferredKernelBlocks === null) detail = 'events not recorded here (sent elsewhere or turned off)';
  else if (run.inferredKernelBlocks > 0) {
    const noun = run.inferredKernelBlocks === 1 ? 'line' : 'lines', verb = run.inferredKernelBlocks === 1 ? 'mentions' : 'mention';
    detail = `${run.inferredKernelBlocks} ${noun} ${verb} EACCES/EPERM/EROFS — unverified signal (inferred${run.firstDenied ? `; first: ${printable(run.firstDenied)}` : ''})`;
  } else detail = 'no permission errors in output · incomplete coverage';
  return `${time}  ${exitLabel}  ${shortId}  ${detail}`;
}
function sessionListLine(session) {
  const time = formatUtc(session.lastAt);
  return `${time}  ${session.sessionId}  ${session.decisions} decision${session.decisions === 1 ? '' : 's'} · ${session.blocked} blocked by gate${session.agent ? `  (agent ${session.agent})` : ''}${session.selfTest ? '  (self-test)' : ''}`;
}
function renderRunList(view) {
  const lines = [];
  if (!view.runs.length) lines.push('No kernel runs yet. Start one with: secvelope run -- sh -c "your command"');
  else { lines.push('Kernel runs · .secvelope/runs · newest first'); for (const run of view.runs) lines.push(`  ${runListLine(run)}`); }
  if (view.gateHistoryError) lines.push(`Gate sessions: unavailable (${view.gateHistoryError})`);
  else {
    // With more history than MAX_SEGMENTS_READ segments, this list is read
    // from the newest few only: say so, rather than silently showing a
    // partial history as if it were complete. `secvelope verify` checks all.
    const header = view.gateHistoryScope === 'recent-segments'
      ? 'Gate sessions (newest 4 segments; secvelope verify checks all) · signed receipts · newest first'
      : 'Gate sessions · signed receipts · newest first';
    lines.push(header); for (const session of view.sessions) lines.push(`  ${sessionListLine(session)}`);
  }
  lines.push('Show one: secvelope runs show <run id prefix | session id>');
  return lines.join('\n');
}

module.exports = { openObservation, openPhrase, MAX_SEGMENTS_READ, createDenialCounter, countDeniedLines, denialPhrase, listRuns, readRun, readGateDecisions, readGateDecisionsLive, summarizeSessions, agentOf, isInferredKernelBlock, renderRunList, renderRun, renderSession, printable };
