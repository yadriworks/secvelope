// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
// Looking up one signed decision receipt in a project's store, and the cut hint that lets
// `secvelope verify --expected-cut FILE` prove, offline, that the receipt is still in the signed history.
// A receipt's id is its record hash (64 hex characters); the hook's deny sentence shows its first 8.
// Every segment is verified and anchored to the one before it while it is walked (the same walk as
// state.verifySegments), so a lookup never returns a record from a history that does not verify.
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const state = require('./state.cjs');

const PREFIX = /^[0-9a-f]{8,64}$/;
function failure(code, detail) { const error = new Error(code); error.code = code; if (detail) error.detail = detail; return error; }
function decodeDecision(record) {
  try {
    const envelope = JSON.parse(Buffer.from(record.rawBytes, 'base64').toString('utf8'));
    return JSON.parse(Buffer.from(envelope.eventBytes, 'base64').toString('utf8'));
  } catch { return null; }
}
// Calls visit({record, fileKey, position, segment}) for every record in stream order; position is the
// record's 1-based place in the whole stream, the streamRecordCount a cut at that record names.
async function walk(loaded, visit) {
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  let previous = null, position = 0;
  for (let index = 1; ; index += 1) {
    const bundle = await receipts.exportSegment(authority, index);
    const report = receipts.verifySegmentBundle(bundle, { publicKeys: authority.publicKeys,
      expectedContext: previous ? { streamId: authority.streamId, previous } : { streamId: authority.streamId } });
    if (!report.valid || report.chainStatus !== (index === 1 ? 'genesis-verified' : 'anchored-verified')) throw failure('SECVELOPE_RECEIPTS_INVALID');
    for (const file of JSON.parse(bundle.toString('utf8')).manifest.files) {
      for (const record of file.records) {
        position += 1;
        if (visit({ record, fileKey: file.key, position, segment: index }) === false) return;
      }
    }
    previous = report.segment;
    if (report.segment.latest) return;
  }
}
function view(entry) {
  return { id: entry.record.hash, eventId: entry.record.eventId, fileKey: entry.fileKey, ordinal: entry.record.ordinal,
    position: entry.position, segment: entry.segment, decision: decodeDecision(entry.record) };
}
async function loaded(project) { return state.loadState(project, { requirePolicy: false, allowMoved: true }); }
// The receipt whose id starts with `prefix` (8 to 64 lowercase hex characters). Refuses an ambiguous
// prefix (E_RECEIPT_AMBIGUOUS, with the matching ids) and an unknown one (E_RECEIPT_NOT_FOUND).
async function findReceipt(prefix, { project = process.cwd() } = {}) {
  const wanted = typeof prefix === 'string' ? prefix.toLowerCase() : '';
  if (!PREFIX.test(wanted)) throw failure('E_RECEIPT_ID');
  const matches = [];
  await walk(await loaded(project), entry => { if (entry.record.hash.startsWith(wanted)) matches.push(entry); return matches.length < 5; });
  if (!matches.length) throw failure('E_RECEIPT_NOT_FOUND');
  if (matches.length > 1) throw failure('E_RECEIPT_AMBIGUOUS', { ids: matches.map(entry => entry.record.hash) });
  return view(matches.at(0));
}
// The receipt the gate committed for one decision id (a hook call's tool_use_id), or null.
async function receiptForDecision(project, eventId) {
  let found = null;
  await walk(await loaded(project), entry => { if (entry.record.eventId === eventId) { found = entry; return false; } return true; });
  return found ? view(found) : null;
}
// The closed {tip, streamRecordCount} shape `secvelope verify --expected-cut` accepts, positioned at
// the receipt: verify passes while that exact record still holds that exact place in the stream.
function cutFor(receipt) {
  return { tip: { fileKey: receipt.fileKey, ordinal: receipt.ordinal, eventId: receipt.eventId, hash: receipt.id }, streamRecordCount: receipt.position };
}
// Saves the cut under .secvelope/reports (a private folder Secvelope already owns) and returns its path.
function saveCutHint(stateDir, receipt) {
  const directory = path.join(stateDir, 'reports');
  if (!fs.existsSync(directory)) fs.mkdirSync(directory, { mode: 0o700 });
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || !privateFs.owned(stat)) throw failure('SECVELOPE_STATE_UNSAFE');
  const file = path.join(directory, `receipt-${receipt.id.slice(0, 16)}.cut.json`);
  const temporary = `${file}.${process.pid}.tmp`;
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify(cutFor(receipt)) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(temporary, file);
  return file;
}
// Lifecycle receipts for a kernel run. Each one is a signed record in the same stream as the tool decisions, written
// through the core writer's kernel-event method. When core does not offer that method, or the report is missing any
// field the record needs, nothing is written and the call refuses (fail closed); no weaker record is substituted.
const HEX64 = /^[0-9a-f]{64}$/;
const RUN_ID = /^[0-9a-f]{32}$/;
const TIERS = new Set(['primary-abi6', 'primary-abi4-5', 'degraded-abi3', 'delegated-vm-macos', 'delegated-vm-wsl2']);
const BACKENDS = new Set(['linux-native-landlock', 'linux-container-landlock', 'colima-container-landlock', 'wsl2-landlock']);
const REASON = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const hexMask = value => (Number.isSafeInteger(value) && value >= 0 && value <= 0xffff) ? '0x' + value.toString(16).padStart(16, '0') : null;
// The denial fields a signed record may carry. The signed schema is closed: it holds one count and one signal
// ('kernel-native', 'proxy-authoritative' or 'none') and has no per-layer breakdown or inferred-signal field, so a
// breakdown is never written and output-inferred counts are recorded as 'none' (never as a denial count).
// When both kernel layers and the egress proxy reported, one signal cannot name both: the count then covers
// only the kernel layers (fs, syscall) and the egress denials are left out rather than attributed to the wrong source.
// Only bounded integers from a validated telemetry summary are read; no path, host or file content can reach a receipt.
const MAX_DENIAL_COUNT = 2147483647;
function denialFields(kernel) {
  const t = kernel.denialTelemetry;
  // The proxy reports only egress. Unavailable filesystem and syscall counts
  // stay unknown, and never become evidence for or against a denial.
  if (kernel.network === 'filtered-proxy' && t?.denialSignal === 'proxy-authoritative' &&
      Number.isSafeInteger(t.denialCount) && t.denialCount >= 0 && t.denialCount <= MAX_DENIAL_COUNT &&
      t.denialBreakdown?.egress === t.denialCount)
    return { denialCount: t.denialCount, denialSignal: 'proxy-authoritative' };
  if (!t || typeof t !== 'object' || t.available !== true || !t.breakdown || typeof t.breakdown !== 'object') return { denialCount: 0, denialSignal: 'none' };
  const { fs: fsCount, syscall, egress } = t.breakdown;
  if (![fsCount, syscall, egress].every(value => Number.isSafeInteger(value) && value >= 0)) return { denialCount: 0, denialSignal: 'none' };
  const kernelCount = fsCount + syscall;
  if (t.signal === 'kernel-native' && kernelCount <= MAX_DENIAL_COUNT) return { denialCount: kernelCount, denialSignal: 'kernel-native' };
  if (t.signal === 'proxy-authoritative' && egress <= MAX_DENIAL_COUNT) return { denialCount: egress, denialSignal: 'proxy-authoritative' };
  return { denialCount: 0, denialSignal: 'none' };
}
function kernelBody(runId, kernel, eventKind) {
  if (typeof runId !== 'string' || !RUN_ID.test(runId) || !kernel || typeof kernel !== 'object') throw failure('E_KERNEL_RECEIPT_INPUT');
  const filtered = kernel.network === 'filtered-proxy';
  const egressPolicySha256 = filtered ? kernel.egressPolicySha256 : null;
  const body = { eventKind, runId, eventId: `kernel-${eventKind === 'kernel.launch' ? 'launch' : 'exit'}-${runId}`,
    enforcementTier: kernel.enforcementTier, backend: kernel.backend, landlockAbi: kernel.abi,
    handledAccessFs: hexMask(kernel.handledAccessFs), handledAccessNet: hexMask(kernel.handledAccessNet), scoped: hexMask(kernel.scoped),
    seccompProfile: kernel.seccomp, seccompProfileSha256: kernel.seccompProfileSha256, launcherBinarySha256: kernel.binarySha256,
    rulesetSha256: kernel.rulesetFingerprint, policyDigest: kernel.policySha256,
    egressMode: filtered ? 'uds-proxy-allowlist' : 'none', egressPolicySha256: egressPolicySha256 === undefined ? null : egressPolicySha256,
    qualified: false, ...(eventKind === 'kernel.exit' ? denialFields(kernel) : { exitCode: null, denialCount: 0, denialSignal: 'none' }) };
  if (!TIERS.has(body.enforcementTier) || !BACKENDS.has(body.backend) || !Number.isSafeInteger(body.landlockAbi) || body.landlockAbi < 3 ||
      body.handledAccessFs === null || body.handledAccessNet === null || body.scoped === null || body.seccompProfile !== 'strict-allowlist-v1' ||
      kernel.qualified !== false || ![body.seccompProfileSha256, body.launcherBinarySha256, body.rulesetSha256, body.policyDigest].every(value => HEX64.test(value || '')) ||
      (filtered && !HEX64.test(egressPolicySha256 || ''))) throw failure('E_KERNEL_RECEIPT_INPUT');
  return body;
}
async function appendKernelEvent(project, body) {
  const loadedState = await loaded(project);
  const authority = await receipts.keys.open({ root: loadedState.storeDir, streamId: loadedState.config.streamId });
  const writer = receipts.createWriter(authority);
  try {
    if (typeof writer.writeKernelEvent !== 'function') throw failure('E_KERNEL_RECEIPT_UNSUPPORTED');
    const ack = await writer.writeKernelEvent({ ...body, occurredAt: new Date().toISOString() });
    if (!ack || ack.committed !== true) throw failure('E_KERNEL_RECEIPT_NOT_COMMITTED');
    return ack;
  } finally { await writer.close(); }
}
// Signed kernel.launch for a run whose launcher report was validated. `kernel` is the run result's kernel summary.
async function appendKernelLaunchReceipt({ project = process.cwd(), runId, kernel } = {}) {
  return appendKernelEvent(project, kernelBody(runId, kernel, 'kernel.launch'));
}
// Signed kernel.exit. A run stopped by the timeout or the egress watchdog (killed, no exit code) is recorded as exit
// code 137 with the termination reason; any other missing exit code is recorded as 1 with the reason 'abnormal-exit'.
async function appendKernelExitReceipt({ project = process.cwd(), runId, kernel, exitCode = null, signal = null, stopped = null } = {}) {
  const killed = signal === 'SIGKILL' || (typeof stopped === 'string' && stopped.length > 0);
  const code = Number.isInteger(exitCode) && exitCode >= 0 && exitCode <= 255 ? exitCode : killed ? 137 : 1;
  const raw = typeof stopped === 'string' && stopped ? stopped.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').slice(0, 64) : killed ? 'sigkill' : Number.isInteger(exitCode) ? 'exited' : 'abnormal-exit';
  const terminationReason = REASON.test(raw) ? raw : 'unspecified';
  return appendKernelEvent(project, { ...kernelBody(runId, kernel, 'kernel.exit'), exitCode: code, terminationReason });
}
module.exports = { findReceipt, receiptForDecision, cutFor, saveCutHint, appendKernelLaunchReceipt, appendKernelExitReceipt };
