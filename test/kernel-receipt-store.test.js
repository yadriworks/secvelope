// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { receipts } = require('../packages/core/index.js');
const state = require('../packages/cli/lib/state.cjs');
const { appendKernelLaunchReceipt, appendKernelExitReceipt } = require('../packages/cli/lib/receipts.cjs');
const { enrolled, lines, record, root } = require('./receipts/fixtures');
const { runtimeCopy, replaceOnce, child } = require('./receipts/process-fixtures');

const runId = 'b'.repeat(32);
const kernel = {
  enforcementTier: 'primary-abi4-5', backend: 'colima-container-landlock', abi: 4,
  handledAccessFs: 32767, handledAccessNet: 3, scoped: 0, qualified: false,
  seccomp: 'strict-allowlist-v1', seccompProfileSha256: 'a'.repeat(64),
  binarySha256: 'b'.repeat(64), rulesetFingerprint: 'c'.repeat(64), policySha256: 'd'.repeat(64)
};
const launch = {
  eventId: 'launch-a', eventKind: 'kernel.launch', runId, enforcementTier: kernel.enforcementTier,
  backend: kernel.backend, landlockAbi: 4, handledAccessFs: '0x0000000000007fff',
  handledAccessNet: '0x0000000000000003', scoped: '0x0000000000000000',
  seccompProfile: kernel.seccomp, seccompProfileSha256: kernel.seccompProfileSha256,
  launcherBinarySha256: kernel.binarySha256, rulesetSha256: kernel.rulesetFingerprint,
  policyDigest: kernel.policySha256, egressMode: 'none', egressPolicySha256: null,
  qualified: false, exitCode: null, denialCount: 0, denialSignal: 'none', occurredAt: '2026-01-01T12:00:00.000Z'
};
const exit = { ...launch, eventId: 'exit-a', eventKind: 'kernel.exit', exitCode: 0 };
const store = storeDir => ({ storeDir, config: { streamId: 'stream-1' } });

test('Kernel and tool writes share one queue and reject invalid inputs and conflicting IDs', async t => {
  const { folder, writer } = await enrolled(t, receipts);
  for (const change of [{ qualified: true }, { version: 1 }, { exitCode: 0 }, { exitCode: undefined }])
    await assert.rejects(writer.writeKernelEvent({ ...launch, ...change }), { code: 'RECEIPT_INPUT_INVALID' });
  await assert.rejects(writer.writeDecision(launch), { code: 'RECEIPT_INPUT_INVALID' });
  const acks = await Promise.all([writer.writeKernelEvent(launch), writer.writeDecision(record('tool')), writer.writeKernelEvent(exit)]);
  assert.deepEqual(acks.map(a => a.ordinal), [0, 1, 2]);
  assert.deepEqual(await writer.writeKernelEvent(launch), { ...acks[0], duplicate: true });
  await assert.rejects(writer.writeKernelEvent({ ...launch, policyDigest: 'e'.repeat(64) }), { code: 'RECEIPT_ID_CONFLICT' });
  await assert.rejects(writer.writeDecision(record(launch.eventId)), { code: 'RECEIPT_ID_CONFLICT' });
  await assert.rejects(writer.writeKernelEvent({ ...launch, eventId: 'tool' }), { code: 'RECEIPT_ID_CONFLICT' });
  assert.equal(lines(folder).length, 3);
  await writer.close();
  await assert.rejects(writer.writeKernelEvent(exit), { code: 'RECEIPT_CLOSED' });
  const tools = [];
  const proof = await state.verifySegments(store(folder), { visitDecision: row => tools.push(row.decisionId) });
  assert.equal(proof.valid, true);
  assert.deepEqual(tools, ['tool']);
  assert.equal(proof.kernel.exits, 1);
});

test('CLI writes a real pair and verifies the signed launch details offline', async t => {
  const project = root(t);
  await state.initialize(project);
  const loaded = await state.loadState(project);
  const before = await state.verifySegments(loaded);
  assert.equal(before.kernel, undefined);
  await appendKernelLaunchReceipt({ project, kernel, runId });
  const pending = await state.verifySegments(loaded);
  assert.equal(pending.kernel.findings[0].code, 'UNMATCHED_KERNEL_LAUNCH');
  await appendKernelExitReceipt({ project, kernel, runId, exitCode: 0 });
  const proof = await state.verifySegments(loaded, { expectedCut: before.cut });
  assert.ok(proof.valid && proof.chainVerified && proof.signaturesVerified && proof.externalCutVerified);
  assert.equal(proof.recordCount, before.recordCount + 2);
  assert.deepEqual(proof.kernel, {
    launches: 1, exits: 1, unmatchedLaunches: 0, denials: 0, qualified: false, findings: [],
    latestLaunch: { runId, backend: kernel.backend, landlockAbi: 4,
      seccompProfileSha256: kernel.seccompProfileSha256, rulesetSha256: kernel.rulesetFingerprint }
  });
});

test('The history rejects signed but inconsistent launch and exit details', async t => {
  const { folder, writer } = await enrolled(t, receipts);
  await writer.writeKernelEvent(launch);
  await writer.writeKernelEvent({ ...exit, rulesetSha256: 'e'.repeat(64) });
  const proof = await state.verifySegments(store(folder));
  assert.equal(proof.valid, false);
  assert.equal(proof.errorCode, 'KERNEL_ATTESTATION_MISMATCH');
  assert.equal(proof.kernel, undefined);
});

test('Launch and exit can straddle a seal and the original launch remains idempotent', async t => {
  const { folder, writer } = await enrolled(t, receipts);
  const first = await writer.writeKernelEvent(launch);
  await writer.close();
  const copy = runtimeCopy(t);
  replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_RECORDS = 1000;', 'const SEGMENT_MAX_RECORDS = 1;');
  const result = await child(t, copy.folder, `
    const { receipts } = require('@yadriworks/secvelope-core');
    (async () => {
      const writer = receipts.createWriter(await receipts.keys.open({ root: process.argv[1], streamId: 'stream-1' }));
      await writer.writeKernelEvent(JSON.parse(process.argv[2]));
      await writer.close();
    })().catch(error => { console.error(error.code); process.exitCode = 1; });`, [folder, JSON.stringify(exit)], 30000).done;
  assert.equal(result.code, 0, result.stderr);
  const proof = await state.verifySegments(store(folder));
  assert.ok(proof.valid && proof.kernel.exits === 1 && proof.kernel.launches === 1);
  assert.equal(proof.segmentCount, 2);
  const next = receipts.createWriter(await receipts.keys.open({ root: folder, streamId: 'stream-1' }));
  t.after(() => next.close());
  assert.deepEqual(await next.writeKernelEvent(launch), { ...first, duplicate: true });
  await assert.rejects(next.writeKernelEvent({ ...launch, backend: 'linux-native-landlock' }), { code: 'RECEIPT_ID_CONFLICT' });
});

test('Offline export verifies every signature and the kernel pair after a signing key rotation', async t => {
  const evidence = require('../packages/cli/lib/evidence.cjs');
  const standalone = require('../packages/cli/bin/secvelope-verify-standalone.cjs');
  const project = root(t);
  await state.initialize(project);
  await appendKernelLaunchReceipt({ project, kernel, runId });
  const loaded = await state.loadState(project);
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  await receipts.keys.rotate(authority);
  await appendKernelExitReceipt({ project, kernel, runId, exitCode: 0 });
  const local = await state.verifySegments(loaded);
  assert.ok(local.valid && local.kernel.launches === 1 && local.kernel.exits === 1);
  const doc = await evidence.exportSignedEvidence(loaded, { env: {} });
  const offline = standalone.verifySignedExport(doc);
  assert.equal(offline.valid, true, offline.error);
  assert.deepEqual(offline.kernel, local.kernel);
  assert.equal(offline.recordsVerified, local.recordCount);
  assert.equal(offline.signaturesVerified, local.recordCount);
});

test('project trust and run history separate kernel receipts from tool decisions', async t => {
  const trust = require('../packages/cli/lib/trust-view.cjs');
  const runs = require('../packages/cli/lib/runs.cjs');
  const project = root(t);
  await state.initialize(project, { mode: 'enforce' });
  const loaded = await state.loadState(project);
  await appendKernelLaunchReceipt({ project, kernel, runId });
  await appendKernelExitReceipt({ project, kernel, runId, exitCode: 0 });
  const report = await trust.build(loaded);
  assert.ok(report.verified);
  assert.equal(report.kernel.launches, 1);
  assert.equal(report.kernel.exits, 1);
  assert.equal(report.kernel.qualified, false);
  assert.match(await trust.describe(report), /1 launched · 1 exited · 0 unmatched/);
  assert.equal((await trust.build(loaded, { session: 'example' })).kernel, undefined);
  for (const read of [runs.readGateDecisions, runs.readGateDecisionsLive]) {
    const { records } = await read(loaded);
    assert.ok(records.length > 0 && records.every(row => row && row.decisionId));
  }
});

test('signed kernel exits attribute proxy denials even with unknown filesystem telemetry', async t => {
  const project = root(t);
  await state.initialize(project);
  const filtered = { ...kernel, network: 'filtered-proxy', egressPolicySha256: '1'.repeat(64) };
  await appendKernelLaunchReceipt({ project, kernel: filtered, runId });
  const denialTelemetry = { denialSignal: 'proxy-authoritative', denialCount: 1,
    denialBreakdown: { fs: null, syscall: null, egress: 1 } };
  await appendKernelExitReceipt({ project, kernel: { ...filtered, denialTelemetry }, runId, exitCode: 0 });
  const proof = await state.verifySegments(await state.loadState(project));
  assert.ok(proof.valid);
  assert.equal(proof.kernel.denials, 1);
});
