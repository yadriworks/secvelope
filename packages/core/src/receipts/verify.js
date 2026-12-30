// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { admitReceiptFiles, admitVerifierOptions } = require('../gate/input');
const { inspectFiles, baseReport } = require('./history');

const KERNEL_TYPE = 'secvelope-kernel-event';
const TIERS = new Set(['primary-abi6', 'primary-abi4-5', 'degraded-abi3', 'delegated-vm-macos', 'delegated-vm-wsl2']);
const BACKENDS = new Set(['linux-native-landlock', 'linux-container-landlock', 'colima-container-landlock', 'wsl2-landlock']);
const EGRESS_MODES = new Set(['none', 'uds-proxy-allowlist']);
const DENIAL_SIGNALS = new Set(['kernel-native', 'proxy-authoritative', 'none']);
const SHA256 = /^[0-9a-f]{64}$/;
const RUN_ID = /^[0-9a-f]{32}$/;
const MASK = /^0x[0-9a-f]{16}$/;
const PROFILE = /^[A-Za-z0-9._-]{1,64}$/;
// Fields an exit record must repeat unchanged from its launch record.
const ATTESTED = ['enforcementTier', 'backend', 'landlockAbi', 'handledAccessFs', 'handledAccessNet', 'scoped',
  'seccompProfile', 'seccompProfileSha256', 'launcherBinarySha256', 'rulesetSha256', 'policyDigest',
  'egressMode', 'egressPolicySha256', 'qualified'];

function abiMatchesTier(tier, abi) {
  if (tier === 'primary-abi6') return abi >= 6;
  if (tier === 'primary-abi4-5') return abi === 4 || abi === 5;
  if (tier === 'degraded-abi3') return abi === 3;
  return true;
}

// Returns null when the attestation fields are well formed, else a short reason.
function attestationFault(e) {
  if (e.eventKind !== 'kernel.launch' && e.eventKind !== 'kernel.exit') return 'kind';
  if (typeof e.runId !== 'string' || !RUN_ID.test(e.runId)) return 'run-id';
  if (!TIERS.has(e.enforcementTier) || !BACKENDS.has(e.backend)) return 'tier';
  if (!Number.isSafeInteger(e.landlockAbi) || e.landlockAbi < 3 || !abiMatchesTier(e.enforcementTier, e.landlockAbi)) return 'abi';
  for (const mask of [e.handledAccessFs, e.handledAccessNet, e.scoped]) {
    if (typeof mask !== 'string' || !MASK.test(mask)) return 'mask';
  }
  if (typeof e.seccompProfile !== 'string' || !PROFILE.test(e.seccompProfile)) return 'seccomp-profile';
  for (const digest of [e.seccompProfileSha256, e.launcherBinarySha256, e.rulesetSha256, e.policyDigest]) {
    if (typeof digest !== 'string' || !SHA256.test(digest)) return 'digest';
  }
  if (!EGRESS_MODES.has(e.egressMode)) return 'egress-mode';
  if (e.egressMode === 'none' ? e.egressPolicySha256 !== null
    : typeof e.egressPolicySha256 !== 'string' || !SHA256.test(e.egressPolicySha256)) return 'egress-digest';
  if (e.qualified !== false) return 'qualified';
  if (!Number.isSafeInteger(e.denialCount) || e.denialCount < 0) return 'denial-count';
  if (!DENIAL_SIGNALS.has(e.denialSignal)) return 'denial-signal';
  if (e.eventKind === 'kernel.launch' && e.exitCode !== null) return 'exit-code';
  if (e.eventKind === 'kernel.exit' && !(Number.isSafeInteger(e.exitCode) && e.exitCode >= 0 && e.exitCode <= 255)) return 'exit-code';
  return null;
}

// Examines already signature- and chain-verified rows. Only kernel records are
// inspected; decision-only streams yield null and keep their original report.
function inspectKernel(rows) {
  const launches = new Map();
  const exited = new Set();
  const tiers = new Set();
  let launchCount = 0, exitCount = 0, denialTotal = 0, lastLaunchIndex = -1, lastLaunchRun = null;
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows.at(i), e = row.event;
    if (e.type !== KERNEL_TYPE) continue;
    const fault = e.version === 1 ? attestationFault(e) : 'version';
    if (fault) return { fault: 'KERNEL_ATTESTATION_INVALID', reason: fault, row };
    if (e.eventKind === 'kernel.launch') {
      if (launches.has(e.runId)) return { fault: 'KERNEL_DUPLICATE_RUN', reason: 'duplicate-launch', row };
      launches.set(e.runId, e);
      launchCount += 1; lastLaunchIndex = i; lastLaunchRun = e.runId;
    } else {
      const launch = launches.get(e.runId);
      if (!launch) return { fault: 'UNMATCHED_KERNEL_EXIT', reason: 'unknown-run', row };
      if (exited.has(e.runId)) return { fault: 'KERNEL_DUPLICATE_RUN', reason: 'duplicate-exit', row };
      const actualFields = new Map(Object.entries(e)), launchFields = new Map(Object.entries(launch));
      for (const name of ATTESTED) {
        if (actualFields.get(name) !== launchFields.get(name)) return { fault: 'KERNEL_ATTESTATION_MISMATCH', reason: name, row };
      }
      exited.add(e.runId);
      exitCount += 1; denialTotal += e.denialCount;
    }
    tiers.add(e.enforcementTier);
  }
  if (launchCount === 0 && exitCount === 0) return null;
  const findings = [];
  for (const [runId] of launches) {
    if (exited.has(runId)) continue;
    // Only the most recent launch may still be running; any other is an error.
    const active = runId === lastLaunchRun && lastLaunchIndex >= 0 &&
      rows.slice(lastLaunchIndex + 1).every(r => r.event.type !== KERNEL_TYPE);
    findings.push({ code: 'UNMATCHED_KERNEL_LAUNCH', runId, severity: active ? 'warning' : 'error' });
  }
  return { summary: Object.freeze({ launches: launchCount, exits: exitCount, unmatchedLaunches: findings.length,
    denials: denialTotal, tiers: Object.freeze([...tiers].sort()), qualified: false,
    findings: Object.freeze(findings.map(f => Object.freeze(f))) }),
  fatal: findings.find(f => f.severity === 'error') || null };
}

function verifyReceipts(rawFiles, rawOptions) {
  try {
    const options = admitVerifierOptions(rawOptions);
    const files = admitReceiptFiles(rawFiles);
    if (!options.ok || !files.ok) return Object.freeze(baseReport());
    const inspected = inspectFiles(files.value, options.value);
    if (!inspected.report.valid) return inspected.report;
    const kernel = inspectKernel(inspected.rows);
    if (kernel === null) return inspected.report;
    if (kernel.fault || kernel.fatal) {
      const code = kernel.fault || kernel.fatal.code;
      const report = baseReport('invalid', kernel.reason || 'unmatched-launch');
      report.recordCount = inspected.report.recordCount;
      report.errorCode = code;
      if (kernel.row) { report.brokenEventId = kernel.row.event.eventId; report.brokenOrdinal = kernel.row.ordinal; }
      return Object.freeze(report);
    }
    return Object.freeze({ ...inspected.report, kernel: kernel.summary });
  } catch (_) { return Object.freeze(baseReport()); }
}

module.exports = { verifyReceipts, inspectKernel, attestationFault };
