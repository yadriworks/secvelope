// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// What the kernel reports back: the probe result, the launcher's confinement report and the run result.
const fs = require('node:fs');
const path = require('node:path');
const { refuse, sha, insistSuccess } = require('./kernel-common.cjs');
const { policyDigest } = require('./remote.cjs');
// Landlock access masks the launcher negotiates for each ABI (all bits below the ABI's highest right).
const FS_MASK_ABI3 = 0x7fff, FS_MASK_ABI5 = 0xffff, FS_IOCTL_DEV = 0x8000, NET_TCP_MASK = 3, SCOPE_MASK = 3;
const isMask = value => Number.isSafeInteger(value) && value >= 0 && value <= 0xffff;
// Strict, fail-closed check of the negotiated-mask fields; anything missing, mistyped or
// inconsistent with the reported ABI is refused with KERNEL_REPORT_INVALID.
function checkNegotiation(observed) {
  const abi = observed.abi;
  const { handledAccessFs: fsMask, handledAccessNet: netMask, scoped } = observed;
  if (!isMask(fsMask) || !isMask(netMask) || !isMask(scoped)) refuse('KERNEL_REPORT_INVALID');
  if (fsMask !== (abi >= 5 ? FS_MASK_ABI5 : FS_MASK_ABI3)) refuse('KERNEL_REPORT_INVALID');
  // ABI 4+ mediates bind and connect even when the proxy port has a connect rule.
  if (netMask !== (abi >= 4 ? NET_TCP_MASK : 0)) refuse('KERNEL_REPORT_INVALID');
  if (abi >= 4 && observed.netMediated !== true) refuse('KERNEL_REPORT_INVALID');
  if (scoped !== (abi >= 6 ? SCOPE_MASK : 0)) refuse('KERNEL_REPORT_INVALID');
  const tier = abi >= 6 ? 'primary-abi6' : abi >= 4 ? 'primary-abi4-5' : 'degraded-abi3';
  if (observed.enforcementTier !== tier) refuse('KERNEL_REPORT_INVALID');
  if (observed.ioctlDevMediated !== ((fsMask & FS_IOCTL_DEV) !== 0) || observed.netMediated !== (netMask !== 0) || observed.scopeMediated !== (scoped !== 0))
    refuse('KERNEL_REPORT_INVALID');
}
const abiCaveats = abi => abi < 6 ? ['LANDLOCK_ABI_DEGRADED_BELOW_6'] : [];
function readProbe({ result, info, built, runtimeImage }) {
  const text = insistSuccess(result,'KERNEL_LANDLOCK_UNAVAILABLE');
  let observed;
  try { observed = JSON.parse(text); } catch (_) { refuse('KERNEL_REPORT_INVALID'); }
  if (!observed || typeof observed !== 'object' || !Number.isSafeInteger(observed.abi) || observed.abi < 3) refuse('KERNEL_ABI3_REQUIRED');
  // A capability query never qualifies or restricts anything, and cannot override the trusted identity.
  const fromProbe = new Map(Object.entries(observed));
  const fromInfo = new Map(Object.entries(info || {}));
  for (const flag of ['qualified','restricted']) if (Object.hasOwn(observed, flag) && fromProbe.get(flag) !== false) refuse('KERNEL_REPORT_INVALID');
  for (const key of ['uid','gid','kernel','architecture']) if (Object.hasOwn(observed, key) && (!info || !Object.hasOwn(info, key) || fromProbe.get(key) !== fromInfo.get(key))) refuse('KERNEL_REPORT_INVALID');
  checkNegotiation(observed);
  return {...info,...observed,backend:process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock',runtimeImage,binarySha256:built.binarySha256,sourceSha256:built.sourceSha256,caveats:abiCaveats(observed.abi)};
}
// The launcher's seccomp architecture name for each name the runtime identity reports
// (os.arch() on Linux, uname -m inside the Colima guest).
const SECCOMP_ARCH = new Map([['x64','x86_64'],['x86_64','x86_64'],['arm64','aarch64'],['aarch64','aarch64']]);
// The launcher line that says the system-call filter could not be installed (landlock.c fail()).
const SECCOMP_INSTALL_FAILED = /^SECVELOPE_KERNEL_ERROR SECCOMP_INSTALL_FAILED errno=\d+$/m;
// The report arrives either as bytes read from the supervisor's private pipe (reportBytes) or, for the file channel, from
// report.json. A pipe report must be one JSON line of at most 4096 bytes; a run that used the pipe never falls back to a file.
function readReport({ state, result, info, built, reportBytes, tty }) {
  let report;
  const viaPipe = reportBytes !== undefined && reportBytes !== null;
  try {
    if (!viaPipe && built && built.reportChannel === 'fd') refuse('KERNEL_ENFORCEMENT_NOT_ESTABLISHED');
    const bytes = viaPipe ? Buffer.from(reportBytes) : fs.readFileSync(path.join(state,'report.json'));
    if (bytes.length > 4096) refuse('KERNEL_REPORT_INVALID');
    const text = bytes.toString('utf8');
    if (viaPipe && (text.slice(0,-1).includes('\n') || text.includes('\r') || text.trim() === '')) refuse('KERNEL_REPORT_INVALID');
    report = JSON.parse(text);
  } catch (error) {
    // A malformed pipe report is refused as invalid; an unreadable, oversized or unparsable report file means the
    // launcher never established enforcement.
    if (viaPipe && error && error.code === 'KERNEL_REPORT_INVALID') throw error;
    const exit = Number.isInteger(result && result.exitCode) ? {exitCode: result.exitCode} : undefined;
    if (typeof result?.stderr === 'string' && /SECVELOPE_KERNEL_ERROR PROC_ISOLATION|(?:unknown|invalid|missing).*runtime.*secvelope-runc/i.test(result.stderr))
      refuse('KERNEL_PROC_ISOLATION_REQUIRED', exit);
    if (result && typeof result.stderr === 'string' && SECCOMP_INSTALL_FAILED.test(result.stderr)) refuse('KERNEL_SECCOMP_REQUIRED', {...exit, launcherError: 'SECCOMP_INSTALL_FAILED'});
    refuse('KERNEL_ENFORCEMENT_NOT_ESTABLISHED', exit);
  }
  if (!report || typeof report !== 'object' || report.restricted !== true || !Number.isSafeInteger(report.abi) || report.abi < 3 || report.uid !== info.uid || report.gid !== info.gid || report.qualified !== false)
    refuse('KERNEL_REPORT_INVALID');
  checkNegotiation(report);
  // The launcher's tty boolean must match the mode that was actually requested (an unspecified request means no terminal).
  // When the caller names the mode, the boolean is required; a report that carries it is always held to the request.
  if (tty !== undefined && typeof tty !== 'boolean') refuse('KERNEL_REPORT_INVALID');
  if (Object.hasOwn(report, 'tty') ? report.tty !== (tty === true) : tty !== undefined) refuse('KERNEL_REPORT_INVALID');
  // No run counts as confined unless the launcher says it installed this exact filter, for this
  // architecture, built against the very profile bytes the container runtime was given.
  const expected = built && typeof built.seccompProfileSha256 === 'string' && /^[0-9a-f]{64}$/.test(built.seccompProfileSha256) ? built.seccompProfileSha256 : null;
  const arch = SECCOMP_ARCH.get(info && info.architecture);
  if (report.seccomp !== 'strict-allowlist-v1' || !expected || report.seccompProfileSha256 !== expected || !arch || report.seccompArch !== arch)
    refuse('KERNEL_SECCOMP_REQUIRED');
  return report;
}
// The transport is always named: 'fd' (the private pipe, no on-disk report) or 'file' (report.json in the state folder,
// also the meaning of an absent channel). Any other value is refused rather than reported as something it is not.
function reportChannelOf(built) {
  const channel = built.reportChannel === undefined ? 'file' : built.reportChannel;
  if (channel !== 'fd' && channel !== 'file') refuse('KERNEL_REPORT_INVALID');
  return channel;
}
// Structured denial telemetry: JSONL records written by the supervisor (layers fs and syscall) or the egress proxy
// (layer egress). Each record is validated against fixed fields; anything else is counted as rejected and never used.
// Detail is bounded (MAX_DETAIL records) while the totals stay exact through an overflow record or counter, and
// no path, host, credential or file content is ever carried: only the layer, a syscall number, an errno name and a rule category.
const MAX_TELEMETRY_BYTES = 1048576, MAX_TELEMETRY_LINE = 512, MAX_DETAIL = 256, MAX_DENIAL_TOTAL = 2147483647;
const TELEMETRY_ERRNO = new Set(['EPERM', 'EACCES', 'EROFS']);
const CATEGORY = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const validCount = value => Number.isSafeInteger(value) && value >= 0 && value <= MAX_DENIAL_TOTAL;
function telemetryRecord(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const layer = value.layer;
  if (layer !== 'fs' && layer !== 'syscall' && layer !== 'egress') return null;
  // The supervisor owns fs and syscall records; only the proxy may write egress records.
  const source = value.source === undefined ? (layer === 'egress' ? 'egress-proxy' : 'supervisor') : value.source;
  if (source !== (layer === 'egress' ? 'egress-proxy' : 'supervisor')) return null;
  if (Object.hasOwn(value, 'overflow')) return validCount(value.overflow) ? { layer, overflow: value.overflow } : null;
  const detail = { layer };
  if (layer === 'syscall') { if (!Number.isSafeInteger(value.nr) || value.nr < 0 || value.nr > 65535) return null; detail.nr = value.nr; }
  if (Object.hasOwn(value, 'errno')) { if (!TELEMETRY_ERRNO.has(value.errno)) return null; detail.errno = value.errno; }
  const category = value.category !== undefined ? value.category : (layer === 'egress' ? value.reason : value.rule);
  if (category !== undefined) { if (typeof category !== 'string' || !CATEGORY.test(category)) return null; detail.category = category; }
  return detail;
}
// `coverage` says which layers the run actually had telemetry for ({fs, syscall, egress}, each true only when that
// source was active). `kernelNative` is true only when the supervisor's notification or audit channel was active.
// A layer without coverage keeps its count at what was seen and makes the result incomplete; nothing is inferred.
function summarizeTelemetry(input, { coverage, kernelNative = false } = {}) {
  let lines;
  if (typeof input === 'string') {
    if (Buffer.byteLength(input) > MAX_TELEMETRY_BYTES) return unavailableTelemetry('telemetry-too-large');
    lines = input.split('\n').filter(Boolean);
  } else if (Array.isArray(input)) lines = input;
  else return unavailableTelemetry('telemetry-unavailable');
  const counts = { fs: 0, syscall: 0, egress: 0 }, detail = [];
  let rejected = 0, overflow = 0;
  for (const line of lines) {
    let value = line;
    if (typeof line === 'string') {
      if (line.length > MAX_TELEMETRY_LINE) { rejected += 1; continue; }
      try { value = JSON.parse(line); } catch (_) { rejected += 1; continue; }
    }
    const record = telemetryRecord(value);
    if (!record) { rejected += 1; continue; }
    const add = Object.hasOwn(record, 'overflow') ? record.overflow : 1;
    if (record.layer === 'fs') counts.fs += add; else if (record.layer === 'syscall') counts.syscall += add; else counts.egress += add;
    if (Object.hasOwn(record, 'overflow')) overflow += record.overflow;
    else if (detail.length < MAX_DETAIL) detail.push(record); else overflow += 1;
  }
  const total = counts.fs + counts.syscall + counts.egress;
  if (total > MAX_DENIAL_TOTAL) return unavailableTelemetry('telemetry-count-out-of-range');
  const covered = {
    fs: !!(coverage && coverage.fs === true && kernelNative), syscall: !!(coverage && coverage.syscall === true && kernelNative), egress: !!(coverage && coverage.egress === true) };
  // A count in a layer that had no coverage is not trusted as evidence of that layer's activity.
  const trusted = { fs: covered.fs ? counts.fs : 0, syscall: covered.syscall ? counts.syscall : 0, egress: covered.egress ? counts.egress : 0 };
  const kernelPart = trusted.fs + trusted.syscall;
  const signal = covered.fs || covered.syscall ? 'kernel-native' : covered.egress ? 'proxy-authoritative' : 'workload-output-inferred';
  const authoritative = signal !== 'workload-output-inferred';
  const breakdown = authoritative ? trusted : null;
  return { available: authoritative, signal, count: authoritative ? kernelPart + trusted.egress : 0, breakdown,
    complete: authoritative && covered.fs && covered.syscall && covered.egress && rejected === 0,
    detail: authoritative ? detail : [], overflow, rejected, covered, reason: authoritative ? null : 'no-authoritative-telemetry' };
}
function unavailableTelemetry(reason) {
  return { available: false, signal: 'workload-output-inferred', count: 0, breakdown: null, complete: false, detail: [], overflow: 0, rejected: 0,
    covered: { fs: false, syscall: false, egress: false }, reason };
}
function runResult({ result, report, info, runtimeImage, built, compiled, plan, allowCreation, egressPolicySha256 }) {
  const filtered = egressPolicySha256 !== undefined;
  if (filtered && (typeof egressPolicySha256 !== 'string' || !/^[0-9a-f]{64}$/.test(egressPolicySha256))) refuse('KERNEL_REPORT_INVALID');
  const mounts = compiled.mounts, rootWritable = mounts.writeDirectories.includes('');
  const reportChannel = reportChannelOf(built);
  return {...result,kernel:{...report,...info,backend:process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock',runtimeImage,
    binarySha256:built.binarySha256,sourceSha256:built.sourceSha256,compilerImage:built.compilerImage,
    policySha256:policyDigest(compiled.policy),rulesetFingerprint:sha(plan),creation:compiled.creation,
    entriesExamined:compiled.entriesExamined,reportChannel,reportPath:reportChannel === 'fd' ? null : path.join(built.state,'report.json'),
    network:filtered ? 'filtered-proxy' : 'container-none',...(filtered ? {egressPolicySha256} : {}),capabilities:'dropped',fdImportFilter:false,
    seccomp:report.seccomp,seccompArch:report.seccompArch,seccompProfileSha256:built.seccompProfileSha256,
    workspaceMounts:{root:rootWritable ? 'read-write' : 'read-only',writeDirectories:mounts.writeDirectories.filter(Boolean).length,writeFiles:mounts.writeFiles.length,
      readOnlyMasks:mounts.masks.length,privateStateMasks:mounts.privateMasks.length,listingRoots:compiled.listingRoots.length,symlinks:compiled.symlinks,withheldHardLinks:compiled.withheld.length},
    policyScope:'dataAccess plus read-only identity and edit path restrictions; tool names, commands and content are separate tool-gate controls',
    resourceLimits:{pids:128,memoryBytes:536870912,cpus:1},
    caveats:['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED',
      ...(filtered ? ['FILTERED_PROXY_EGRESS_ENABLED'] : []),
      ...(built.provenance === 'manifest-pinned' ? [] : ['LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE']),...(allowCreation?[]:['EXISTING_LEAVES_ONLY_NO_FUTURE_CREATION']),...abiCaveats(report.abi)]}};
}
module.exports = { readProbe, readReport, runResult, summarizeTelemetry, MAX_DETAIL };
