// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Local log rotation, operational artifact pruning, and verified receipt-archive
// export. Receipt segments under .secvelope/store/ are hash-chained from genesis
// and are NEVER deleted in place here, so `secvelope verify` stays valid.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const SEGMENT_MAX_RECORDS = 1000;
const SEGMENT_MAX_BYTES = 6815744;
const SEGMENT_MAX_FILES = 31;
const DEFAULT_MAX_AGE_DAYS = 90;
const DEFAULT_MAX_LOG_MB = 10;
const DEFAULT_MAX_LOG_FILES = 5;
const ARCHIVE_FILES = ['config.json', 'policy.json', 'policy-accepted.json'];
const SEAL_RE = /^\d{6}\.seal$/;
const CUT_HINT_RE = /^receipt-[0-9a-f]{16}\.cut\.json$/;
const ROTATED_LOG_RE = /^service-\d{8}T\d{6}(?:\.\d+)?Z(?:-\d+)?\.log$/;

const HELP = [
  'secvelope retention status [--project DIR] [--json]',
  'secvelope retention rotate [--project DIR] [--max-log-mb MB] [--max-log-files N] [--dry-run] [--json]',
  'secvelope retention prune [--project DIR] [--max-age-days DAYS] [--max-log-mb MB] [--max-log-files N] [--archive-sealed] [--archive-dir DIR] [--dry-run] [--json]',
  '',
  'Inspects disk usage across .secvelope/, rotates .secvelope/service.log into .secvelope/reports/logs/,',
  'and prunes expired operational artifacts (rotated logs, old cut hints, old kernel run records).',
  'Signed receipt segments under .secvelope/store/ are never deleted in place so secvelope verify stays valid;',
  'pass --archive-sealed to write and offline-verify a .tar.gz archive outside the project.',
].join('\n');

function fail(code, message, next) {
  const error = new Error(message || code);
  error.code = code;
  if (message) error.publicMessage = message;
  if (next) error.publicNext = next;
  throw error;
}

function parseNonNegativeNumber(raw, flagName) {
  if (raw === undefined) return undefined;
  const text = String(raw).trim();
  if (!/^\d+(?:\.\d+)?$/.test(text)) fail('E_RETENTION_INVALID', `${flagName} must be a non-negative number.`);
  const value = Number(text);
  if (!Number.isFinite(value) || value < 0) fail('E_RETENTION_INVALID', `${flagName} must be a non-negative number.`);
  return value;
}

function parseNonNegativeInt(raw, flagName) {
  if (raw === undefined) return undefined;
  const text = String(raw).trim();
  if (!/^\d+$/.test(text)) fail('E_RETENTION_INVALID', `${flagName} must be a non-negative integer.`);
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < 0) fail('E_RETENTION_INVALID', `${flagName} must be a non-negative integer.`);
  return value;
}

function statSafe(target) {
  try { return fs.lstatSync(target); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

function walkFiles(dir) {
  const out = [];
  const rootStat = statSafe(dir);
  if (!rootStat || !rootStat.isDirectory() || rootStat.isSymbolicLink()) return out;
  function visit(current) {
    for (const name of fs.readdirSync(current).sort()) {
      const full = path.join(current, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) visit(full);
      else if (st.isFile()) out.push({ path: full, name, size: st.size, mtimeMs: st.mtimeMs });
    }
  }
  visit(dir);
  return out;
}

function summaryFor(files) {
  let bytes = 0;
  let oldestMs = null;
  let newestMs = null;
  for (const item of files) {
    bytes += item.size;
    if (oldestMs === null || item.mtimeMs < oldestMs) oldestMs = item.mtimeMs;
    if (newestMs === null || item.mtimeMs > newestMs) newestMs = item.mtimeMs;
  }
  return {
    fileCount: files.length,
    bytes,
    oldestAt: oldestMs === null ? null : new Date(oldestMs).toISOString(),
    newestAt: newestMs === null ? null : new Date(newestMs).toISOString(),
  };
}

function inspectStore(stateDir) {
  const storeDir = path.join(stateDir, 'store');
  const receiptsFiles = walkFiles(path.join(storeDir, 'receipts'));
  const segmentsDir = path.join(storeDir, 'segments');
  const segmentFiles = walkFiles(segmentsDir);
  let sealedSegments = 0;
  const segStat = statSafe(segmentsDir);
  if (segStat && segStat.isDirectory() && !segStat.isSymbolicLink()) {
    for (const name of fs.readdirSync(segmentsDir)) {
      if (SEAL_RE.test(name)) sealedSegments += 1;
    }
  }
  const allReceiptFiles = [...receiptsFiles, ...segmentFiles];
  const base = summaryFor(allReceiptFiles);
  return {
    ...base,
    sealedSegments,
    openSegmentIndex: sealedSegments + 1,
    segmentBounds: {
      maxRecords: SEGMENT_MAX_RECORDS,
      maxBytes: SEGMENT_MAX_BYTES,
      maxFiles: SEGMENT_MAX_FILES,
    },
    inPlacePruningAllowed: false,
  };
}

function inspectLogs(stateDir) {
  const activePath = path.join(stateDir, 'service.log');
  const activeStat = statSafe(activePath);
  const activeBytes = activeStat && activeStat.isFile() && !activeStat.isSymbolicLink() ? activeStat.size : 0;
  const logsDir = path.join(stateDir, 'reports', 'logs');
  const rotated = walkFiles(logsDir).filter(f => ROTATED_LOG_RE.test(f.name));
  const rotatedSummary = summaryFor(rotated);
  return {
    activePath: '.secvelope/service.log',
    activeBytes,
    rotatedCount: rotatedSummary.fileCount,
    rotatedBytes: rotatedSummary.bytes,
    oldestRotatedAt: rotatedSummary.oldestAt,
    newestRotatedAt: rotatedSummary.newestAt,
  };
}

function inspectReports(stateDir) {
  const reportsDir = path.join(stateDir, 'reports');
  const st = statSafe(reportsDir);
  const cutHints = [];
  if (st && st.isDirectory() && !st.isSymbolicLink()) {
    for (const name of fs.readdirSync(reportsDir).sort()) {
      if (!CUT_HINT_RE.test(name)) continue;
      const full = path.join(reportsDir, name);
      const fst = fs.lstatSync(full);
      if (fst.isFile() && !fst.isSymbolicLink()) cutHints.push({ path: full, name, size: fst.size, mtimeMs: fst.mtimeMs });
    }
  }
  return summaryFor(cutHints);
}

function inspectRuns(stateDir) {
  const runsDir = path.join(stateDir, 'runs');
  const files = walkFiles(runsDir);
  return summaryFor(files);
}

function retentionStatus(loaded) {
  const stateDir = loaded.stateDir;
  const store = inspectStore(stateDir);
  const logs = inspectLogs(stateDir);
  const reports = inspectReports(stateDir);
  const runs = inspectRuns(stateDir);
  const totalBytes = store.bytes + logs.activeBytes + logs.rotatedBytes + reports.bytes + runs.bytes;
  return {
    action: 'status',
    project: loaded.project,
    totalBytes,
    defaults: {
      maxAgeDays: DEFAULT_MAX_AGE_DAYS,
      maxLogMb: DEFAULT_MAX_LOG_MB,
      maxLogFiles: DEFAULT_MAX_LOG_FILES,
    },
    store,
    logs,
    reports,
    runs,
  };
}

function ensurePrivateDir(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) fail('SECVELOPE_STATE_UNSAFE');
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) fail('SECVELOPE_STATE_UNSAFE');
  fs.chmodSync(dir, 0o700);
}

function uniqueRotatedLogPath(logsDir, stamp) {
  let candidate = path.join(logsDir, `service-${stamp}.log`);
  let seq = 1;
  while (fs.existsSync(candidate)) {
    candidate = path.join(logsDir, `service-${stamp}-${seq}.log`);
    seq += 1;
  }
  return candidate;
}

function rotateLogs(loaded, options = {}) {
  const maxLogMb = options.maxLogMb !== undefined ? options.maxLogMb : DEFAULT_MAX_LOG_MB;
  const maxLogFiles = options.maxLogFiles !== undefined ? options.maxLogFiles : DEFAULT_MAX_LOG_FILES;
  const dryRun = options.dryRun === true;
  const thresholdBytes = Math.floor(maxLogMb * 1024 * 1024);
  const stateDir = loaded.stateDir;
  const activePath = path.join(stateDir, 'service.log');
  const logsDir = path.join(stateDir, 'reports', 'logs');
  const activeStat = statSafe(activePath);
  const activeBytes = activeStat && activeStat.isFile() && !activeStat.isSymbolicLink() ? activeStat.size : 0;

  let rotated = false;
  let rotatedFile = null;
  let rotatedBytes = 0;

  if (activeBytes > 0 && activeBytes >= thresholdBytes) {
    rotated = true;
    rotatedBytes = activeBytes;
    const stamp = new Date().toISOString().replace(/[-:]/g, '');
    if (!dryRun) {
      ensurePrivateDir(path.join(stateDir, 'reports'));
      ensurePrivateDir(logsDir);
      const target = uniqueRotatedLogPath(logsDir, stamp);
      const content = fs.readFileSync(activePath);
      const fd = fs.openSync(target, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
      try { fs.writeFileSync(fd, content); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      // Truncate in place so a running daemon's open file descriptor keeps writing cleanly.
      fs.truncateSync(activePath, 0);
      rotatedFile = path.relative(loaded.project, target);
    } else {
      rotatedFile = path.join('.secvelope', 'reports', 'logs', `service-${stamp}.log`);
    }
  }

  const trimmed = [];
  let trimmedBytes = 0;
  const existingRotated = walkFiles(logsDir)
    .filter(f => ROTATED_LOG_RE.test(f.name))
    .sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));
  const excess = existingRotated.slice(maxLogFiles);
  for (const item of excess) {
    trimmed.push(path.relative(loaded.project, item.path));
    trimmedBytes += item.size;
    if (!dryRun) fs.unlinkSync(item.path);
  }

  return {
    action: 'rotate',
    project: loaded.project,
    dryRun,
    maxLogMb,
    maxLogFiles,
    rotated,
    rotatedFile,
    rotatedBytes,
    trimmedCount: trimmed.length,
    trimmedBytes,
    trimmedFiles: trimmed,
  };
}

function resolveArchiveDir(project, requestedDir, home = os.homedir()) {
  const dir = requestedDir ? path.resolve(requestedDir) : path.join(home, '.secvelope', 'archive');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const real = fs.realpathSync(dir);
  const info = fs.lstatSync(real);
  const relative = path.relative(project, real);
  if (!info.isDirectory() || info.isSymbolicLink()) fail('E_RETENTION_ARCHIVE', 'Archive destination must be a directory.');
  if (typeof process.getuid === 'function' && info.uid !== process.getuid()) fail('E_RETENTION_ARCHIVE', 'Archive destination must be owned by the current user.');
  if (relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative))) {
    fail('E_RETENTION_ARCHIVE', 'Archive destination must be outside the project folder so receipt keys are never committed.');
  }
  fs.chmodSync(real, 0o700);
  return real;
}

async function archiveStoreVerified(loaded, stateApi, { archiveDir, dryRun }) {
  const project = loaded.project;
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  const label = path.basename(project).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[.-]+/, '') || 'project';
  const storeInfo = inspectStore(loaded.stateDir);
  if (dryRun) {
    const plannedDir = archiveDir ? path.resolve(archiveDir) : path.join(os.homedir(), '.secvelope', 'archive');
    return {
      archived: false,
      planned: true,
      archivePath: path.join(plannedDir, `${label}-retention-${stamp}.tar.gz`),
      verified: null,
      sealedSegments: storeInfo.sealedSegments,
      storeBytes: storeInfo.bytes,
    };
  }
  const dir = resolveArchiveDir(project, archiveDir);
  let file = path.join(dir, `${label}-retention-${stamp}.tar.gz`);
  let seq = 1;
  while (fs.existsSync(file)) {
    file = path.join(dir, `${label}-retention-${stamp}-${seq}.tar.gz`);
    seq += 1;
  }
  // The Git for Windows tar interprets a drive letter as a remote host.
  const tar = process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar';
  const members = ['.secvelope', ...ARCHIVE_FILES.map(name => `.secvelope/${name}`).filter(rel => fs.existsSync(path.join(project, rel)))];
  function walkRel(rel) {
    members.push(rel);
    const full = path.join(project, rel);
    if (fs.lstatSync(full).isDirectory()) {
      for (const name of fs.readdirSync(full).sort()) walkRel(`${rel}/${name}`);
    }
  }
  walkRel('.secvelope/store');
  if (fs.existsSync(path.join(project, '.secvelope', 'reports'))) walkRel('.secvelope/reports');
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    execFileSync(tar, ['--no-recursion', '-czf', '-', '-C', project, '-T', '-'], { input: `${members.join('\n')}\n`, stdio: ['pipe', fd, 'pipe'] });
    fs.fsyncSync(fd);
  } catch {
    fs.closeSync(fd);
    fs.rmSync(file, { force: true });
    fail('E_RETENTION_ARCHIVE', 'Could not create the receipt archive.');
  }
  fs.closeSync(fd);

  // Extract into a private temporary directory and verify offline before reporting success.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-retention-verify-'));
  let verified = false;
  try {
    execFileSync(tar, ['-xzf', file, '-C', tmpDir], { stdio: ['ignore', 'ignore', 'pipe'] });
    const report = await stateApi.verifySegments(await stateApi.loadState(tmpDir, { allowMoved: true }));
    verified = report && report.valid === true;
  } catch {
    verified = false;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  if (!verified) {
    fs.rmSync(file, { force: true });
    fail('E_RETENTION_ARCHIVE', 'The receipt archive failed offline verification and was removed.');
  }
  return {
    archived: true,
    planned: false,
    archivePath: file,
    verified: true,
    sealedSegments: storeInfo.sealedSegments,
    storeBytes: storeInfo.bytes,
  };
}

function removeEmptySubdirs(rootDir) {
  const st = statSafe(rootDir);
  if (!st || !st.isDirectory() || st.isSymbolicLink()) return;
  for (const name of fs.readdirSync(rootDir)) {
    const full = path.join(rootDir, name);
    const fst = fs.lstatSync(full);
    if (!fst.isDirectory() || fst.isSymbolicLink()) continue;
    removeEmptySubdirs(full);
    if (fs.readdirSync(full).length === 0) fs.rmdirSync(full);
  }
}

async function pruneArtifacts(loaded, stateApi, options = {}) {
  const maxAgeDays = options.maxAgeDays !== undefined ? options.maxAgeDays : DEFAULT_MAX_AGE_DAYS;
  const dryRun = options.dryRun === true;
  const nowMs = options.nowMs !== undefined ? options.nowMs : Date.now();
  const cutoffMs = nowMs - (maxAgeDays * 24 * 60 * 60 * 1000);
  const stateDir = loaded.stateDir;

  let rotation = null;
  if (options.maxLogMb !== undefined || options.maxLogFiles !== undefined) {
    rotation = rotateLogs(loaded, {
      maxLogMb: options.maxLogMb,
      maxLogFiles: options.maxLogFiles,
      dryRun,
    });
  }

  const removed = [];
  let bytesFreed = 0;

  // 1. Rotated service logs older than cutoff.
  const logsDir = path.join(stateDir, 'reports', 'logs');
  for (const item of walkFiles(logsDir).filter(f => ROTATED_LOG_RE.test(f.name))) {
    if (item.mtimeMs < cutoffMs) {
      removed.push({ category: 'rotated-log', path: path.relative(loaded.project, item.path), bytes: item.size });
      bytesFreed += item.size;
      if (!dryRun) fs.unlinkSync(item.path);
    }
  }

  // 2. Old cut hints in .secvelope/reports/, always keeping the newest cut hint.
  const reportsDir = path.join(stateDir, 'reports');
  const repStat = statSafe(reportsDir);
  if (repStat && repStat.isDirectory() && !repStat.isSymbolicLink()) {
    const cutHints = [];
    for (const name of fs.readdirSync(reportsDir).sort()) {
      if (!CUT_HINT_RE.test(name)) continue;
      const full = path.join(reportsDir, name);
      const fst = fs.lstatSync(full);
      if (fst.isFile() && !fst.isSymbolicLink()) cutHints.push({ path: full, name, size: fst.size, mtimeMs: fst.mtimeMs });
    }
    cutHints.sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));
    for (const item of cutHints.slice(1)) {
      if (item.mtimeMs < cutoffMs) {
        removed.push({ category: 'cut-hint', path: path.relative(loaded.project, item.path), bytes: item.size });
        bytesFreed += item.size;
        if (!dryRun) fs.unlinkSync(item.path);
      }
    }
  }

  // 3. Old kernel run records in .secvelope/runs/.
  const runsDir = path.join(stateDir, 'runs');
  for (const item of walkFiles(runsDir)) {
    if (item.mtimeMs < cutoffMs) {
      removed.push({ category: 'run-record', path: path.relative(loaded.project, item.path), bytes: item.size });
      bytesFreed += item.size;
      if (!dryRun) fs.unlinkSync(item.path);
    }
  }
  if (!dryRun) removeEmptySubdirs(runsDir);

  // 4. Optional verified archive of the receipt store (never mutates .secvelope/store/).
  let archive = null;
  if (options.archiveSealed === true) {
    archive = await archiveStoreVerified(loaded, stateApi, {
      archiveDir: options.archiveDir,
      dryRun,
    });
  }

  return {
    action: 'prune',
    project: loaded.project,
    dryRun,
    maxAgeDays,
    cutoffAt: new Date(cutoffMs).toISOString(),
    prunedCount: removed.length,
    bytesFreed,
    removed,
    rotation,
    archive,
    receiptStorePreserved: true,
  };
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function renderRetention(report) {
  if (report.action === 'status') {
    const lines = [
      `project   ${report.project}`,
      `total     ${formatBytes(report.totalBytes)}`,
      `receipts  ${report.store.fileCount} files · ${formatBytes(report.store.bytes)} · ${report.store.sealedSegments} sealed segment(s) · open segment ${report.store.openSegmentIndex}`,
      `logs      ${formatBytes(report.logs.activeBytes)} active (.secvelope/service.log) · ${report.logs.rotatedCount} rotated (${formatBytes(report.logs.rotatedBytes)})`,
      `reports   ${report.reports.fileCount} cut hint(s) · ${formatBytes(report.reports.bytes)}`,
      `runs      ${report.runs.fileCount} file(s) · ${formatBytes(report.runs.bytes)}`,
      `policy    receipt segments are hash-chained from genesis and never deleted in place (secvelope verify stays valid)`,
    ];
    return lines.join('\n');
  }
  if (report.action === 'rotate') {
    const prefix = report.dryRun ? '[dry-run] ' : '';
    const lines = [
      report.rotated
        ? `${prefix}rotated .secvelope/service.log (${formatBytes(report.rotatedBytes)}) -> ${report.rotatedFile}`
        : `${prefix}no rotation needed (.secvelope/service.log below ${report.maxLogMb} MiB threshold)`,
    ];
    if (report.trimmedCount > 0) lines.push(`${prefix}trimmed ${report.trimmedCount} old rotated log(s) (${formatBytes(report.trimmedBytes)})`);
    return lines.join('\n');
  }
  const prefix = report.dryRun ? '[dry-run] ' : '';
  const lines = [
    `${prefix}pruned ${report.prunedCount} artifact(s) older than ${report.maxAgeDays}d (${formatBytes(report.bytesFreed)} freed); receipt store preserved`,
  ];
  if (report.rotation && report.rotation.rotated) {
    lines.push(`${prefix}rotated .secvelope/service.log -> ${report.rotation.rotatedFile}`);
  }
  if (report.archive) {
    lines.push(report.archive.archived
      ? `archived & verified receipt store -> ${report.archive.archivePath}`
      : `[dry-run] would archive receipt store -> ${report.archive.archivePath}`);
  }
  return lines.join('\n');
}

module.exports = {
  HELP,
  DEFAULT_MAX_AGE_DAYS,
  DEFAULT_MAX_LOG_MB,
  DEFAULT_MAX_LOG_FILES,
  parseNonNegativeNumber,
  parseNonNegativeInt,
  retentionStatus,
  rotateLogs,
  pruneArtifacts,
  renderRetention,
};
