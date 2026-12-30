// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Source-derived synchronous filesystem critical sections, with asynchronous
// contention only. These helpers are private to the owned receipt protocol.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { receiptError, RECEIPT_ERROR_CODES } = require('../receipts/errors');
const ERROR_CODES = new Set(RECEIPT_ERROR_CODES);
const { canonicalJSON } = require('../receipts/canonical');
const { isDayKey } = require('../receipts/admission');
const processIdentity = require('./process-identity');
const ROOT_NAMES = new Set(['receipts', 'keys', 'stream-state.json', '.receipt-writer.lock', 'segments']);
const ROOT_CAP = 5, KEYS_CAP = 17, GENERATION_CAP = 4, LOCK_CAP = 1;
const RECEIPTS_CAP = 4096, OWNER_BYTES_CAP = 4096, LOCK_TIMEOUT_MS = 5000;
const SNAPSHOT_BYTES = 8 * 1024 * 1024;
const OWNER_NAME_RE = /^owner-[0-9a-f]{32}\.json$/;
const OWNED = new Map();
const UNOWNED_OWNER_FILE = Symbol('unowned-owner-file');
const OWNER_STRUCTURE_ERRORS = new WeakSet();
// The file a failed writeFileExclusive created, keyed by the error it threw.
// Only a caller that opts in (removeCreatedFile) removes it.
const CREATED_FILES = new WeakMap();
const monotonic = process.hrtime.bigint.bind(process.hrtime);
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function fail(code = 'RECEIPT_RECOVERY_REQUIRED') { throw receiptError(code); }
function safe(error) { if (error && ERROR_CODES.has(error.code)) throw receiptError(error.code); fail('RECEIPT_STORAGE_UNAVAILABLE'); }
function safeError(error) { return receiptError(error && ERROR_CODES.has(error.code) ? error.code : 'RECEIPT_STORAGE_UNAVAILABLE'); }
function closeFd(fd) { try { fs.closeSync(fd); } catch (error) { safe(error); } }
function closeDir(dir) { try { dir.closeSync(); } catch (error) { safe(error); } }
function statRecord(stat) {
  return { dev: stat.dev.toString(), ino: stat.ino.toString(), uid: Number(stat.uid), mode: Number(stat.mode), nlink: Number(stat.nlink),
    size: stat.size > BigInt(Number.MAX_SAFE_INTEGER) ? Infinity : Number(stat.size), mtimeNs: stat.mtimeNs, ctimeNs: stat.ctimeNs,
    isFile: () => stat.isFile(), isDirectory: () => stat.isDirectory(), isSymbolicLink: () => stat.isSymbolicLink() };
}
function lstat(file) { return statRecord(fs.lstatSync(file, { bigint: true })); }
function fstat(fd) { return statRecord(fs.fstatSync(fd, { bigint: true })); }
function same(a, b) { return a.dev === b.dev && a.ino === b.ino; }
function stable(a, b) { return same(a, b) && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs; }
// Windows exposes synthetic POSIX modes. Directory ACLs control access.
function ownedMode(stat, mode) {
  return process.platform === 'win32' || ((stat.mode & 0o777) === mode && typeof process.getuid === 'function' && stat.uid === process.getuid());
}
function directoryStat(dir) {
  let stat;
  try { stat = lstat(dir); } catch (error) { safe(error); }
  if (!stat.isDirectory() || stat.isSymbolicLink() || !ownedMode(stat, 0o700)) fail();
  return stat;
}
function ownerFileStat(stat, maxBytes) {
  // An unlinked observation is uncertainty, never evidence of a dead owner.
  // Validate this exact observation before allowing its zero-link result.
  if (!stat.isFile() || stat.isSymbolicLink() || !ownedMode(stat, 0o600) ||
      (stat.nlink !== 0 && stat.nlink !== 1) || stat.size > maxBytes) {
    const error = receiptError('RECEIPT_RECOVERY_REQUIRED');
    OWNER_STRUCTURE_ERRORS.add(error);
    throw error;
  }
  return stat.nlink === 0 ? null : stat;
}
function statNoFollowRegular(file, maxBytes, observation) {
  let stat;
  try { stat = lstat(file); } catch (error) { if (error.code === 'ENOENT') return null; safe(error); }
  if (observation === UNOWNED_OWNER_FILE) return ownerFileStat(stat, maxBytes);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || !ownedMode(stat, 0o600)) fail();
  if (maxBytes !== undefined && stat.size > maxBytes) fail();
  return stat;
}
function readFileStrict(file, maxBytes, observation) {
  const before = statNoFollowRegular(file, maxBytes, observation);
  if (!before) return null;
  let fd, structuralFailure;
  try {
    try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
    catch (error) { if (observation === UNOWNED_OWNER_FILE && error.code === 'ENOENT') return null; throw error; }
    const opened = fstat(fd);
    if (observation === UNOWNED_OWNER_FILE && !ownerFileStat(opened, maxBytes)) return null;
    if (!opened.isFile() || opened.nlink !== 1 || !ownedMode(opened, 0o600) || !stable(before, opened) || opened.size > maxBytes) fail();
    const raw = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < raw.length) {
      const read = fs.readSync(fd, raw, offset, raw.length - offset, offset);
      if (read === 0) fail();
      offset += read;
    }
    const probe = Buffer.alloc(1);
    if (fs.readSync(fd, probe, 0, 1, offset) !== 0) fail();
    const after = fstat(fd);
    if (observation === UNOWNED_OWNER_FILE && !ownerFileStat(after, maxBytes)) return null;
    const linked = statNoFollowRegular(file, maxBytes, observation);
    if (observation === UNOWNED_OWNER_FILE && !linked) return null;
    if (!linked || !stable(opened, after) || !stable(after, linked)) fail();
    return raw;
  } catch (error) {
    if (OWNER_STRUCTURE_ERRORS.has(error)) { structuralFailure = error; throw error; }
    safe(error);
  } finally {
    if (fd !== undefined) {
      try { closeFd(fd); }
      catch (error) { if (structuralFailure) throw structuralFailure; throw error; }
    }
  }
}
function boundedReaddirNames(dirPath, cap) {
  const before = directoryStat(dirPath);
  let dir;
  try { dir = fs.opendirSync(dirPath); } catch (error) { safe(error); }
  const names = [];
  try {
    for (;;) {
      const entry = dir.readSync();
      if (entry === null) break;
      if (names.length >= cap) fail();
      names.push(entry.name);
    }
    if (!same(before, directoryStat(dirPath))) fail();
    return names;
  } catch (error) { safe(error); }
  finally { closeDir(dir); }
}
function fsyncDir(dir) {
  const before = directoryStat(dir);
  // Windows cannot flush directory handles. Retain both identity checks.
  if (process.platform === 'win32') {
    if (!same(before, directoryStat(dir))) fail();
    return;
  }
  let fd;
  try {
    fd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_DIRECTORY | fs.constants.O_NONBLOCK);
    const opened = fstat(fd);
    if (!opened.isDirectory() || !same(before, opened) || !ownedMode(opened, 0o700)) fail();
    fs.fsyncSync(fd);
    if (!same(opened, directoryStat(dir))) fail();
  } catch (error) { safe(error); }
  finally { if (fd !== undefined) closeFd(fd); }
}
function writeAll(fd, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const written = fs.writeSync(fd, bytes, offset, bytes.length - offset);
    if (written <= 0) fail('RECEIPT_STORAGE_UNAVAILABLE');
    offset += written;
  }
}
function writeFileExclusive(file, bytes, mode = 0o600) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK, mode);
    const before = fstat(fd);
    if (!before.isFile() || before.nlink !== 1 || !ownedMode(before, mode)) fail();
    writeAll(fd, bytes);
    fs.fsyncSync(fd);
    const after = fstat(fd), linked = statNoFollowRegular(file, bytes.length);
    if (!linked || !same(before, after) || !stable(after, linked) || after.size !== bytes.length) fail();
  } catch (error) {
    // Nothing is removed here: key material and transition intents keep their
    // residue. The created file is only recorded for an opted-in caller.
    const thrown = safeError(error);
    if (fd !== undefined) {
      try { CREATED_FILES.set(thrown, { file, created: fstat(fd) }); } catch (_) { /* identity unknown: nothing can be removed */ }
    }
    throw thrown;
  }
  finally { if (fd !== undefined) closeFd(fd); }
}
// Best effort, for a caller whose own failed writeFileExclusive left a file it
// created: removes that file only while it is still the same regular file.
function removeCreatedFile(error) {
  const entry = error !== null && typeof error === 'object' ? CREATED_FILES.get(error) : undefined;
  if (!entry) return;
  CREATED_FILES.delete(error);
  try {
    const current = lstat(entry.file);
    if (!current.isFile() || current.isSymbolicLink() || !same(current, entry.created)) return;
    fs.unlinkSync(entry.file);
    fsyncDir(path.dirname(entry.file));
  } catch (_) { /* the bytes stay; the original error is returned */ }
}
function validateRootDirectory(root) {
  if (typeof root !== 'string' || !path.isAbsolute(root) || !root.isWellFormed() || root.includes('\0') || Buffer.byteLength(root) > 4096 || path.normalize(root) !== root || root.endsWith('/')) fail('RECEIPT_INPUT_INVALID');
  directoryStat(root);
  try { if (fs.realpathSync.native(root) !== root) fail(); } catch (error) { safe(error); }
  return root;
}
function assertOwned(root) {
  const lock = OWNED.get(root);
  if (!lock || !same(lock.rootStat, directoryStat(root)) || !same(lock.dirStat, directoryStat(lock.dir))) fail();
  return lock;
}
function inspectRootInventory(root) {
  const lock = OWNED.get(root);
  const temp = lock && lock.temp;
  const names = boundedReaddirNames(root, ROOT_CAP + (temp ? 1 : 0));
  for (const name of names) {
    if (ROOT_NAMES.has(name)) continue;
    if (!temp || name !== temp.name || temp.token !== lock.token) fail();
    const stat = statNoFollowRegular(path.join(root, name), SNAPSHOT_BYTES);
    if (!stat || !same(stat, temp.stat)) fail();
  }
  return names;
}
function atomicReplace(root, finalPath, bytes, mode = 0o600) {
  const lock = assertOwned(root);
  if (finalPath !== path.join(root, 'stream-state.json') || mode !== 0o600 || lock.temp) fail();
  inspectRootInventory(root);
  const name = `.tmp-${crypto.randomUUID()}`, file = path.join(root, name);
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW, mode);
    const stat = fstat(fd);
    if (!stat.isFile() || stat.nlink !== 1 || !ownedMode(stat, mode)) fail();
    lock.temp = { name, stat, token: lock.token };
    inspectRootInventory(root);
    writeAll(fd, bytes);
    fs.fsyncSync(fd);
    const linked = statNoFollowRegular(file, bytes.length), after = fstat(fd);
    if (!linked || !same(stat, after) || !stable(after, linked) || after.size !== bytes.length) fail();
    closeFd(fd); fd = undefined;
    assertOwned(root);
    fs.renameSync(file, finalPath);
    lock.temp = null;
    fsyncDir(root);
    inspectRootInventory(root);
  } catch (error) {
    removeOwnTemp(root, lock, file);
    safe(error);
  }
  finally { if (fd !== undefined) closeFd(fd); }
}
// Best effort, before the rename only: this transaction's own temporary goes.
function removeOwnTemp(root, lock, file) {
  const temp = lock.temp;
  if (!temp || temp.token !== lock.token || OWNED.get(root) !== lock || path.join(root, temp.name) !== file) return;
  try {
    const current = lstat(file);
    if (!current.isFile() || current.isSymbolicLink() || !same(current, temp.stat)) return;
    fs.unlinkSync(file);
    lock.temp = null;
    fsyncDir(root);
  } catch (_) { /* the temporary stays and requires recovery */ }
}
function lockDirectoryChanged(dir, observed) {
  let current;
  try { current = lstat(dir); }
  catch (error) { if (error.code === 'ENOENT') return true; safe(error); }
  if (!current.isDirectory() || current.isSymbolicLink() || !ownedMode(current, 0o700)) fail();
  return !same(observed, current);
}
// Version 1 owners (host, pid, token) are read as before; version 2 adds the
// owner's process identity, null when it had none.
function ownerShape(value) {
  const keys = Object.keys(value).sort().join(',');
  if (value.version === 1) return keys === 'host,pid,token,version';
  return value.version === 2 && keys === 'host,pid,process,token,version' && (value.process === null || processIdentity.isIdentity(value.process));
}
function inspectLockOwner(dir) {
  let presence;
  try { presence = lstat(dir); } catch (error) { if (error.code === 'ENOENT') return { unknown: true }; safe(error); }
  if (!presence.isDirectory() || presence.isSymbolicLink() || !ownedMode(presence, 0o700)) fail();
  const dirStat = presence;
  let names;
  try { names = boundedReaddirNames(dir, LOCK_CAP); }
  catch (error) { if (lockDirectoryChanged(dir, dirStat)) return { unknown: true }; throw error; }
  if (!names.length) return { unknown: true };
  const name = names.at(0);
  if (!OWNER_NAME_RE.test(name)) fail();
  const file = path.join(dir, name);
  let bytes;
  // A valid publication/release can change or remove ordinary owner bytes.
  // Structural hazards are checked again; uncertainty never proves death.
  if (!statNoFollowRegular(file, OWNER_BYTES_CAP, UNOWNED_OWNER_FILE)) return { unknown: true };
  try { bytes = readFileStrict(file, OWNER_BYTES_CAP, UNOWNED_OWNER_FILE); } catch (error) {
    if (OWNER_STRUCTURE_ERRORS.has(error)) throw error;
    statNoFollowRegular(file, OWNER_BYTES_CAP, UNOWNED_OWNER_FILE);
    if (lockDirectoryChanged(dir, dirStat)) return { unknown: true };
    try { boundedReaddirNames(dir, LOCK_CAP); }
    catch (inspection) { if (lockDirectoryChanged(dir, dirStat)) return { unknown: true }; throw inspection; }
    return { unknown: true };
  }
  if (!bytes || bytes.length === 0) return { unknown: true };
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch (_) { return { unknown: true }; }
  if (!value || typeof value !== 'object' || Array.isArray(value) || !ownerShape(value) || !Number.isInteger(value.pid) || value.pid <= 0 || value.pid > 2147483647 || typeof value.host !== 'string' || !value.host.isWellFormed() || !value.host.length || Buffer.byteLength(value.host) > 255 || /[\x00-\x1f\x7f-\x9f]/.test(value.host) || typeof value.token !== 'string' || !/^[0-9a-f]{32}$/.test(value.token) || name !== `owner-${value.token}.json` || bytes.toString('utf8') !== `${canonicalJSON(value)}\n`) return { unknown: true };
  if (value.host !== os.hostname()) return { unknown: true };
  // A version 1 owner records no identity; a version 2 owner from another PID
  // namespace ('foreign') is never reclaimed, even when its PID is free here.
  if (processIdentity.probe(value.pid, value.version === 2 ? value.process : null) !== 'dead') return { unknown: true };
  const stat = statNoFollowRegular(file, OWNER_BYTES_CAP, UNOWNED_OWNER_FILE);
  return stat ? { dead: true, dirStat, file, bytes, stat } : { unknown: true };
}
// A publication that fails removes what it made: its owner file (the name and
// bytes carry its 128-bit token) and its still-empty lock directory.
function publishOwner(root, dir, made, file, bytes) {
  let published = false;
  try {
    if (bytes.length > OWNER_BYTES_CAP) fail();
    writeFileExclusive(file, bytes);
    published = true;
    fsyncDir(dir); fsyncDir(root);
  } catch (error) {
    removeCreatedFile(error);
    if (published) removeOwnOwnerFile(file, bytes);
    removeOwnLockDirectory(dir, made);
    try { fsyncDir(root); } catch (_) { /* best effort */ }
    throw error;
  }
}
function removeOwnOwnerFile(file, bytes) {
  try {
    const current = readFileStrict(file, OWNER_BYTES_CAP);
    if (current && current.equals(bytes)) fs.unlinkSync(file);
  } catch (_) { /* best effort */ }
}
function removeOwnLockDirectory(dir, made) {
  try {
    if (same(lstat(dir), made)) fs.rmdirSync(dir);
  } catch (_) { /* rmdir removes only an empty directory; anything else stays */ }
}
async function acquireLock(root) {
  validateRootDirectory(root);
  const rootStat = directoryStat(root), dir = path.join(root, '.receipt-writer.lock');
  const deadline = monotonic() + BigInt(LOCK_TIMEOUT_MS) * 1000000n;
  let attempted = false;
  for (;;) {
    if (attempted && monotonic() >= deadline) fail('RECEIPT_LOCK_BUSY');
    attempted = true;
    if (!same(rootStat, directoryStat(root))) fail();
    try { fs.mkdirSync(dir, { mode: 0o700 }); }
    catch (error) {
      if (error.code !== 'EEXIST') safe(error);
      let owner;
      try { owner = inspectLockOwner(dir); }
      catch (inspection) { if (inspection.code === 'ENOENT') continue; throw inspection; }
      if (owner.dead) {
        const current = readFileStrict(owner.file, OWNER_BYTES_CAP, UNOWNED_OWNER_FILE), stat = statNoFollowRegular(owner.file, OWNER_BYTES_CAP, UNOWNED_OWNER_FILE);
        if (!current || !stat || !owner.stat || !stable(owner.stat, stat) || !current.equals(owner.bytes) || lockDirectoryChanged(dir, owner.dirStat)) continue;
        // Only this exact fully published same-host dead owner can be removed.
        try { fs.unlinkSync(owner.file); fs.rmdirSync(dir); fsyncDir(root); } catch (recovery) { if (recovery.code !== 'ENOENT') safe(recovery); }
        continue;
      }
      if (monotonic() >= deadline) fail('RECEIPT_LOCK_BUSY');
      await pause(15);
      continue;
    }
    const made = directoryStat(dir);
    const token = crypto.randomBytes(16).toString('hex');
    const file = path.join(dir, `owner-${token}.json`);
    const bytes = Buffer.from(`${canonicalJSON({ version: 2, pid: process.pid, host: os.hostname(), process: processIdentity.current(), token })}\n`);
    publishOwner(root, dir, made, file, bytes);
    const lock = { rootStat, dir, dirStat: directoryStat(dir), file, bytes, token, temp: null, ownerStat: statNoFollowRegular(file, OWNER_BYTES_CAP) };
    OWNED.set(root, lock);
    let released = false;
    return Object.freeze({ release() {
      if (released) return;
      released = true;
      try {
        if (OWNED.get(root) !== lock) fail();
        assertOwned(root);
        const names = boundedReaddirNames(dir, LOCK_CAP), stat = statNoFollowRegular(file, OWNER_BYTES_CAP), current = readFileStrict(file, OWNER_BYTES_CAP);
        if (names.length !== 1 || path.join(dir, names[0]) !== file || !stat || !same(stat, lock.ownerStat) || !current || !current.equals(bytes)) fail();
        fs.unlinkSync(file); fs.rmdirSync(dir); fsyncDir(root);
      } catch (error) { safe(error); }
      finally { if (OWNED.get(root) === lock) OWNED.delete(root); }
    } });
  }
}
function receiptsDir(root) { return path.join(root, 'receipts'); }
function segmentsDir(root) { return path.join(root, 'segments'); }
function segmentName(index) {
  if (!Number.isSafeInteger(index) || index < 1 || index > 999999) fail();
  return String(index).padStart(6, '0');
}
function segmentDir(root, index = 1) { return index === 1 ? receiptsDir(root) : path.join(segmentsDir(root), segmentName(index)); }
function sealPath(root, index) { return path.join(segmentsDir(root), `${segmentName(index)}.seal`); }
function listSegmentNames(root, cap) { return boundedReaddirNames(segmentsDir(root), cap); }
function listDayFiles(root, index = 1) {
  const names = boundedReaddirNames(segmentDir(root, index), RECEIPTS_CAP);
  for (const name of names) if (!isDayKey(name)) fail();
  return names.sort();
}
function dayPath(root, key, index = 1) { if (!isDayKey(key)) fail(); return path.join(segmentDir(root, index), key); }
function readDayFile(root, key, index = 1) { return readFileStrict(dayPath(root, key, index), SNAPSHOT_BYTES); }
function statDayFile(root, key, index = 1) { return statNoFollowRegular(dayPath(root, key, index), SNAPSHOT_BYTES); }
function fsyncFile(file, maxBytes) {
  const before = statNoFollowRegular(file, maxBytes);
  if (!before) fail();
  let fd;
  try {
    // FlushFileBuffers requires a writable file handle on Windows.
    const access = process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY;
    fd = fs.openSync(file, access | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const opened = fstat(fd);
    if (!opened.isFile() || opened.nlink !== 1 || !stable(before, opened)) fail();
    fs.fsyncSync(fd);
    const after = statNoFollowRegular(file, maxBytes);
    if (!after || !stable(opened, after)) fail();
  } catch (error) { safe(error); }
  finally { if (fd !== undefined) closeFd(fd); }
}
function fsyncRetainedDependency(root, key, index = 1) { assertOwned(root); fsyncFile(dayPath(root, key, index), SNAPSHOT_BYTES); fsyncDir(segmentDir(root, index)); }
function ensureReceiptsDir(root) {
  assertOwned(root);
  const dir = receiptsDir(root);
  try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') safe(error); }
  directoryStat(dir); fsyncDir(root); return dir;
}
function ensureSegmentsDir(root) {
  assertOwned(root);
  const target = segmentsDir(root);
  try { fs.mkdirSync(target, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') safe(error); }
  directoryStat(target); fsyncDir(root); return target;
}
function ensureSegmentDir(root, index) {
  assertOwned(root);
  if (index < 2) fail();
  const target = segmentDir(root, index);
  try { fs.mkdirSync(target, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') safe(error); }
  directoryStat(target); fsyncDir(segmentsDir(root)); return target;
}
function writeSealFile(root, index, bytes) {
  assertOwned(root);
  try { writeFileExclusive(sealPath(root, index), bytes); } catch (error) { removeCreatedFile(error); throw error; }
  fsyncDir(segmentsDir(root));
}
function readSealFile(root, index, maxBytes) { return readFileStrict(sealPath(root, index), maxBytes); }
function fsyncSealFile(root, index, maxBytes) { assertOwned(root); fsyncFile(sealPath(root, index), maxBytes); }
function countLinesInBuffer(bytes) { let count = 0; for (const byte of bytes) if (byte === 10) count += 1; return count; }
// Best effort, under the writer lock, before the error is returned: an append
// that wrote only a prefix of its own line removes that prefix (or the day file
// it created). A complete line, bytes that are not this line's prefix, and
// anything that changed identity stay as they are and require recovery.
function rollbackPartialAppend(fd, opened, line, isNewFile, file, dir) {
  let repair;
  try {
    // Windows append-only handles cannot truncate. Reopen under the writer
    // lock and verify the file and the entire partial prefix before repair.
    if (process.platform === 'win32' && !isNewFile) {
      const named = lstat(file);
      if (!same(named, opened) || !named.isFile() || named.nlink !== 1) return;
      repair = fs.openSync(file, fs.constants.O_RDWR | fs.constants.O_NOFOLLOW);
      fd = repair;
    }
    const now = fstat(fd);
    if (!same(now, opened) || !now.isFile() || now.nlink !== 1) return;
    const extra = now.size - opened.size;
    if (!Number.isSafeInteger(extra) || extra < 0 || extra >= line.length) return;
    if (extra > 0) {
      const written = Buffer.alloc(extra);
      let offset = 0;
      while (offset < extra) {
        const read = fs.readSync(fd, written, offset, extra - offset, opened.size + offset);
        if (read === 0) return;
        offset += read;
      }
      if (!written.equals(line.subarray(0, extra))) return;
    }
    if (isNewFile) {
      if (!same(lstat(file), opened)) return;
      fs.unlinkSync(file);
      fsyncDir(dir);
      return;
    }
    if (extra === 0) return;
    fs.ftruncateSync(fd, opened.size);
    fs.fsyncSync(fd);
  } catch (_) { /* the bytes stay; the original error is returned */ }
  finally { if (repair !== undefined) { try { fs.closeSync(repair); } catch { /* retain original error */ } } }
}
// A day file that lies in a lower layer of an overlay filesystem (a container image built after
// `secvelope init`, Docker overlay2 or containerd) is copied up to the writable layer by the first
// open for writing, and the copy has a new ctime. The append below compares the file it saw
// before opening with the file it opened, ctime included, so that first append would fail as if
// the store had changed underneath it. Opening the file for writing once beforehand, writing
// nothing, makes the copy-up happen first; every check below then runs unchanged. Only a private
// regular file of this owner, as statDayFile requires, is opened. Elsewhere this changes nothing.
function settleCopyUp(file) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDWR | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) { safe(error); }
  closeFd(fd);
}
function appendDayFile(root, key, line, isNewFile, expectedSize = 0, index = 1) {
  assertOwned(root);
  const file = dayPath(root, key, index);
  if (!isNewFile && statDayFile(root, key, index)) settleCopyUp(file);
  const before = statDayFile(root, key, index);
  if (isNewFile !== (before === null)) fail();
  if (!Number.isSafeInteger(expectedSize) || expectedSize < 0 || (before ? before.size : 0) !== expectedSize) fail();
  if ((before ? before.size : 0) + line.length > SNAPSHOT_BYTES) fail('RECEIPT_LIMIT_EXCEEDED');
  let fd, opened;
  try {
    // Read and write: a failed append must be able to read back its own prefix.
    fd = fs.openSync(file, fs.constants.O_RDWR | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK | (isNewFile ? fs.constants.O_CREAT | fs.constants.O_EXCL : 0), 0o600);
    opened = fstat(fd);
    if (!opened.isFile() || opened.nlink !== 1 || !ownedMode(opened, 0o600) || (before && !stable(before, opened))) fail();
    writeAll(fd, line); fs.fsyncSync(fd);
    const after = fstat(fd), linked = statDayFile(root, key, index);
    if (!linked || !same(opened, after) || !stable(after, linked) || after.size !== opened.size + line.length) fail();
  } catch (error) {
    if (fd !== undefined && opened) rollbackPartialAppend(fd, opened, line, isNewFile, file, path.dirname(file));
    safe(error);
  }
  finally { if (fd !== undefined) closeFd(fd); }
  fsyncDir(segmentDir(root, index)); fsyncDir(root);
  return undefined;
}
function readSnapshot(root, index = 1) {
  assertOwned(root);
  return readSnapshotUnlocked(root, index);
}
// The same read without the writer lock, for a read-only viewer
// (receipts/reader.js) that verifies what it read and retries when the store
// changed underneath it. It creates, writes and fsyncs nothing.
function readSnapshotUnlocked(root, index = 1) {
  const names = listDayFiles(root, index), files = [];
  let bytes = 0;
  for (const key of names) {
    const stat = statDayFile(root, key, index);
    if (!stat) fail();
    if (bytes + stat.size > SNAPSHOT_BYTES) fail('RECEIPT_LIMIT_EXCEEDED');
    const raw = readFileStrict(dayPath(root, key, index), SNAPSHOT_BYTES - bytes);
    if (!raw || !raw.length || raw.at(-1) !== 10) fail();
    bytes += raw.length;
    if (bytes > SNAPSHOT_BYTES) fail('RECEIPT_LIMIT_EXCEEDED');
    files.push({ key, raw });
  }
  if (JSON.stringify(names) !== JSON.stringify(listDayFiles(root, index))) fail();
  return files;
}
module.exports = { ROOT_CAP, KEYS_CAP, GENERATION_CAP, LOCK_CAP, RECEIPTS_CAP, OWNER_BYTES_CAP, LOCK_TIMEOUT_MS,
  boundedReaddirNames, fsyncDir, fsyncFile, statNoFollowRegular, readFileStrict, writeFileExclusive, atomicReplace,
  validateRootDirectory, inspectRootInventory, acquireLock, assertOwned, directoryStat, receiptsDir, listDayFiles,
  readDayFile, statDayFile, fsyncRetainedDependency, ensureReceiptsDir, appendDayFile, countLinesInBuffer, readSnapshot, readSnapshotUnlocked,
  segmentsDir, segmentDir, sealPath, listSegmentNames, ensureSegmentsDir, ensureSegmentDir, writeSealFile, readSealFile, fsyncSealFile };
