// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Which process a lock owner was, and whether it is proven gone. On Linux an
// identity is `linux:<boot_id>:<pid namespace inode>:<start time>`; elsewhere,
// or without a usable /proc, there is none and only the PID can be probed.
//
// probe(pid, recorded) answers 'dead', 'alive', 'unknown' or 'foreign':
//   - no recorded identity: a PID that does not exist or is a zombie is
//     'dead'; one that exists is 'alive'; a probe that fails otherwise
//     (EPERM included) is 'unknown';
//   - a recorded identity this process cannot compare (no identity of its
//     own, or another PID namespace on this boot) is 'foreign', decided before
//     any signal or /proc read;
//   - an identity from an earlier boot is 'dead';
//   - otherwise the PID is 'dead' when it does not exist, is a zombie, or now
//     has another start time, and 'alive' only when its start time is the
//     recorded one. EPERM alone never proves death.
// Callers check the host before they ask.
const fs = require('node:fs');

const IDENTITY_RE = /^linux:[0-9a-f-]{36}:[0-9]{1,20}:[0-9]{1,20}$/;
const BOOT_RE = /^[0-9a-f-]{36}$/;
const PID_NAMESPACE_RE = /^pid:\[([0-9]{1,20})\]$/;
const START_RE = /^[0-9]{1,20}$/;

// /proc/<pid>/stat: the command name (field 2) may hold spaces and ')', so the
// fields are read after the last ')'. Field 3 is the state, field 22 the start
// time in clock ticks since boot.
function parseStat(text) {
  if (typeof text !== 'string') return null;
  const close = text.lastIndexOf(')');
  if (close < 0) return null;
  const fields = text.slice(close + 1).trim().split(' ');
  const state = fields.at(0), start = fields.at(19);
  if (typeof state !== 'string' || !/^[A-Za-z]$/.test(state) || typeof start !== 'string' || !START_RE.test(start)) return null;
  return { state, start };
}
function identityWith(deps) {
  try {
    if (deps.platform() !== 'linux') return null;
    // /proc must be this PID namespace's view, or every read below describes another process.
    if (deps.readLink('/proc/self') !== String(deps.pid())) return null;
    const boot = String(deps.readFile('/proc/sys/kernel/random/boot_id')).trim();
    const namespace = PID_NAMESPACE_RE.exec(deps.readLink('/proc/self/ns/pid'));
    const stat = parseStat(String(deps.readFile('/proc/self/stat')));
    if (!BOOT_RE.test(boot) || !namespace || !stat) return null;
    const identity = `linux:${boot}:${namespace.at(1)}:${stat.start}`;
    return IDENTITY_RE.test(identity) ? identity : null;
  } catch (_) { return null; }
}
function signal(deps, pid) {
  try { deps.kill(pid); return 'exists'; }
  catch (error) {
    const code = error && error.code;
    return code === 'ESRCH' ? 'gone' : code === 'EPERM' ? 'denied' : 'failed';
  }
}
function readStat(deps, pid) {
  try {
    const stat = parseStat(String(deps.readFile(`/proc/${pid}/stat`)));
    return stat ? { stat } : { error: 'EINVAL' };
  } catch (error) { return { error: error && typeof error.code === 'string' ? error.code : 'EIO' }; }
}
function probeWith(deps, pid, recorded) {
  if (!Number.isSafeInteger(pid) || pid < 1 || pid > 2147483647) return 'unknown';
  if (recorded !== null && (typeof recorded !== 'string' || !IDENTITY_RE.test(recorded))) return 'unknown';
  if (recorded === null) {
    const result = signal(deps, pid);
    if (result === 'gone') return 'dead';
    if (result !== 'exists') return 'unknown';
    if (deps.self() === null) return 'alive';
    // A zombie runs no code and holds nothing; any read failure keeps it alive.
    const read = readStat(deps, pid);
    return read.stat && (read.stat.state === 'Z' || read.stat.state === 'X') ? 'dead' : 'alive';
  }
  const self = deps.self();
  if (self === null) return 'foreign';
  const [, boot, namespace, start] = recorded.split(':');
  const [, ownBoot, ownNamespace] = self.split(':');
  if (boot !== ownBoot) return 'dead';
  // The same PID names another process in another namespace: compare nothing there.
  if (namespace !== ownNamespace) return 'foreign';
  const result = signal(deps, pid);
  if (result === 'gone') return 'dead';
  if (result === 'failed') return 'unknown';
  const read = readStat(deps, pid);
  if (read.error === 'ENOENT') return signal(deps, pid) === 'gone' ? 'dead' : 'unknown';
  if (!read.stat) return 'unknown';
  if (read.stat.state === 'Z' || read.stat.state === 'X') return 'dead';
  return read.stat.start === start ? 'alive' : 'dead';
}
// Each call looks process.kill and fs up when it runs.
let cached;
const DEFAULTS = Object.freeze({
  platform: () => process.platform,
  pid: () => process.pid,
  readFile: file => fs.readFileSync(file, 'utf8'),
  readLink: file => fs.readlinkSync(file),
  kill: pid => { process.kill(pid, 0); },
  self: () => current(),
});
// This process's identity, computed once.
function current() {
  if (cached === undefined) cached = identityWith(DEFAULTS);
  return cached;
}
function probe(pid, recorded) { return probeWith(DEFAULTS, pid, recorded); }
function isIdentity(value) { return typeof value === 'string' && IDENTITY_RE.test(value); }
module.exports = { current, probe, identityWith, probeWith, parseStat, isIdentity, IDENTITY_RE };
