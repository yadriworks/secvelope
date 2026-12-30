// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Who holds a CLI lock (service.lock, runtime.json, policy.lock) and whether that
// process is gone. A holder records its pid, and from this release on its host and
// its process identity (receipts.processIdentity: boot, PID namespace and start
// time on Linux, null elsewhere).
//
// holderGone(holder) is the automatic rule a service start and a policy change use:
// the identity decides when it was recorded on this host in this PID namespace;
// an identity recorded on another host in another boot or PID namespace is
// another container's (otherContainer, below) and is gone; otherwise (another
// host without identity, another namespace on this host, or a legacy lock
// without identity) the PID rule decides: no such process, or a zombie. A container restart kills
// the detached service with its whole namespace, so its locks are left behind on
// every restart; this rule lets the next start recover. A wrong reclaim starts a
// second service (receipts still commit through the receipt lock, which never
// reclaims a foreign owner) or a policy change that replaceJSON's compare refuses.
//
// holderGone(holder, { strict: true }) is for a person's explicit clean-up
// (secvelope stop): only an identity recorded on this host and proven gone counts.
// With { strict: true, unrecorded: true } (secvelope relocate, for the service
// that ran before a move) a holder that recorded no identity (macOS, or a lock
// an older release wrote) on this host, or named no host, is also gone when its
// PID no longer exists or is a zombie. A PID that exists is never gone this way,
// whatever process it now names, and nothing is ever sent to it.
//
// Neither ever throws: a probe that fails (EPERM included) is "not gone".
// This module requires neither state.cjs nor service.cjs.
const fs = require('node:fs');
const os = require('node:os');
const { receipts } = require('@yadriworks/secvelope-core');

const IDENTITY_RE = /^linux:[0-9a-f-]{36}:[0-9]{1,20}:[0-9]{1,20}$/;
function isIdentity(value) { return typeof value === 'string' && IDENTITY_RE.test(value); }
function validHost(value) {
  return typeof value === 'string' && value.length > 0 && value.isWellFormed() && Buffer.byteLength(value) <= 255 && !/[\x00-\x1f\x7f-\x9f]/.test(value);
}
// The optional holder fields of a lock: `host` absent or a host name, `process`
// absent, null or an identity, and `host` present whenever `process` is.
function holderFieldsValid(value) {
  const hasHost = Object.hasOwn(value, 'host'), hasProcess = Object.hasOwn(value, 'process');
  if (hasHost && !validHost(value.host)) return false;
  if (hasProcess && value.process !== null && !isIdentity(value.process)) return false;
  return !hasProcess || hasHost;
}
// A holder recorded on another host whose Linux identity cannot name a process this one can
// reach: it is from another boot, or from another PID namespace, while this process has an
// identity of its own. That is the state a container image carries from the build step that
// ran `secvelope init` (another hostname, another PID namespace, often the same kernel), or a
// .secvelope copied from another machine. Its PID says nothing here: a fresh PID namespace
// numbers its processes from 1 again, so the same small PID is usually some other live process.
// Sibling containers of one Kubernetes pod share the hostname, so they never match this rule
// and keep the PID rule. Without an identity of either side (macOS, no usable /proc) nothing
// changes either. `own` is this process's identity (receipts.processIdentity.current()).
function otherContainer(holder, own) {
  if (!holder || typeof holder !== 'object' || typeof holder.host !== 'string' || holder.host === os.hostname() || !isIdentity(holder.process) || !isIdentity(own)) return false;
  const [, boot, namespace] = holder.process.split(':'), [, ownBoot, ownNamespace] = own.split(':');
  return boot !== ownBoot || namespace !== ownNamespace;
}
// What a new lock records about the process that writes it.
function holderFields() { return { host: os.hostname(), process: receipts.processIdentity.current() }; }
function holderGone(holder, { strict = false, unrecorded = false } = {}) {
  try {
    if (!holder || typeof holder !== 'object') return false;
    const pid = holder.pid;
    const recorded = typeof holder.process === 'string' && holder.host === os.hostname() ? holder.process : null;
    if (strict && unrecorded && (holder.process === undefined || holder.process === null) && (holder.host === undefined || holder.host === os.hostname()))
      return receipts.processIdentity.probe(pid, null) === 'dead';
    if (strict) return recorded !== null && receipts.processIdentity.probe(pid, recorded) === 'dead';
    if (recorded === null && otherContainer(holder, receipts.processIdentity.current())) return true;
    let verdict = receipts.processIdentity.probe(pid, recorded);
    // An identity from another PID namespace whose PID is this very process: a restarted container
    // numbers its processes the same way again, so the service it starts can get the PID the last
    // one had. This process is not that holder, whatever runs elsewhere.
    if (verdict === 'foreign' && recorded !== null && pid === process.pid) return true;
    if (verdict === 'foreign') verdict = receipts.processIdentity.probe(pid, null);
    return verdict === 'dead';
  } catch (_) { return false; }
}
// After a failed write to a file this process just created exclusively (fd), the
// file is removed while the name still holds that same file. Best effort.
function removeOwnFile(fd, file) {
  try {
    const opened = fs.fstatSync(fd), linked = fs.lstatSync(file);
    if (opened.dev === linked.dev && opened.ino === linked.ino) fs.unlinkSync(file);
  } catch (_) { /* the file stays; the caller reports the original error */ }
}
// policy.lock: { owner, pid, host?, process? }, nothing else. Returns null for anything that
// is not that shape (empty, invalid JSON, another owner).
function policyLockValue(bytes, owner) {
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch (_) { return null; }
  if (!value || typeof value !== 'object' || Array.isArray(value) || value.owner !== owner ||
      !Number.isSafeInteger(value.pid) || value.pid < 1 || value.pid > 2147483647 ||
      Object.keys(value).some(key => !['owner', 'pid', 'host', 'process'].includes(key)) || !holderFieldsValid(value)) return null;
  return value;
}
// A holder whose recorded identity on this host names the process alive now:
// the only case in which a PID is shown to still be the process that wrote the lock.
function holderProven(holder) {
  try {
    if (!holder || typeof holder !== 'object' || holder.host !== os.hostname() || !isIdentity(holder.process)) return false;
    return receipts.processIdentity.probe(holder.pid, holder.process) === 'alive';
  } catch (_) { return false; }
}
module.exports = { holderGone, holderProven, otherContainer, holderFields, holderFieldsValid, isIdentity, removeOwnFile, policyLockValue };
