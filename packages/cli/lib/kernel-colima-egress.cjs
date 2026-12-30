// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { guest, execute, profile } = require('./kernel-backend.cjs');
const { refuse, insistSuccess } = require('./kernel-common.cjs');

const CODE = 'KERNEL_EGRESS_PROXY_UNAVAILABLE';
const DIR = /^\/var\/tmp\/secvelope-egress\.[A-Za-z0-9]{6,32}$/;
const timeout = { timeoutMs: 10000 };

// Virtiofs cannot transport a Unix socket. Forward only the authenticated
// per-run socket over the existing Colima control connection. No TCP listener.
async function colimaEgress(proxy, info) {
  if (![info?.uid, info?.gid].every(id => Number.isSafeInteger(id) && id > 0)) refuse(CODE);
  const config = insistSuccess(await execute('colima', ['ssh-config', '--profile', profile()], timeout), CODE);
  const match = config.match(/^\s*ControlPath\s+"([^"\r\n]+)"\s*$/m);
  if (!match || !path.isAbsolute(match[1]) || path.basename(match[1]) !== 'ssh.sock' ||
      !path.isAbsolute(proxy.socketPath) || /[:\r\n]/.test(proxy.socketPath)) refuse(CODE);
  const control = match[1], stat = fs.lstatSync(control);
  if (!stat.isSocket() || stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) refuse(CODE);
  const dir = insistSuccess(await guest(['mktemp', '-d', '/var/tmp/secvelope-egress.XXXXXXXXXX'], timeout), CODE);
  if (!DIR.test(dir)) refuse(CODE);
  const socketPath = dir + '/egress.sock';
  const manage = async op => insistSuccess(await execute('/usr/bin/ssh', [
    '-F', '/dev/null', '-S', control, '-O', op, '-R', socketPath + ':' + proxy.socketPath, '127.0.0.1'
  ], timeout), CODE);
  async function close() {
    try { await manage('cancel'); } catch { /* the control connection can already be gone */ }
    try { await guest(['rm', '-f', socketPath], timeout); } catch { /* private to this run */ }
    try { await guest(['rmdir', dir], timeout); } catch { /* never remove recursively */ }
  }
  try {
    await manage('forward');
    const mode = insistSuccess(await guest(['stat', '-c', '%F:%a:%u', socketPath], timeout), CODE);
    if (mode !== 'socket:600:' + process.getuid()) refuse(CODE);
    // The guest owner maps to container root. Hand the 0600 socket to the
    // actual unprivileged workload UID, leaving its parent non-writable.
    insistSuccess(await guest(['containerd-rootless-setuptool.sh', 'nsenter', '--', 'chown',
      String(info.uid) + ':' + String(info.gid), socketPath], timeout), CODE);
    insistSuccess(await guest(['chmod', '0711', dir], timeout), CODE);
    return { socketPath, close };
  } catch {
    await close();
    refuse(CODE);
  }
}
module.exports = { colimaEgress };
