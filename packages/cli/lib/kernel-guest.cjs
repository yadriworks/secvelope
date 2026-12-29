// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { refuse, insistSuccess } = require('./kernel-common.cjs');
const { guest, namespace } = require('./kernel-backend.cjs');
const { GUEST_REPORT_DIR, REPORT_FIFO } = require('./kernel-launch.cjs');
const REPORT_LIMIT = 4096;
// macOS: pipes do not cross the shared folder, and no writable report path is ever shared. A private folder inside the
// Linux guest holds the pipe; one guest shell, the supervisor, creates it (mode 0600), holds it open for reading and
// writing, hands its ownership to the run's user inside the rootless runtime's user namespace, runs the container with
// the descriptor closed, then reads at most 4097 bytes without blocking into a guest-only file and exits with the
// container's status. Any setup step that fails ends the supervisor before the container starts, and no report means the
// run is not confined. Fixed script; every value arrives as a positional argument.
const GUEST_REPORT_OUT = 'report.out';
// The ownership hand-off uses the installed rootless containerd helper's nsenter, only for chown of this private pipe,
// with the pipe descriptor closed; both IDs must be nonzero decimal integers.
// Use a guest-owned per-run adapter. No daemon reconfiguration, project
// executable or writable host mount participates in OCI setup.
function guestSupervisor() {
  const adapter = fs.readFileSync(path.join(__dirname,'secvelope-runc.py')).toString('base64');
  return ['set -u','dir=$1; uid=$2; gid=$3; ns=$4; shift 4','umask 077',
    'case "$uid" in ""|0*|*[!0-9]*) exit 125;; esac',
    'case "$gid" in ""|0*|*[!0-9]*) exit 125;; esac',
    `(set -C; printf '%s' '${adapter}' | base64 -d > "$dir/secvelope-runc") || exit 125`,
    'chmod 0700 "$dir/secvelope-runc" || exit 125',
    'chmod 0711 "$dir" || exit 125',
    `mkfifo -m 0600 "$dir/${REPORT_FIFO}" || exit 125`,
    `exec 3<>"$dir/${REPORT_FIFO}" || exit 125`,
    `containerd-rootless-setuptool.sh nsenter -- chown "$uid:$gid" "$dir/${REPORT_FIFO}" 3<&- || exit 125`,
    'nerdctl --namespace "$ns" "$@" 3<&-','status=$?',
    // The supervisor holds both ends, so an empty pipe never reaches EOF.
    // Set O_NONBLOCK on the inherited descriptor explicitly across dd variants.
    `/usr/bin/python3 -ISB -c 'import os
os.set_blocking(3, False)
try:
    os.write(1, os.read(3, ${REPORT_LIMIT + 1}))
except BlockingIOError:
    pass' > "$dir/${GUEST_REPORT_OUT}" || exit 125`,
    'exec 3<&-','exit "$status"'].join('\n');
}
async function createGuestReport() {
  const dir = insistSuccess(await guest(['mktemp','-d','/var/tmp/secvelope-report.XXXXXXXXXX'],{timeoutMs:15000}),'KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  if (!GUEST_REPORT_DIR.test(dir)) refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  return { dir };
}
function supervisedRunArgs(made, info, argv) {
  if (!made || !GUEST_REPORT_DIR.test(made.dir) || !Number.isSafeInteger(info.uid) || !Number.isSafeInteger(info.gid) || info.uid <= 0 || info.gid <= 0) refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  return ['sh','-c',guestSupervisor(),'sh',made.dir,String(info.uid),String(info.gid),namespace(),...argv];
}
async function collectGuestReport(made) {
  if (!made || !GUEST_REPORT_DIR.test(made.dir)) return undefined;
  const read = await guest(['head','-c',String(REPORT_LIMIT + 1),made.dir + '/' + GUEST_REPORT_OUT],{timeoutMs:15000});
  if (read.exitCode !== 0 || typeof read.stdout !== 'string' || read.stdout === '') return undefined;
  return Buffer.from(read.stdout,'utf8');
}
// Retrieve only an aggregate from the root-owned observer in the guest.
async function guestOpenCount(made) {
  if (!made || !GUEST_REPORT_DIR.test(made.dir)) return null;
  const client = `import os,socket,struct,sys
with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
    conn.settimeout(2)
    conn.connect('/var/tmp/secvelope-observer/count.sock')
    if struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=0:
        sys.exit(1)
    conn.sendall(os.path.basename(sys.argv[1]).encode('ascii'))
    print(int(conn.recv(32)))`;
  try {
    const result = await guest(['sh','-c','test -f "$1/count.enabled" && exec /usr/bin/python3 -ISB -c "$2" "$1"','sh',made.dir,client],{timeoutMs:4000});
    const count = result.stdout.trim();
    if (result.exitCode === 0 && /^[0-9]{1,9}$/.test(count)) return Number(count);
  } catch { /* unavailable counts never weaken confinement */ }
  return null;
}
// Removes only the pipe, the bounded copy and the folder this run created; never recursive.
async function removeGuestReport(made) {
  if (!made || !GUEST_REPORT_DIR.test(made.dir)) return;
  try { await guest(['rm','-f',made.dir + '/' + REPORT_FIFO,made.dir + '/' + GUEST_REPORT_OUT,made.dir + '/secvelope-runc',made.dir + '/count.enabled'],{timeoutMs:15000}); } finally { await guest(['rmdir',made.dir],{timeoutMs:15000}); }
}
module.exports = { guestOpenCount, createGuestReport, supervisedRunArgs, collectGuestReport, removeGuestReport, REPORT_LIMIT };
