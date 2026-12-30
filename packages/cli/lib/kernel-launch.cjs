// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// What the run starts: the named runtimes, the rule plan, and the probe and run container argv.
const path = require('node:path');
const { refuse } = require('./kernel-common.cjs');
const { IMAGES } = require('./kernel-backend.cjs');
function runtimeFor(command) {
  const commands = new Map([['node',[IMAGES.node,'/usr/local/bin/node']],['npm',[IMAGES.node,'/usr/local/bin/node','/usr/local/lib/node_modules/npm/bin/npm-cli.js']],
    ['python3',[IMAGES.python,'/usr/local/bin/python3']],['sh',[IMAGES.node,'/bin/sh']]]);
  const selected = commands.get(command);
  if (!selected) refuse('KERNEL_NAMED_RUNTIME_REQUIRED');
  return selected;
}
// No blanket /etc or /proc grant. Only the single files and folders below are readable; the launcher refuses a
// plan naming a path the image lacks, so the list is limited to what the pinned musl images ship. The glibc-only
// loader files (ld.so.cache, ld.so.conf) and nsswitch.conf are not listed because those images do not contain them.
// /proc/self/mem, /proc/self/environ, /proc/sys and /proc/kcore are never granted, so the kernel denies them.
const ETC_GRANTS = ['r\t/etc/hosts','r\t/etc/resolv.conf','r\t/etc/passwd','d\t/etc/ssl/certs'];
const PROC_GRANTS = ['r\t/proc/self/stat','l\t/proc/self/fd'];
// The launcher writes its report to descriptor 3 and accepts only the write end of an anonymous pipe there (a named
// FIFO could be opened again by path, so it is refused). The wrapper therefore gives the launcher a fresh anonymous
// pipe on descriptor 3 and its original stdout back on descriptor 1, and a relay copies what arrives on that pipe into
// the supervisor-owned FIFO inside the read-only state mount. A read-only mount still lets the owner open a FIFO for
// writing; nothing else there is writable. The plan never grants the state mount, so the workload cannot reach the FIFO,
// and the launcher closes descriptor 3 before exec. pipefail makes the launcher's (or workload's) status the run's status.
const REPORT_FD = '3', REPORT_FIFO = 'report.fifo';
const reportWrapper = fifo => `set -o pipefail; exec 4>${fifo} 5>&1; "$@" 3>&1 1>&5 4>&- 5>&- | cat >&4 4>&- 5>&-`;
const REPORT_WRAPPER = reportWrapper('/run/secvelope/' + REPORT_FIFO);
// On macOS a pipe cannot cross the shared folder, so the pipe lives in a private folder inside the Linux guest. That
// folder is mounted read-only at its own path; the launcher opens descriptor 3 before it confines itself, and the plan
// never grants the path, so the workload cannot reach the pipe.
const GUEST_REPORT_DIR = /^\/var\/tmp\/secvelope-report\.[A-Za-z0-9]{6,32}$/, GUEST_REPORT_MOUNT = '/run/secvelope-report';
function reportArgs(reportDir) {
  if (reportDir === undefined) return { mounts: [], wrapper: REPORT_WRAPPER };
  if (typeof reportDir !== 'string' || !GUEST_REPORT_DIR.test(reportDir)) refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  return { mounts: ['--mount',`type=bind,src=${reportDir},dst=${GUEST_REPORT_MOUNT},ro=true`], wrapper: reportWrapper(`${GUEST_REPORT_MOUNT}/${REPORT_FIFO}`) };
}
// Node reads the image's stock OpenSSL configuration at startup, which the /etc allowlist does not grant. Instead of
// widening /etc, the run can copy that very file (unchanged, from the pinned image) before the launcher confines itself
// into a private per-run tmpfs owned by the run's user, outside /etc and the state mount, and point OPENSSL_CONF at it.
// The plan grants only that single file, read-only; nothing else in the tmpfs exists, and no write, create or remove
// right is granted there. A failed copy stops the run before the launcher starts. It is off unless the caller opts in.
const OPENSSL_SOURCE = '/etc/ssl/openssl.cnf', OPENSSL_DIR = '/run/ssl-config', OPENSSL_COPY = OPENSSL_DIR + '/openssl.cnf';
const OPENSSL_PREPARE = `umask 077; cat ${OPENSSL_SOURCE} >${OPENSSL_COPY} && chmod 0400 ${OPENSSL_COPY} || exit 1; `;
function opensslOption(value) {
  if (value === undefined || value === false) return false;
  if (value === true) return true;
  return refuse('KERNEL_ARGUMENTS_INVALID');
}
// Whether a selected runtime needs the copied configuration: only the pinned Node image's runtimes do.
function opensslConfigFor(selected) {
  return Array.isArray(selected) && selected.at(0) === IMAGES.node;
}
function planText(rules, { opensslConfig } = {}) {
  const runtimeRules = ['x\t/usr','x\t/lib','x\t/bin',...ETC_GRANTS,...PROC_GRANTS,'b\t/dev/null','r\t/dev/urandom',
    ...(opensslOption(opensslConfig) ? [`r\t${OPENSSL_COPY}`] : [])];
  const plan = [...runtimeRules,...rules].join('\n')+'\n';
  return plan;
}
// The container runtime's seccomp profile is the read-only copy prepareNative left in the private state folder
// (the same path inside the Colima guest, which shares the home folder). There is no unconfined form.
function seccompOption(state) {
  if (typeof state !== 'string' || !state.startsWith('/') || state.includes('\0')) refuse('KERNEL_SECCOMP_PROFILE_INVALID');
  return `seccomp=${path.posix.join(state,'seccomp-profile.json')}`;
}
function probeArgs({ name, info, state, runtimeImage }) {
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--security-opt',seccompOption(state),'--user',`${info.uid}:${info.gid}`,
      '--mount',`type=bind,src=${state},dst=/run/secvelope,ro=true`,runtimeImage,
      '/run/secvelope/landlock','--probe'];
}
const MASK_LIMIT = 64, MASK_SENTINEL = 'mask-empty';
const SCRATCH_TMP = '/tmp', SCRATCH_HOME = '/run/secvelope-home';
const within = (rel, prefix) => rel === prefix || rel.startsWith(prefix + '/');
function validMask(rel) {
  if (typeof rel !== 'string' || rel === '' || rel.length > 4096 || rel.startsWith('/') || rel.normalize('NFC') !== rel ||
      /[\x00-\x1f\x7f,:%\\\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(rel) || rel.split('/').some(part => part === '' || part === '.' || part === '..')) refuse('KERNEL_MASK_INVALID');
  return rel;
}
// Runtime fallback masks: an empty mode 0000 file from private state over each denied file, a mode 0000 tmpfs
// over each denied folder. Anything unsafe, ambiguous or past the limit is refused, never dropped.
function maskPlan(mounts) {
  if (mounts.maskManifest !== undefined && mounts.maskManifest !== null) refuse('KERNEL_USERNS_REQUIRED');
  const field = value => value === undefined ? [] : Array.isArray(value) ? value.map(validMask) : refuse('KERNEL_MASK_INVALID');
  const fileMasks = field(mounts.fileMasks), directoryMasks = field(mounts.directoryMasks);
  const taken = new Set([...(mounts.masks || []),...(mounts.privateMasks || []),...(mounts.writeFiles || [])]);
  const seen = new Set();
  for (const rel of [...fileMasks,...directoryMasks]) { if (seen.has(rel) || taken.has(rel)) refuse('KERNEL_MASK_INVALID'); seen.add(rel); }
  const granted = [...(mounts.writeDirectories || []).filter(Boolean),...(mounts.writeFiles || [])];
  if (directoryMasks.some(rel => granted.some(grant => within(grant,rel)))) refuse('KERNEL_MASK_INVALID');
  const dirs = directoryMasks.filter(rel => !directoryMasks.some(other => other !== rel && within(rel,other)));
  const files = fileMasks.filter(rel => !dirs.some(dir => within(rel,dir)));
  if (files.length + dirs.length > MASK_LIMIT) refuse('KERNEL_USERNS_REQUIRED', {masks: files.length + dirs.length});
  const depth = rel => rel.split('/').length;
  return { files: files.sort((a,b) => depth(a) - depth(b) || (a < b ? -1 : 1)), dirs: dirs.sort((a,b) => depth(a) - depth(b) || (a < b ? -1 : 1)) };
}
// maskSource is the empty mode 0000 file to bind. It defaults to the one in private state; on macOS the caller
// passes a file created inside the Linux guest, because the shared folder cannot be stat'ed at mode 0000.
function maskMountArgs(mounts, state, maskSource) {
  const { files, dirs } = maskPlan(mounts);
  const safe = value => typeof value === 'string' && value.startsWith('/') && !value.includes('\0') && !value.includes(',');
  if (files.length && (!safe(state) || (maskSource !== undefined && !safe(maskSource)))) refuse('KERNEL_MASK_INVALID');
  const source = maskSource === undefined ? (files.length ? path.posix.join(state,MASK_SENTINEL) : '') : maskSource;
  return [...files.flatMap(rel => ['--mount',`type=bind,src=${source},dst=/workspace/${rel},ro=true`]),
    ...dirs.flatMap(rel => ['--tmpfs',`/workspace/${rel}:ro,nosuid,nodev,noexec,mode=0000,size=4k`])];
}
// Scratch space is writable and creatable but never executable. The home tmpfs belongs to the run's user.
function scratchArgs(info) {
  return ['--tmpfs',`${SCRATCH_TMP}:rw,nosuid,nodev,noexec,size=128m,mode=1777`,
    '--tmpfs',`${SCRATCH_HOME}:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=${info.uid},gid=${info.gid}`,
    '--env',`HOME=${SCRATCH_HOME}`,'--env',`TMPDIR=${SCRATCH_TMP}`];
}
function scratchRules() {
  return [`b\t${SCRATCH_TMP}`,`c\t${SCRATCH_TMP}`,`b\t${SCRATCH_HOME}`,`c\t${SCRATCH_HOME}`];
}
function workspaceMountArgs(root, mounts, state, maskSource) {
  // The project root is one mount (read-write only when a write pattern names
  // it), plus one read-write mount per other write folder or literal write
  // file, read-only re-mounts of denied files inside writable folders, and an
  // empty unreadable folder over Secvelope's private state. Landlock decides
  // which files inside those mounts can be read or written.
  const rootWritable = mounts.writeDirectories.includes('');
  const bind = (relative, writable) => ['--mount',`type=bind,src=${relative ? path.posix.join(root,relative) : root},dst=/workspace${relative ? '/' + relative : ''}${writable ? '' : ',ro=true'}`];
  const layered = [...mounts.writeDirectories.filter(Boolean).map(relative => [relative,true]),...mounts.writeFiles.map(relative => [relative,true]),
    ...mounts.masks.map(relative => [relative,false])].sort((a,b) => a[0].split('/').length - b[0].split('/').length);
  const workspaceMounts = [...bind('',rootWritable),...layered.flatMap(([relative,writable]) => bind(relative,writable)),
    ...mounts.privateMasks.flatMap(relative => ['--tmpfs',`/workspace/${relative}:ro,mode=0000,size=4k`]),...maskMountArgs(mounts,state,maskSource)];
  return workspaceMounts;
}
function opensslArgs(info) {
  return ['--tmpfs',`${OPENSSL_DIR}:rw,nosuid,nodev,noexec,size=64k,mode=0700,uid=${info.uid},gid=${info.gid}`];
}
// Optional, opt-in egress. The container always keeps `--network none` (only lo exists, no route). The one path out is a
// host-side proxy listening on a Unix socket named egress.sock; its folder is mounted read-only at EGRESS_DIR and the plan
// grants write (connect-only in effect) on that single socket file. Contract with the proxy module:
//   startEgressProxy(options) -> Promise<{socketPath, token, close, on}>, no shell.
// Contract with the in-sandbox bridge helper (shipped in the private state folder, started before the launcher confines
// itself): `uds-loopback-bridge --listen 127.0.0.1:<port> --socket <EGRESS_SOCKET>` maps a loopback port to the socket.
// The workload then sees HTTPS_PROXY / HTTP_PROXY pointing at that loopback port. Without `egress` nothing here applies.
const EGRESS_DIR = '/run/secvelope-egress', EGRESS_SOCKET = EGRESS_DIR + '/egress.sock', EGRESS_BRIDGE = 'uds-loopback-bridge', EGRESS_PORT = 3128;
const EGRESS_TOKEN = /^[A-Za-z0-9_-]{32,128}$/;
function egressOption(egress) {
  if (egress === undefined || egress === null || egress === false) return null;
  if (typeof egress !== 'object' || typeof egress.socketPath !== 'string' || typeof egress.token !== 'string') return refuse('KERNEL_EGRESS_POLICY_INVALID');
  const socketPath = egress.socketPath;
  if (!path.posix.isAbsolute(socketPath) || path.posix.normalize(socketPath) !== socketPath ||
      socketPath.endsWith('/') || socketPath.includes('\\') || path.posix.basename(socketPath) !== 'egress.sock' || /[\0,:\s]/.test(socketPath) ||
      path.posix.dirname(socketPath) === '/' || !EGRESS_TOKEN.test(egress.token)) return refuse('KERNEL_EGRESS_POLICY_INVALID');
  return { dir: path.posix.dirname(socketPath), token: egress.token };
}
function egressMountArgs(egress) {
  const checked = egressOption(egress);
  return checked ? ['--mount',`type=bind,src=${checked.dir},dst=${EGRESS_DIR},ro=true`] : [];
}
function egressRules(egress) {
  return egressOption(egress) ? [`w\t${EGRESS_SOCKET}`] : [];
}
// The private PID namespace ends when its init exits. An unprivileged
// runtime may lack permission to signal init from the host. Keep the shell
// interruptible in wait, and let a trusted sibling report bridge loss.
// Forward stdin explicitly because a background job can inherit /dev/null.
function supervisedWrapper(egress, wrapper) {
  if (!egressOption(egress)) return wrapper;
  const bridge = `/run/secvelope/${EGRESS_BRIDGE} --listen 127.0.0.1:${EGRESS_PORT} --socket ${EGRESS_SOCKET}`;
  return `[ "$$" = 1 ] || exit 125; trap 'exit 125' USR1; (${bridge}; kill -USR1 1) & exec 6<&0; (${wrapper}) <&6 6<&- & worker=$!; exec 6<&-; wait "$worker"`;
}
function egressEnv(egress) {
  const checked = egressOption(egress);
  if (!checked) return [];
  const url = `http://secvelope:${checked.token}@127.0.0.1:${EGRESS_PORT}`;
  return [`SECVELOPE_PROXY_SOCKET=${EGRESS_SOCKET}`,`HTTPS_PROXY=${url}`,`HTTP_PROXY=${url}`,`https_proxy=${url}`,`http_proxy=${url}`];
}
// Optional generated environment input for the sandbox: one fixed file in the read-only private state folder holding
// placeholder and plain settings only. The launcher validates and bounds it (4 KB, 32 names, no raw credential values)
// and applies it after clearing the environment. Only `true` is accepted; the path is fixed and no host variable is passed.
const SANDBOX_ENV_FILE = '/run/secvelope/sandbox.env';
function envFileArgs(envFile) {
  if (envFile === undefined || envFile === false) return [];
  if (envFile === true) return ['--env-file',SANDBOX_ENV_FILE];
  return refuse('KERNEL_SANDBOX_ENV_INVALID');
}
// Optional interactive terminal, off unless the caller passes exactly `true`. The container runtime then allocates one
// private pseudo-terminal for the container and attaches stdin; the launcher is told --allow-tty and accepts only that
// one pseudo-terminal on descriptors 0..2, refusing to start otherwise. The report still leaves over the descriptor 3
// pipe, every other descriptor is still closed, and the plan grants no other device: only /dev/null and /dev/urandom.
function ttyOption(value) {
  if (value === undefined || value === false) return false;
  if (value === true) return true;
  return refuse('KERNEL_ARGUMENTS_INVALID');
}
// The runtime consumes this exact OCI annotation before it starts the image.
// Independently check the resulting mounts from the sandbox, before any user code.
const PROC_POLICY = 'ai.secvelope.proc=hidepid=2,masked-paths=/proc/kcore:/proc/sys:/proc/self/mem';
const PROC_CHECK = [
  "/usr/bin/awk '",
  '$5=="/proc" && $(NF-2)=="proc" && $NF ~ /(^|,)hidepid=(2|invisible)(,|$)/ {hidden=1}',
  '$5=="/proc/sys" && $(NF-2)=="tmpfs" && $6 ~ /^ro,nosuid,nodev,noexec(,|$)/ {sealed=1}',
  '$5=="/proc/kcore" && $4=="/null" {core=1}',
  '$5=="/proc/1/mem" && $4=="/null" {mem=1}',
  'END {exit !(hidden && sealed && core && mem)}',
  "' /proc/self/mountinfo && [ ! -r /proc/sys ] || { echo SECVELOPE_KERNEL_ERROR PROC_ISOLATION >&2; exit 125; }; ",
].join('\n');
function runArgs({ name, info, root, mounts, state, runtimeImage, selected, args, maskSource, reportDir, opensslConfig, egress, credentialEnv = [], envFile, timeoutMs, tty }) {
  const report = reportArgs(reportDir);
  const envArgs = envFileArgs(envFile);
  const interactive = ttyOption(tty);
  // Keep a deadline inside the guest even when the outer transport disconnects.
  // Only the trusted launcher and the fixed wrapper run under the image's timer.
  if (timeoutMs !== undefined && (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000)) refuse('KERNEL_ARGUMENTS_INVALID');
  const deadline = reportDir !== undefined && timeoutMs !== undefined
    ? ['/usr/bin/timeout','-s','KILL',(timeoutMs / 1000).toFixed(3)] : [];
  const openssl = opensslOption(opensslConfig);
  if (!Array.isArray(credentialEnv) || credentialEnv.some(entry => typeof entry !== 'string')) refuse('KERNEL_ARGUMENTS_INVALID');
  const proxyEnv = [...egressEnv(egress), ...credentialEnv];
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--security-opt',seccompOption(state),'--user',`${info.uid}:${info.gid}`,
      '--runtime', reportDir === undefined ? 'secvelope-runc' : reportDir + '/secvelope-runc',
      '--annotation', PROC_POLICY,
      '--read-only','--pids-limit','128','--memory','512m','--cpus','1','--workdir','/workspace',
      ...(interactive ? ['--interactive','--tty'] : []),...workspaceMountArgs(root, mounts, state, maskSource),...scratchArgs(info),...(openssl ? opensslArgs(info) : []),
      '--mount',`type=bind,src=${state},dst=/run/secvelope,ro=true`,...report.mounts,...egressMountArgs(egress),runtimeImage,
      'sh','-c',PROC_CHECK + (openssl ? OPENSSL_PREPARE : '') + supervisedWrapper(egress, report.wrapper),'sh',...deadline,'/run/secvelope/landlock',...envArgs,...(interactive ? ['--allow-tty'] : []),'--plan','/run/secvelope/plan.txt','--report-fd',REPORT_FD,'--',
      // The launcher clears the environment. Supply only the fixed config path and, when egress is on, the proxy variables.
      ...(openssl || proxyEnv.length ? ['/usr/bin/env',...(openssl ? [`OPENSSL_CONF=${OPENSSL_COPY}`] : []),...proxyEnv] : []),selected.at(1),...selected.slice(2),...args];
}
module.exports = { PROC_CHECK, ttyOption, SANDBOX_ENV_FILE, EGRESS_BRIDGE, EGRESS_SOCKET, egressOption, egressRules, REPORT_FIFO, GUEST_REPORT_DIR, MASK_LIMIT, MASK_SENTINEL, maskPlan, scratchRules, runtimeFor, opensslConfigFor, planText, seccompOption, probeArgs, workspaceMountArgs, runArgs };
