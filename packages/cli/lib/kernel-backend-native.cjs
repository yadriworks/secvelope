// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The direct, unprivileged Linux backend (linux-native-landlock): no container daemon, no root and no capability in
// the calling process. The manifest-pinned static launcher is staged by prepareNative() (re-hashed before every
// spawn) and run directly with a private anonymous report pipe on descriptor 3. Around it, only trusted host tools are
// used, each resolved to a root-owned, non-writable file: /bin/sh runs one fixed wrapper (no generated code) that gives
// the launcher real pipes for descriptors 1, 2 and 3; prlimit applies the resource limits; and unshare places the run
// in a new user namespace (mapped to the caller's own uid and gid, so no capability survives exec) with an empty
// network namespace. The launcher then enters its own private user and mount namespace to seal its metadata folder.
// Every unmet prerequisite refuses; nothing falls back to a weaker mode or to another backend. Reports are
// qualified:false. Not supported here, and refused rather than approximated: egress, an interactive terminal, a
// sandbox environment file, a local launcher build, and a host where unprivileged
// user namespaces are restricted (the launcher could not seal its metadata folder there).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { refuse, sha } = require('./kernel-common.cjs');

const BACKEND = 'linux-native-landlock';
const MIN_ABI = 3;
// A tier name for each negotiated ABI, the same names the launcher and the receipt verifiers use.
const tierFor = abi => abi >= 6 ? 'primary-abi6' : abi >= 4 ? 'primary-abi4-5' : 'degraded-abi3';

// ── Pure preflight over gathered facts ─────────────────────────────────────────────────────────────────────────────
// facts: {platform, uid, gid, abi, userns, capabilities?, usernsReason?}. capabilities is true when the calling process
// holds any capability; nativeBackend() always supplies it. Returns a frozen, stable, unqualified descriptor.
function probeNative(facts) {
  if (!facts || typeof facts !== 'object') refuse('KERNEL_BACKEND_UNAVAILABLE');
  if (facts.platform !== 'linux') refuse('KERNEL_BACKEND_UNSUPPORTED');
  if (!Number.isSafeInteger(facts.uid) || facts.uid <= 0 || !Number.isSafeInteger(facts.gid) || facts.gid <= 0) refuse('KERNEL_UNPRIVILEGED_CALLER_REQUIRED');
  if (facts.capabilities !== undefined && facts.capabilities !== false) refuse('KERNEL_UNPRIVILEGED_CALLER_REQUIRED');
  if (!Number.isSafeInteger(facts.abi) || facts.abi < 1) refuse('KERNEL_LANDLOCK_UNAVAILABLE');
  if (facts.abi < MIN_ABI) refuse('KERNEL_ABI3_REQUIRED');
  if (facts.userns !== true) refuse('KERNEL_USERNS_RESTRICTED', typeof facts.usernsReason === 'string' ? {reason: facts.usernsReason} : undefined);
  return Object.freeze({
    backend: BACKEND, enforcementTier: tierFor(facts.abi), landlockAbi: facts.abi, qualified: false, qualification: false,
    userNamespace: 'private-own-ids', network: 'namespace-empty', resourceLimits: 'rlimit', cgroup: 'not-applied',
  });
}

// ── Resource limits ────────────────────────────────────────────────────────────────────────────────────────────────
// Applied with prlimit to the launcher and inherited by the workload. RLIMIT_NPROC counts every process of the
// caller's uid, so it bounds the user rather than the run alone; it is reported that way. No core files are written.
const LIMITS = new Map([
  ['addressSpaceBytes', {flag: '--as', fallback: 4294967296, min: 268435456, max: 68719476736}],
  ['processes', {flag: '--nproc', fallback: 512, min: 16, max: 65536}],
  ['openFiles', {flag: '--nofile', fallback: 1024, min: 64, max: 65536}],
  ['fileSizeBytes', {flag: '--fsize', fallback: 1073741824, min: 1048576, max: 68719476736}],
]);
function resolveLimits(requested) {
  if (requested !== undefined && (requested === null || typeof requested !== 'object' || Array.isArray(requested))) refuse('KERNEL_ARGUMENTS_INVALID');
  const given = new Map(Object.entries(requested || {}));
  for (const key of given.keys()) if (!LIMITS.has(key)) refuse('KERNEL_ARGUMENTS_INVALID');
  const out = new Map();
  for (const [key, rule] of LIMITS) {
    const value = given.has(key) ? given.get(key) : rule.fallback;
    if (!Number.isSafeInteger(value) || value < rule.min || value > rule.max) refuse('KERNEL_ARGUMENTS_INVALID');
    out.set(key, value);
  }
  return out;
}
function limitArgs(limits) {
  const args = [];
  for (const [key, rule] of LIMITS) args.push(`${rule.flag}=${limits.get(key)}:${limits.get(key)}`);
  return [...args, '--core=0:0'];
}
const limitsReport = limits => Object.freeze({mechanism: 'rlimit', addressSpaceBytes: limits.get('addressSpaceBytes'), processes: limits.get('processes'),
  processesScope: 'per-user', openFiles: limits.get('openFiles'), fileSizeBytes: limits.get('fileSizeBytes'), coreBytes: 0, cgroup: 'not-applied'});

// ── Trusted host tools ─────────────────────────────────────────────────────────────────────────────────────────────
// The first existing candidate is used; it must resolve to a root-owned regular file that is executable, not group-
// or world-writable and not set-id, under root-owned folders nobody else can write. An untrusted file is refused, not
// skipped, so the choice never depends on which candidate happens to be weaker.
const TOOLS = new Map([['sh', ['/usr/bin/sh', '/bin/sh']], ['cat', ['/usr/bin/cat', '/bin/cat']],
  ['prlimit', ['/usr/bin/prlimit', '/bin/prlimit']], ['unshare', ['/usr/bin/unshare', '/bin/unshare']]]);
const toolRefusal = tool => refuse('KERNEL_BACKEND_UNAVAILABLE', {tool},
  `The native backend needs a root-owned, non-writable ${tool} from the host system (util-linux 2.38 or newer for unshare and prlimit), and none was found that qualifies, so nothing was started.`,
  'Install the host system package that provides it, or choose --backend container explicitly.');
function rootOwnedTree(real) {
  for (let dir = path.dirname(real); ; dir = path.dirname(dir)) {
    const info = fs.statSync(dir);
    if (!info.isDirectory() || info.uid !== 0 || (info.mode & 0o022) !== 0) return false;
    if (path.dirname(dir) === dir) return true;
  }
}
function trustedTool(tool) {
  for (const candidate of TOOLS.get(tool)) {
    let real;
    try { real = fs.realpathSync(candidate); } catch (error) { if (error && error.code === 'ENOENT') continue; toolRefusal(tool); }
    let ok = false;
    try {
      const info = fs.statSync(real);
      ok = path.isAbsolute(real) && info.isFile() && info.uid === 0 && (info.mode & 0o022) === 0 && (info.mode & 0o6000) === 0 && (info.mode & 0o111) !== 0 && rootOwnedTree(real);
    } catch (_) { ok = false; }
    if (!ok) toolRefusal(tool);
    return real;
  }
  return toolRefusal(tool);
}
function trustedTools() { return new Map([...TOOLS.keys()].map(tool => [tool, trustedTool(tool)])); }

// ── Host facts ─────────────────────────────────────────────────────────────────────────────────────────────────────
function readSmall(file) { try { return fs.readFileSync(file, 'utf8').slice(0, 65536); } catch (_) { return null; } }
// True when the calling process holds any effective, permitted, inheritable or ambient capability, or the status is unreadable.
function holdsCapabilities() {
  const status = readSmall('/proc/self/status');
  if (status === null) return true;
  let seen = 0;
  for (const line of status.split('\n')) {
    const match = /^Cap(Inh|Prm|Eff|Amb):\s*([0-9a-f]+)$/.exec(line);
    if (!match) continue;
    seen++;
    if (!/^0+$/.test(match.at(2))) return true;
  }
  return seen !== 4;
}
// Host settings that forbid unprivileged user namespaces outright. Unreadable settings are not taken as permission:
// the namespace check below must still succeed.
function usernsRestriction() {
  const value = file => { const text = readSmall(file); return text === null ? null : text.trim(); };
  if (value('/proc/sys/user/max_user_namespaces') === '0') return 'max_user_namespaces';
  if (value('/proc/sys/kernel/unprivileged_userns_clone') === '0') return 'unprivileged_userns_clone';
  if (value('/proc/sys/kernel/apparmor_restrict_unprivileged_userns') === '1') return 'apparmor_restrict_unprivileged_userns';
  return null;
}

// One fixed argument array, no shell, bounded output and time.
function capture(start, program, args, timeoutMs) {
  return new Promise(resolve => {
    let child, stdout = '', stderr = '', done = false;
    const finish = result => { if (done) return; done = true; clearTimeout(timer); resolve(result); };
    try { child = start(program, args, {shell: false, stdio: ['ignore', 'pipe', 'pipe'], env: SAFE_ENV, cwd: '/'}); }
    catch (_) { resolve({exitCode: null, stdout: '', stderr: ''}); return; }
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch (_) { /* already gone */ } finish({exitCode: null, stdout, stderr}); }, timeoutMs);
    child.stdout.on('data', data => { if (stdout.length < 8192) stdout += data.toString('utf8'); });
    child.stderr.on('data', data => { if (stderr.length < 8192) stderr += data.toString('utf8'); });
    child.on('error', () => finish({exitCode: null, stdout, stderr}));
    child.on('close', code => finish({exitCode: code, stdout, stderr}));
  });
}
const SAFE_ENV = Object.freeze({PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C'});
// The launcher's capability query: one JSON line, never qualified, with a tier that matches its ABI.
function parseProbe(result) {
  if (!result || result.exitCode !== 0) return null;
  let observed;
  try { observed = JSON.parse(String(result.stdout).trim()); } catch (_) { refuse('KERNEL_REPORT_INVALID'); }
  if (!observed || typeof observed !== 'object' || observed.qualified !== false || !Number.isSafeInteger(observed.abi)) refuse('KERNEL_REPORT_INVALID');
  if (observed.abi >= MIN_ABI && observed.enforcementTier !== tierFor(observed.abi)) refuse('KERNEL_REPORT_INVALID');
  return observed.abi;
}
const NAMESPACE_ARGS = ['--user', '--map-current-user', '--net'];
async function gatherFacts({ start, tools, binary }) {
  const facts = {platform: process.platform, uid: process.getuid(), gid: process.getgid(), capabilities: holdsCapabilities()};
  const direct = parseProbe(await capture(start, binary, ['--probe'], 10000));
  facts.abi = direct === null ? 0 : direct;
  const restriction = usernsRestriction();
  if (restriction !== null) return {...facts, userns: false, usernsReason: restriction};
  // The namespace check runs the verified launcher's probe inside the very namespaces a run uses.
  const nested = await capture(start, tools.get('unshare'), [...NAMESPACE_ARGS, '--', binary, '--probe'], 10000);
  if (nested.exitCode !== 0 && /unrecognized option|invalid option/.test(nested.stderr)) toolRefusal('unshare');
  const inside = nested.exitCode === 0 ? parseProbe(nested) : null;
  return {...facts, userns: inside !== null && inside === direct, ...(inside === null ? {usernsReason: 'namespace-check-failed'} : {})};
}

// ── Request validation ─────────────────────────────────────────────────────────────────────────────────────────────
const CONTROL = /[\0-\x1f\x7f]/;
function projectRootOf(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || CONTROL.test(value) || value.length > 4096) refuse('KERNEL_PATH_INVALID');
  let real, info;
  try { real = fs.realpathSync(value); info = fs.statSync(real); } catch (_) { refuse('KERNEL_PATH_INVALID'); }
  if (real !== path.resolve(value) || !info.isDirectory()) refuse('KERNEL_PATH_INVALID');
  if (info.uid !== process.getuid()) refuse('KERNEL_PROJECT_OWNER_REQUIRED');
  const home = path.resolve(os.homedir()), state = path.join(home, '.secvelope');
  const inside = (child, parent) => child === parent || child.startsWith(parent + '/');
  if (EXEC_ROOTS.some(dir => inside(real, dir)) || path.dirname(real) === real || real === home || inside(state, real) || inside(real, state))
    refuse('KERNEL_PATH_INVALID', undefined, 'The native backend runs only in a project folder: never the filesystem root, system runtime folders, the home folder itself, a folder that contains Secvelope\'s private state, or a folder inside it.',
      'Run from the project directory itself (cd into it, or pass --project DIR).');
  return real;
}
const unsupported = (what, next) => refuse('KERNEL_BACKEND_UNSUPPORTED', {feature: what},
  `The native Linux backend does not support ${what}, so the run was refused instead of running with weaker confinement.`, next);
// Native runs have no runtime-provided mounts. The launcher must install and
// verify every mask, including the private state normally covered by Docker.
function checkMounts(mounts) {
  if (!mounts || typeof mounts !== 'object' || Array.isArray(mounts)) refuse('KERNEL_ARGUMENTS_INVALID');
  if (mounts.droppedMasks || (mounts.masks !== undefined && (!Array.isArray(mounts.masks) || mounts.masks.length)))
    refuse('KERNEL_MASK_INVALID');
  const { privateMasks = [], directoryMasks = [] } = mounts;
  if (!Array.isArray(privateMasks) || !Array.isArray(directoryMasks)) refuse('KERNEL_MASK_INVALID');
  const {files, dirs} = require('./kernel-launch.cjs').maskPlan({...mounts, privateMasks: [], directoryMasks: [...directoryMasks, ...privateMasks]});
  const records = [...files.map(file => 'f\t' + file + '\n'), ...dirs.map(dir => 'd\t' + dir + '\n')];
  return {count: records.length, text: records.join('')};
}
// The compiled rules name the project as /workspace; here they name the real project folder.
const RULE = /^([rwblxdc])\t\/workspace((?:\/[^\t\n\r]+)?)$/;
function translateRules(rules, root) {
  if (!Array.isArray(rules) || rules.length === 0 || rules.length > 8000) refuse('KERNEL_ARGUMENTS_INVALID');
  return rules.map(rule => {
    const match = typeof rule === 'string' ? RULE.exec(rule) : null;
    if (!match) refuse('KERNEL_ARGUMENTS_INVALID');
    if (match.at(1) === 'c' && !match.at(2)) refuse('KERNEL_PATH_INVALID');
    const rel = match.at(2).slice(1);
    if (rel !== '' && (CONTROL.test(rel) || rel.split('/').some(part => part === '' || part === '.' || part === '..'))) refuse('KERNEL_PATH_INVALID');
    return `${match.at(1)}\t${rel ? path.posix.join(root, rel) : root}`;
  });
}
// Host runtime grants: only entries that exist as themselves (the launcher refuses a symbolic link or a missing path).
// No blanket /etc or /proc grant, and no scratch folder: the host /tmp is not a private noexec mount.
const EXEC_ROOTS = ['/usr', '/bin', '/sbin', '/lib', '/lib64', '/lib32', '/libx32'];
const ETC_FILES = ['/etc/hosts', '/etc/passwd', '/etc/group', '/etc/nsswitch.conf', '/etc/ld.so.cache', '/etc/localtime',
  // Node reads this at startup and exits if the open is refused. It is public system configuration.
  '/etc/ssl/openssl.cnf'];
function runtimeRules() {
  const real = (file, kind) => { try { const info = fs.lstatSync(file); return kind === 'dir' ? info.isDirectory() : kind === 'file' ? info.isFile() : info.isCharacterDevice(); } catch (_) { return false; } };
  if (!real('/usr', 'dir') || !real('/dev/null', 'char') || !real('/dev/urandom', 'char')) refuse('KERNEL_BACKEND_UNAVAILABLE');
  return [...EXEC_ROOTS.filter(dir => real(dir, 'dir')).map(dir => `x\t${dir}`), ...ETC_FILES.filter(file => real(file, 'file')).map(file => `r\t${file}`),
    ...(real('/etc/ssl/certs', 'dir') ? ['d\t/etc/ssl/certs'] : []), 'r\t/proc/self/stat', 'l\t/proc/self/fd', 'b\t/dev/null', 'r\t/dev/urandom'];
}
// The workload program: an absolute path to a regular, executable file beneath a granted executable root.
function commandOf(command, args) {
  if (!Array.isArray(args) || args.length > 1024 || args.some(item => typeof item !== 'string' || item.includes('\0') || item.length > 32768) ||
      args.reduce((total, item) => total + item.length, 0) > 131072) refuse('KERNEL_ARGUMENTS_INVALID');
  // Never search the caller's PATH or resolve a project-local executable.
  if (['sh', 'python3', 'node', 'npm'].includes(command)) {
    const candidates = ['/usr/bin/', '/usr/local/bin/', '/bin/'];
    command = candidates.map(prefix => prefix + command).find(file => fs.existsSync(file));
  }
  if (typeof command !== 'string' || !path.isAbsolute(command) || CONTROL.test(command)) refuse('KERNEL_NAMED_RUNTIME_REQUIRED');
  let real, info;
  try { real = fs.realpathSync(command); info = fs.statSync(real); } catch (_) { refuse('KERNEL_NAMED_RUNTIME_REQUIRED'); }
  if (!info.isFile() || info.uid !== 0 || !rootOwnedTree(real) || (info.mode & 0o6022) || (info.mode & 0o111) === 0 || !EXEC_ROOTS.some(root => real.startsWith(root + '/'))) refuse('KERNEL_NAMED_RUNTIME_REQUIRED');
  return real;
}
function checkRequest(request) {
  if (!request || typeof request !== 'object') refuse('KERNEL_ARGUMENTS_INVALID');
  if (request.egress !== undefined && request.egress !== null && request.egress !== false) refuse('KERNEL_EGRESS_UNSUPPORTED');
  if (request.tty !== undefined && request.tty !== false) unsupported('an interactive terminal', 'Run without a terminal, or choose --backend container explicitly.');
  if (request.envFile !== undefined && request.envFile !== false) unsupported('a sandbox environment file', 'Run without it, or choose --backend container explicitly.');
  if (request.opensslConfig !== undefined && request.opensslConfig !== false) unsupported('a copied OpenSSL configuration', 'Run without it, or choose --backend container explicitly.');
  const timeoutMs = request.timeoutMs === undefined ? 300000 : request.timeoutMs;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000) refuse('KERNEL_ARGUMENTS_INVALID');
  return timeoutMs;
}

// ── The launch ─────────────────────────────────────────────────────────────────────────────────────────────────────
// Fixed wrapper text, run by the trusted /bin/sh. $1 is the trusted cat; the rest is the fixed launch argv. The
// launcher gets a fresh pipe on each of descriptors 1, 2 and 3, copied by cat to the caller's stdout (5), stderr (6)
// and report channel (7); the launch status goes to descriptor 8 as one decimal line. Every copy closes what it does
// not use, so each pipe ends when the launcher and the workload are gone.
const WRAPPER = 'c=$1; shift; exec 5>&1 6>&2 7>&3 8>&4 3>&- 4>&-; ' +
  '{ { { "$@" 5>&- 6>&- 7>&- 8>&-; echo "$?" >&8; } | "$c" >&5 3>&- 6>&- 7>&- 8>&-; } 2>&1 1>&5 | "$c" >&6 3>&- 5>&- 7>&- 8>&-; } 3>&1 1>&5 | "$c" >&7 5>&- 6>&- 8>&-';
// The complete argv for one launch. Pure: nothing is executed here.
function nativeLaunchArgs({ tools, limits, binary, planPath, manifestPath, command, args }) {
  return [tools.get('sh'), ['-c', WRAPPER, 'sh', tools.get('cat'), tools.get('prlimit'), ...limitArgs(limits), '--',
    tools.get('unshare'), ...NAMESPACE_ARGS, '--', binary, ...(manifestPath ? ['--native-mask-manifest', manifestPath] : []), '--plan', planPath, '--report-fd', '3', '--', command, ...args]];
}
const OUTPUT_LIMIT = 2 * 1024 * 1024, REPORT_LIMIT = 4097, STATUS_LIMIT = 16;
function launch(start, program, argv, { cwd, timeoutMs, onStdout, onStderr }) {
  return new Promise((resolve, reject) => {
    let child;
    try { child = start(program, argv, {cwd, detached: true, shell: false, env: SAFE_ENV, stdio: ['ignore', 'pipe', 'pipe', 'pipe', 'pipe']}); }
    catch (error) { reject(error); return; }
    let stdout = '', stderr = '', report = Buffer.alloc(0), status = '', finished = false, stopped = null;
    const streams = [child.stdout, child.stderr, child.stdio.at(3), child.stdio.at(4)];
    const stop = reason => {
      if (stopped) return;
      stopped = reason;
      try { process.kill(-child.pid, 'SIGKILL'); } catch (_) { try { child.kill('SIGKILL'); } catch (__) { /* already gone */ } }
    };
    const timer = setTimeout(() => stop('deadline'), timeoutMs);
    child.stdout.on('data', data => { const text = data.toString(); stdout += text; if (stdout.length > OUTPUT_LIMIT) stop('output-limit'); if (onStdout) onStdout(text); });
    child.stderr.on('data', data => { const text = data.toString(); stderr += text; if (stderr.length > OUTPUT_LIMIT) stop('output-limit'); if (onStderr) onStderr(text); });
    child.stdio.at(3).on('data', data => { if (report.length < REPORT_LIMIT) report = Buffer.concat([report, data]).subarray(0, REPORT_LIMIT); });
    child.stdio.at(4).on('data', data => { if (status.length < STATUS_LIMIT) status += data.toString(); });
    child.on('error', error => { clearTimeout(timer); if (finished) return; finished = true; reject(error); });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      if (finished) return;
      finished = true;
      for (const stream of streams) { try { stream.destroy(); } catch (_) { /* closed */ } }
      const match = /^(\d{1,3})\n$/.exec(status);
      const launched = match && Number(match.at(1)) <= 255 ? Number(match.at(1)) : null;
      resolve({exitCode: stopped ? null : launched, signal: stopped ? 'SIGKILL' : signal, stdout, stderr, report,
        ...(stopped ? {stopped} : {}), wrapperExitCode: code});
    });
  });
}

// ── The backend ────────────────────────────────────────────────────────────────────────────────────────────────────
// nativeBackend(options) -> frozen backend. options: {nativeDir?, env?, limits?, spawn?} (spawn is injectable for local
// synthetic checks only). preflight() resolves the stable descriptor or refuses; run(request) confines one command.
// request: {projectRoot, rules, mounts, command, args, timeoutMs?, onStdout?, onStderr?}.
function nativeBackend(options = {}) {
  if (!options || typeof options !== 'object') refuse('KERNEL_ARGUMENTS_INVALID');
  const limits = resolveLimits(options.limits);
  const start = typeof options.spawn === 'function' ? options.spawn : spawn;
  const env = options.env && typeof options.env === 'object' ? options.env : process.env;
  // Loaded on use so that selecting a backend never loads the container runtime module first.
  const stage = () => require('./kernel-native.cjs');
  async function prepared(info) {
    // A local build needs the container compiler, which this backend never uses.
    if (env.SECVELOPE_BUILD_NATIVE === '1') refuse('KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING', undefined,
      'The native Linux backend runs only the manifest-pinned release launcher; a local source build needs the container backend, so no run was started.',
      'Unset SECVELOPE_BUILD_NATIVE, or choose --backend container explicitly.');
    const native = stage();
    const built = await native.prepareNative(info, {env, ...(options.nativeDir ? {nativeDir: options.nativeDir} : {}), egress: false});
    try {
      if (built.provenance !== 'manifest-pinned') refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
      native.assertBinaryUnchanged(built);
      native.assertSeccompProfileUnchanged(built);
      return built;
    } catch (error) { native.cleanupNative(built); throw error; }
  }
  const identity = () => {
    if (process.platform !== 'linux') refuse('KERNEL_BACKEND_UNSUPPORTED');
    const info = {uid: process.getuid(), gid: process.getgid(), kernel: os.release(), architecture: os.arch()};
    if (!info.uid || !info.gid) refuse('KERNEL_UNPRIVILEGED_CALLER_REQUIRED');
    return info;
  };
  const check = async (built, tools) => probeNative(await gatherFacts({start, tools, binary: built.binary}));
  async function preflight() {
    const info = identity(), tools = trustedTools();
    const built = await prepared(info);
    try { return await check(built, tools); } finally { stage().cleanupNative(built); }
  }
  // The selector's capability query: the verified preflight reduced to {available, abi}. Any unmet prerequisite
  // propagates as its own refusal; nothing here reports availability without the full preflight having passed.
  async function probe() {
    const descriptor = await preflight();
    return {available: true, abi: descriptor.landlockAbi};
  }
  async function run(request) {
    const timeoutMs = checkRequest(request);
    const info = identity(), tools = trustedTools();
    const root = projectRootOf(request.projectRoot);
    const masks = checkMounts(request.mounts);
    if (!Array.isArray(request.rules) || (request.allowCreation !== true && request.rules.some(rule => typeof rule === 'string' && rule.startsWith('c\t'))))
      refuse('KERNEL_ARGUMENTS_INVALID');
    const plan = [...runtimeRules(), ...translateRules(request.rules, root)].join('\n') + '\n';
    const command = commandOf(request.command, request.args === undefined ? [] : request.args);
    const native = stage();
    const built = await prepared(info);
    try {
      const descriptor = await check(built, tools);
      const manifestPath = path.join(built.state, 'masks.txt');
      fs.writeFileSync(manifestPath, masks.text, {mode: 0o400, flag: 'wx'});
      const planPath = path.join(built.state, 'plan.txt');
      fs.writeFileSync(planPath, plan, {mode: 0o400, flag: 'wx'});
      native.assertBinaryUnchanged(built);
      const [program, argv] = nativeLaunchArgs({tools, limits, binary: built.binary, planPath, manifestPath, command, args: request.args || []});
      const result = await launch(start, program, argv, {cwd: root, timeoutMs, onStdout: request.onStdout, onStderr: request.onStderr});
      const outcome = {exitCode: result.exitCode, signal: result.signal, stdout: result.stdout, stderr: result.stderr, ...(result.stopped ? {stopped: result.stopped} : {})};
      // No report, or no proof the launcher's own namespace sealed its metadata, means no confinement was established.
      if (result.report.length === 0) {
        const stage = /^SECVELOPE_KERNEL_ERROR ([A-Z_]{2,60}) errno=\d+$/m.exec(result.stderr);
        refuse('KERNEL_ENFORCEMENT_NOT_ESTABLISHED', undefined,
          'The native Linux launcher did not confirm confinement' + (stage ? ' (' + stage[1] + ')' : '') + '. The result is untrusted.',
          'Check user and mount namespace availability. With a configured Docker runtime, retry with --backend container before --.');
      }
      const { readReport } = require('./kernel-report.cjs');
      const report = readReport({state: built.state, result: outcome, info, built: {...built, reportChannel: 'fd'}, reportBytes: result.report});
      if (report.enforcementTier !== descriptor.enforcementTier || report.abi !== descriptor.landlockAbi || report.masks !== masks.count ||
          report.maskMode !== (masks.count ? 'private-namespace' : 'none') || report.tty !== false || report.scratch !== false)
        refuse('KERNEL_REPORT_INVALID');
      return {...outcome, kernel: {...report, ...info, backend: BACKEND, enforcementTier: report.enforcementTier, qualified: false,
        binarySha256: built.binarySha256, sourceSha256: built.sourceSha256, seccompProfileSha256: built.seccompProfileSha256,
        rulesetFingerprint: sha(plan), reportChannel: 'fd', reportPath: null, network: 'namespace-empty', capabilities: 'none',
        userNamespace: 'private-own-ids', resourceLimits: limitsReport(limits),
        caveats: ['NATIVE_HOST_FILESYSTEM_VIEW_LANDLOCK_ONLY', 'NATIVE_NO_SCRATCH_FOLDER', 'NATIVE_PROCESS_LIMIT_PER_USER', 'NATIVE_NO_CGROUP_LIMITS',
          ...(request.allowCreation ? [] : ['EXISTING_LEAVES_ONLY_NO_FUTURE_CREATION']), ...(report.abi < 6 ? ['LANDLOCK_ABI_DEGRADED_BELOW_6'] : [])]}};
    } finally { native.cleanupNative(built); }
  }
  return Object.freeze({backend: BACKEND, qualified: false, limits: limitsReport(limits), preflight, probe, run});
}

module.exports = { nativeBackend, probeNative, tierFor, resolveLimits, limitArgs, nativeLaunchArgs, translateRules, checkMounts, WRAPPER, BACKEND, MIN_ABI };
