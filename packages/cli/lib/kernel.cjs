// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Orchestration of the kernel tier. The parts live in flat modules: kernel-common (shared helpers),
// kernel-backend (container runtime and images), kernel-compile (policy to rules), kernel-mounts (mount
// plan), kernel-native (launcher build), kernel-launch (container argv) and kernel-report (probe, report
// and run result). This file keeps the exports and the order of every step.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const net = require('node:net');
const { refuse, beneath, insistSuccess } = require('./kernel-common.cjs');
const { IMAGES, stripBackendFatalLine, backendStderrRelay, execute, guest, nerdctl, removeOwned, runtimeInfo, imageIdentity, setupBackend, pullImages, selectBackend } = require('./kernel-backend.cjs');
const { compileRules, literalSubtree } = require('./kernel-compile.cjs');
const { prepareNative, cleanupNative, assertBinaryUnchanged, assertSeccompProfileUnchanged } = require('./kernel-native.cjs');
const { runtimeFor, opensslConfigFor, planText, probeArgs, runArgs, ttyOption, maskPlan, scratchRules, MASK_SENTINEL, REPORT_FIFO, EGRESS_BRIDGE, egressRules } = require('./kernel-launch.cjs');
const { execFileSync } = require('node:child_process');
const { guestOpenCount, createGuestReport, supervisedRunArgs, collectGuestReport, removeGuestReport, REPORT_LIMIT } = require('./kernel-guest.cjs');
// The private report pipe. On Linux the supervisor creates it (mode 0600) inside the state folder the container sees
// read-only, and holds it open for reading and writing so the launcher's open never blocks. Only the launcher writes to
// it, once, before it confines itself; the bytes that arrive go straight to the strict report check, never to a file.
function openReportPipe(state) {
  if (process.platform !== 'linux') refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  const fifo = path.join(state,REPORT_FIFO);
  try { execFileSync('mkfifo',['-m','600',fifo],{stdio:'ignore',timeout:5000}); } catch (_) { refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED'); }
  const stat = fs.lstatSync(fifo);
  if (!stat.isFIFO() || stat.uid !== process.getuid()) refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  return fs.openSync(fifo,fs.constants.O_RDWR | fs.constants.O_NONBLOCK);
}
// Reads at most one byte past the limit, so an oversized report reaches the check and is refused there. Nothing read
// means no report, so the run is not treated as confined.
function collectReport(fd) {
  const chunks = []; let total = 0;
  const buffer = Buffer.alloc(REPORT_LIMIT + 1);
  while (total <= REPORT_LIMIT) {
    let count;
    try { count = fs.readSync(fd,buffer,0,REPORT_LIMIT + 1 - total,null); } catch (error) { if (error && error.code === 'EAGAIN') break; throw error; }
    if (count <= 0) break;
    chunks.push(Buffer.from(buffer.subarray(0,count))); total += count;
  }
  return total === 0 ? undefined : Buffer.concat(chunks);
}
const { readProbe, readReport, runResult } = require('./kernel-report.cjs');
const { resolveCredentials } = require('./kernel-credentials.cjs');
function assertSharedRoot(root) {
  if (!['darwin','linux'].includes(process.platform)) refuse('KERNEL_PLATFORM_UNSUPPORTED');
  const canonical = fs.realpathSync(root);
  if (process.platform === 'darwin' && (canonical === os.homedir() || path.dirname(canonical) === canonical)) refuse('KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN');
  if ((process.platform === 'darwin' && !beneath(canonical,os.homedir())) || canonical === os.homedir() || canonical === '/' || canonical.includes(',')) refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  const stats = fs.statSync(canonical);
  if (!stats.isDirectory() || stats.uid !== process.getuid()) refuse('KERNEL_PROJECT_OWNER_REQUIRED');
  return canonical;
}
// The empty, mode 0000 file bound over denied files. It is created once in the private state folder and
// re-checked on every run; anything other than an empty, unreadable regular file of ours is refused.
function ensureMaskSentinel(state) {
  const file = path.join(state,MASK_SENTINEL);
  if (!fs.existsSync(file)) { fs.writeFileSync(file,'',{mode:0o000,flag:'wx'}); fs.chmodSync(file,0o000); }
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size !== 0 || (stat.mode & 0o7777) !== 0 || stat.uid !== process.getuid() || stat.nlink !== 1) refuse('KERNEL_MASK_INVALID');
}
// On macOS the shared folder (virtiofs) cannot be stat'ed at mode 0000 by the container runtime, so the same
// empty, mode 0000 file is created inside the Linux guest, in a private directory of its own. Fixed commands only;
// the one path used afterwards is validated against the exact shape mktemp returns.
const GUEST_MASK_DIR = /^\/var\/tmp\/secvelope-mask\.[A-Za-z0-9]{6,32}$/;
async function createGuestMask() {
  const dir = insistSuccess(await guest(['mktemp','-d','/var/tmp/secvelope-mask.XXXXXXXXXX'],{timeoutMs:15000}),'KERNEL_MASK_INVALID');
  if (!GUEST_MASK_DIR.test(dir)) refuse('KERNEL_MASK_INVALID');
  const file = dir + '/' + MASK_SENTINEL;
  const made = { dir, file, created: false };
  try {
    insistSuccess(await guest(['sh','-c','set -eu; umask 077; chmod 0700 "$1"; set -C; : > "$1/$2"; chmod 0000 "$1/$2"; stat -c "%s %a %h %F" "$1/$2"','sh',dir,MASK_SENTINEL],{timeoutMs:15000}),'KERNEL_MASK_INVALID');
    made.created = true;
    const seen = insistSuccess(await guest(['stat','-c','%s %a %h %F',file],{timeoutMs:15000}),'KERNEL_MASK_INVALID');
    if (seen !== '0 0 1 regular empty file') refuse('KERNEL_MASK_INVALID');
  } catch (error) { await removeGuestMask(made); throw error; }
  return made;
}
// Removes only the sentinel and directory this run created; never recursive.
async function removeGuestMask(made) {
  if (!made || !GUEST_MASK_DIR.test(made.dir) || made.file !== made.dir + '/' + MASK_SENTINEL) return;
  try { await guest(['rm','-f',made.file],{timeoutMs:15000}); } finally { await guest(['rmdir',made.dir],{timeoutMs:15000}); }
}
// What a probe of a delegated backend reports: the descriptor and the helper's verified ABI, never a qualification.
function delegatedProbe(selection) {
  return {backend:selection.descriptor.backend,enforcementTier:selection.descriptor.enforcementTier,abi:selection.probe.abi,qualified:false,delegated:selection.descriptor.delegated};
}
// The folder a delegated run starts from. The WSL2 helper translates the path itself, so only the shape is checked here.
function assertDelegatedRoot(root) {
  if (typeof root !== 'string' || root.includes('\0') || root.includes(',') || !path.isAbsolute(root)) refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  const canonical = fs.realpathSync(root);
  if (!fs.statSync(canonical).isDirectory()) refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  return canonical;
}
// The shipped delegated backends, handed to the selector so kernel-backend.cjs never loads them itself. Each module is
// loaded only when its backend is considered; a module that cannot load is refused with the backend's own code.
function shippedFactory(load, code) {
  return options => {
    let factory;
    try { factory = load(); } catch (_) { refuse(code); }
    if (typeof factory !== 'function') refuse(code);
    return factory(options);
  };
}
const BACKEND_FACTORIES = Object.freeze({
  nativeBackend: shippedFactory(() => require('./kernel-backend-native.cjs').nativeBackend, 'KERNEL_BACKEND_UNAVAILABLE'),
  wslBackend: shippedFactory(() => require('./kernel-backend-wsl2.cjs').wslBackend, 'KERNEL_WSL2_UNAVAILABLE'),
});
const chooseBackend = options => selectBackend(options, BACKEND_FACTORIES);
async function probeKernel(options = {}) {
  const selection = await chooseBackend(options);
  if (selection.helper) return delegatedProbe(selection);
  const probed = await probeContainer();
  return selection.fallback ? {...probed,backendFallback:selection.fallback} : probed;
}
async function probeContainer() {
  const info = await runtimeInfo();
  const built = await prepareNative(info);
  const name = 'secvelope-probe-' + crypto.randomBytes(8).toString('hex');
  try {
    const runtimeImage = await imageIdentity(IMAGES.node);
    assertSeccompProfileUnchanged(built);
    let result;
    try {
      result = await nerdctl(probeArgs({name,info,state:built.state,runtimeImage}));
    } finally { await removeOwned(name); }
    return readProbe({result,info,built,runtimeImage});
  } finally { cleanupNative(built); }
}
// Opt-in egress. options.egress is absent by default, and the run then has no network at all. When present it is
// {allow:[exact host names]}; the container still gets `--network none` and reaches the host proxy only through one
// Unix socket. Anything unsupported is refused, never downgraded. macOS uses a private guest socket forwarded by Colima.
const EGRESS_HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
function egressAllowList(egress) {
  if (egress === undefined || egress === null || egress === false) return null;
  if (typeof egress !== 'object' || !Array.isArray(egress.allow) || egress.allow.length < 1 || egress.allow.length > 32) refuse('KERNEL_EGRESS_POLICY_INVALID');
  const hosts = egress.allow.map(host => typeof host === 'string' ? host.toLowerCase() : '');
  if (hosts.some(host => !EGRESS_HOST.test(host) || net.isIP(host))) refuse('KERNEL_EGRESS_POLICY_INVALID');
  if (!['linux','darwin'].includes(process.platform)) refuse('KERNEL_EGRESS_UNSUPPORTED');
  return [...new Set(hosts)];
}
// Opt-in credential bindings: options.credentials is a list of strict bindings (see kernel-credentials). They are resolved
// from the host environment only now, at invocation, and need the Linux egress path. The real values go to the host proxy
// only; the sandbox gets placeholders. Without bindings nothing here applies.
function credentialSet(options) {
  if (options.credentials === undefined || options.credentials === null) return null;
  if (process.platform !== 'linux') refuse('KERNEL_CREDENTIALS_UNSUPPORTED');
  return resolveCredentials(options.credentials,process.env);
}
async function startEgress(allow, credentials, info) {
  let module_;
  try { module_ = require('./kernel-egress-proxy.cjs'); } catch (_) { refuse('KERNEL_EGRESS_UNSUPPORTED'); }
  if (!module_ || typeof module_.startEgressProxy !== 'function') refuse('KERNEL_EGRESS_UNSUPPORTED');
  let proxy;
  try { proxy = await module_.startEgressProxy(credentials ? {allow,credentials:credentials.routes} : {allow}); } catch (_) { refuse('KERNEL_EGRESS_PROXY_UNAVAILABLE'); }
  if (!proxy || typeof proxy.socketPath !== 'string' || typeof proxy.token !== 'string' || typeof proxy.close !== 'function' || typeof proxy.on !== 'function') {
    try { if (proxy && typeof proxy.close === 'function') await proxy.close(); } catch (_) { /* nothing more to release */ }
    refuse('KERNEL_EGRESS_PROXY_UNAVAILABLE');
  }
  // A proxy that does not confirm it bound every route would run the workload without injection: refuse instead.
  if (credentials && (proxy.credentialsBound !== true || !Number.isInteger(proxy.bridgePort))) {
    try { await proxy.close(); } catch (_) { /* nothing more to release */ }
    refuse('KERNEL_CREDENTIALS_UNSUPPORTED');
  }
  if (process.platform === 'darwin') {
    try {
      const relay = await require('./kernel-colima-egress.cjs').colimaEgress(proxy,info);
      let teardown;
      return { ...proxy, socketPath: relay.socketPath, close() {
        return teardown ||= proxy.close().finally(() => relay.close());
      } };
    } catch {
      await proxy.close();
      refuse('KERNEL_EGRESS_PROXY_UNAVAILABLE');
    }
  }
  return proxy;
}
// Fail-closed watchdog. A close or error from the proxy that was not requested by this run means egress filtering is gone,
// so close every socket to wake the in-container bridge monitor. Also request a kill through the runtime, retrying
// until the run ends. The 100 ms bound is a target, not a measured guarantee. The run then reports
// KERNEL_EGRESS_PROXY_DIED whatever the workload did.
function watchProxy(proxy) {
  const state = { died: false, closing: false, timer: null, busy: false, name: null };
  const kill = () => {
    if (state.busy || state.name === null) return;
    state.busy = true;
    nerdctl(['kill','--signal','KILL',state.name],{timeoutMs:5000}).catch(() => {}).finally(() => { state.busy = false; });
  };
  const fail = () => {
    if (state.closing || state.died) return;
    state.died = true;
    Promise.resolve().then(() => proxy.close()).catch(() => {});
    kill();
    state.timer = setInterval(kill,25);
  };
  proxy.on('close',fail); proxy.on('error',fail);
  return { died: () => state.died,
    // Names the container once it is about to start; a death that came earlier kills it at once.
    bind(name) { state.name = name; if (state.died) kill(); },
    stop() { state.closing = true; if (state.timer) clearInterval(state.timer); state.timer = null; } };
}
// Optional host-requested teardown. options.signal is an AbortSignal; when it fires, the named container gets SIGTERM and,
// after the grace period, SIGKILL through the container runtime (best effort, retried until the run ends). Without a signal
// nothing here applies and the run is unchanged.
const ABORT_GRACE_MS = 5000;
function watchAbort(signal) {
  const state = { name: null, aborted: false, timer: null, killTimer: null };
  const send = which => { if (state.name !== null) nerdctl(['kill','--signal',which,state.name],{timeoutMs:5000}).catch(() => {}); };
  const fire = () => {
    if (state.aborted) return;
    state.aborted = true; send('TERM');
    state.timer = setTimeout(() => { send('KILL'); state.killTimer = setInterval(() => send('KILL'),250); },ABORT_GRACE_MS);
  };
  const live = Boolean(signal) && typeof signal.addEventListener === 'function';
  if (live) { if (signal.aborted) fire(); else signal.addEventListener('abort',fire,{once:true}); }
  return { aborted: () => state.aborted,
    bind(name) { state.name = name; if (state.aborted) { send('TERM'); } },
    stop() { if (live) signal.removeEventListener('abort',fire); if (state.timer) clearTimeout(state.timer); if (state.killTimer) clearInterval(state.killTimer); state.timer = null; state.killTimer = null; } };
}
async function closeProxy(proxy, watch) {
  if (watch) watch.stop();
  if (!proxy) return;
  try { await proxy.close(); } catch (_) { /* the proxy is already gone; the run result does not depend on it */ }
}
// Honest, bounded denial telemetry for one run. Only the egress layer has a host-side authoritative source here (the
// proxy). Filesystem and syscall denials are not observed by this module, so their counts are null (unavailable) and
// the record is never marked complete. Events carry fixed fields only: layer, reason code, validated host, port, time.
const MAX_TELEMETRY_EVENTS = 256;
function denialTelemetry(proxy) {
  const unavailable = { fs: null, syscall: null, egress: null };
  if (!proxy || typeof proxy.denialSummary !== 'function') {
    return { denialSignal: 'unavailable', complete: false, denialCount: null, denialBreakdown: unavailable, overflow: 0, events: [],
      unavailableLayers: ['fs','syscall','egress'] };
  }
  let summary;
  try { summary = proxy.denialSummary(); } catch (_) { summary = null; }
  if (!summary || !Number.isSafeInteger(summary.total) || summary.total < 0 || !Array.isArray(summary.events)) {
    return { denialSignal: 'unavailable', complete: false, denialCount: null, denialBreakdown: unavailable, overflow: 0, events: [],
      unavailableLayers: ['fs','syscall','egress'] };
  }
  const events = summary.events.slice(0,MAX_TELEMETRY_EVENTS).map(entry => ({
    layer: 'egress', source: 'egress-proxy', reason: String(entry.reason).slice(0,64),
    host: typeof entry.host === 'string' ? entry.host.slice(0,253) : null,
    port: Number.isInteger(entry.port) ? entry.port : null,
    timestamp: typeof entry.timestamp === 'string' ? entry.timestamp.slice(0,40) : null }));
  return { denialSignal: 'proxy-authoritative', complete: false, denialCount: summary.total,
    denialBreakdown: { fs: null, syscall: null, egress: summary.total },
    overflow: Math.max(0,summary.total - events.length), events, unavailableLayers: ['fs','syscall'] };
}
async function runKernel(options) {
  // The supervisor only transports pipes. Refuse a terminal before selecting or starting a backend.
  if (ttyOption(options.tty)) refuse('KERNEL_TTY_UNSUPPORTED');
  const {policy,command,args = [],timeoutMs = 30000,onStdout,onStderr,allowCreation = false} = options;
  // The backend is chosen first and explicitly; a refusal here never falls through to another backend.
  const selection = await chooseBackend(options);
  const root = selection.helper && selection.descriptor.delegated ? assertDelegatedRoot(options.root) : assertSharedRoot(options.root);
  if (!Array.isArray(args) || args.length > 256 || args.some(value => typeof value !== 'string' || value.includes('\0') || value.length > 65536) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000) refuse('KERNEL_ARGUMENTS_INVALID');
  const selected = runtimeFor(command);
  if (selection.helper) return runDelegated({selection,options,root,args,timeoutMs,allowCreation});
  const result = await runContainer({options,root,selected,allowCreation});
  return selection.fallback ? {...result,backendFallback:selection.fallback} : result;
}
// A delegated backend (native Landlock or WSL2) receives the compiled policy and runs the confined command itself. Its
// launcher report is never trusted blindly: the result must name this backend, a tier that matches it, an ABI of 3 or
// newer and qualified:false, or the run is refused. Egress and credential bindings have no delegated path and are refused.
const NATIVE_TIERS = new Set(['primary-abi6','primary-abi4-5','degraded-abi3']);
function acceptDelegated(result, descriptor) {
  const kernel = result && typeof result === 'object' ? result.kernel : null;
  if (!kernel || typeof kernel !== 'object' || kernel.backend !== descriptor.backend || kernel.qualified !== false || !Number.isSafeInteger(kernel.abi) || kernel.abi < 3) refuse('KERNEL_REPORT_INVALID');
  const tierOk = descriptor.delegated ? kernel.enforcementTier === descriptor.enforcementTier : NATIVE_TIERS.has(kernel.enforcementTier);
  if (!tierOk) refuse('KERNEL_REPORT_INVALID');
  return result;
}
async function runDelegated({selection,options,root,args,timeoutMs,allowCreation}) {
  if (options.egress !== undefined && options.egress !== null && options.egress !== false) refuse('KERNEL_EGRESS_UNSUPPORTED');
  if (options.credentials !== undefined && options.credentials !== null) refuse('KERNEL_CREDENTIALS_UNSUPPORTED');
  const compiled = compileRules(root,options.policy,{allowCreation});
  const result = await selection.helper.run({projectRoot:root,rules:compiled.rules,mounts:compiled.mounts,policy:options.policy,command:options.command,args,timeoutMs,allowCreation,
    onStdout:options.onStdout,onStderr:options.onStderr,onPlan:options.onPlan,signal:options.signal});
  const accepted = acceptDelegated(result,selection.descriptor);
  if (typeof options.onLaunchReport === 'function') await options.onLaunchReport(accepted.kernel);
  return accepted;
}
async function runContainer({options,root,selected,allowCreation}) {
  const {policy} = options;
  const credentials = credentialSet(options);
  // Credentials alone enable the proxy path with an empty general allow list: only the bound hosts are reachable.
  const egressAllow = egressAllowList(options.egress) || (credentials ? [] : null);
  const compiled = compileRules(root,policy,{allowCreation});
  const info = await runtimeInfo(), built = await prepareNative(info,{egress:Boolean(egressAllow)});
  // The ephemeral launch-* state folder is removed on every exit: success, refusal, timeout or crash.
  try {
    // Refused before any proxy starts when the bridge helper is not in the private state folder.
    if (egressAllow && !fs.existsSync(path.join(built.state,EGRESS_BRIDGE))) refuse('KERNEL_EGRESS_BRIDGE_UNAVAILABLE');
    const proxy = egressAllow ? await startEgress(egressAllow,credentials,info) : null;
    let watch = null;
    try {
      watch = proxy ? watchProxy(proxy) : null;
      const egressPolicySha256 = proxy ? crypto.createHash('sha256').update(JSON.stringify(egressAllow.slice().sort())).digest('hex') : undefined;
      return await runPrepared({options,root,selected,compiled,info,built,proxy,watch,egressPolicySha256,credentials});
    } catch (error) { throw credentials ? scrubError(error,credentials) : error; } finally { await closeProxy(proxy,watch); }
  } finally { cleanupNative(built); }
}
// Removes any bound value from a thrown error before it leaves the run.
function scrubError(error, credentials) {
  if (!error || typeof error !== 'object') return error;
  try {
    if (typeof error.message === 'string') error.message = credentials.redact(error.message);
    if (typeof error.detail === 'string') error.detail = credentials.redact(error.detail);
    if (typeof error.stack === 'string') error.stack = credentials.redact(error.stack);
  } catch (_) { /* a frozen error is passed on as is; it never held a value */ }
  return error;
}
async function runPrepared({options,root,selected,compiled,info,built,proxy = null,watch = null,egressPolicySha256,credentials = null}) {
  const {args = [],timeoutMs = 30000,allowCreation = false} = options;
  const onStdout = credentials && options.onStdout ? chunk => options.onStdout(credentials.redactChunk(chunk)) : options.onStdout;
  const onStderr = credentials && options.onStderr ? chunk => options.onStderr(credentials.redactChunk(chunk)) : options.onStderr;
  const credentialEnv = credentials ? credentials.sandboxEnv(proxy.bridgePort) : [];
  const runtimeImage = await imageIdentity(selected.at(0));
  const masks = maskPlan(compiled.mounts);
  const opensslConfig = opensslConfigFor(selected);
  // With egress on, the plan also grants the single proxy socket; with it off, the plan is exactly the default one.
  const egress = proxy ? {socketPath:proxy.socketPath,token:proxy.token} : undefined;
  const plan = planText([...compiled.rules,...scratchRules(),...egressRules(egress)], { opensslConfig });
  fs.writeFileSync(path.join(built.state,'plan.txt'),plan,{mode:0o600});
  const guestMask = masks.files.length && process.platform === 'darwin';
  if (masks.files.length && !guestMask) ensureMaskSentinel(built.state);
  // The applied ruleset is known before the workload starts; publish it so a
  // caller can observe exactly what the kernel was asked to enforce. Landlock
  // itself never reports what it denies, so this is deliberately the plan,
  // not an audit trail.
  if (options.onPlan) options.onPlan({rules:compiled.rules,
    ...(egress ? {network:'filtered-proxy',egressPolicySha256} : {}),entriesExamined:compiled.entriesExamined,notApplied:compiled.hookOnly,
    creation:compiled.creation,writableFiles:compiled.writableFiles.length,creationRoots:compiled.creationRoots.length,
    mounts:1 + compiled.mounts.writeDirectories.filter(Boolean).length + compiled.mounts.writeFiles.length + compiled.mounts.masks.length + compiled.mounts.privateMasks.length + masks.files.length + masks.dirs.length});
  assertBinaryUnchanged(built);
  assertSeccompProfileUnchanged(built);
  const name = 'secvelope-run-' + crypto.randomBytes(8).toString('hex');
  const mac = process.platform === 'darwin';
  // The report always travels over the private pipe; the run result names that transport explicitly.
  const channelBuilt = {...built,reportChannel:'fd'};
  let result, made = null, pipe = null, guestReport = null, reportBytes, openDenials = null;
  const abort = watchAbort(options.signal);
  try {
    if (mac) guestReport = await createGuestReport(); else pipe = openReportPipe(built.state);
    if (guestMask) made = await createGuestMask();
    const argv = runArgs({name,info,root,opensslConfig,timeoutMs,mounts:compiled.mounts,state:built.state,runtimeImage,selected,args,maskSource:made ? made.file : undefined,reportDir:guestReport ? guestReport.dir : undefined,egress,credentialEnv});
    // Fail closed: the launch plan must carry every placeholder and no real value anywhere in its arguments.
    if (credentials && (credentials.leaks(argv) || credentialEnv.some(entry => !argv.includes(entry)))) refuse('KERNEL_CREDENTIALS_UNSUPPORTED');
    if (watch) { watch.bind(name); if (watch.died()) refuse('KERNEL_EGRESS_PROXY_DIED'); }
    abort.bind(name);
    result = mac ? await guest(supervisedRunArgs(guestReport,info,argv),{timeoutMs,onStdout,onStderr}) : await nerdctl(argv,{timeoutMs,onStdout,onStderr});
  } catch (error) {
    // Whatever the workload or the runtime reported, a dead proxy is the cause that matters.
    if (watch && watch.died()) refuse('KERNEL_EGRESS_PROXY_DIED');
    throw error;
  } finally {
    abort.stop();
    try { await removeOwned(name); } finally {
      try { await removeGuestMask(made); } finally {
        try { if (pipe !== null) { try { reportBytes = collectReport(pipe); } finally { fs.closeSync(pipe); } } } finally {
          if (guestReport !== null) { try { if (result) { reportBytes = await collectGuestReport(guestReport); openDenials = await guestOpenCount(guestReport); } } finally { await removeGuestReport(guestReport); } }
        }
      }
    }
  }
  if (watch && watch.died()) refuse('KERNEL_EGRESS_PROXY_DIED');
  const telemetry = denialTelemetry(proxy);
  const report = readReport({state:built.state,result,info,built:channelBuilt,reportBytes,tty:false});
  const finished = runResult({result,report,info,runtimeImage,built:channelBuilt,compiled,plan,allowCreation,egressPolicySha256});
  // The launcher report is validated by now. A caller that must record the launch gets it here, before the result is
  // returned; a failure of that hook propagates, so a run whose launch could not be recorded is not reported as complete.
  if (typeof options.onLaunchReport === 'function') await options.onLaunchReport(finished.kernel);
  // A run ended on the host's request is reported as stopped, so its exit receipt records a killed run.
  const requested = abort.aborted() && !finished.stopped ? {stopped:'aborted'} : {};
  return {...finished,...requested,openDenials,denialTelemetry:telemetry};
}
// The project setup shares with the VM. An explicit root must pass every check. Started from a folder that cannot be
// shared (the home folder itself, the filesystem root, or outside home), setup shares no project at all rather than
// a wider folder; any other refusal still stops setup.
function setupProjectRoot(root) {
  if (root) return assertSharedRoot(root);
  try { return assertSharedRoot(process.cwd()); } catch (error) {
    if (error && (error.code === 'KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN' || error.code === 'KERNEL_SHARED_HOME_PROJECT_REQUIRED')) return null;
    throw error;
  }
}
async function setupKernel(options = {}) {
  // A delegated backend installs nothing: setup only reports what the helper verified.
  const selection = await chooseBackend(options);
  if (selection.helper) return delegatedProbe(selection);
  // macOS: the VM shares only the active project and the run state parent, never the home folder.
  const mac = process.platform === 'darwin';
  if (mac) fs.mkdirSync(path.join(os.homedir(),'.secvelope','native'),{recursive:true,mode:0o700});
  await setupBackend(mac ? {projectRoot: setupProjectRoot(options.root), runStateDir: path.join(os.homedir(),'.secvelope','native')} : {});
  await pullImages();
  const probed = await probeContainer();
  return selection.fallback ? {...probed,backendFallback:selection.fallback} : probed;
}
// The confined launch with receipts lives in kernel-wrap.cjs and receives runKernel from the CLI.
module.exports = { openReportPipe,collectReport,ensureMaskSentinel,IMAGES,stripBackendFatalLine,backendStderrRelay,execute,runKernel,probeKernel,setupKernel,compileRules,literalSubtree,assertSharedRoot};
