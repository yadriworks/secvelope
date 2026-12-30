// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The container backend: the pinned images, Docker on Linux and Colima with nerdctl on macOS, the
// stderr relay, owned-container cleanup, the runtime identity and image checks, and setup.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { refuse, insistSuccess } = require('./kernel-common.cjs');
function profile() { const value = process.env.SECVELOPE_VM_PROFILE || 'secvelope'; if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(value)) refuse('KERNEL_PROFILE_INVALID'); return value; }
function namespace() { const value = process.env.SECVELOPE_CONTAINER_NAMESPACE || 'default'; if (!/^[a-z0-9][a-z0-9_.-]{0,62}$/.test(value)) refuse('KERNEL_NAMESPACE_INVALID'); return value; }
// Every image Secvelope pulls or runs, pinned by the digest of its multi-platform
// image index. Only `ref` is ever pulled, inspected or run; `tag` names the
// upstream tag the digest was taken from, for people and messages. To move a
// pin, follow "Updating the pinned images" in docs/kernel.md.
const IMAGES = Object.freeze({
  compiler: Object.freeze({tag:'rust:1-alpine', ref:'docker.io/library/rust@sha256:7cc1c22d77d9432f7fe012a70e6d3e555af54c2a6832700ed7d553f1769ae89f'}),
  node: Object.freeze({tag:'node:22-alpine', ref:'docker.io/library/node@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402'}),
  python: Object.freeze({tag:'python:3.12-alpine', ref:'docker.io/library/python@sha256:4c47124a8391cb7a9f571164147d154777cf012a4ece5f86097130d7a4478111'}),
});
// A refusal about one pinned image names it (tag and pinned reference) and
// lists every pin, so the message can say exactly what setup must fetch.
const imageDetail = image => ({image: image.tag, ref: image.ref, pinned: Object.values(IMAGES).map(item => item.ref)});
// On macOS every guest command runs through `colima ssh`, which carries the
// workload's stderr and Colima's own log on one pipe. When the remote command
// exits non-zero, Colima exits 1 (whatever the workload returned) and writes
// `time="…" level=fatal msg="exit status N"` as the LAST bytes of that pipe,
// after the session has closed, so the workload cannot write after it. That
// final line, and only that line, and only after a non-zero backend exit, is
// the backend's: it is not relayed, and N becomes the run's exit status. The
// same text anywhere else, or on a zero exit, is the workload's and is relayed.
// Docker on Linux prints no such line and nothing is ever dropped there.
const BACKEND_FATAL_LINE = /^time="[^"\n]*" level=fatal msg="exit status \d+"\r?\n?/gm;
function stripBackendFatalLine(chunk) { return chunk.replace(BACKEND_FATAL_LINE, ''); }
const TRAILER_HEAD = 'time="', TRAILER_MID = '" level=fatal msg="exit status ', TRAILER_HOLD_LIMIT = 128;
function isTrailerPrefix(text) {
  if (text.length <= TRAILER_HEAD.length) return TRAILER_HEAD.startsWith(text);
  if (!text.startsWith(TRAILER_HEAD)) return false;
  const rest = text.slice(TRAILER_HEAD.length), quote = rest.indexOf('"');
  const stamp = quote === -1 ? rest : rest.slice(0, quote);
  if (stamp.length > 64 || stamp.includes('\n')) return false;
  if (quote === -1) return true;
  if (quote === 0) return false;
  const tail = rest.slice(quote);
  if (tail.length <= TRAILER_MID.length) return TRAILER_MID.startsWith(tail);
  if (!tail.startsWith(TRAILER_MID)) return false;
  return /^(?:\d{1,3}(?:"\r?\n?)?)?$/.test(tail.slice(TRAILER_MID.length));
}
function backendStderrRelay(onStderr, { trailer = false } = {}) {
  let held = '';
  const relay = text => { if (text && onStderr) onStderr(text); };
  return {
    push(text) {
      if (!trailer) { relay(text); return; }
      held += text;
      let start = Math.max(0, held.length - TRAILER_HOLD_LIMIT);
      while (start < held.length && !isTrailerPrefix(held.slice(start))) start++;
      relay(held.slice(0, start)); held = held.slice(start);
    },
    flush() { const out = held; held = ''; relay(out); },
    finish(exitCode) {
      const out = held; held = '';
      if (trailer && Number.isInteger(exitCode) && exitCode !== 0 && out.endsWith('\n') && stripBackendFatalLine(out) === '') {
        const status = Number(/exit status (\d+)"/.exec(out)[1]);
        return { exitCode: status >= 1 && status <= 255 ? status : exitCode, dropped: out };
      }
      relay(out);
      return { exitCode, dropped: '' };
    },
  };
}
function execute(program, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, {cwd:options.cwd, detached:true, stdio:['ignore','pipe','pipe'], env:process.env});
    let stdout = '', stderr = '', finished = false;
    const relay = backendStderrRelay(options.onStderr, { trailer: options.backendTrailer === true });
    const stop = reason => {
      if (finished) return;
      finished = true; clearTimeout(timer);
      try { process.kill(-child.pid,'SIGKILL'); } catch (_) { child.kill('SIGKILL'); }
      child.stdout.destroy(); child.stderr.destroy(); relay.flush();
      resolve({exitCode:null,signal:'SIGKILL',stdout,stderr,stopped:reason});
    };
    const timer = setTimeout(() => stop('deadline'), options.timeoutMs || 30000);
    child.stdout.on('data', data => {
      stdout += data.toString();
      if (stdout.length > 2 * 1024 * 1024) stop('output-limit');
      if (options.onStdout) options.onStdout(data.toString());
    });
    child.stderr.on('data', data => {
      const text = data.toString(); stderr += text; relay.push(text);
      if (stderr.length > 2 * 1024 * 1024) stop('output-limit');
    });
    child.on('error', error => {
      clearTimeout(timer);
      if (finished) return;
      finished = true;
      // Only the two runtime binaries map: a missing colima or docker names itself and the install step.
      if (error && error.code === 'ENOENT' && (program === 'colima' || program === 'docker')) {
        try { refuse('KERNEL_RUNTIME_NOT_INSTALLED', { binary: program }); } catch (refusal) { reject(refusal); }
        return;
      }
      reject(error);
    });
    child.on('close', (code,signal) => {
      clearTimeout(timer);
      if (finished) return;
      finished = true;
      const settled = relay.finish(code);
      resolve({exitCode:settled.exitCode,signal,stdout,stderr:settled.dropped ? stderr.slice(0, stderr.length - settled.dropped.length) : stderr});
    });
  });
}
async function guest(args, options) {
  if (process.platform !== 'darwin') refuse('KERNEL_MAC_COLIMA_BACKEND_REQUIRED');
  return execute('colima',['ssh','--profile',profile(),'--',...args],{...options,backendTrailer:true});
}
async function nerdctl(args, options) {
  if (process.platform === 'linux') return execute('docker',args,options);
  // Rootless only: the guest user's own nerdctl, never sudo. A missing rootless runtime is an explicit failure.
  return guest(['nerdctl','--namespace',namespace(),...args],options);
}
// A project folder that Colima may share: never the home folder or the filesystem root.
function colimaProjectRoot(projectRoot) {
  if (typeof projectRoot !== 'string' || !path.isAbsolute(projectRoot) || projectRoot.includes('\0') || projectRoot.includes(',') || projectRoot.includes(':')) refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  const resolved = path.resolve(projectRoot);
  if (resolved === path.resolve(os.homedir()) || path.dirname(resolved) === resolved) refuse('KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN');
  return resolved;
}
// The only host folders the VM shares: the active project (writable) and the run state parent (read-only).
// A null project root (setup started outside any project) shares the run state parent alone, never the home folder.
function colimaMountArgs(projectRoot, runStateDir) {
  const root = projectRoot === null ? null : colimaProjectRoot(projectRoot);
  if (typeof runStateDir !== 'string' || !path.isAbsolute(runStateDir) || runStateDir.includes(',') || runStateDir.includes(':') || path.dirname(path.resolve(runStateDir)) === path.resolve(runStateDir) ||
      path.resolve(runStateDir) === path.resolve(os.homedir())) refuse('KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN');
  return [...(root === null ? [] : ['--mount',`${root}:w`]),'--mount',`${path.resolve(runStateDir)}:ro`];
}
// The mounts an existing profile reports, as sorted paths with access modes. Missing evidence returns null.
function reportedColimaMounts(profileInfo) {
  const mounts = profileInfo && profileInfo.mounts;
  if (!Array.isArray(mounts)) return null;
  const entries = [];
  for (const mount of mounts) {
    let location, writable;
    if (typeof mount === 'string') {
      const match = /^(.+):(w|ro)$/.exec(mount);
      if (!match) return null;
      location = match[1]; writable = match[2] === 'w';
    } else if (mount && typeof mount === 'object' && typeof mount.location === 'string' && typeof mount.writable === 'boolean' &&
        (mount.mountPoint === undefined || mount.mountPoint === mount.location)) {
      location = mount.location; writable = mount.writable;
    } else return null;
    if (!path.isAbsolute(location)) return null;
    entries.push(`${path.resolve(location)}:${writable ? 'w' : 'ro'}`);
  }
  return entries.sort();
}
// Refuse (fail closed, no recreation) unless the existing profile's effective mounts equal the expected set.
function verifyColimaMounts(profileInfo, projectRoot, runStateDir) {
  const expected = colimaMountArgs(projectRoot, runStateDir).filter(entry => entry !== '--mount').sort();
  const actual = reportedColimaMounts(profileInfo);
  if (actual === null || actual.length !== expected.length || actual.some((entry, index) => entry !== expected.at(index)))
    refuse('KERNEL_VM_MOUNTS_MISMATCH');
}
// A killed `--rm` container can still be listed while the runtime finishes removing it, and a forced removal issued
// during that window can fail. Removal is retried a bounded number of times; cleanup counts as proven only when the
// runtime successfully lists no container of this name. Anything else is still refused.
const CLEANUP_ATTEMPTS = 10, CLEANUP_PAUSE_MS = 500;
async function removeOwned(name) {
  for (let attempt = 1; ; attempt++) {
    await nerdctl(['rm','-f',name],{timeoutMs:5000});
    const remaining = await nerdctl(['ps','-a','--filter',`name=${name}`,'--format','{{.Names}}'],{timeoutMs:5000});
    if (insistSuccess(remaining,'KERNEL_CLEANUP_UNPROVEN') === '') return;
    if (attempt >= CLEANUP_ATTEMPTS) refuse('KERNEL_CLEANUP_UNPROVEN');
    await new Promise(resolve => setTimeout(resolve, CLEANUP_PAUSE_MS));
  }
}
async function runtimeInfo() {
  if (!['linux', 'darwin'].includes(process.platform)) refuse('KERNEL_PLATFORM_UNSUPPORTED');
  if (process.platform === 'linux') {
    if (!process.getuid() || !process.getgid()) refuse('KERNEL_UNPRIVILEGED_CALLER_REQUIRED');
    return {uid:process.getuid(),gid:process.getgid(),kernel:os.release(),architecture:os.arch()};
  }
  const result = await guest(['sh','-c','id -u; id -g; uname -r; uname -m']);
  const lines = insistSuccess(result,'KERNEL_VM_UNAVAILABLE').split('\n');
  const uid = Number(lines.at(0)), gid = Number(lines.at(1));
  if (!Number.isSafeInteger(uid) || !uid || !Number.isSafeInteger(gid) || !gid) refuse('KERNEL_VM_IDENTITY_INVALID');
  // The guest runtime must report itself rootless; anything else, or no answer, is refused.
  const security = await nerdctl(['info','--format','{{json .SecurityOptions}}'],{timeoutMs:15000});
  if (security.exitCode !== 0 || !/rootless/.test(security.stdout)) refuse('KERNEL_ROOTLESS_RUNTIME_REQUIRED');
  return {uid,gid,kernel:lines.at(2),architecture:lines.at(3)};
}
async function imageIdentity(image) {
  const pinned = image.ref.slice(image.ref.indexOf('@') + 1);
  // Docker resolves the full `name@sha256:` reference. nerdctl (2.x) cannot
  // look an image up by `name@sha256:` and answers "no such image" even right
  // after pulling exactly that reference; it resolves a pulled image by its
  // bare index digest instead. Either way the lookup key is the pinned digest.
  const result = await nerdctl(['image','inspect',process.platform === 'linux' ? image.ref : pinned]);
  if (result.exitCode !== 0) refuse('KERNEL_CACHED_IMAGE_REQUIRED', imageDetail(image));
  return verifiedImage(image,result.stdout,process.platform === 'linux');
}
function verifiedImage(image,raw,docker) {
  const pinned=image.ref.slice(image.ref.indexOf('@')+1);
  const info = JSON.parse(raw.trim());
  // The cached image must carry the pinned digest under the pinned repository;
  // any other digest or repository, or none, is refused before anything runs.
  const repository = image.ref.slice(0, image.ref.indexOf('@'));
  const names = new Set([repository, repository.replace(/^docker\.io\/library\//, ''), repository.replace(/^docker\.io\//, '')]);
  const digests = Array.isArray(info.at(0)?.RepoDigests) ? info.at(0).RepoDigests : [];
  if (!digests.some(entry => typeof entry === 'string' && /^[a-z0-9][a-z0-9._/:-]*@sha256:[a-f0-9]{64}$/.test(entry) &&
      entry.endsWith('@' + pinned) && names.has(entry.slice(0, entry.indexOf('@')))))
    refuse('KERNEL_IMAGE_ID_INVALID', {image: image.tag});
  // nerdctl resolves a cached image by its manifest/index ID; Docker resolves
  // by the configuration ID. Neither path executes a mutable tag.
  const executionId = docker ? info.at(0).Id : pinned;
  if (!/^sha256:[a-f0-9]{64}$/.test(executionId)) refuse('KERNEL_IMAGE_ID_INVALID');
  return executionId;
}
// The macOS VM (owned Colima profile) or the Linux check, before any image is pulled.
async function setupBackend(options = {}) {
  if (process.platform === 'darwin') {
    const mounts = colimaMountArgs(options.projectRoot, options.runStateDir);
    if (profile() !== 'secvelope') refuse('KERNEL_SETUP_ONLY_OWNED_PROFILE');
    const ownerDirectory = path.join(os.homedir(),'.secvelope');
    try { fs.mkdirSync(ownerDirectory,{mode:0o700}); } catch(error) { if(error.code!=='EEXIST') throw error; }
    const directory = fs.lstatSync(ownerDirectory);
    if (!directory.isDirectory() || directory.isSymbolicLink() || directory.uid !== process.getuid() || (directory.mode & 0o777)!==0o700)
      refuse('KERNEL_CACHE_OWNER_REQUIRED');
    const marker = path.join(ownerDirectory,'kernel-vm-owner.json');
    const observed = insistSuccess(await execute('colima',['list','--json'],{timeoutMs:10000}),'KERNEL_VM_DISCOVERY_FAILED');
    const profiles = observed.split('\n').filter(Boolean).map(line=>JSON.parse(line));
    const existingProfile = profiles.find(item=>item && item.name==='secvelope');
    const existing = existingProfile !== undefined;
    if (fs.existsSync(marker)) {
      const stat = fs.lstatSync(marker);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.uid!==process.getuid() || (stat.mode&0o777)!==0o600 || stat.size>1024)
        refuse('KERNEL_VM_OWNERSHIP_INVALID');
      const ownership=JSON.parse(fs.readFileSync(marker,'utf8'));
      if (ownership.owner!=='secvelope-local-kernel-v1' || ownership.profile!=='secvelope' || ownership.uid!==process.getuid())
        refuse('KERNEL_VM_OWNERSHIP_INVALID');
    } else {
      if (existing) refuse('KERNEL_VM_ALREADY_EXISTS_NOT_OWNED');
      fs.writeFileSync(marker,JSON.stringify({owner:'secvelope-local-kernel-v1',profile:'secvelope',uid:process.getuid()}),{flag:'wx',mode:0o600});
    }
    // Reuse is allowed only when the profile's reported mounts are exactly the expected ones.
    if (existing) verifyColimaMounts(existingProfile, options.projectRoot, options.runStateDir);
    const startArguments = existing ? ['start','--profile','secvelope'] : ['start','--profile','secvelope','--cpu','2','--memory','4','--disk','20',
      '--runtime','containerd',...mounts];
    const started = await execute('colima',startArguments,{timeoutMs:300000});
    insistSuccess(started,'KERNEL_VM_SETUP_FAILED');
  } else if (process.platform !== 'linux') refuse('KERNEL_PLATFORM_UNSUPPORTED');
}
// Pull every pinned image by digest and confirm what the runtime cached.
async function pullImages() {
  for (const image of [IMAGES.compiler,IMAGES.node,IMAGES.python]) {
    const pulled = await nerdctl(['pull',image.ref],{timeoutMs:300000});
    if (pulled.exitCode !== 0) refuse('KERNEL_IMAGE_SETUP_FAILED', imageDetail(image));
    await imageIdentity(image);
  }
}
// Backend selection. The choice is explicit: options.backend, else SECVELOPE_BACKEND, else 'auto'. Descriptors are
// frozen, always report qualified:false, and name the backend a receipt may carry. Nothing here installs software or
// changes a VM. The two delegated modules (kernel-backend-native.cjs, kernel-backend-wsl2.cjs) each export one factory,
// nativeBackend(options) and wslBackend(options). A factory returns an object with a string `backend`, an async
// `probe()` resolving {available:boolean, abi?:integer, code?:string}, and an async `run(request)`; a missing module,
// a factory that throws a non-refusal error, or a malformed object is refused, never replaced by another backend.
const BACKEND_CHOICES = new Set(['native', 'container', 'auto']);
const BACKEND_NAMES = new Map([['native', 'linux-native-landlock'], ['wsl2', 'wsl2-landlock'], ['linux-container', 'linux-container-landlock'], ['colima-container', 'colima-container-landlock']]);
const DELEGATED_TIERS = new Map([['wsl2', 'delegated-vm-wsl2'], ['colima-container', 'delegated-vm-macos']]);
// Probe outcomes the selector passes through as their own refusal; anything else becomes the generic unavailable code.
const PASS_THROUGH_CODES = new Set(['KERNEL_UNPRIVILEGED_CALLER_REQUIRED', 'KERNEL_BACKEND_UNAVAILABLE', 'KERNEL_BINARY_MANIFEST_MISMATCH', 'KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING', 'KERNEL_USERNS_RESTRICTED', 'KERNEL_ABI3_REQUIRED', 'KERNEL_LANDLOCK_UNAVAILABLE', 'KERNEL_WSL2_UNAVAILABLE', 'KERNEL_PLATFORM_UNSUPPORTED']);
function describeBackend(kind, extra = {}) {
  const name = BACKEND_NAMES.get(kind);
  if (name === undefined) refuse('KERNEL_BACKEND_UNAVAILABLE');
  return Object.freeze({ ...extra, kind, backend: name, enforcementTier: DELEGATED_TIERS.get(kind) ?? null, delegated: DELEGATED_TIERS.has(kind), qualified: false });
}
function requestedBackend(options) {
  const value = options && options.backend !== undefined ? options.backend : (process.env.SECVELOPE_BACKEND || 'auto');
  if (typeof value !== 'string' || !BACKEND_CHOICES.has(value)) refuse('KERNEL_BACKEND_INVALID');
  return value;
}
function checkedHelper(helper, code = 'KERNEL_BACKEND_UNAVAILABLE') {
  if (!helper || typeof helper !== 'object' || typeof helper.backend !== 'string' || typeof helper.probe !== 'function' || typeof helper.run !== 'function') refuse(code);
  return helper;
}
// The factories come from the caller (kernel.cjs supplies the shipped modules), so this module never loads the
// delegated modules and the module graph stays acyclic. A missing factory is refused, never replaced.
function loadNative(options, deps) {
  const factory = deps.nativeBackend;
  if (typeof factory !== 'function') refuse('KERNEL_BACKEND_UNAVAILABLE');
  const helper = checkedHelper(factory(options));
  if (helper.backend !== BACKEND_NAMES.get('native')) refuse('KERNEL_BACKEND_UNAVAILABLE');
  return helper;
}
function loadWsl(options, deps) {
  const factory = deps.wslBackend;
  if (typeof factory !== 'function') refuse('KERNEL_WSL2_UNAVAILABLE');
  const helper = checkedHelper(factory(options), 'KERNEL_WSL2_UNAVAILABLE');
  if (helper.backend !== BACKEND_NAMES.get('wsl2')) refuse('KERNEL_WSL2_UNAVAILABLE');
  return helper;
}
// Runs a helper's probe. Success needs available === true and an integer Landlock ABI of at least 3; every other
// outcome is a refusal carrying a stable code.
async function confirmHelper(helper, fallbackCode) {
  let outcome;
  try { outcome = await helper.probe(); } catch (error) {
    if (error && typeof error.code === 'string' && PASS_THROUGH_CODES.has(error.code)) throw error;
    refuse(fallbackCode);
  }
  if (!outcome || typeof outcome !== 'object' || outcome.available !== true) {
    refuse(outcome && typeof outcome.code === 'string' && PASS_THROUGH_CODES.has(outcome.code) ? outcome.code : fallbackCode);
  }
  if (!Number.isSafeInteger(outcome.abi) || outcome.abi < 3) refuse('KERNEL_ABI3_REQUIRED');
  return outcome;
}
// The Docker runtime must answer before the Linux container backend is chosen, explicitly or as a fallback. Resolves
// null when it answered, or the refusal code that explains why not (a missing binary, or a runtime that did not
// answer). Under auto a failure keeps the original, actionable restriction as the refusal.
async function verifyContainerRuntime(deps) {
  const probe = deps.execute || execute;
  try { insistSuccess(await probe('docker', ['version', '--format', '{{.Server.Version}}'], {timeoutMs: 10000}), 'KERNEL_VM_UNAVAILABLE'); } catch (error) {
    return error && error.code === 'KERNEL_RUNTIME_NOT_INSTALLED' ? error.code : 'KERNEL_VM_UNAVAILABLE';
  }
  return null;
}
// Returns {descriptor, helper, fallback}. helper is null for the container backends. The two factories are always
// passed in by the caller; platform and execute can be injected for local checks.
async function selectBackend(options = {}, deps = {}) {
  const platform = deps.platform || process.platform, choice = requestedBackend(options);
  if (platform === 'win32') {
    // Windows host processes are never confined; only delegation into WSL2, and only through the auto choice.
    if (choice !== 'auto') refuse('KERNEL_BACKEND_UNSUPPORTED', {platform, backend: choice});
    const helper = loadWsl(options, deps);
    const probe = await confirmHelper(helper, 'KERNEL_WSL2_UNAVAILABLE');
    return {descriptor: describeBackend('wsl2'), helper, probe, fallback: null};
  }
  if (platform === 'darwin') {
    if (choice === 'native') refuse('KERNEL_BACKEND_UNSUPPORTED', {platform, backend: choice});
    return {descriptor: describeBackend('colima-container'), helper: null, fallback: null};
  }
  if (platform !== 'linux') refuse('KERNEL_PLATFORM_UNSUPPORTED');
  if (choice === 'container') {
    // An explicit container request is honoured only when Docker answers; otherwise it is refused, never replaced.
    const missing = await verifyContainerRuntime(deps);
    if (missing !== null) refuse(missing, missing === 'KERNEL_RUNTIME_NOT_INSTALLED' ? {binary: 'docker'} : undefined);
    return {descriptor: describeBackend('linux-container'), helper: null, fallback: null};
  }
  const helper = loadNative(options, deps);
  let probe;
  try {
    probe = await confirmHelper(helper, 'KERNEL_BACKEND_UNAVAILABLE');
  } catch (error) {
    // Only restricted user namespaces, and only under auto, may continue on a verified container runtime, and the
    // run result names that. Every other cause, and an explicit native request, is refused.
    if (choice === 'auto' && error && error.code === 'KERNEL_USERNS_RESTRICTED' && await verifyContainerRuntime(deps) === null)
      return {descriptor: describeBackend('linux-container'), helper: null, fallback: Object.freeze({from: BACKEND_NAMES.get('native'), reason: 'KERNEL_USERNS_RESTRICTED'})};
    throw error;
  }
  return {descriptor: describeBackend('native'), helper, probe, fallback: null};
}
module.exports = { verifiedImage, IMAGES, profile, namespace, stripBackendFatalLine, backendStderrRelay, execute, guest, nerdctl, removeOwned, colimaMountArgs, runtimeInfo, imageIdentity, setupBackend, pullImages, selectBackend, describeBackend, requestedBackend };
