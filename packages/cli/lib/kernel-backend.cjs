// SPDX-License-Identifier: AGPL-3.0-only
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
  return guest(['sudo','nerdctl','--namespace',namespace(),...args],options);
}
async function removeOwned(name) {
  await nerdctl(['rm','-f',name],{timeoutMs:5000});
  const remaining = await nerdctl(['ps','-a','--filter',`name=${name}`,'--format','{{.Names}}'],{timeoutMs:5000});
  if (insistSuccess(remaining,'KERNEL_CLEANUP_UNPROVEN') !== '') refuse('KERNEL_CLEANUP_UNPROVEN');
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
  const info = JSON.parse(result.stdout.trim());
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
  const executionId = process.platform === 'linux' ? info.at(0).Id : pinned;
  if (!/^sha256:[a-f0-9]{64}$/.test(executionId)) refuse('KERNEL_IMAGE_ID_INVALID');
  return executionId;
}
// The macOS VM (owned Colima profile) or the Linux check, before any image is pulled.
async function setupBackend() {
  if (process.platform === 'darwin') {
    if (profile() !== 'secvelope') refuse('KERNEL_SETUP_ONLY_OWNED_PROFILE');
    const ownerDirectory = path.join(os.homedir(),'.secvelope');
    try { fs.mkdirSync(ownerDirectory,{mode:0o700}); } catch(error) { if(error.code!=='EEXIST') throw error; }
    const directory = fs.lstatSync(ownerDirectory);
    if (!directory.isDirectory() || directory.isSymbolicLink() || directory.uid !== process.getuid() || (directory.mode & 0o777)!==0o700)
      refuse('KERNEL_CACHE_OWNER_REQUIRED');
    const marker = path.join(ownerDirectory,'kernel-vm-owner.json');
    const observed = insistSuccess(await execute('colima',['list','--json'],{timeoutMs:10000}),'KERNEL_VM_DISCOVERY_FAILED');
    const existing = observed.split('\n').filter(Boolean).map(line=>JSON.parse(line)).some(item=>item.name==='secvelope');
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
    const startArguments = existing ? ['start','--profile','secvelope'] : ['start','--profile','secvelope','--cpu','2','--memory','4','--disk','20',
      '--runtime','containerd','--mount',`${os.homedir()}:w`];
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
module.exports = { IMAGES, profile, namespace, stripBackendFatalLine, backendStderrRelay, execute, guest, nerdctl, removeOwned, runtimeInfo, imageIdentity, setupBackend, pullImages };
