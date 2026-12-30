// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The native launcher: a prebuilt static binary from packages/cli/native/bin, checked against the committed
// manifest.json, or (only with SECVELOPE_BUILD_NATIVE=1) built from landlock.c and seccomp_filter.h inside the pinned
// compiler image. Either way it is placed in a private launch-* folder under ~/.secvelope/native and re-hashed before it runs. The container
// seccomp profile (lib/seccomp-profile.json) is copied into the same folder read-only; the SHA-256 of its exact
// bytes is compiled into the launcher, which reports it back, so the profile, the binary and the run result name
// one digest.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { refuse, sha } = require('./kernel-common.cjs');
const { IMAGES, nerdctl, removeOwned, imageIdentity } = require('./kernel-backend.cjs');
const SECCOMP_PROFILE_NAME = 'strict-allowlist-v1';
const SECCOMP_PROFILE_FILE = 'seccomp-profile.json';
const NATIVE_SOURCES = ['landlock.c', 'seccomp_filter.h'];
// The opt-in egress loopback bridge (native/uds-loopback-bridge.c) is a separate artifact with its own identity, so the
// launcher's source identity, manifest entry and prebuilt bytes are unchanged by it. It is staged only when
// prepareNative is asked for egress, as <state>/uds-loopback-bridge (seen in the container as
// /run/secvelope/uds-loopback-bridge). A prebuilt bridge must be pinned in manifest.json under a separate key:
//   "bridge": { "sourceSha256": <identity of BRIDGE_SOURCES>,
//               "binaries": { "<arch>": { "path": "bin/uds-loopback-bridge-<arch>", "sha256": <hex>, "size": <bytes> } } }
// Without that pin (and without SECVELOPE_BUILD_NATIVE=1) an egress request is refused, never run without a bridge.
const BRIDGE_NAME = 'uds-loopback-bridge';
const BRIDGE_SOURCES = ['uds-loopback-bridge.c'];
// System calls the container profile must never allow, whatever its rules say.
const SECCOMP_FORBIDDEN = ['io_uring_setup','io_uring_enter','io_uring_register','userfaultfd','bpf','perf_event_open','kexec_load','kexec_file_load',
  'init_module','finit_module','delete_module','ptrace','process_vm_readv','process_vm_writev','kcmp','unshare','setns','mount','umount2','pivot_root',
  'chroot','open_tree','move_mount','fsopen','fsconfig','fsmount','mount_setattr','keyctl','add_key','request_key','open_by_handle_at','name_to_handle_at'];
// Allowed only with an argument check; clone3 is only ever refused with ENOSYS.
const SECCOMP_ARGUMENT_CHECKED = ['clone','socket','socketpair','prctl','memfd_create'];
function compilerArgs({ name, info, state, compilerImage, seccompProfileSha256 }) {
  if (typeof seccompProfileSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(seccompProfileSha256)) refuse('KERNEL_SECCOMP_PROFILE_INVALID');
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--user',`${info.uid}:${info.gid}`,
      '--mount',`type=bind,src=${state},dst=/build`,compilerImage,
      'cc','-static','-Os','-Wall','-Wextra','-Werror',`-DSECVELOPE_SECCOMP_PROFILE_SHA256="${seccompProfileSha256}"`,'-o','/build/landlock','/build/landlock.c'];
}
// The same pinned, offline, unprivileged compiler run for the bridge; it compiles no profile digest in.
function bridgeCompilerArgs({ name, info, state, compilerImage }) {
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--user',`${info.uid}:${info.gid}`,
      '--mount',`type=bind,src=${state},dst=/build`,compilerImage,
      'cc','-static','-Os','-Wall','-Wextra','-Werror','-o',`/build/${BRIDGE_NAME}`,`/build/${BRIDGE_NAME}.c`];
}
// The packaged container profile, its digest over the exact bytes, and a structural check that fails closed: a
// default other than EPERM, an allowed dangerous call, an unchecked clone/socket/prctl/memfd_create, or a clone3
// answer other than ENOSYS is refused rather than loaded.
function seccompProfile(file = path.join(__dirname, SECCOMP_PROFILE_FILE)) {
  let bytes, profile;
  try { bytes = fs.readFileSync(file); profile = JSON.parse(bytes.toString('utf8')); } catch (_) { refuse('KERNEL_SECCOMP_PROFILE_INVALID'); }
  const rules = profile && Array.isArray(profile.syscalls) ? profile.syscalls : null;
  if (!rules || profile.defaultAction !== 'SCMP_ACT_ERRNO' || profile.defaultErrnoRet !== 1 ||
      JSON.stringify(profile.architectures) !== JSON.stringify(['SCMP_ARCH_X86_64','SCMP_ARCH_AARCH64']) || 'archMap' in profile) refuse('KERNEL_SECCOMP_PROFILE_INVALID');
  let clone3 = 0;
  for (const rule of rules) {
    if (!rule || !Array.isArray(rule.names) || rule.names.some(entry => typeof entry !== 'string') || !['SCMP_ACT_ALLOW','SCMP_ACT_ERRNO'].includes(rule.action))
      refuse('KERNEL_SECCOMP_PROFILE_INVALID');
    const checked = Array.isArray(rule.args) && rule.args.length > 0;
    for (const entry of rule.names) {
      if (rule.action === 'SCMP_ACT_ALLOW' && (SECCOMP_FORBIDDEN.includes(entry) || entry === 'clone3' || (SECCOMP_ARGUMENT_CHECKED.includes(entry) && !checked)))
        refuse('KERNEL_SECCOMP_PROFILE_INVALID');
      if (entry === 'clone3') { if (rule.action !== 'SCMP_ACT_ERRNO' || rule.errnoRet !== 38 || checked) refuse('KERNEL_SECCOMP_PROFILE_INVALID'); clone3++; }
    }
  }
  if (clone3 !== 1) refuse('KERNEL_SECCOMP_PROFILE_INVALID');
  return { bytes, sha256: sha(bytes) };
}
// One identity for the launcher source: the SHA-256 of a sha256sum-style listing of every file the build reads.
function sourceIdentity(sources) {
  return sha(NATIVE_SOURCES.map(name => `${sha(sources.get(name))}  ${name}\n`).join(''));
}
// The bridge's own identity, in the same sha256sum-style listing form.
function bridgeSourceIdentity(sources) {
  return sha(BRIDGE_SOURCES.map(name => `${sha(sources.get(name))}  ${name}\n`).join(''));
}
// The release architecture key for each name the runtime identity reports.
const RELEASE_ARCH = new Map([['x64','linux-x64'],['x86_64','linux-x64'],['arm64','linux-arm64'],['aarch64','linux-arm64']]);
const MANIFEST_FILE = 'manifest.json';
const isHex64 = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
// The committed manifest pins the source identity, the seccomp profile digest and one digest per prebuilt binary.
// A missing manifest, or an entry without a real digest, means no signed release artifact exists: refuse, never guess.
function readManifest(nativeDir, archKey) {
  let manifest;
  try { manifest = JSON.parse(fs.readFileSync(path.join(nativeDir,MANIFEST_FILE),'utf8')); } catch (_) { refuse('KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING'); }
  if (!manifest || manifest.version !== 1 || !manifest.binaries || typeof manifest.binaries !== 'object') refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  const entry = Object.hasOwn(manifest.binaries,archKey) ? new Map(Object.entries(manifest.binaries)).get(archKey) : null;
  if (!entry || typeof entry !== 'object') refuse('KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING');
  if (!isHex64(entry.sha256) || !Number.isSafeInteger(entry.size) || entry.size <= 0) refuse('KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING');
  if (entry.path !== `bin/landlock-${archKey}` || !isHex64(manifest.sourceSha256) || !isHex64(manifest.seccompProfileSha256)) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  return {sourceSha256: manifest.sourceSha256, seccompProfileSha256: manifest.seccompProfileSha256, entry};
}
// Fail closed: the prebuilt bytes must match the committed digest and size, and the manifest must name the very
// sources and seccomp profile this package ships.
function loadPrebuilt({ nativeDir, info, state, sources, profile }) {
  const archKey = RELEASE_ARCH.get(info && info.architecture);
  if (!archKey) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  const pinned = readManifest(nativeDir, archKey);
  const sourceSha256 = sourceIdentity(sources);
  if (pinned.sourceSha256 !== sourceSha256 || pinned.seccompProfileSha256 !== profile.sha256) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  let bytes;
  try { bytes = fs.readFileSync(path.join(nativeDir,pinned.entry.path)); } catch (_) { refuse('KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING'); }
  if (bytes.length !== pinned.entry.size || sha(bytes) !== pinned.entry.sha256) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  const binary = path.join(state,'landlock');
  fs.writeFileSync(binary,bytes,{mode:0o500});
  fs.chmodSync(binary,0o500);
  return {binary,binarySha256:pinned.entry.sha256,manifestSha256:pinned.entry.sha256,sourceSha256,compilerImage:null,provenance:'manifest-pinned'};
}
async function buildLocal({ info, state, sources, profile }) {
  for (const [name, source] of sources) fs.writeFileSync(path.join(state,name),source,{mode:0o600});
  const compilerImage = await imageIdentity(IMAGES.compiler);
  const name = 'secvelope-build-' + crypto.randomBytes(8).toString('hex');
  try {
    const build = await nerdctl(compilerArgs({name,info,state,compilerImage,seccompProfileSha256:profile.sha256}),{timeoutMs:30000});
    if (build.exitCode !== 0) {
      fs.writeFileSync(path.join(state,'build-errors.txt'),build.stderr,{mode:0o600});
      refuse('KERNEL_NATIVE_BUILD_FAILED');
    }
  } finally { await removeOwned(name); }
  const binary = path.join(state,'landlock');
  fs.chmodSync(binary,0o500);
  return {binary,binarySha256:sha(fs.readFileSync(binary)),manifestSha256:null,sourceSha256:sourceIdentity(sources),compilerImage,provenance:'local-build'};
}
// The bridge pin in the committed manifest. No "bridge" key, or no real entry for this architecture, means this
// release has no bridge: the egress request is refused. A pin that is present but malformed is a manifest mismatch.
function readBridgeManifest(nativeDir, archKey) {
  let manifest;
  try { manifest = JSON.parse(fs.readFileSync(path.join(nativeDir,MANIFEST_FILE),'utf8')); } catch (_) { refuse('KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING'); }
  if (!manifest || typeof manifest !== 'object' || manifest.version !== 1) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  if (!Object.hasOwn(manifest,'bridge')) refuse('KERNEL_EGRESS_BRIDGE_UNAVAILABLE');
  const bridge = manifest.bridge;
  if (!bridge || typeof bridge !== 'object' || !isHex64(bridge.sourceSha256) || !bridge.binaries || typeof bridge.binaries !== 'object')
    refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  const entry = Object.hasOwn(bridge.binaries,archKey) ? new Map(Object.entries(bridge.binaries)).get(archKey) : null;
  if (!entry || typeof entry !== 'object' || !isHex64(entry.sha256) || !Number.isSafeInteger(entry.size) || entry.size <= 0)
    refuse('KERNEL_EGRESS_BRIDGE_UNAVAILABLE');
  if (entry.path !== `bin/${BRIDGE_NAME}-${archKey}`) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  return {sourceSha256: bridge.sourceSha256, entry};
}
function loadPrebuiltBridge({ nativeDir, info, state, sources }) {
  const archKey = RELEASE_ARCH.get(info && info.architecture);
  if (!archKey) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  const pinned = readBridgeManifest(nativeDir, archKey);
  if (pinned.sourceSha256 !== bridgeSourceIdentity(sources)) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  let bytes;
  try { bytes = fs.readFileSync(path.join(nativeDir,pinned.entry.path)); } catch (_) { refuse('KERNEL_EGRESS_BRIDGE_UNAVAILABLE'); }
  if (bytes.length !== pinned.entry.size || sha(bytes) !== pinned.entry.sha256) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  const binary = path.join(state,BRIDGE_NAME);
  fs.writeFileSync(binary,bytes,{mode:0o500,flag:'wx'});
  fs.chmodSync(binary,0o500);
  return {binary,binarySha256:pinned.entry.sha256,manifestSha256:pinned.entry.sha256,provenance:'manifest-pinned'};
}
async function buildLocalBridge({ info, state, sources, compilerImage }) {
  for (const [name, source] of sources) fs.writeFileSync(path.join(state,name),source,{mode:0o600});
  const image = compilerImage || await imageIdentity(IMAGES.compiler);
  const name = 'secvelope-build-' + crypto.randomBytes(8).toString('hex');
  try {
    const build = await nerdctl(bridgeCompilerArgs({name,info,state,compilerImage:image}),{timeoutMs:30000});
    if (build.exitCode !== 0) {
      fs.writeFileSync(path.join(state,'build-errors.txt'),build.stderr,{mode:0o600});
      refuse('KERNEL_NATIVE_BUILD_FAILED');
    }
  } finally { await removeOwned(name); }
  const binary = path.join(state,BRIDGE_NAME);
  fs.chmodSync(binary,0o500);
  return {binary,binarySha256:sha(fs.readFileSync(binary)),manifestSha256:null,provenance:'local-build'};
}
// Prebuilt, manifest-pinned launcher by default; the local container build runs only with SECVELOPE_BUILD_NATIVE=1.
// Every failure after the launch-* folder exists removes it again; on success the caller owns it and calls cleanupNative().
// egress: only the literal true also stages the loopback bridge (result field `bridge`); the default stages nothing extra.
async function prepareNative(info, { env = process.env, nativeDir = path.join(__dirname,'../native'), egress = false } = {}) {
  const owner = path.join(os.homedir(),'.secvelope'), parent = path.join(owner,'native');
  for (const directory of [owner,parent]) {
    try { fs.mkdirSync(directory,{mode:0o700}); } catch(error) { if(error.code!=='EEXIST') throw error; }
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o700 || fs.realpathSync(directory) !== directory)
      refuse('KERNEL_CACHE_OWNER_REQUIRED');
  }
  const profile = seccompProfile();
  const sources = new Map(NATIVE_SOURCES.map(name => [name, fs.readFileSync(path.join(nativeDir,name))]));
  const state = fs.mkdtempSync(path.join(parent,'launch-'));
  let ready = false;
  try {
    fs.chmodSync(state,0o700);
    const seccompProfilePath = path.join(state,SECCOMP_PROFILE_FILE);
    fs.writeFileSync(seccompProfilePath,profile.bytes,{mode:0o444});
    fs.chmodSync(seccompProfilePath,0o444);
    const local = Boolean(env && env.SECVELOPE_BUILD_NATIVE === '1');
    const made = local ? await buildLocal({info,state,sources,profile}) : loadPrebuilt({nativeDir,info,state,sources,profile});
    let bridge = null;
    if (egress === true) {
      let bridgeSources;
      try { bridgeSources = new Map(BRIDGE_SOURCES.map(name => [name, fs.readFileSync(path.join(nativeDir,name))])); }
      catch (_) { refuse('KERNEL_EGRESS_BRIDGE_UNAVAILABLE'); }
      bridge = local ? await buildLocalBridge({info,state,sources:bridgeSources,compilerImage:made.compilerImage})
        : loadPrebuiltBridge({nativeDir,info,state,sources:bridgeSources});
      bridge.sourceSha256 = bridgeSourceIdentity(bridgeSources);
    }
    ready = true;
    return {state,...made,...(bridge ? {bridge} : {}),seccomp:SECCOMP_PROFILE_NAME,seccompProfilePath,seccompProfileSha256:profile.sha256};
  } finally {
    // Any failure after the launch-* folder exists removes it here, before the refusal reaches the caller.
    if (!ready && isLaunchState(state)) { try { fs.rmSync(state,{recursive:true,force:true}); } catch (_) { /* best effort; the folder is private to the owner */ } }
  }
}
const isLaunchState = state => typeof state === 'string' && path.basename(state).startsWith('launch-');
function removeState(state) {
  if (!isLaunchState(state)) return;
  try { fs.rmSync(state,{recursive:true,force:true}); } catch (_) { /* best effort; the folder is private to the owner */ }
}
// For the caller's finally block: removes the ephemeral launch-* folder after success, timeout or crash.
function cleanupNative(built) { if (built) removeState(built.state); }
// The launcher bytes must still match what was built or loaded and, for a prebuilt one, the committed manifest digest.
function assertBinaryUnchanged(built) {
  const digest = sha(fs.readFileSync(built.binary));
  if (digest !== built.binarySha256) refuse('KERNEL_BINARY_CHANGED');
  if (built.provenance === 'manifest-pinned' && digest !== built.manifestSha256) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  // A staged egress bridge is held to the same rule; a run without egress has no bridge and nothing more is checked.
  if (built.bridge) {
    let bytes;
    try { bytes = fs.readFileSync(built.bridge.binary); } catch (_) { refuse('KERNEL_BINARY_CHANGED'); }
    const bridgeDigest = sha(bytes);
    if (bridgeDigest !== built.bridge.binarySha256) refuse('KERNEL_BINARY_CHANGED');
    if (built.bridge.provenance === 'manifest-pinned' && bridgeDigest !== built.bridge.manifestSha256) refuse('KERNEL_BINARY_MANIFEST_MISMATCH');
  }
}
// The copy the container runtime loads must still be the bytes the launcher was built against.
function assertSeccompProfileUnchanged(built) {
  let bytes;
  try { bytes = fs.readFileSync(built.seccompProfilePath); } catch (_) { refuse('KERNEL_SECCOMP_PROFILE_CHANGED'); }
  if (typeof built.seccompProfileSha256 !== 'string' || sha(bytes) !== built.seccompProfileSha256) refuse('KERNEL_SECCOMP_PROFILE_CHANGED');
}
module.exports = { prepareNative, cleanupNative, compilerArgs, bridgeCompilerArgs, readBridgeManifest, bridgeSourceIdentity, assertBinaryUnchanged,
  assertSeccompProfileUnchanged, seccompProfile, sourceIdentity, SECCOMP_PROFILE_NAME, BRIDGE_NAME, BRIDGE_SOURCES };
