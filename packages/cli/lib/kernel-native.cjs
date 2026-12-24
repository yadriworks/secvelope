// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The native launcher: built from packages/cli/native/landlock.c and seccomp_filter.h inside the pinned compiler
// image, into a private launch-* folder under ~/.secvelope/native, and re-hashed before it runs. The container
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
async function prepareNative(info) {
  const owner = path.join(os.homedir(),'.secvelope'), parent = path.join(owner,'native');
  for (const directory of [owner,parent]) {
    try { fs.mkdirSync(directory,{mode:0o700}); } catch(error) { if(error.code!=='EEXIST') throw error; }
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o700 || fs.realpathSync(directory) !== directory)
      refuse('KERNEL_CACHE_OWNER_REQUIRED');
  }
  const profile = seccompProfile();
  const state = fs.mkdtempSync(path.join(parent,'launch-'));
  fs.chmodSync(state,0o700);
  const sources = new Map(NATIVE_SOURCES.map(name => [name, fs.readFileSync(path.join(__dirname,'../native',name))]));
  for (const [name, source] of sources) fs.writeFileSync(path.join(state,name),source,{mode:0o600});
  const seccompProfilePath = path.join(state,SECCOMP_PROFILE_FILE);
  fs.writeFileSync(seccompProfilePath,profile.bytes,{mode:0o444});
  fs.chmodSync(seccompProfilePath,0o444);
  const compilerImage = await imageIdentity(IMAGES.compiler);
  const name = 'secvelope-build-' + crypto.randomBytes(8).toString('hex');
  let build;
  try {
    build = await nerdctl(compilerArgs({name,info,state,compilerImage,seccompProfileSha256:profile.sha256}),{timeoutMs:30000});
    if (build.exitCode !== 0) {
      fs.writeFileSync(path.join(state,'build-errors.txt'),build.stderr,{mode:0o600});
      refuse('KERNEL_NATIVE_BUILD_FAILED');
    }
  } finally { await removeOwned(name); }
  const binary = path.join(state,'landlock');
  fs.chmodSync(binary,0o500);
  return {state,binary,binarySha256:sha(fs.readFileSync(binary)),sourceSha256:sourceIdentity(sources),compilerImage,
    seccomp:SECCOMP_PROFILE_NAME,seccompProfilePath,seccompProfileSha256:profile.sha256};
}
function assertBinaryUnchanged(built) {
  if (sha(fs.readFileSync(built.binary)) !== built.binarySha256) refuse('KERNEL_BINARY_CHANGED');
}
// The copy the container runtime loads must still be the bytes the launcher was built against.
function assertSeccompProfileUnchanged(built) {
  let bytes;
  try { bytes = fs.readFileSync(built.seccompProfilePath); } catch (_) { refuse('KERNEL_SECCOMP_PROFILE_CHANGED'); }
  if (typeof built.seccompProfileSha256 !== 'string' || sha(bytes) !== built.seccompProfileSha256) refuse('KERNEL_SECCOMP_PROFILE_CHANGED');
}
module.exports = { prepareNative, compilerArgs, assertBinaryUnchanged, assertSeccompProfileUnchanged, seccompProfile, sourceIdentity, SECCOMP_PROFILE_NAME };
