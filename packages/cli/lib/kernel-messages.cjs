// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { MESSAGES: compile } = require('./kernel-compile-messages.cjs');
const { MESSAGES: mounts } = require('./kernel-mounts-messages.cjs');
const { MESSAGES: backend, OFFLINE } = require('./kernel-backend-messages.cjs');
const { MESSAGES: native } = require('./kernel-native-messages.cjs');
const { MESSAGES: launch } = require('./kernel-launch-messages.cjs');
const { MESSAGES: report } = require('./kernel-report-messages.cjs');
// What the kernel runtime images hold, so a refused command gets a next
// step that can work: node:22-alpine has node, npm, npx and busybox;
// python:3.12-alpine has python, python3, pip, pip3 and the standard
// library; there is no network. Only node, npm, python3 and sh are started
// directly (kernel.cjs), so npx and busybox tools go through sh -c.
const PYTHON_TEST_RUNNERS = new Set(['pytest', 'py.test', 'tox', 'nox']);
const PIP_TOOLS = new Set(['pip', 'pip3']);
const PACKAGE_MANAGERS = new Set(['yarn', 'pnpm']);
// An npm package name (optionally scoped), so the tool npx was given can be
// quoted in the next step without carrying anything else from the command line.
const NPX_TOOL_RE = /^(@[a-z0-9][a-z0-9._-]{0,60}\/)?[a-z0-9][a-z0-9._-]{0,60}$/i;
const NODE_TOOLS = new Set(['npx', 'jest', 'vitest', 'mocha', 'tsc', 'eslint', 'prettier', 'yarn', 'pnpm', 'ava', 'tap']);
const BUSYBOX_TOOLS = new Set(['ls', 'cat', 'grep', 'find', 'echo', 'test', 'wc', 'head', 'tail', 'sed', 'awk', 'sort', 'diff', 'cp', 'mv', 'rm', 'mkdir', 'touch', 'tar', 'gzip', 'env', 'true', 'false']);
// Every kernel refusal code the CLI can surface, with a sentence a person can
// act on. The code stays the contract for machines; the message is for the
// human reading the terminal. A code without an entry here fails the tests.
const SHARED_MESSAGES = new Map([
  ['KERNEL_PROFILE_INVALID', ['SECVELOPE_VM_PROFILE is not a valid profile name.', 'Use lowercase letters, digits and dashes (up to 63 characters), or unset it.']],
  ['KERNEL_NAMESPACE_INVALID', ['SECVELOPE_CONTAINER_NAMESPACE is not a valid namespace.', 'Use lowercase letters, digits and dashes, or unset it.']],
  ['KERNEL_MAC_COLIMA_BACKEND_REQUIRED', ['The Colima backend only runs on macOS.', 'On Linux the kernel runs through Docker; run secvelope doctor to check the backend.']],
  ['KERNEL_CLEANUP_UNPROVEN', ['A previous run\'s container could not be proven removed.', 'Run secvelope doctor, then remove the leftover container named secvelope-* with nerdctl or docker.']],
  ['KERNEL_POLICY_PATH_UNSUPPORTED', ['A path pattern in the policy uses a form the kernel cannot enforce.', 'Patterns must be relative, NFC-normalized and free of control characters, line or paragraph separators (U+2028, U+2029), ., .. and backslashes.']],
  ['KERNEL_ENFORCE_MODE_REQUIRED', ['The policy is in audit mode; the kernel only launches in enforce mode.', 'Run secvelope enforce.']],
  ['KERNEL_ENVIRONMENT_SCOPE', ['The policy\'s identity.environmentScope does not include "development".', 'Add "development" to environmentScope for local kernel runs.']],
  ['KERNEL_POLICY_CONTROL_UNSUPPORTED', ['The policy uses a control the local kernel cannot enforce (data classification, personas or an authority level other than read-only/standard).', 'secvelope run cannot apply this control in the kernel. The tool-call gate enforces it for agent tool calls. Removing it from the policy also removes it from the gate, so either keep it and run this workload under the gate instead of secvelope run, or remove it knowingly.']],
  ['KERNEL_AUTHORITY_READ_ONLY', ['allowCreate is set but the policy\'s authority level is read-only.', 'Set identity.authorityLevel to "standard" or turn allowCreate off.']],
  ['KERNEL_CREATION_PATTERN_UNSUPPORTED', ['A writeAllow pattern is not a literal subtree (like drafts/**), or names .secvelope.', 'Creation grants need a literal directory pattern; see secvelope policy check.']],
  ['KERNEL_CREATION_DENY_CONFLICT', ['A file already inside a creation-granted subtree matches a deny pattern, or a deny covers the subtree outright; inside a creation grant the kernel cannot exclude names, so that file would become reachable.', 'Move the named file out of the subtree (or delete it), or turn allowCreate off. Files the workload creates there are never name-checked, so keep secrets outside creation-granted subtrees. secvelope policy check names the file and the pattern.']],
  ['KERNEL_CREATION_ROOT_REQUIRED', ['A creation-granted subtree does not exist as a directory yet.', 'Create the directory first (for example mkdir drafts).']],
  ['KERNEL_TREE_LIMIT', ['The project tree is too deep or too large to enumerate (48 levels / 16384 entries).', 'Run from a smaller project, or exclude generated trees from the policy grants.']],
  ['KERNEL_PATH_INVALID', ['A file name in the project contains characters the kernel cannot bind (control characters, line or paragraph separators such as U+2028 and U+2029, comma, percent, backslash or non-NFC text).', 'Rename that file.']],
  ['KERNEL_CREATION_PRIVATE_STATE_CONFLICT', ['A .secvelope directory sits inside a creation-granted subtree.', 'Move the creation grant so it does not contain Secvelope\'s private state.']],
  ['KERNEL_MOUNT_CROSSING_UNSUPPORTED', ['The project spans more than one filesystem or mount.', 'Keep the project on one filesystem; mounted subtrees cannot be confined.']],
  ['KERNEL_SYMLINK_OUTSIDE_PROJECT', ['The project contains a symbolic link whose target is outside the project, or an absolute path the run cannot follow.', 'Make the link relative and keep its target inside the project, or replace it with a copy. A .venv created on macOS cannot run inside the Linux sandbox; create it inside secvelope run.']],
  ['KERNEL_MOUNT_LIMIT', ['This run needs more separate mounts than the container runtime can record.', 'Use fewer literal file names in writeAllow (a folder pattern like src/** is one mount), or move denied files out of writable folders.']],
  ['KERNEL_TOPOLOGY_UNSUPPORTED', ['A path in the project is not a regular file, directory or symbolic link (for example a socket, pipe or device), or a file inside a creation-granted subtree has hard links.', 'Move that path out of the project, or replace it with a regular file (cp, then remove the link); for a hard link inside a creation-granted subtree you can also turn allowCreate off.']],
  ['KERNEL_GRANT_LIMIT', ['The policy grants more than the kernel can hold (more than 4096 rules: one per readable or writable file, one or two per creation root, and at most one per readAllow pattern with a wildcard).', 'Narrow the grants.']],
  ['KERNEL_UNPRIVILEGED_CALLER_REQUIRED', ['Secvelope must not run as root.', 'Run it as an ordinary user.']],
  ['KERNEL_VM_IDENTITY_INVALID', ['The kernel runtime did not report a valid user and group.', 'Run secvelope setup again; if it persists, run secvelope doctor.']],
  ['KERNEL_IMAGE_ID_INVALID', ['The runtime image has no pinned digest.', 'Run secvelope setup to pull the owned runtime image by digest.']],
  ['KERNEL_PLATFORM_UNSUPPORTED', ['Kernel confinement requires macOS (Colima) or Linux (Docker).', 'Use one of those.']],
  ['KERNEL_SHARED_HOME_PROJECT_REQUIRED', ['The project directory cannot be confined: on macOS it must live under your home directory (the owned Colima runtime shares only $HOME), and on any platform it cannot be your home directory itself, the filesystem root, or a path containing a comma.', 'Move or clone the project to an ordinary directory under your home directory, then run again.']],
  ['KERNEL_PROJECT_OWNER_REQUIRED', ['The project directory is not owned by you.', 'Run as the directory\'s owner, or use a project you own.']],
  ['KERNEL_CACHE_OWNER_REQUIRED', ['Secvelope\'s cache directory is not a private directory you own (mode 0700).', 'Fix its ownership and permissions, or remove it and run secvelope setup again.']],
  ['KERNEL_NATIVE_BUILD_FAILED', ['The native kernel launcher failed to build inside the runtime.', 'The compiler output is in build-errors.txt inside the newest launch-* folder under ~/.secvelope/native; read it, then run secvelope setup again.']],
  ['KERNEL_ARGUMENTS_INVALID', ['The command arguments are not acceptable (too many, too long, or contain NUL).', 'Simplify the command after --.']],
  ['KERNEL_NAMED_RUNTIME_REQUIRED', ['The command after -- must be one of the named runtimes: node, npm, python3 or sh.', 'Run for example secvelope run -- sh -c "your command".']],
  ['KERNEL_BINARY_CHANGED', ['The kernel launcher binary changed since it was built.', 'Run secvelope setup again.']],
  ['KERNEL_REPORT_INVALID', ['The kernel did not return a valid confinement report.', 'Run secvelope doctor; the runtime may need secvelope setup again.']],
  ['KERNEL_ENFORCEMENT_NOT_ESTABLISHED', ['The kernel did not confirm that confinement was established, so the run was refused and its exit status is not reported as the workload\'s.', 'Run secvelope setup again to rebuild the kernel launcher, then run the command again; secvelope doctor checks the runtime itself.']],
  ['KERNEL_SETUP_ONLY_OWNED_PROFILE', ['secvelope setup only manages its own Colima profile ("secvelope").', 'Unset SECVELOPE_VM_PROFILE for setup.']],
  ['KERNEL_VM_OWNERSHIP_INVALID', ['The Colima profile exists but is not owned by this Secvelope installation.', 'Delete that profile or use a different SECVELOPE_VM_PROFILE, then run secvelope setup.']],
  ['KERNEL_VM_ALREADY_EXISTS_NOT_OWNED', ['A Colima profile named "secvelope" already exists and was not created by Secvelope.', 'Rename or delete it, then run secvelope setup.']],
  ['KERNEL_VM_UNAVAILABLE', ['The kernel runtime is not running.', 'Run secvelope setup (macOS) or start Docker (Linux), then secvelope doctor.']],
  ['KERNEL_CACHED_IMAGE_REQUIRED', ['The owned runtime image is not present.', 'Run secvelope setup to pull it by digest.']],
  ['KERNEL_ABI3_REQUIRED', ['The runtime kernel offers Landlock but reports an ABI older than 3, which this policy requires.', 'Update the runtime (secvelope setup) or run on a Linux kernel with Landlock ABI 3 or newer.']],
  ['KERNEL_LANDLOCK_UNAVAILABLE', ['The runtime kernel does not offer Landlock.', 'Update the runtime (secvelope setup) or use a Linux kernel with Landlock ABI 3 or newer.']],
  ['KERNEL_VM_DISCOVERY_FAILED', ['Colima could not list its profiles.', 'Check that Colima is installed and working (colima list).']],
  ['KERNEL_VM_SETUP_FAILED', ['Colima could not start the owned profile.', 'Run colima start secvelope to see the error, then secvelope setup again.']],
  ['KERNEL_RUNTIME_NOT_INSTALLED', ['Secvelope\'s kernel tier (secvelope setup, doctor and run) needs Colima on macOS or Docker on Linux, and it is not installed or not on PATH.', 'Install Colima (brew install colima) on macOS or Docker Engine on Linux, then run secvelope setup. The tool-call gate (secvelope init) does not need it.']],
  ['KERNEL_IMAGE_SETUP_FAILED', ['The runtime image could not be pulled.', 'Check network access to the registry, then run secvelope setup again.']],
]);
// Each kernel module may carry its own table in a leaf data file
// (kernel-<module>-messages.cjs). An entry there replaces the shared entry with
// the same code and keeps its position; a new code is appended. The shared
// table is never changed. A module that adds a leaf file adds one require line
// at the top of this file and its table to the list below.
function mergeMessages(base, tables) {
  const merged = new Map(base);
  for (const table of tables) for (const [code, entry] of table) merged.set(code, entry);
  return merged;
}
const MESSAGES = mergeMessages(SHARED_MESSAGES, [compile, mounts, backend, native, launch, report]);

function describeKernelError(code, detail) {
  const entry = MESSAGES.get(code);
  if (!entry) return null;
  let [message, next] = entry;
  if (code === 'KERNEL_CREATION_DENY_CONFLICT' && detail && typeof detail === 'object' && typeof detail.pattern === 'string' && typeof detail.prefix === 'string') {
    message = typeof detail.file === 'string'
      ? `The existing file ${JSON.stringify(detail.file)} inside the creation-granted subtree ${JSON.stringify(detail.prefix)} matches the ${detail.kind === 'read' ? 'read' : 'write'} deny pattern ${JSON.stringify(detail.pattern)}; inside a creation grant the kernel cannot exclude names, so that file would become reachable.`
      : detail.nested
        ? `The deny pattern ${JSON.stringify(detail.pattern)} sits inside the creation-granted subtree ${JSON.stringify(detail.prefix)}; it could only cover files that already exist there, never files the workload creates, so it cannot be honoured.`
        : `The ${detail.kind === 'read' ? 'read' : 'write'} deny pattern ${JSON.stringify(detail.pattern)} covers the creation-granted subtree ${JSON.stringify(detail.prefix)} outright, which contradicts the grant.`;
    next = typeof detail.file === 'string'
      ? `Move ${JSON.stringify(detail.file)} out of ${JSON.stringify(detail.prefix)} (or delete it), or turn allowCreate off. Files the workload creates in ${JSON.stringify(detail.prefix)} are never name-checked, so keep secrets outside it.`
      : detail.nested
        ? `Move what that deny protects outside ${JSON.stringify(detail.prefix)}, or grant creation on a narrower subtree that does not contain it.`
        : 'Remove one of the two: the deny or the creation grant.';
  }
  const detailed = describeFromDetail(code, detail);
  if (detailed) ({ message, next } = detailed);
  return { message, next };
}

function clean(text, max = 200) { return String(text).replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ').trim().slice(0, max); }
// A digest-pinned image reference (name, then @, then the algorithm and 64 hex digits).
const pinnedRef = ref => typeof ref === 'string' && ref.length <= 200 && /^[a-z0-9][a-z0-9._/-]*@[a-z0-9]+:[a-f0-9]{64}$/.test(ref);
// The last line of the container runtime's own error output, if any, for a
// launch that never reached the kernel launcher.
function runtimeLine(detail) {
  if (typeof detail.runtimeError !== 'string') return null;
  const lines = detail.runtimeError.split('\n').map(line => clean(line, 300)).filter(Boolean);
  return lines.length ? lines.at(-1) : null;
}
// A refusal that carries detail names the actual cause (the link, the
// command, the reason the directory cannot be shared, the runtime's error)
// and a next step that fixes it, instead of the generic entry.
function describeFromDetail(code, detail) {
  if (code === 'KERNEL_VM_UNAVAILABLE') {
    const envProfile = process.env.SECVELOPE_VM_PROFILE;
    const profile = typeof envProfile === 'string' && /^[a-z0-9][a-z0-9-]{0,62}$/.test(envProfile) ? envProfile : 'secvelope';
    return process.platform === 'darwin'
      ? { message: `The kernel runtime is not running: the Colima profile "${profile}" is stopped or missing.`,
        next: profile === 'secvelope' ? 'Start it with colima start secvelope (or run secvelope setup, which creates and starts it), then run the command again.'
          : `Start it with colima start ${profile}, or unset SECVELOPE_VM_PROFILE to use Secvelope's own profile (secvelope setup creates it), then run the command again.` }
      : { message: 'The kernel runtime is not running: Docker did not answer.', next: 'Start Docker (for example sudo systemctl start docker), then run the command again.' };
  }
  if (!detail || typeof detail !== 'object') return null;
  // A pull that failed, or a pinned image that is absent, names the image by
  // its tag and pinned reference; an absent image also lists every pin.
  if ((code === 'KERNEL_IMAGE_SETUP_FAILED' || code === 'KERNEL_CACHED_IMAGE_REQUIRED') && typeof detail.image === 'string' && pinnedRef(detail.ref)) {
    const named = `${clean(detail.image, 64)} (${detail.ref})`;
    if (code === 'KERNEL_IMAGE_SETUP_FAILED') return { message: `The runtime image ${named} could not be pulled. secvelope setup needs access to the registry (docker.io) to pull each image by its digest.`,
      next: `Check network access to docker.io, then run secvelope setup again. ${OFFLINE}` };
    const pins = Array.isArray(detail.pinned) && detail.pinned.length && detail.pinned.every(pinnedRef) ? detail.pinned : [detail.ref];
    return { message: `The runtime image ${named} is not present in the container runtime.`,
      next: `Run secvelope setup with network access to the registry (docker.io) to pull the pinned images by digest: ${pins.join(', ')}. ${OFFLINE}` };
  }
  if (code === 'KERNEL_RUNTIME_NOT_INSTALLED' && (detail.binary === 'colima' || detail.binary === 'docker')) {
    return { message: `Secvelope's kernel tier (secvelope setup, doctor and run) needs \`${detail.binary}\`, which is not installed or not on PATH.`,
      next: detail.binary === 'colima'
        ? 'Install Colima (brew install colima), then run secvelope setup. The tool-call gate (secvelope init) does not need it.'
        : 'Install Docker Engine and make sure docker is on PATH, then run secvelope setup. The tool-call gate (secvelope init) does not need it.' };
  }
  // Links inside the project are followed; a link is refused only when the
  // run cannot follow it (its target is outside the project, or absolute).
  if (code === 'KERNEL_SYMLINK_OUTSIDE_PROJECT' && typeof detail.link === 'string') {
    const link = JSON.stringify(clean(detail.link));
    const target = typeof detail.target === 'string' ? JSON.stringify(clean(detail.target)) : null;
    const venv = detail.link.split('/').some(part => /^\.?venv$/.test(part));
    return { message: `The link ${link}${target ? ` points to ${target}, which` : ''} is outside the project or an absolute host path, so the run cannot follow it and secvelope run refuses to start. Links that stay inside the project are followed.`,
      next: venv ? `A .venv created on macOS cannot run inside the Linux sandbox; create it inside secvelope run (for example secvelope run -- python3 -m venv .venv), or remove ${link}.`
        : `Make ${link} relative with its target inside the project, or replace it with a copy of what it points to, then run again.` };
  }
  if (code === 'KERNEL_MOUNT_CROSSING_UNSUPPORTED' && typeof detail.path === 'string') {
    const where = JSON.stringify(clean(detail.path));
    return { message: `${where} is on a different filesystem or mount than the project, and mounted subtrees cannot be confined.`,
      next: `Move ${where} into the project's own filesystem (or out of the project), then run again.` };
  }
  if (code === 'KERNEL_TOPOLOGY_UNSUPPORTED' && typeof detail.file === 'string') {
    const where = JSON.stringify(clean(detail.file));
    return { message: `The file ${where} inside a creation-granted subtree has hard links; a creation grant would reach every name of that file.`,
      next: `Replace ${where} with a copy (cp, then remove the link), or turn allowCreate off, then run again.` };
  }
  if (code === 'KERNEL_TOPOLOGY_UNSUPPORTED' && typeof detail.path === 'string') {
    const where = JSON.stringify(clean(detail.path));
    return { message: `${where} is not a regular file, directory or symbolic link (for example a socket, pipe or device), so it cannot be confined.`, next: `Move ${where} out of the project, then run again.` };
  }
  if (code === 'KERNEL_NAMED_RUNTIME_REQUIRED' && typeof detail.command === 'string') {
    const given = JSON.stringify(clean(detail.command, 80));
    const name = path.basename(clean(detail.command, 80)).toLowerCase();
    const images = 'node, npm and sh run in node:22-alpine (node, npm, npx and busybox tools), python3 runs in python:3.12-alpine (standard library only), and there is no network, so nothing else can be installed';
    const message = `${given} is not a runtime the kernel tier starts; the command after -- must be node, npm, python3 or sh. ${images[0].toUpperCase()}${images.slice(1)}.`;
    if (name === 'python') return { message, next: 'The image has python, but the kernel tier starts it as python3; use python3 with the same arguments: secvelope run -- python3 <script> ... (for example secvelope run -- python3 app.py).' };
    if (PIP_TOOLS.has(name)) return { message, next: `Installing packages needs the network, and the kernel tier has none; install what the project needs before secvelope run. ${name} itself runs as a python3 module: secvelope run -- python3 -m pip ...` };
    if (PYTHON_TEST_RUNNERS.has(name)) return { message, next: `${given} is not in the kernel runtime images. For Python tests use the standard library runner: secvelope run -- python3 -m unittest. Tools installed outside the image are not available in the kernel tier.` };
    if (name === 'npx') {
      const tool = typeof detail.tool === 'string' && NPX_TOOL_RE.test(detail.tool) && detail.tool.toLowerCase() !== 'npx' ? detail.tool : '<tool>';
      return { message, next: `npx runs through sh -c: secvelope run -- sh -c "npx ${tool} ...". It works offline when ${tool === '<tool>' ? 'the tool' : tool} is installed in the project's node_modules.` };
    }
    if (PACKAGE_MANAGERS.has(name)) return { message, next: `Run the project's scripts through npm instead, for example secvelope run -- npm test; installing packages needs the network, and the kernel tier has none.` };
    if (NODE_TOOLS.has(name)) return { message, next: `Run it through npm, for example secvelope run -- npm test, or through sh -c: secvelope run -- sh -c "npx ${name} ..." (that works offline when ${name} is installed in the project's node_modules).` };
    if (BUSYBOX_TOOLS.has(name)) return { message, next: `Wrap it in sh: secvelope run -- sh -c ${JSON.stringify(`${clean(detail.command, 80)} ...`)}.` };
    return { message, next: `${given} is not in the kernel runtime images. Run a command they have: node, npm or python3 directly, or a busybox tool through sh -c; npx runs through sh -c too (secvelope run -- sh -c "npx <tool> ..."). Other tools are not available in the kernel tier.` };
  }
  if (code === 'KERNEL_SHARED_HOME_PROJECT_REQUIRED' && typeof detail.reason === 'string') {
    const project = typeof detail.project === 'string' ? JSON.stringify(clean(detail.project)) : 'The project';
    const home = typeof detail.home === 'string' ? clean(detail.home) : '~';
    if (detail.reason === 'outside-home') return { message: `${project} is outside your home directory (${home}); on macOS the Colima runtime shares only your home directory, so the kernel cannot see this project.`,
      next: `Clone or copy the project to a directory under your home directory (for example ${home}/src/<name>) and run secvelope run there.` };
    if (detail.reason === 'is-home') return { message: `${project} is your home directory itself; the kernel confines a project directory, not all of home.`, next: 'Run from a project directory under your home directory (cd into it, or pass --project DIR).' };
    if (detail.reason === 'root') return { message: 'The project is the filesystem root; the kernel confines a project directory.', next: 'Run from a project directory under your home directory.' };
    if (detail.reason === 'comma') return { message: `${project} contains a comma, which the container runtime cannot bind.`, next: 'Rename the directory (or a parent) so its path has no comma, then run again.' };
  }
  if (code === 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED') {
    const line = runtimeLine(detail);
    const exitBit = Number.isInteger(detail.exitCode) ? ` (runtime exit ${detail.exitCode})` : '';
    if (line && /label/i.test(line) && /(maximum|too long|greater than|exceed|limit)/i.test(line)) {
      return { message: `The container runtime refused to start the run${exitBit}: the project needs more writable mounts (writeAllow files plus creation roots) than it can record. Runtime said: ${line}`,
        next: 'Grant writes on fewer individual files: turn on allowCreate with a directory subtree (for example drafts/**) instead of listing files one by one, then run again.' };
    }
    if (line && /mount/i.test(line)) {
      return { message: `The container runtime could not set up the project's mounts${exitBit}. Runtime said: ${line}`,
        next: 'Fix the path it names (a missing, moved or special file inside a granted path), then run again.' };
    }
    if (line) {
      return { message: `The workload never started under the kernel: the container runtime failed before confinement was confirmed${exitBit}. Runtime said: ${line}`,
        next: 'Fix the error the runtime reported, then run again; secvelope doctor checks the runtime itself.' };
    }
    if (exitBit) {
      return { message: `The workload never started under the kernel: the container runtime exited before confinement was confirmed${exitBit}, and no runtime error line was captured.`,
        next: 'Run secvelope doctor; if it reports the runtime as ready, run secvelope setup again to rebuild the kernel launcher.' };
    }
  }
  return null;
}

// Which of KERNEL_SHARED_HOME_PROJECT_REQUIRED's reasons applies to this
// project, so the message names the one that does (secvelope run and secvelope
// test both attach it).
function sharedHomeDetail(project, { platform = process.platform, home = os.homedir(), realpath = fs.realpathSync } = {}) {
  let canonical = project;
  try { canonical = realpath(project); } catch (_) { /* keep the given path */ }
  const reason = canonical === home ? 'is-home' : canonical === '/' ? 'root' : canonical.includes(',') ? 'comma'
    : platform === 'darwin' && !(canonical + '/').startsWith(home + '/') ? 'outside-home' : 'other';
  return { project: canonical, home, reason };
}

module.exports = { describeKernelError, sharedHomeDetail, mergeMessages, KERNEL_MESSAGE_CODES: Array.from(MESSAGES.keys()) };
