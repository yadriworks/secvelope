// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Stages the two prebuilt launchers and the two egress bridges from a local, already-built directory into
// packages/cli/native/bin, so supply-chain and kernel preflight pass on a clean checkout without manual copying.
//
// Every artifact is checked against the committed manifest (exact path, size and SHA-256), and the manifest is
// checked against the committed sources and seccomp profile, before anything is written. Symlinks and path
// traversal are refused. A differing file already at the destination is never overwritten, and invalid input
// leaves no partial output. The manifest is only read: this script never edits it, signs, runs anything or
// uses the network.
//
// Usage: node scripts/stage-kernel-artifacts.js ARTIFACT_DIRECTORY
//   ARTIFACT_DIRECTORY holds bin/landlock-<arch> and bin/uds-loopback-bridge-<arch> for linux-x64 and linux-arm64.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { plainPath } = require('./lib/scan-utils');

const CLI_DIR = path.resolve(__dirname, '..', 'packages', 'cli');
const ARCHES = ['linux-arm64', 'linux-x64'];
const MAX_BYTES = 524288;
const MAX_MANIFEST_BYTES = 65536;
const LAUNCHER_SOURCES = ['landlock.c', 'seccomp_filter.h'];
const BRIDGE_SOURCES = ['uds-loopback-bridge.c'];

function fail(message) { throw new Error(`stage-kernel-artifacts: ${message}`); }
const digest = data => crypto.createHash('sha256').update(data).digest('hex');
const isHex64 = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

// Reads one regular, non-symlink file below root, bounded in size.
function readPlain(root, rel, limit) {
  let source;
  try { source = plainPath(root, rel); } catch { fail(`${rel} is missing or is not a regular file`); }
  const fd = fs.openSync(source, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    if (fs.fstatSync(fd).size > limit) fail(`${rel} is larger than allowed`);
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}
function listing(root, names) {
  return names.map(name => `${digest(readPlain(root, `native/${name}`, MAX_BYTES * 8))}  ${name}\n`).join('');
}

// Returns the validated plan: [{rel, bytes}] for the four artifacts. Writes nothing.
function planArtifacts(artifactDir, cliDir) {
  if (typeof artifactDir !== 'string' || !artifactDir) fail('expected ARTIFACT_DIRECTORY');
  const base = path.resolve(artifactDir);
  let st;
  try { st = fs.lstatSync(base); } catch { fail('artifact directory does not exist'); }
  if (st.isSymbolicLink() || !st.isDirectory()) fail('artifact directory must be a real directory');

  let manifest;
  try { manifest = JSON.parse(readPlain(cliDir, 'native/manifest.json', MAX_MANIFEST_BYTES).toString('utf8')); }
  catch (error) { if (/^stage-kernel-artifacts/.test(error.message)) throw error; fail('manifest is not valid JSON'); }
  if (!manifest || manifest.version !== 1 || !isHex64(manifest.sourceSha256) || !isHex64(manifest.seccompProfileSha256) ||
      !manifest.bridge || !isHex64(manifest.bridge.sourceSha256)) fail('manifest is malformed');
  if (manifest.sourceSha256 !== digest(listing(cliDir, LAUNCHER_SOURCES)) ||
      manifest.seccompProfileSha256 !== digest(readPlain(cliDir, 'lib/seccomp-profile.json', MAX_BYTES * 8)))
    fail('launcher sources or profile differ from the pinned manifest');
  if (manifest.bridge.sourceSha256 !== digest(listing(cliDir, BRIDGE_SOURCES)))
    fail('bridge source differs from the pinned manifest');

  const plan = [];
  for (const [name, binaries] of [['landlock', manifest.binaries], ['uds-loopback-bridge', manifest.bridge.binaries]]) {
    if (!binaries || typeof binaries !== 'object') fail('manifest is malformed');
    const entries = new Map(Object.entries(binaries));
    for (const arch of ARCHES) {
      const entry = entries.get(arch), rel = `bin/${name}-${arch}`;
      if (!entry || entry.path !== rel || !isHex64(entry.sha256) || !Number.isSafeInteger(entry.size) ||
          entry.size < 1 || entry.size > MAX_BYTES) fail('invalid native manifest entry');
      const bytes = readPlain(base, rel, MAX_BYTES);
      if (bytes.length !== entry.size || digest(bytes) !== entry.sha256) fail(`${rel} does not match the pinned manifest`);
      plan.push({ rel, bytes });
    }
  }
  return plan;
}

// Checks the destination without changing it; returns the artifacts that still have to be written.
function pending(plan, cliDir) {
  const nativeDir = path.join(cliDir, 'native'), binDir = path.join(nativeDir, 'bin');
  let st;
  try { st = fs.lstatSync(binDir); } catch (error) { if (error.code === 'ENOENT') return { binDir, exists: false, todo: plan }; throw error; }
  if (st.isSymbolicLink() || !st.isDirectory()) fail('destination bin is not a real directory');
  const todo = [];
  for (const item of plan) {
    const target = path.join(nativeDir, ...item.rel.split('/'));
    let existing;
    try { existing = fs.lstatSync(target); } catch (error) { if (error.code === 'ENOENT') { todo.push(item); continue; } throw error; }
    if (!existing.isFile() || existing.isSymbolicLink()) fail(`destination ${item.rel} is not a regular file`);
    if (existing.size !== item.bytes.length || !readPlain(cliDir, `native/${item.rel}`, MAX_BYTES).equals(item.bytes)) fail(`refusing to overwrite differing ${item.rel}`);
  }
  return { binDir, exists: true, todo };
}

function stageKernelArtifacts(artifactDir, options = {}) {
  const cliDir = options.cliDir ? path.resolve(options.cliDir) : CLI_DIR;
  const plan = planArtifacts(artifactDir, cliDir);
  const { binDir, exists, todo } = pending(plan, cliDir);
  const created = [];
  let madeDir = false;
  try {
    if (!exists) { fs.mkdirSync(binDir); madeDir = true; }
    for (const item of todo) {
      const target = path.join(cliDir, 'native', ...item.rel.split('/'));
      // wx never replaces an existing file, so a file that appeared since the check is refused too.
      const fd = fs.openSync(target, 'wx', 0o600);
      created.push(target);
      try {
        fs.writeFileSync(fd, item.bytes);
        fs.fchmodSync(fd, 0o755);
      } finally { fs.closeSync(fd); }
    }
  } catch (error) {
    for (const file of created) fs.rmSync(file, { force: true });
    if (madeDir) { try { fs.rmdirSync(binDir); } catch { /* left in place if not empty */ } }
    throw error;
  }
  return { staged: todo.map(item => item.rel), unchanged: plan.length - todo.length };
}

if (require.main === module) {
  try {
    if (process.argv.length !== 3) fail('expected ARTIFACT_DIRECTORY');
    console.log(JSON.stringify(stageKernelArtifacts(process.argv[2])));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { stageKernelArtifacts };
