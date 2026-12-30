// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isBuiltin } = require('node:module');
const { spawnSync } = require('node:child_process');
const kernel = require('../packages/cli/lib/kernel.cjs');
const ROOT = path.resolve(__dirname, '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const PINNED = [
  ['compiler', { tag: 'rust:1-alpine', ref: 'docker.io/library/rust@sha256:7cc1c22d77d9432f7fe012a70e6d3e555af54c2a6832700ed7d553f1769ae89f' }],
  ['node', { tag: 'node:22-alpine', ref: 'docker.io/library/node@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402' }],
  ['python', { tag: 'python:3.12-alpine', ref: 'docker.io/library/python@sha256:4c47124a8391cb7a9f571164147d154777cf012a4ece5f86097130d7a4478111' }],
];
const REFS = PINNED.map(([, image]) => image.ref);

test('every container image is pinned by the digest of its multi-platform index', () => {
  assert.ok(Object.isFrozen(kernel.IMAGES));
  assert.deepEqual(Object.entries(kernel.IMAGES).map(([name, image]) => [name, { ...image }]), PINNED);
  for (const image of Object.values(kernel.IMAGES)) {
    assert.ok(Object.isFrozen(image));
    assert.match(image.ref, /^docker\.io\/library\/[a-z0-9]+(?:[._-][a-z0-9]+)*@sha256:[0-9a-f]{64}$/);
  }
  const doc = read('docs/kernel.md');
  for (const [name, want] of PINNED) assert.ok(doc.includes(`| \`${want.tag}\` | \`${want.ref}\` |`), `docs/kernel.md lists the ${name} pin`);
});

function sourceFiles(dir) {
  return fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap(entry =>
    entry.isDirectory() ? (['node_modules', 'fixtures'].includes(entry.name) ? [] : sourceFiles(`${dir}/${entry.name}`))
      : /\.(?:js|cjs|mjs)$/.test(entry.name) ? [`${dir}/${entry.name}`] : []);
}

test('no code that drives a container runtime names an image by tag alone', () => {
  const files = ['packages', 'scripts', 'test', 'examples'].flatMap(sourceFiles).filter(rel => /(['"`])(?:docker|nerdctl|podman)\1/.test(read(rel)));
  assert.ok(files.includes('packages/cli/lib/kernel-backend.cjs'), files.join(','));
  const found = [];
  for (const rel of files) {
    const text = read(rel);
    // A whole string literal shaped like name:tag. Only an IMAGES-style `tag:` display field may hold one.
    for (const match of text.matchAll(/(['"`])([a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})\1/g)) {
      if (isBuiltin(match.at(2)) || /^sha(?:256|512):/.test(match.at(2))) continue;
      if (!/\btag\s*:\s*$/.test(text.slice(Math.max(0, match.index - 16), match.index))) found.push(`${rel}: ${match.at(2)}`);
    }
    for (const match of text.matchAll(/[a-z0-9./_-]+@sha256:[0-9a-f]{64}/g)) if (!REFS.includes(match.at(0))) found.push(`${rel}: unknown pin ${match.at(0)}`);
  }
  assert.deepEqual(found, []);
});

test('every GitHub Action is pinned by full commit SHA with its release in a comment', () => {
  const found = [];
  let uses = 0;
  for (const name of fs.readdirSync(path.join(ROOT, '.github/workflows')).filter(file => /\.ya?ml$/.test(file))) {
    const text = read(`.github/workflows/${name}`);
    text.split('\n').forEach((line, index) => {
      const match = /^\s*(?:-\s+)?uses:\s*(\S+)(.*)$/.exec(line);
      if (!match || match.at(1).startsWith('./')) return;
      uses++;
      const [, target, rest] = match, where = `${name}:${index + 1} ${target}`;
      if (target.startsWith('docker://')) { if (!/@sha256:[0-9a-f]{64}$/.test(target)) found.push(where); }
      else if (!/^[\w.-]+\/[\w.-]+(?:\/[\w./-]+)?@[0-9a-f]{40}$/.test(target)) found.push(where);
      else if (!/^\s+#\s+v\d+\.\d+\.\d+\s*$/.test(rest)) found.push(`${where} has no "# vX.Y.Z" comment`);
    });
    for (const match of text.matchAll(/^\s*(?:image|container):\s*['"]?([^\s'"#]+)/gm)) if (!/@sha256:[0-9a-f]{64}$/.test(match.at(1))) found.push(`${name} image ${match.at(1)}`);
    if (/\b(?:curl|wget)\s/.test(text) && !/sha256sum --check/.test(text)) found.push(`${name} downloads without a checksum`);
  }
  assert.ok(uses > 0);
  assert.deepEqual(found, []);
});

// A fake docker/colima that answers the way the real runtimes do: it logs argv; list and start succeed;
// pull records the pulled ref, or does nothing when FAKE_DIGEST=absent. \`docker image inspect\` resolves a
// pulled name@sha256 reference. nerdctl (reached through colima) cannot resolve a name@sha256 reference
// ("no such image", as nerdctl 2.3 does) and resolves a pulled image by its bare sha256 digest. The inspected
// image reports its own digest (or another one when FAKE_DIGEST=other) under its short repository name.
// \`sh -c\` answers the guest identity probe; everything else fails.
const FAKE = `const fs = require('node:fs'); const args = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_LOG, JSON.stringify(args) + '\\n');
if (args.join(' ') === 'version --format {{.Server.Version}}') { process.stdout.write('29.1.3'); process.exit(0); }
const store = process.env.FAKE_LOG + '.pulled';
const pulled = fs.existsSync(store) ? fs.readFileSync(store, 'utf8').split('\\n').filter(Boolean) : [];
if (['list', 'start'].some(verb => args.includes(verb))) process.exit(0);
if (args.includes('pull')) { if (process.env.FAKE_DIGEST !== 'absent') fs.appendFileSync(store, args.at(-1) + '\\n'); process.exit(0); }
if (args.includes('nerdctl') && args.includes('info') && args.includes('--format')) {
  process.stdout.write(JSON.stringify(['name=rootless'])); process.exit(0);
}
if (args.includes('sh') && args.at(args.indexOf('sh') + 1) === '-c') { process.stdout.write('501\\n1000\\n6.8.0\\naarch64\\n'); process.exit(0); }
const at = args.indexOf('inspect');
if (at > 0 && args.at(at - 1) === 'image') {
  const wanted = String(args.at(at + 1)), nerdctl = args.includes('nerdctl');
  const ref = pulled.find(item => nerdctl ? item.endsWith('@' + wanted) : item === wanted);
  if (!ref) { process.stderr.write('no such image: ' + wanted + '\\n'); process.exit(1); }
  const digest = process.env.FAKE_DIGEST === 'other' ? 'sha256:' + '0'.repeat(64) : ref.slice(ref.indexOf('@') + 1);
  process.stdout.write(JSON.stringify([{ Id: 'sha256:' + 'a'.repeat(64), RepoDigests: [ref.split('@').at(0).replace(/^docker\\.io\\/library\\//, '') + '@' + digest] }]));
  process.exit(0);
}
process.exit(1);`;

function withFakeRuntime(t, digest, entry) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-pins-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const bin = path.join(dir, 'bin'), home = path.join(dir, 'home'), log = path.join(dir, 'calls.jsonl');
  fs.mkdirSync(bin); fs.mkdirSync(home, { mode: 0o700 }); fs.writeFileSync(path.join(dir, 'fake.js'), FAKE);
  for (const name of ['docker', 'colima']) fs.writeFileSync(path.join(bin, name), '#!/bin/sh\nexec "$FAKE_NODE" "$FAKE_JS" "$@"\n', { mode: 0o755 });
  const env = { ...process.env, PATH: bin + path.delimiter + process.env.PATH, HOME: home, SECVELOPE_BACKEND: 'container', FAKE_LOG: log, FAKE_NODE: process.execPath, FAKE_JS: path.join(dir, 'fake.js'), FAKE_DIGEST: digest };
  delete env.SECVELOPE_VM_PROFILE; delete env.SECVELOPE_CONTAINER_NAMESPACE;
  const driver = `require(${JSON.stringify(path.join(ROOT, 'packages/cli/lib/kernel.cjs'))}).${entry}().then(() => process.stdout.write('RESOLVED'), error => process.stdout.write(String(error.code)));`;
  const result = spawnSync(process.execPath, ['-e', driver], { env, encoding: 'utf8', timeout: 60000 });
  const calls = fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line)) : [];
  const after = verb => calls.filter(call => call.includes(verb)).map(call => call.at(call.indexOf(verb) + 1));
  return { outcome: result.stdout, detail: result.stderr, pulled: after('pull'), inspected: after('inspect'), ran: after('run') };
}
const setupWithFakeRuntime = (t, digest) => withFakeRuntime(t, digest, 'setupKernel');
// What each runtime is asked to inspect for a pinned ref: Docker resolves the full reference, nerdctl the bare digest.
const inspectKey = ref => process.platform === 'darwin' ? ref.slice(ref.indexOf('@') + 1) : ref;
const skip = ['darwin', 'linux'].includes(process.platform) ? false : 'secvelope setup runs on macOS and Linux only';

test('secvelope setup pulls and inspects each image only by its pinned digest', { skip }, t => {
  const run = setupWithFakeRuntime(t, 'pinned');
  assert.match(run.outcome, /^KERNEL_[A-Z0-9_]+$/, run.detail);
  assert.deepEqual(run.pulled, REFS);
  assert.deepEqual(run.inspected.slice(0, 3), REFS.map(inspectKey));
  for (const key of run.inspected) assert.ok(REFS.map(inspectKey).includes(key), key);
});

test('secvelope setup finds every image it pulled by digest, the way the real runtime resolves it', { skip }, t => {
  const run = setupWithFakeRuntime(t, 'pinned');
  assert.notEqual(run.outcome, 'KERNEL_CACHED_IMAGE_REQUIRED', 'setup must be able to find the image it just pulled');
  assert.notEqual(run.outcome, 'KERNEL_IMAGE_SETUP_FAILED', run.detail);
  assert.deepEqual(run.pulled, REFS, 'every pinned image is pulled by its digest reference');
  assert.deepEqual(run.inspected.slice(0, 3), REFS.map(inspectKey));
});

test('a run refuses when the pinned image is absent, and names setup as the next step', { skip }, t => {
  const run = withFakeRuntime(t, 'absent', 'probeKernel');
  assert.equal(run.outcome, 'KERNEL_CACHED_IMAGE_REQUIRED', run.detail);
  assert.deepEqual(run.ran, [], 'nothing runs without the pinned image');
  const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
  assert.match(JSON.stringify(describeKernelError('KERNEL_CACHED_IMAGE_REQUIRED')), /secvelope setup/);
});

test('secvelope setup refuses an image that does not carry the pinned digest, before anything runs', { skip }, t => {
  const run = setupWithFakeRuntime(t, 'other');
  assert.equal(run.outcome, 'KERNEL_IMAGE_ID_INVALID', run.detail);
  assert.deepEqual(run.pulled, REFS.slice(0, 1));
  assert.deepEqual(run.ran, []);
});
