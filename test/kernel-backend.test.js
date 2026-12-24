// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {execute,backendStderrRelay} = require('../packages/cli/lib/kernel.cjs');
// ── The backend's final fatal line (no kernel required) ─────────────────────
// A stand-in for `colima ssh`: the workload's stderr, then (after the session
// ends) the backend's own line, then the backend's own exit code of 1.
const FORGED = 'time="2026-09-26T15:18:43-04:00" level=fatal msg="exit status 1"\n';
const trailer = n => `time="2026-09-26T22:48:17-04:00" level=fatal msg="exit status ${n}"\n`;
function fakeBackend(writes, exitCode) {
  const script = `const w=${JSON.stringify(writes)};let i=0;const next=()=>{if(i===w.length)return process.exit(${exitCode});process.stderr.write(w[i++],()=>setTimeout(next,15));};next();`;
  return ['-e', script];
}
async function relayed(writes, exitCode, backendTrailer) {
  let text = '';
  const result = await execute(process.execPath, fakeBackend(writes, exitCode), {backendTrailer, onStderr: chunk => { text += chunk; }, timeoutMs: 20000});
  return {text, result};
}
test('a workload line that matches the backend fatal line is relayed; only the backend final line after a non-zero exit is dropped',async()=>{
  const denied = await relayed(['Error: EACCES\n', FORGED, trailer(3)], 1, true);
  assert.equal(denied.text, 'Error: EACCES\n' + FORGED);
  assert.equal(denied.result.exitCode, 3, 'the workload exit status replaces the backend exit code of 1');
  assert.equal(denied.result.stderr, 'Error: EACCES\n' + FORGED);
  const clean = await relayed([FORGED], 0, true);
  assert.equal(clean.text, FORGED, 'on a zero exit there is no backend line to drop');
  assert.equal(clean.result.exitCode, 0);
  const linux = await relayed(['Error: EACCES\n', FORGED, trailer(3)], 1, false);
  assert.equal(linux.text, 'Error: EACCES\n' + FORGED + trailer(3), 'without the colima backend nothing is ever dropped');
  assert.equal(linux.result.exitCode, 1);
});
test('the backend relay is exact under every chunking and withholds only what could still be the backend line',()=>{
  const run = (chunks, exitCode, trailerOn = true) => { let out = ''; const r = backendStderrRelay(t => { out += t; }, {trailer: trailerOn}); for (const c of chunks) r.push(c); const settled = r.finish(exitCode); return {out, ...settled}; };
  const cases = [
    [FORGED, 0, FORGED, 0], [FORGED + trailer(3), 1, FORGED, 3], ['Error: EACCES\n' + FORGED + trailer(2), 1, 'Error: EACCES\n' + FORGED, 2],
    ['abc' + trailer(7), 1, 'abc', 7], ['time="x" level=fatal msg="error starting vm"\n', 1, 'time="x" level=fatal msg="error starting vm"\n', 1],
    ['progress: tick\n', 0, 'progress: tick\n', 0], ['x'.repeat(5000) + trailer(126), 1, 'x'.repeat(5000), 126],
  ];
  for (const [stream, exitCode, want, code] of cases) {
    for (let i = 0; i <= stream.length; i++) for (const j of [i, Math.min(stream.length, i + 1), Math.min(stream.length, i + 7)]) {
      const r = run([stream.slice(0, i), stream.slice(i, j), stream.slice(j)], exitCode);
      assert.equal(r.out, want); assert.equal(r.exitCode, code); assert.equal(r.out + r.dropped, stream);
    }
    const linux = run([stream], exitCode, false); assert.equal(linux.out, stream); assert.equal(linux.exitCode, exitCode);
  }
  let out = ''; const r = backendStderrRelay(t => { out += t; }, {trailer: true});
  r.push('progress: t'); assert.equal(out, 'progress: ', 'only a possible start of the backend line is withheld');
  r.push('ick\n'); assert.equal(out, 'progress: tick\n');
  r.push('time="' + 'y'.repeat(200)); assert.equal(out, 'progress: tick\ntime="' + 'y'.repeat(200), 'nothing longer than the backend line is withheld');
  r.push('time="2026'); r.flush(); assert.ok(out.endsWith('time="2026'), 'a stopped run relays what was withheld');
});
test('BACKEND-1: every image literal stays in the backend module that the supply-chain scan reads', () => {
  const lib = path.join(__dirname, '../packages/cli/lib');
  assert.match(fs.readFileSync(path.join(lib, 'kernel-backend.cjs'), 'utf8'), /'docker'/);
  const others = fs.readdirSync(lib).filter(name => /^kernel(?:-[a-z]+)*\.cjs$/.test(name) && name !== 'kernel-backend.cjs');
  assert.ok(others.includes('kernel.cjs'));
  for (const name of others) {
    const text = fs.readFileSync(path.join(lib, name), 'utf8');
    assert.ok(!text.includes('@sha256:'), name);
    assert.doesNotMatch(text, /\btag\s*:/, name);
  }
});
// ── Air-gapped hosts (walkthrough bug 8) ────────────────────────────────────
// A fake docker/colima with no registry: list and start succeed, every pull fails
// the way an unreachable registry does, and an image inspect finds nothing, or
// (FAKE_INSPECT=other) finds the image under a digest that is not the pin.
const OFFLINE_FAKE = `const args = process.argv.slice(2);
if (['list', 'start'].some(verb => args.includes(verb))) process.exit(0);
if (args.includes('pull')) { process.stderr.write('dial tcp: lookup registry-1.docker.io: no such host\\n'); process.exit(1); }
const at = args.indexOf('inspect');
if (at > 0 && process.env.FAKE_INSPECT === 'other') { process.stdout.write(JSON.stringify([{ Id: 'sha256:' + 'a'.repeat(64), RepoDigests: ['node@sha256:' + '0'.repeat(64)] }])); process.exit(0); }
process.stderr.write('no such image\\n'); process.exit(1);`;
function offlineRuntime(t, extra = {}) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'secvelope-offline-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const bin = path.join(dir, 'bin'), home = path.join(dir, 'home');
  fs.mkdirSync(bin); fs.mkdirSync(home, { mode: 0o700 }); fs.writeFileSync(path.join(dir, 'fake.js'), OFFLINE_FAKE);
  for (const name of ['docker', 'colima']) fs.writeFileSync(path.join(bin, name), '#!/bin/sh\nexec "$FAKE_NODE" "$FAKE_JS" "$@"\n', { mode: 0o755 });
  const env = { ...process.env, PATH: bin + path.delimiter + process.env.PATH, HOME: home, FAKE_NODE: process.execPath, FAKE_JS: path.join(dir, 'fake.js'), ...extra };
  delete env.SECVELOPE_VM_PROFILE; delete env.SECVELOPE_CONTAINER_NAMESPACE;
  return { env, home };
}
const ROOT = path.join(__dirname, '..');
const offlineSkip = ['darwin', 'linux'].includes(process.platform) ? false : 'secvelope setup runs on macOS and Linux only';
test('setup failure names the image and the offline doc', { skip: offlineSkip }, t => {
  const { IMAGES } = require('../packages/cli/lib/kernel.cjs');
  const { env, home } = offlineRuntime(t);
  const result = require('node:child_process').spawnSync(process.execPath, [path.join(ROOT, 'packages/cli/bin/secvelope.cjs'), 'setup'], { cwd: home, env, encoding: 'utf8', timeout: 60000 });
  assert.notEqual(result.status, 0, result.stdout);
  const refusal = JSON.parse(result.stderr.trim().split('\n').at(-1));
  assert.equal(refusal.error, 'KERNEL_IMAGE_SETUP_FAILED', result.stderr);
  assert.ok(refusal.message.includes(`${IMAGES.compiler.tag} (${IMAGES.compiler.ref})`), refusal.message);
  assert.match(refusal.message, /secvelope setup needs access to the registry/);
  assert.match(refusal.next, /docs\/kernel-offline\.md/);
  assert.ok(fs.existsSync(path.join(ROOT, 'docs/kernel-offline.md')), 'the offline doc the message names exists');
});
test('a missing pinned image names itself and every pin; an unpinned digest is still refused', { skip: offlineSkip }, t => {
  const driver = `const b = require(${JSON.stringify(path.join(ROOT, 'packages/cli/lib/kernel-backend.cjs'))});
b.imageIdentity(b.IMAGES.node).then(() => process.stdout.write('{}'), error => process.stdout.write(JSON.stringify({code: error.code, detail: error.detail || null})));`;
  const run = extra => JSON.parse(require('node:child_process').spawnSync(process.execPath, ['-e', driver], { env: offlineRuntime(t, extra).env, encoding: 'utf8', timeout: 60000 }).stdout);
  const { IMAGES } = require('../packages/cli/lib/kernel.cjs');
  const absent = run({});
  assert.equal(absent.code, 'KERNEL_CACHED_IMAGE_REQUIRED');
  assert.deepEqual(absent.detail, { image: IMAGES.node.tag, ref: IMAGES.node.ref, pinned: Object.values(IMAGES).map(image => image.ref) });
  const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
  const said = describeKernelError(absent.code, absent.detail);
  assert.ok(said.message.includes(IMAGES.node.ref), said.message);
  for (const image of Object.values(IMAGES)) assert.ok(said.next.includes(image.ref), image.tag);
  assert.match(said.next, /secvelope setup/);
  assert.match(said.next, /docs\/kernel-offline\.md/);
  assert.equal(run({ FAKE_INSPECT: 'other' }).code, 'KERNEL_IMAGE_ID_INVALID', 'the digest check is not relaxed');
});
