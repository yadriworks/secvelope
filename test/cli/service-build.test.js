// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The local service reports the build it runs (runtime.json and /health), so an upgrade or a git
// pull reaches the gate: a client of another build replaces a running service before it asks for a
// decision. Every fixture lives under os.tmpdir(), and every service a test starts is stopped in t.after.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const service = require('../../packages/cli/lib/service.cjs');
const { buildId, computeBuildId, BUILD_PATTERN } = require('../../packages/cli/lib/build-id.cjs');
const root = path.resolve(__dirname, '../..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const READ = JSON.stringify({ tool: 'read', path: 'README.md' });

function spawnRun(args, { bin = cli, input = '', env = {}, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [bin, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
// One generic tool call through secvelope check, from the given CLI.
const check = (project, bin = cli) => spawnRun(['check', '--project', project, '--json'], { bin, input: READ });
// One Claude Code PreToolUse call through the hook.
function hook(project, bin = cli) {
  const payload = { session_id: crypto.randomUUID(), cwd: project, hook_event_name: 'PreToolUse', tool_name: 'Read',
    tool_input: { file_path: path.join(project, 'README.md') }, tool_use_id: `toolu_${crypto.randomBytes(8).toString('hex')}` };
  return spawnRun(['gate', '--agent', 'claude', '--project', project], { bin, input: JSON.stringify(payload) });
}
// A zombie has exited: it runs no code and holds nothing, and secvelope stop does not wait for
// whichever process adopted the detached service to reap it (on Linux, read from /proc).
function alive(pid) {
  try { process.kill(pid, 0); } catch (error) { return error.code !== 'ESRCH'; }
  try { const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'), at = stat.lastIndexOf(')'); return !['Z', 'X'].includes(stat.slice(at + 2, at + 3)); }
  catch (_) { return true; }
}

function tempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function write(file, text) { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); }
async function makeProject(t, { pids = new Set() } = {}) {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-build-')));
  // One cleanup, in this order: whatever build serves the project is stopped (/stop takes no build),
  // any process a test recorded is gone, and only then is the project removed.
  t.after(async () => {
    await spawnRun(['stop', '--project', project, '--json']).catch(() => {});
    for (const pid of pids) if (alive(pid)) { try { process.kill(pid, 'SIGKILL'); } catch (_) { /* already gone */ } }
    fs.rmSync(project, { recursive: true, force: true });
  });
  fs.writeFileSync(path.join(project, 'README.md'), '# demo\n');
  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });
  return project;
}
function runtimeFile(project) { return path.join(project, '.secvelope', 'runtime.json'); }
// Replaces runtime.json with exactly these bytes, private to this user as Secvelope writes it.
function putRuntime(project, value) {
  fs.rmSync(runtimeFile(project), { force: true });
  fs.writeFileSync(runtimeFile(project), `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
}

// A package pair laid out like packages/cli and packages/core: shipped code, plus tests, docs and
// a node_modules folder that never ship.
function fixturePackages(t) {
  const dir = tempDir(t, 'secvelope-build-tree-');
  const cli = path.join(dir, 'cli'), core = path.join(dir, 'core');
  write(path.join(cli, 'package.json'), JSON.stringify({ name: 'fixture-cli', version: '1.2.3', files: ['bin', 'lib', 'README.md'] }));
  write(path.join(cli, 'bin', 'tool.cjs'), "'use strict';\n");
  write(path.join(cli, 'lib', 'gate.cjs'), "module.exports = 'allow';\n");
  write(path.join(cli, 'lib', 'templates', 'policy.json'), '{"mode":"enforce"}\n');
  write(path.join(cli, 'lib', 'notes.md'), '# notes\n');
  write(path.join(cli, 'lib', 'node_modules', 'dep', 'index.js'), "module.exports = 1;\n");
  write(path.join(cli, 'README.md'), '# fixture\n');
  write(path.join(cli, 'test', 'gate.test.js'), "'use strict';\n");
  write(path.join(cli, 'docs', 'guide.md'), '# guide\n');
  write(path.join(core, 'package.json'), JSON.stringify({ name: 'fixture-core', version: '0.0.1', files: ['index.js', 'src/gate', 'LICENSE'] }));
  write(path.join(core, 'index.js'), "module.exports = require('./src/gate/rules.js');\n");
  write(path.join(core, 'src', 'gate', 'rules.js'), "module.exports = ['deny'];\n");
  write(path.join(core, 'src', 'draft', 'wip.js'), "module.exports = null;\n");
  write(path.join(core, 'LICENSE'), 'licence text\n');
  return { cli, core, roots: [cli, core] };
}

test('BUILD-1 buildId is stable, changes with any shipped code file, and ignores tests, docs and node_modules', async t => {
  const own = buildId();
  assert.match(own, BUILD_PATTERN);
  assert.ok(own.startsWith(`${JSON.parse(fs.readFileSync(path.join(root, 'packages/cli/package.json'), 'utf8')).version}+`), own);
  assert.equal(buildId(), own, 'cached per process');
  assert.equal(computeBuildId([path.join(root, 'packages/cli'), path.join(root, 'packages/core')]), own, 'the CLI and the core it loads');

  const tree = fixturePackages(t);
  const first = computeBuildId(tree.roots);
  assert.match(first, /^1\.2\.3\+[0-9a-f]{16}$/);
  assert.equal(computeBuildId(tree.roots), first, 'stable across calls');

  // Not shipped, or not code: tests, docs, Markdown inside a shipped folder, node_modules, licence
  // files and a core folder the files list leaves out.
  for (const [file, text] of [[path.join(tree.cli, 'test', 'gate.test.js'), "'use strict'; // changed\n"], [path.join(tree.cli, 'test', 'new.test.js'), '\n'],
    [path.join(tree.cli, 'docs', 'guide.md'), '# guide, edited\n'], [path.join(tree.cli, 'README.md'), '# fixture, edited\n'],
    [path.join(tree.cli, 'lib', 'notes.md'), '# notes, edited\n'], [path.join(tree.cli, 'lib', 'node_modules', 'dep', 'index.js'), 'module.exports = 2;\n'],
    [path.join(tree.core, 'src', 'draft', 'wip.js'), 'module.exports = 1;\n'], [path.join(tree.core, 'LICENSE'), 'other licence text\n']]) {
    write(file, text);
    assert.equal(computeBuildId(tree.roots), first, `${path.relative(path.dirname(tree.cli), file)} is not part of the build`);
  }

  // Shipped code and data: an edit, a new file, a removed file, a JSON template, the core's code.
  let previous = first;
  const changes = [
    ['an edited CLI file', () => fs.appendFileSync(path.join(tree.cli, 'lib', 'gate.cjs'), '// fixed\n')],
    ['a new CLI file', () => write(path.join(tree.cli, 'lib', 'extra.cjs'), '\n')],
    ['a removed CLI file', () => fs.rmSync(path.join(tree.cli, 'lib', 'extra.cjs'))],
    ['an edited JSON file', () => write(path.join(tree.cli, 'lib', 'templates', 'policy.json'), '{"mode":"audit"}\n')],
    ['an edited core file', () => fs.appendFileSync(path.join(tree.core, 'src', 'gate', 'rules.js'), '// fixed\n')],
    ['a new version', () => write(path.join(tree.cli, 'package.json'), JSON.stringify({ name: 'fixture-cli', version: '1.2.4', files: ['bin', 'lib', 'README.md'] }))],
  ];
  for (const [label, change] of changes) {
    change();
    const next = computeBuildId(tree.roots);
    assert.notEqual(next, previous, `${label} changes the build`);
    previous = next;
  }
  assert.ok(previous.startsWith('1.2.4+'), previous);

  // npm extracts every file with one fixed mtime: a file rewritten with the same size and the same
  // mtime still changes the build, through its ctime.
  const rules = path.join(tree.core, 'src', 'gate', 'rules.js'), npmTime = new Date('1985-10-26T08:15:00Z');
  const text = fs.readFileSync(rules, 'utf8');
  fs.utimesSync(rules, npmTime, npmTime);
  const before = fs.statSync(rules), extracted = computeBuildId(tree.roots);
  await sleep(30);
  fs.writeFileSync(rules, text.replace('deny', 'DENY'));
  fs.utimesSync(rules, npmTime, npmTime);
  assert.equal(fs.statSync(rules).size, before.size);
  assert.equal(fs.statSync(rules).mtimeMs, before.mtimeMs);
  assert.notEqual(computeBuildId(tree.roots), extracted, 'same size and mtime, new contents');

  // A package that cannot be read fails closed with a code that has a sentence.
  assert.throws(() => computeBuildId([path.join(tree.cli, 'missing')]), { code: 'SECVELOPE_BUILD_UNREADABLE' });
  write(path.join(tree.cli, 'package.json'), '{"name":"fixture-cli","version":"1.2.4"}');
  assert.throws(() => computeBuildId(tree.roots), { code: 'SECVELOPE_BUILD_UNREADABLE' }, 'a manifest without a files list');
});

test('BUILD-2 runtime.json (format 2) and /health carry the build; a format 1 file reads as an unknown build', async t => {
  const project = await makeProject(t);
  const running = await service.startService(project);
  t.after(() => running.close());
  const raw = JSON.parse(fs.readFileSync(runtimeFile(project), 'utf8'));
  assert.deepEqual(Object.keys(raw).sort(), ['bootId', 'build', 'enrollmentId', 'owner', 'pid', 'port', 'token', 'version']);
  assert.equal(raw.version, 2);
  assert.equal(raw.build, buildId());
  const runtime = await state.readRuntime(project);
  assert.equal(runtime.build, buildId());
  const health = await service.requestService(project, '/health');
  assert.equal(health.bootId, running.bootId);
  assert.equal(health.build, buildId());
  assert.ok(Number.isSafeInteger(health.uptimeMs) && health.uptimeMs >= 0, String(health.uptimeMs));
  await sleep(60);
  assert.ok((await service.requestService(project, '/health')).uptimeMs >= health.uptimeMs + 50, 'uptime grows');

  // The same boot described by a format 1 file: it reads, with build null. A service that reports a
  // build is never what a format 1 file describes, so /health refuses that pairing.
  const formatOne = { version: 1, owner: raw.owner, enrollmentId: raw.enrollmentId, port: raw.port, pid: raw.pid, bootId: raw.bootId, token: raw.token };
  putRuntime(project, formatOne);
  assert.deepEqual(await state.readRuntime(project), { ...formatOne, build: null });
  await assert.rejects(service.requestService(project, '/health'), { code: 'SECVELOPE_SERVICE_IDENTITY_MISMATCH' });
  // And a format 2 file naming another build than the one the service reports.
  putRuntime(project, { ...raw, build: '0.1.0+0000000000000000' });
  await assert.rejects(service.requestService(project, '/health'), { code: 'SECVELOPE_SERVICE_IDENTITY_MISMATCH' });

  // Each format is still a closed set of keys with checked values.
  for (const [label, value] of [
    ['format 1 with a build', { ...formatOne, build: raw.build }],
    ['format 2 without a build', { ...formatOne, version: 2 }],
    ['format 2 with a null build', { ...raw, build: null }],
    ['format 2 with a malformed build', { ...raw, build: 'latest' }],
    ['format 2 with a build of the wrong shape', { ...raw, build: `${raw.build}0` }],
    ['an unknown key', { ...raw, startedAt: 1 }],
    ['an unknown key in format 1', { ...formatOne, note: 'x' }],
    ['an unknown format', { ...raw, version: 3 }],
    ['a bad port', { ...raw, port: 0 }],
  ]) {
    putRuntime(project, value);
    await assert.rejects(state.readRuntime(project), { code: 'SECVELOPE_RUNTIME_INVALID' }, label);
  }
  // The service's own record back in place, so close() clears it by bootId.
  putRuntime(project, raw);
  await running.close();
  assert.equal(await state.readRuntime(project), null);
  // A record written without a build carries this process's build.
  const written = await state.writeRuntime(project, { port: 1, pid: process.pid, bootId: crypto.randomUUID(), token: 'a'.repeat(64) });
  assert.equal(written.version, 2);
  assert.equal(written.build, buildId());
  await state.clearRuntime(project, written.bootId);
});

// Another build of this same CLI: the shipped files of both packages copied as an npm install lays
// them out (the core bundled under the CLI's node_modules). Copying gives every file a new mtime and
// ctime, so the copy is a different build that runs the same code. No test-only switch is involved.
function otherBuild(t) {
  const dir = tempDir(t, 'secvelope-build-copy-');
  const cliDir = path.join(dir, 'secvelope-cli'), coreDir = path.join(cliDir, 'node_modules', '@yadriworks', 'secvelope-core');
  for (const [from, to] of [[path.join(root, 'packages/cli'), cliDir], [path.join(root, 'packages/core'), coreDir]]) {
    const manifest = JSON.parse(fs.readFileSync(path.join(from, 'package.json'), 'utf8'));
    for (const entry of ['package.json', ...manifest.files]) {
      if (fs.existsSync(path.join(from, entry))) fs.cpSync(path.join(from, entry), path.join(to, entry), { recursive: true });
    }
  }
  // CopyFile may preserve the size and both timestamps on Windows.
  fs.appendFileSync(path.join(cliDir, 'package.json'), '\n');
  const build = computeBuildId([cliDir, coreDir]);
  assert.notEqual(build, buildId());
  return { bin: path.join(cliDir, 'bin', 'secvelope.cjs'), build };
}

// A stand-in for a running service that a client of this build must replace, speaking the service's
// wire protocol and writing runtime.json as a service does. 'format-1': a service from before builds
// were reported (runtime format 1, /health without build); /stop removes its record and exits.
// 'respawn': a service of another build that, when stopped, is at once followed by another fresh
// service of that build (another client's start won the race), so the client's one restart still
// finds a mismatch. It prints every authenticated request it receives. Like every release of the
// service, it holds service.lock (the shape the first release wrote) for the boot it publishes, and
// writes the lock before runtime.json: a client never asks a record the lock does not name.
const FAKE_SERVICE = `
'use strict';
const http = require('node:http'), fs = require('node:fs'), crypto = require('node:crypto');
const [stateDir, enrollmentId, streamId, mode] = process.argv.slice(1);
const file = stateDir + '/runtime.json', lock = stateDir + '/service.lock';
let boot = { bootId: crypto.randomUUID(), token: crypto.randomBytes(32).toString('hex'), build: mode === 'format-1' ? null : '0.0.0+0123456789abcdef', at: Date.now() };
function publish() {
  const held = lock + '.' + crypto.randomUUID() + '.tmp';
  fs.writeFileSync(held, JSON.stringify({ version: 1, owner: 'secvelope-cli', enrollmentId, bootId: boot.bootId, pid: process.pid }) + '\\n', { mode: 0o600, flag: 'wx' });
  fs.renameSync(held, lock);
  const record = { version: boot.build === null ? 1 : 2, owner: 'secvelope-cli', enrollmentId, ...(boot.build === null ? {} : { build: boot.build }),
    port: server.address().port, pid: process.pid, bootId: boot.bootId, token: boot.token };
  const temporary = file + '.' + crypto.randomUUID() + '.tmp';
  fs.writeFileSync(temporary, JSON.stringify(record) + '\\n', { mode: 0o600, flag: 'wx' });
  fs.renameSync(temporary, file);
}
const server = http.createServer((request, response) => {
  const send = (code, body, then) => { response.writeHead(code, { 'content-type': 'application/json' }); response.end(JSON.stringify(body) + '\\n', then); };
  if (request.headers.authorization !== 'Bearer ' + boot.token) return send(401, { error: 'SECVELOPE_AUTH_REQUIRED' });
  process.stdout.write(request.method + ' ' + request.url + '\\n');
  if (request.url === '/health') return send(200, { ready: true, bootId: boot.bootId, enrollmentId, streamId, ...(boot.build === null ? {} : { build: boot.build, uptimeMs: Date.now() - boot.at }) });
  if (request.url === '/stop') {
    const stopped = boot.bootId;
    if (mode === 'format-1') { fs.rmSync(lock, { force: true }); fs.rmSync(file, { force: true }); return send(200, { stopping: true, bootId: stopped }, () => process.exit(0)); }
    boot = { ...boot, bootId: crypto.randomUUID(), at: Date.now() }; publish();
    return send(200, { stopping: true, bootId: stopped });
  }
  send(503, { error: 'SECVELOPE_SERVICE_UNAVAILABLE' });
});
server.listen(0, '127.0.0.1', () => { publish(); process.stdout.write('ready\\n'); });
`;
async function fakeService(t, project, mode) {
  const loaded = await state.loadState(project);
  const child = spawn(process.execPath, ['-e', FAKE_SERVICE, loaded.stateDir, loaded.config.enrollmentId, loaded.config.streamId, mode], { stdio: ['ignore', 'pipe', 'pipe'] });
  const exited = new Promise(resolve => child.once('exit', code => resolve(code)));
  t.after(async () => { if (child.exitCode === null && child.signalCode === null) { child.kill('SIGKILL'); await exited; } });
  let stdout = '', stderr = '';
  child.stderr.on('data', data => { stderr += data; });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', data => { stdout += data; if (stdout.startsWith('ready\n')) resolve(); });
    exited.then(code => reject(new Error(`the fake service exited with ${code}: ${stderr}`)));
  });
  return { pid: child.pid, exited, requests: () => stdout.split('\n').slice(1).filter(Boolean) };
}

test('BUILD-3 a client of another build stops the running service and decides with a fresh one of its own build', async t => {
  const pids = new Set(), project = await makeProject(t, { pids }), other = otherBuild(t);
  // The service the other build starts, the way a check or the hook starts it.
  const first = await check(project, other.bin);
  assert.equal(first.code, 0, first.stderr);
  const old = await state.readRuntime(project);
  pids.add(old.pid);
  assert.equal(old.build, other.build);
  assert.equal((await service.requestService(project, '/health')).build, other.build);
  // A decision is never asked of it by this build.
  await assert.rejects(service.requestService(project, '/evaluate', { method: 'POST', body: {} }), { code: 'SECVELOPE_SERVICE_BUILD_MISMATCH' });

  await sleep(service.REPLACE_MIN_AGE_MS + 250);
  const replacing = Date.now();
  const second = await check(project);
  t.diagnostic(`a check that replaced the service took ${Date.now() - replacing} ms`);
  assert.equal(second.code, 0, second.stderr);
  const answer = JSON.parse(second.stdout);
  assert.equal(answer.decision, 'allow');
  const fresh = await state.readRuntime(project);
  pids.add(fresh.pid);
  assert.equal(fresh.build, buildId());
  assert.notEqual(fresh.bootId, old.bootId);
  assert.notEqual(fresh.pid, old.pid);
  assert.equal(alive(old.pid), false, 'the old service exited');
  assert.equal((await service.requestService(project, '/health')).build, buildId());
  assert.equal((await state.findDecision(project, answer.decisionId)).decisionId, answer.decisionId, 'the decision has its receipt');
  // The service now runs this build: the next call reuses it.
  assert.equal((await check(project)).code, 0);
  assert.equal((await state.readRuntime(project)).bootId, fresh.bootId);
});

test('BUILD-3 one restart per call: a fresh service that still reports another build denies the call, without a second restart', async t => {
  const project = await makeProject(t);
  const fake = await fakeService(t, project, 'respawn');
  await sleep(service.REPLACE_MIN_AGE_MS + 250);
  const started = Date.now();
  const result = await check(project);
  t.diagnostic(`a check refused after one restart took ${Date.now() - started} ms`);
  assert.equal(result.code, 2, result.stdout + result.stderr);
  const answer = JSON.parse(result.stdout);
  assert.equal(answer.code, 'SECVELOPE_SERVICE_BUILD_MISMATCH');
  assert.match(answer.reason, /^secvelope blocked read README\.md: the local gate runs a different Secvelope build and was not replaced by one of this build, so the call was not checked \(SECVELOPE_SERVICE_BUILD_MISMATCH\)\. Tell the user to run secvelope status\.$/);
  // One probe, one stop, one probe of the service that followed; never a decision, never a second stop.
  assert.deepEqual(fake.requests(), ['GET /health', 'POST /stop', 'GET /health']);
  assert.equal((await state.readRuntime(project)).pid, fake.pid);
});

test('BUILD-4 a service from before builds were reported (runtime format 1) is replaced at once and never asked for a decision', async t => {
  const pids = new Set(), project = await makeProject(t, { pids });
  const fake = await fakeService(t, project, 'format-1');
  const old = await state.readRuntime(project);
  assert.equal(old.version, 1);
  assert.equal(old.build, null);
  assert.equal(old.pid, fake.pid);
  // The Claude Code hook path; the old service has just started, which does not matter for an unknown build.
  const started = Date.now();
  const result = await hook(project);
  t.diagnostic(`a hook call that replaced the service took ${Date.now() - started} ms`);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.equal(result.stdout, '');
  assert.equal(result.stderr, '');
  const fresh = await state.readRuntime(project);
  pids.add(fresh.pid);
  assert.equal(fresh.version, 2);
  assert.equal(fresh.build, buildId());
  assert.notEqual(fresh.bootId, old.bootId);
  assert.notEqual(fresh.pid, old.pid);
  assert.equal(await fake.exited, 0);
  assert.equal(alive(old.pid), false);
  assert.deepEqual(fake.requests(), ['GET /health', 'POST /stop']);
});

test('BUILD-5 a fresh service of another build is not replaced within the minimum age; the call is denied as recoverable', async t => {
  // The rule itself.
  const mine = '0.1.0+1111111111111111', theirs = '0.1.0+2222222222222222';
  assert.equal(service.REPLACE_MIN_AGE_MS, 2000);
  for (const [health, expected] of [
    [{ build: mine, uptimeMs: 0 }, 'keep'], [{ build: mine }, 'keep'],
    [{}, 'replace'], [{ build: undefined, uptimeMs: 0 }, 'replace'], [{ build: null }, 'replace'],
    [{ build: theirs, uptimeMs: 0 }, 'busy'], [{ build: theirs, uptimeMs: 1999 }, 'busy'], [{ build: theirs }, 'busy'], [{ build: theirs, uptimeMs: '5000' }, 'busy'],
    [{ build: theirs, uptimeMs: 2000 }, 'replace'], [{ build: theirs, uptimeMs: 86400000 }, 'replace'],
  ]) assert.equal(service.replacement(health, mine), expected, JSON.stringify(health));
  assert.equal(service.replacement({ build: theirs, uptimeMs: 2000 }, mine, { minAgeMs: 5000 }), 'busy');

  // End to end: a service of this build has just started; a client of another build is refused.
  const pids = new Set(), project = await makeProject(t, { pids }), other = otherBuild(t);
  let fresh;
  for (let attempt = 1; ; attempt += 1) {
    await spawnRun(['stop', '--project', project, '--json']).catch(() => {});
    const started = Date.now();
    assert.equal((await check(project)).code, 0);
    fresh = await state.readRuntime(project);
    pids.add(fresh.pid);
    const refused = await check(project, other.bin);
    // The service is younger than the time since its start began; only a refusal inside that window
    // is conclusive. A machine too slow to finish both calls in 2 s tries again.
    if (refused.code === 0 && Date.now() - started >= service.REPLACE_MIN_AGE_MS && attempt < 3) { t.diagnostic(`attempt ${attempt} took ${Date.now() - started} ms`); continue; }
    assert.equal(refused.code, 2, refused.stdout + refused.stderr);
    const answer = JSON.parse(refused.stdout);
    assert.equal(answer.decision, 'deny');
    assert.equal(answer.code, 'SECVELOPE_SERVICE_BUILD_BUSY');
    assert.match(answer.reason, /\(SECVELOPE_SERVICE_BUILD_BUSY\)\. Retry it in a few seconds; if this keeps happening, tell the user to run secvelope status\.$/);
    break;
  }
  const kept = await state.readRuntime(project);
  assert.equal(kept.bootId, fresh.bootId, 'the fresh service was left running');
  assert.equal(alive(fresh.pid), true);

  // Once it is older than the minimum age, the same client replaces it.
  await sleep(service.REPLACE_MIN_AGE_MS + 250);
  const replaced = await check(project, other.bin);
  assert.equal(replaced.code, 0, replaced.stdout + replaced.stderr);
  const now = await state.readRuntime(project);
  pids.add(now.pid);
  assert.equal(now.build, other.build);
  assert.notEqual(now.bootId, fresh.bootId);
  assert.equal(alive(fresh.pid), false);
});

test('BUILD-6 secvelope status shows the service build and whether it matches the CLI, and replaces nothing', async t => {
  const project = await makeProject(t), other = otherBuild(t);
  const status = async (bin = cli, json = true) => {
    const result = await spawnRun(['status', '--project', project, ...(json ? ['--json'] : [])], { bin, env: { NO_COLOR: '1' } });
    assert.equal(result.code, 0, result.stderr);
    return json ? JSON.parse(result.stdout) : result.stdout;
  };
  const builds = body => ({ service: body.service, cliBuild: body.cliBuild, serviceBuild: body.serviceBuild, serviceBuildMatches: body.serviceBuildMatches });

  assert.deepEqual(builds(await status()), { service: 'stopped', cliBuild: buildId(), serviceBuild: null, serviceBuildMatches: null });
  assert.equal((await check(project)).code, 0);
  const runtime = await state.readRuntime(project);
  assert.deepEqual(builds(await status()), { service: 'ready', cliBuild: buildId(), serviceBuild: buildId(), serviceBuildMatches: true });
  assert.ok((await status(cli, false)).includes(`  service     ready at http://127.0.0.1:${runtime.port}, build ${buildId()} (the same as this CLI)\n`));

  // Seen from the other build: a mismatch, reported and left running.
  assert.deepEqual(builds(await status(other.bin)), { service: 'ready', cliBuild: other.build, serviceBuild: buildId(), serviceBuildMatches: false });
  assert.ok((await status(other.bin, false)).includes(`  service     ready at http://127.0.0.1:${runtime.port}, build ${buildId()}, not this CLI's ${other.build}: the next checked tool call or secvelope init replaces it\n`));
  assert.equal((await state.readRuntime(project)).bootId, runtime.bootId);

  // A service from before builds were reported: its build is unknown, which never matches.
  assert.equal((await spawnRun(['stop', '--project', project, '--json'])).code, 0);
  const fake = await fakeService(t, project, 'format-1');
  assert.deepEqual(builds(await status()), { service: 'ready', cliBuild: buildId(), serviceBuild: null, serviceBuildMatches: false });
  assert.ok((await status(cli, false)).includes(`, build unknown (an older Secvelope started it), not this CLI's ${buildId()}: the next checked tool call or secvelope init replaces it\n`));
  assert.deepEqual(fake.requests(), ['GET /health', 'GET /health']);
});
