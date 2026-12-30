// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const { makeEmitter } = require('../../packages/cli/lib/events.cjs');
const runs = require('../../packages/cli/lib/runs.cjs');
const kernel = require('../../packages/cli/lib/kernel.cjs');

const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');

function command(args, { input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '' }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
async function project(t, { mode = 'enforce' } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-runs-')));
  t.after(async () => { await command(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  await state.initialize(root, { mode });
  return root;
}
function runsDirOf(root) { const dir = path.join(root, '.secvelope', 'runs'); fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); return dir; }
const KERNEL_INFO = { abi: 4, restricted: true, qualified: false, backend: 'colima-container-landlock', network: 'container-none' };
function writeReport(runsDir, runId, fields) {
  const report = { at: new Date().toISOString(), runId, policySource: 'local', policySha256: 'a'.repeat(64), exitCode: null, signal: null, kernel: KERNEL_INFO, ...fields };
  fs.writeFileSync(path.join(runsDir, `${runId}.json`), JSON.stringify(report), { mode: 0o600 });
  return report;
}
function writeEvents(runsDir, runId, build) {
  const file = path.join(runsDir, `${runId}.ndjson`);
  const emit = makeEmitter(file, { runId, policySha256: 'a'.repeat(64), policySource: 'local' });
  build(emit);
  return file;
}
function newRunId() { return crypto.randomBytes(16).toString('hex'); }
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

// ── 1. list ──────────────────────────────────────────────────────────────

test('runs: lists kernel runs newest first with the right per-run flags', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const idA = newRunId(), idB = newRunId(), idC = newRunId(), idD = newRunId();
  writeEvents(runsDir, idA, emit => { emit('workload.stdout', { text: 'hello\n' }); emit('run.finished', { exitCode: 0, signal: null, kernel: KERNEL_INFO }); });
  writeReport(runsDir, idA, { exitCode: 0 });
  await sleep(10);
  writeEvents(runsDir, idB, emit => {
    emit('workload.stderr', { text: "Error: EACCES: permission denied, open '.env'\n" });
    emit('workload.stderr', { text: "PermissionError: [Errno 30] Read-only file system: 'x'\n" });
    emit('workload.stdout', { text: 'ok\n' });
    emit('run.finished', { exitCode: 1, signal: null, kernel: KERNEL_INFO });
  });
  writeReport(runsDir, idB, { exitCode: 1 });
  await sleep(10);
  writeReport(runsDir, idC, { exitCode: 0 }); // .json only
  await sleep(10);
  writeEvents(runsDir, idD, emit => { emit('workload.stdout', { text: 'still going\n' }); }); // .ndjson only, no run.finished

  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(listed.code, 0, listed.stderr);
  const view = JSON.parse(listed.stdout);
  const byId = id => view.runs.find(run => run.runId === id);
  assert.deepEqual([byId(idB).exitCode, byId(idB).inferredKernelBlocks], [1, 2]);
  assert.deepEqual([byId(idC).exitCode, byId(idC).inferredKernelBlocks, byId(idC).eventsRecorded], [0, null, false]);
  assert.deepEqual([byId(idD).exitCode, byId(idD).complete], [null, false]);
  // Newest first: D was written last, then C, then B, then A.
  const order = view.runs.map(run => run.runId).filter(id => [idA, idB, idC, idD].includes(id));
  assert.deepEqual(order, [idD, idC, idB, idA]);
  // should-fix: the scope of the gate-history read (all vs. the newest few
  // segments) is carried into the view, not silently dropped.
  assert.equal(view.gateHistoryScope, 'all');

  const human = await command(['runs', '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  assert.match(human.stdout, /2 lines mention EACCES\/EPERM\/EROFS/);
  assert.match(human.stdout, /events not recorded here/);
  assert.match(human.stdout, /no finish recorded/);
});

// ── 2. show a kernel run ─────────────────────────────────────────────────

test('runs show <run id prefix>: renders the ruleset, the redacted output and the inference caveat', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const runId = newRunId();
  writeEvents(runsDir, runId, emit => {
    emit('kernel.ruleset', { rules: ['r\t/workspace/README.md', 'c\t/workspace/drafts', 'd\t/workspace/drafts'], entriesExamined: 11, creation: 'safe-subtrees', writableFiles: 0, creationRoots: 1 });
    emit('workload.stderr', { text: "Error: EACCES: permission denied, open '.env'\n" });
    emit('workload.stderr', { text: "PermissionError: [Errno 30] Read-only file system: 'x'\n" });
    emit('run.finished', { exitCode: 1, signal: null, kernel: KERNEL_INFO });
  });
  writeReport(runsDir, runId, { exitCode: 1 });

  const human = await command(['runs', 'show', runId.slice(0, 8), '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  assert.match(human.stdout, /permission error hint \(inferred\)/);
  assert.match(human.stdout, /EACCES: permission denied, open '\.env'/);
  assert.match(human.stdout, /Landlock does not report denied access/);
  assert.match(human.stdout, /read\s+README\.md/);
  assert.match(human.stdout, /finished {2}exit 1/);
  assert.match(human.stdout, /No tool-call session is linked to this run/);

  const asJson = await command(['runs', 'show', runId.slice(0, 8), '--project', root, '--json']);
  assert.equal(asJson.code, 0, asJson.stderr);
  const view = JSON.parse(asJson.stdout);
  assert.equal(view.inferredKernelBlocks.length, 2);
  assert.equal(view.deniedPathsObservable, false);
});

// ── 3. id resolution ─────────────────────────────────────────────────────

test('runs show: ambiguous prefixes, unknown ids and bad usage are refused by name', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const shared = 'ab12cd';
  const idOne = `${shared}${'1'.repeat(26)}`, idTwo = `${shared}${'2'.repeat(26)}`;
  writeReport(runsDir, idOne, { exitCode: 0 });
  writeReport(runsDir, idTwo, { exitCode: 0 });

  const ambiguous = await command(['runs', 'show', shared, '--project', root, '--json']);
  assert.equal(ambiguous.code, 1);
  assert.equal(JSON.parse(ambiguous.stderr).error, 'E_RUN_ID_AMBIGUOUS');

  const unknownHex = await command(['runs', 'show', 'deadbeefdeadbeef', '--project', root, '--json']);
  assert.equal(unknownHex.code, 1);
  assert.equal(JSON.parse(unknownHex.stderr).error, 'E_RUN_NOT_FOUND');

  const unknownSession = await command(['runs', 'show', 'no-such-session', '--project', root, '--json']);
  assert.equal(unknownSession.code, 1);
  assert.equal(JSON.parse(unknownSession.stderr).error, 'E_RUN_NOT_FOUND');

  const traversal = await command(['runs', 'show', '../../etc', '--project', root, '--json']);
  assert.equal(traversal.code, 1);
  assert.equal(JSON.parse(traversal.stderr).error, 'E_USAGE');

  const extra = await command(['runs', 'extra', '--project', root, '--json']);
  assert.equal(extra.code, 1);
  assert.equal(JSON.parse(extra.stderr).error, 'E_USAGE');

  // should-fix: an empty id (easy to produce from an unset script variable)
  // must be refused, not silently treated as "no id" and print the whole list.
  const empty = await command(['runs', 'show', '', '--project', root, '--json']);
  assert.equal(empty.code, 1);
  assert.equal(JSON.parse(empty.stderr).error, 'E_USAGE');
});

// ── 4. gate sessions from receipts, no service running ──────────────────

test('runs / runs show: gate sessions come from signed receipts alone, honestly labelled', async t => {
  const root = await project(t);
  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(listed.code, 0, listed.stderr);
  const view = JSON.parse(listed.stdout);
  const synthetic = view.sessions.find(session => session.sessionId === 'secvelope-synthetic-self-test');
  assert.deepEqual([synthetic.decisions, synthetic.blocked, synthetic.selfTest], [3, 2, true]);

  const shown = await command(['runs', 'show', 'secvelope-synthetic-self-test', '--project', root]);
  assert.equal(shown.code, 0, shown.stderr);
  assert.match(shown.stdout, /blocked by gate: PATH_READDENY/);
  assert.match(shown.stdout, /R-readDeny-/);
  assert.match(shown.stdout, /"\*\*\/\.env"/);
  assert.match(shown.stdout, /BASH_DENY/);

  const auditRoot = await project(t, { mode: 'audit' });
  const auditShown = await command(['runs', 'show', 'secvelope-synthetic-self-test', '--project', auditRoot]);
  assert.equal(auditShown.code, 0, auditShown.stderr);
  assert.match(auditShown.stdout, /would be blocked \(audit mode: allowed\)/);

  // Changing the policy after the fact must not keep showing a pattern that
  // may no longer describe the rule that fired.
  const policyFile = path.join(root, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.toolActions.bash.deny = policy.toolActions.bash.deny.filter(pattern => pattern !== 'sudo *');
  fs.writeFileSync(policyFile, JSON.stringify(policy));
  const afterChange = await command(['runs', 'show', 'secvelope-synthetic-self-test', '--project', root]);
  assert.equal(afterChange.code, 0, afterChange.stderr);
  assert.match(afterChange.stdout, /\(policy has changed since\)/);
});

// ── 4b. must-fix: enforce-mode advisory decisions are not "audit mode" ────

test('renderSession: an enforce-mode advisory decision reads "recorded, not blocked", never "audit mode"', () => {
  const record = { sessionId: 'sess', toolName: 'Bash', occurredAt: new Date().toISOString(), mode: 'enforce',
    originalDecision: 'deny', effectiveDecision: 'allow', reasonCodes: ['SUBPROCESS_AUDIT'], ruleId: null, policyPointer: null, policyDigest: 'x' };
  const view = { sessionId: 'sess', decisions: [record], blocked: 0, wouldBlock: 1, selfTest: false, currentPolicy: {}, currentPolicyDigest: 'x' };
  const rendered = runs.renderSession(view);
  assert.match(rendered, /recorded, not blocked \(advisory: SUBPROCESS_AUDIT\)/);
  assert.doesNotMatch(rendered, /audit mode/);
});

// ── 4c. should-fix: the kernel report's reportPath never prints an absolute home path ──

test('runs show <run>: --json replaces the kernel report path\'s home prefix with ~', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const runId = newRunId();
  const home = os.homedir();
  const reportPath = path.join(home, '.secvelope', 'native', 'launch-deadbeef', 'report.json');
  writeReport(runsDir, runId, { exitCode: 0, kernel: { ...KERNEL_INFO, reportPath } });

  const result = await command(['runs', 'show', runId.slice(0, 8), '--project', root, '--json']);
  assert.equal(result.code, 0, result.stderr);
  const view = JSON.parse(result.stdout);
  assert.match(view.report.kernel.reportPath, /^~/);
  assert.equal(JSON.stringify(view).includes(home), false);
});

// ── 4d. should-fix: a gate-history read failure is named, not mistaken for "not found" ──

test('runs show <session>: a gate-history read failure is refused by its own code, not E_RUN_NOT_FOUND', async t => {
  const root = await project(t);
  await command(['stop', '--project', root, '--json']).catch(() => {});
  // Corrupt only the signing keys (readGateDecisions fails), leaving the rest
  // of .secvelope/store intact so state.loadState itself still succeeds: the
  // failure under test is specifically the gate-history read, not a broken project.
  fs.rmSync(path.join(root, '.secvelope', 'store', 'keys'), { recursive: true, force: true });
  const result = await command(['runs', 'show', 'some-session-name', '--project', root, '--json']);
  assert.equal(result.code, 1);
  const body = JSON.parse(result.stderr);
  assert.notEqual(body.error, 'E_RUN_NOT_FOUND');
  assert.match(body.message, /gate history unavailable/);
});

// ── 5. unsafe files ───────────────────────────────────────────────────────

test('runs: a symlinked or group/world-readable run file is unreadable, and its bytes never leak', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-runs-outside-'));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  const secretFile = path.join(outside, 'secret.json');
  fs.writeFileSync(secretFile, JSON.stringify({ marker: 'SYNTHETIC_OUTSIDE_BYTES' }));
  const linkedId = newRunId();
  fs.symlinkSync(secretFile, path.join(runsDir, `${linkedId}.json`));

  const wideId = newRunId();
  writeReport(runsDir, wideId, { exitCode: 0 });
  const unsafe = path.join(runsDir, `${wideId}.json`);
  if (process.platform === 'win32') fs.linkSync(unsafe, path.join(outside, 'alias.json'));
  else fs.chmodSync(unsafe, 0o644);

  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(listed.code, 0, listed.stderr);
  const view = JSON.parse(listed.stdout);
  const linked = view.runs.find(run => run.runId === linkedId), wide = view.runs.find(run => run.runId === wideId);
  assert.equal(linked.complete, false);
  assert.equal(wide.complete, false);
  assert.equal((listed.stdout + listed.stderr).includes('SYNTHETIC_OUTSIDE_BYTES'), false);

  const human = await command(['runs', '--project', root]);
  assert.equal(human.stdout.includes('SYNTHETIC_OUTSIDE_BYTES'), false);
  // should-fix: an unsafe run file is listed with its real cause, not the
  // generic "no finish recorded" explanation (which would be false: the file
  // was never even opened).
  assert.match(human.stdout, /unreadable \(not a private file\)/);
});

// ── 6. terminal safety ─────────────────────────────────────────────────────

test('runs show: control characters in recorded output never reach the terminal', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const runId = newRunId();
  const dangerous = `plain ${String.fromCharCode(0x9b)}31mtext\n`;
  const file = path.join(runsDir, `${runId}.ndjson`);
  const c1Rule = `r\t/workspace/name${String.fromCharCode(0x9b)}31m.txt`;
  const rulesetLine = JSON.stringify({ at: new Date().toISOString(), runId, type: 'kernel.ruleset', policySha256: 'a'.repeat(64), policySource: 'local', rules: [c1Rule], entriesExamined: 1, creation: 'off' });
  const line = JSON.stringify({ at: new Date().toISOString(), runId, type: 'workload.stdout', policySha256: 'a'.repeat(64), policySource: 'local', text: dangerous });
  fs.writeFileSync(file, `${rulesetLine}\n${line}\n`, { mode: 0o600 });
  writeReport(runsDir, runId, { exitCode: 0 });

  const human = await command(['runs', 'show', runId.slice(0, 8), '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  assert.equal(/[\u0080-\u009f]/.test(human.stdout), false);
});

// ── 7. empty ────────────────────────────────────────────────────────────

test('runs: an empty project prints the getting-started line and exits 0', async t => {
  const root = await project(t);
  assert.equal(fs.existsSync(path.join(root, '.secvelope', 'runs')), false);
  const result = await command(['runs', '--project', root]);
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /No kernel runs yet\. Start one with:/);
});

// ── unit-level: pure helpers ─────────────────────────────────────────────

test('runs: isInferredKernelBlock and printable are narrow, honest primitives', () => {
  assert.equal(runs.isInferredKernelBlock('Error: EACCES: permission denied'), true);
  assert.equal(runs.isInferredKernelBlock('Read-only file system'), true);
  assert.equal(runs.isInferredKernelBlock('ordinary output'), false);
  assert.equal(runs.printable(`a${String.fromCharCode(1)}b${String.fromCharCode(0x9b)}c`), 'a b c');
});

// note: self-test sessions must not crowd real sessions out of the newest-N window.
test('runs: summarizeSessions never lets self-test sessions push real sessions past the limit', () => {
  const records = [];
  const at = index => new Date(Date.now() - index * 1000).toISOString();
  let index = 0;
  for (let i = 0; i < 15; i += 1) records.push({ sessionId: `secvelope-self-test-${i}`, occurredAt: at(index += 1), effectiveDecision: 'allow', originalDecision: 'allow' });
  records.push({ sessionId: 'a-real-claude-session', occurredAt: at(index += 1), effectiveDecision: 'allow', originalDecision: 'allow' });
  const sessions = runs.summarizeSessions(records, { limit: 10 });
  const real = sessions.filter(session => !session.selfTest);
  assert.deepEqual(real.map(session => session.sessionId), ['a-real-claude-session']);
});

// ── honest reporting: refused launches and refused file accesses ─────────

test('runs: a refused launch is listed as refused (CODE) with its reason, never as interrupted', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const runId = newRunId();
  writeReport(runsDir, runId, { exitCode: null, kernel: undefined,
    refused: { code: 'KERNEL_SYMLINK_OUTSIDE_PROJECT', message: 'The link ".venv/bin/python" points to "/opt/homebrew/bin/python3.12", which is outside the project.', next: 'Replace it.' } });
  const human = await command(['runs', '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  const line = human.stdout.split('\n').find(l => l.includes(runId.slice(0, 12)));
  assert.match(line, /refused \(KERNEL_SYMLINK_OUTSIDE_PROJECT\)/);
  assert.match(line, /\.venv\/bin\/python/);
  assert.match(line, /\/opt\/homebrew\/bin\/python3\.12/);
  assert.doesNotMatch(line, /interrupted|still running|incomplete/);
  const shown = await command(['runs', 'show', runId.slice(0, 10), '--project', root]);
  assert.match(shown.stdout, /finished {2}refused \(KERNEL_SYMLINK_OUTSIDE_PROJECT\): .*Next: Replace it\./);
  const json = JSON.parse((await command(['runs', '--project', root, '--json'])).stdout);
  assert.equal(json.runs.find(run => run.runId === runId).refused.code, 'KERNEL_SYMLINK_OUTSIDE_PROJECT');
});

test('runs: a run whose workload hit refused file accesses is never labelled "no permission errors in output"', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const withEvents = newRunId(), reportOnly = newRunId(), epermOnly = newRunId();
  writeEvents(runsDir, withEvents, emit => {
    emit('workload.stderr', { text: "Error: EACCES: permission denied, scandir '/workspace/node_modules'\n" });
    emit('workload.stdout', { text: 'Tests: 0 passed, 0 total\n' });
    emit('run.finished', { exitCode: 0, signal: null, kernel: KERNEL_INFO });
  });
  writeReport(runsDir, withEvents, { exitCode: 0, denials: { count: 14, first: '/workspace/node_modules', signal: 'workload-output', complete: false } });
  writeReport(runsDir, reportOnly, { exitCode: 0, denials: { count: 3, first: '/workspace/.env', signal: 'workload-output', complete: false } });
  writeEvents(runsDir, epermOnly, emit => {
    emit('workload.stderr', { text: "rm: cannot remove 'dist': Operation not permitted\n" });
    emit('run.finished', { exitCode: 0, signal: null, kernel: KERNEL_INFO });
  });
  writeReport(runsDir, epermOnly, { exitCode: 0 });
  const human = await command(['runs', '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  const lineOf = id => human.stdout.split('\n').find(l => l.includes(id.slice(0, 12)));
  assert.match(lineOf(withEvents), /14 lines mention EACCES\/EPERM\/EROFS — unverified signal \(inferred; first: \/workspace\/node_modules\)/);
  assert.match(lineOf(reportOnly), /3 permission error hints in workload output \(first: \/workspace\/\.env\)/);
  assert.match(lineOf(epermOnly), /1 line mentions EACCES\/EPERM\/EROFS/);
  for (const id of [withEvents, reportOnly, epermOnly]) assert.doesNotMatch(lineOf(id), /no permission errors/);
  const shown = await command(['runs', 'show', withEvents.slice(0, 10), '--project', root]);
  assert.match(shown.stdout, /finished {2}exit 0 · 14 permission error hints in workload output \(first: \/workspace\/node_modules\) — check the output; a test runner may have run nothing/);
});

test('runs: the denial counter counts refused-access lines across chunk boundaries and names the first path', () => {
  const counter = runs.createDenialCounter();
  counter.push("Error: EACCES: permission denied, open '/workspace/node_modules/jest/bin/");
  counter.push("jest.js'\nPASS nothing\nsh: 1: cannot create /workspace/out.txt: Read-only");
  counter.push(' file system\nrm: dist: Operation not permitted\nENOENT: no such file, open \'missing.txt\'\n');
  const result = counter.result();
  assert.equal(result.count, 3);
  assert.equal(result.first, '/workspace/node_modules/jest/bin/jest.js');
  assert.equal(result.signal, 'workload-output');
  assert.equal(result.complete, false);
  assert.equal(runs.denialPhrase(result), '3 permission error hints in workload output (first: /workspace/node_modules/jest/bin/jest.js)');
  assert.equal(runs.denialPhrase({ count: 0, first: null }), null);
});

// The counter reads the raw chunk, so it masks key material itself, as the
// events stream does (maskKeys), before keeping the first refused line.
test('runs: the denial report never keeps a private key body from a refused-access line', () => {
  const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKjMzEfYyjiWA4R4ypbFYpBnEADCxRlWRe9wnjHqgoGxrb2VFtHgHDzOkUhqtMGpbCyv7cOBJwmR8KjTbkcDbcR';
  const counter = runs.createDenialCounter();
  counter.push(`EACCES: permission denied, read -----BEGIN PRIVATE KEY----- ${body} -----END PRIVATE KEY-----\n`);
  const result = counter.result();
  assert.equal(result.count, 1);
  assert.match(result.firstLine, /^EACCES: permission denied, read /);
  assert.doesNotMatch(JSON.stringify(result), /MIIEvQIBADANBgkqhkiG9w0BAQEFAASC|9Us8cKjMzEfYyjiWA4R4ypbFYpB/);
});

test('runs: the denial report never carries a secret the events stream redacts', async t => {
  const counter = runs.createDenialCounter();
  counter.push("EACCES: permission denied, open 'AKIAIOSFODNN7EXAMPLE'\n");
  counter.push('EPERM "password=hunter2hunter2"\n');
  const result = counter.result();
  assert.equal(result.count, 2);
  assert.equal(result.first, null);
  assert.doesNotMatch(JSON.stringify(result), /AKIAIOSFODNN7EXAMPLE|hunter2hunter2/);
  assert.doesNotMatch(runs.denialPhrase(result), /AKIAIOSFODNN7EXAMPLE|hunter2hunter2/);
  const pathy = runs.countDeniedLines(["EACCES: permission denied, open 'config/.env'\n"]);
  assert.equal(pathy.first, 'config/.env');
  const named = runs.countDeniedLines(["EACCES: permission denied, open 'package.json'\n"]);
  assert.equal(named.first, 'package.json');
  const keyPath = runs.countDeniedLines(["EACCES: permission denied, open '/workspace/AKIAIOSFODNN7EXAMPLE'\n"]);
  assert.match(keyPath.first, /^\/workspace\//);
  assert.doesNotMatch(keyPath.first, /AKIAIOSFODNN7EXAMPLE/);
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const leaky = newRunId();
  writeReport(runsDir, leaky, { exitCode: 0, denials: { count: 2, first: 'password=hunter2hunter2 AKIAIOSFODNN7EXAMPLE', signal: 'workload-output', complete: false } });
  const human = await command(['runs', '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  const line = human.stdout.split('\n').find(l => l.includes(leaky.slice(0, 12)));
  assert.match(line, /2 permission error hints in workload output/);
  assert.doesNotMatch(line, /AKIAIOSFODNN7EXAMPLE|hunter2hunter2/);
});

// ── a missing report: run.finished carries the refusal and the count ──────

const EVENTS_REFUSAL = 'No run report was written; the events stream recorded this refusal code.';

test('runs: R1 an events-only refused run is listed and shown with the refusal code from run.finished', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const runId = newRunId();
  writeEvents(runsDir, runId, emit => {
    emit('kernel.ruleset', { rules: ['r\t/workspace/README.md'], entriesExamined: 1, creation: 'existing-files-only' });
    emit('run.finished', { exitCode: null, signal: null, refused: { code: 'KERNEL_REPORT_INVALID' } });
  });
  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(listed.code, 0, listed.stderr);
  assert.equal(JSON.parse(listed.stdout).runs.find(run => run.runId === runId).refused?.code, 'KERNEL_REPORT_INVALID');
  const human = await command(['runs', '--project', root]);
  assert.equal(human.code, 0, human.stderr);
  const line = human.stdout.split('\n').find(l => l.includes(runId.slice(0, 12)));
  assert.match(line, /refused \(KERNEL_REPORT_INVALID\)/);
  assert.ok(line.includes(EVENTS_REFUSAL), line);
  const shown = await command(['runs', 'show', runId.slice(0, 10), '--project', root]);
  assert.equal(shown.code, 0, shown.stderr);
  assert.ok(shown.stdout.split('\n').includes(`  finished  refused (KERNEL_REPORT_INVALID): ${EVENTS_REFUSAL}`), shown.stdout);
});

test('runs: R2 without a report the run.finished denial count is used; a readable report still wins', async t => {
  const root = await project(t);
  const runsDir = runsDirOf(root);
  const twoLines = emit => {
    emit('workload.stderr', { text: "Error: EACCES: permission denied, open '/workspace/.env'\n" });
    emit('workload.stdout', { text: 'cat: b.txt: Permission denied\n' });
  };
  const fromEvent = newRunId(), reportWins = newRunId(), neither = newRunId();
  const denials = { count: 4, first: `password=hunter2hunter2 /workspace/a${String.fromCharCode(0x9b)}31m.txt`, signal: 'workload-output', complete: false };
  writeEvents(runsDir, fromEvent, emit => { twoLines(emit); emit('run.finished', { exitCode: 0, signal: null, kernel: KERNEL_INFO, denials }); });
  writeEvents(runsDir, reportWins, emit => { twoLines(emit); emit('run.finished', { exitCode: 0, signal: null, kernel: KERNEL_INFO, denials }); });
  writeReport(runsDir, reportWins, { exitCode: 0, denials: { count: 7, first: null, signal: 'workload-output', complete: false } });
  writeEvents(runsDir, neither, emit => { twoLines(emit); emit('run.finished', { exitCode: 0, signal: null, kernel: KERNEL_INFO }); });
  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(listed.code, 0, listed.stderr);
  const byId = id => JSON.parse(listed.stdout).runs.find(run => run.runId === id);
  assert.equal(byId(fromEvent).inferredKernelBlocks, 4);
  assert.equal(byId(reportWins).inferredKernelBlocks, 7);
  assert.equal(byId(neither).inferredKernelBlocks, 2);
  // An event-sourced first path goes through the same redaction as the report's.
  assert.doesNotMatch(listed.stdout, /hunter2hunter2/);
  assert.equal(/[\u0080-\u009f]/.test(byId(fromEvent).firstDenied || ''), false);
  const shown = await command(['runs', 'show', fromEvent.slice(0, 10), '--project', root]);
  assert.equal(shown.code, 0, shown.stderr);
  assert.match(shown.stdout, /finished {2}exit 0 · 4 permission error hints in workload output/);
  assert.doesNotMatch(shown.stdout, /hunter2hunter2/);
  assert.equal(/[\u0080-\u009f]/.test(shown.stdout), false);
});

// ── the real CLI and runKernel through a fake container runtime ───────────

// Answers the calls runKernel makes, the way Docker (Linux) and colima ssh ...
// nerdctl --namespace <ns> (macOS, rootless, no sudo) do: the identity probe, the rootless
// info check, image inspect by the pinned digest, the explicit test-only development
// launcher build (SECVELOPE_BUILD_NATIVE=1), the workload with its report FIFO, and container removal. The
// workload prints two refused accesses on stdout and two on stderr; FAKE_MODE
// decides the launcher report it leaves: ok, invalid-report or no-report.
const FAKE_RUNTIME = `const fs = require('node:fs');
const path = require('node:path');
const argv = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_LOG, JSON.stringify(argv) + '\\n');
const command = argv.at(0) === 'ssh' ? argv.slice(argv.indexOf('--') + 1) : argv;
if (command.at(0) === 'sh' && command.at(1) === '-c') { process.stdout.write('501\\n20\\n6.8.0\\naarch64\\n'); process.exit(0); }
// Rootless contract: never sudo. A sudo call is an unexpected call and fails. The guest user's own
// nerdctl is addressed as: nerdctl --namespace <ns> <args>.
if (command.at(0) === 'sudo') { process.stderr.write('fake runtime: sudo is not part of the contract\\n'); process.exit(1); }
const words = command.at(0) === 'nerdctl' && command.at(1) === '--namespace' ? command.slice(3) : command;
if (words.join(' ') === 'version --format {{.Server.Version}}') { process.stdout.write('29.1.3'); process.exit(0); }
if (words.at(0) === 'info') { process.stdout.write('["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]\\n'); process.exit(0); }
const refs = JSON.parse(process.env.FAKE_REFS);
const mountSource = dst => {
  const spec = words.find(word => word.startsWith('type=bind,src=') && (word.endsWith(',dst=' + dst) || word.endsWith(',dst=' + dst + ',ro=true')));
  return spec ? spec.slice('type=bind,src='.length, spec.lastIndexOf(',dst=')) : null;
};
if (words.at(0) === 'image' && words.at(1) === 'inspect') {
  const wanted = String(words.at(2));
  const ref = refs.find(item => item === wanted || item.endsWith('@' + wanted));
  if (!ref) { process.stderr.write('no such image\\n'); process.exit(1); }
  const at = ref.indexOf('@');
  process.stdout.write(JSON.stringify([{ Id: 'sha256:' + 'a'.repeat(64), RepoDigests: [ref.slice(0, at).replace(/^docker\\.io\\/library\\//, '') + ref.slice(at)] }]));
  process.exit(0);
}
if (words.at(0) === 'rm' || words.at(0) === 'ps') process.exit(0);
// The fake build keeps the seccomp profile digest it was given in the fake binary, the way the
// real build compiles it in; the fake run loads the profile it was pointed at, like the runtime.
if (words.at(0) === 'run' && words.includes('/build/landlock.c')) {
  const define = words.find(word => word.startsWith('-DSECVELOPE_SECCOMP_PROFILE_SHA256="'));
  if (!define || !fs.existsSync(path.join(mountSource('/build'), 'seccomp_filter.h'))) { process.stderr.write('fake build: no seccomp digest or header\\n'); process.exit(1); }
  fs.writeFileSync(path.join(mountSource('/build'), 'landlock'), 'fake launcher ' + define.slice(define.indexOf('"') + 1, -1) + '\\n');
  process.exit(0);
}
if (words.at(0) === 'run' && words.includes('/run/secvelope/landlock')) {
  const option = words.at(words.indexOf('--security-opt', words.indexOf('--security-opt') + 1) + 1);
  if (!String(option).startsWith('seccomp=/') || !fs.existsSync(String(option).slice('seccomp='.length))) { process.stderr.write('fake runtime: no seccomp profile\\n'); process.exit(125); }
  process.stdout.write("fixture stdout\\nError: EACCES: permission denied, open '/workspace/a.txt'\\ncat: b.txt: Permission denied\\n");
  process.stderr.write("fixture stderr\\nError: EACCES: permission denied, open '/workspace/.env'\\nsh: /workspace/out.log: Read-only file system\\n");
  const [uid, gid] = String(words.at(words.indexOf('--user') + 1)).split(':').map(Number);
  // The launcher's report goes to the supervisor-owned FIFO in the read-only state mount (descriptor 3),
  // not to a writable report file; the supervisor stores what arrives as report.json.
  const report = path.join(mountSource('/run/secvelope'), 'report.fifo');
  if (!fs.lstatSync(report).isFIFO()) { process.stderr.write('fake runtime: report channel is not a FIFO\\n'); process.exit(125); }
  const digest = fs.readFileSync(path.join(mountSource('/run/secvelope'), 'landlock'), 'utf8').trim().split(' ').at(-1);
  const seccompArch = process.platform === 'darwin' ? 'aarch64' : process.arch === 'arm64' ? 'aarch64' : 'x86_64';
  if (process.env.FAKE_MODE === 'ok') fs.writeFileSync(report, JSON.stringify({ restricted: true, tty: false, abi: 4, handledAccessFs: 32767, handledAccessNet: 3, scoped: 0, ioctlDevMediated: false, netMediated: true, scopeMediated: false, enforcementTier: 'primary-abi4-5', uid, gid, qualified: false, seccomp: 'strict-allowlist-v1', seccompArch, seccompProfileSha256: digest }));
  if (process.env.FAKE_MODE === 'invalid-report') fs.writeFileSync(report, JSON.stringify({ restricted: false, abi: 4, uid, gid, qualified: false }));
  process.exit(0);
}
process.stderr.write('fake runtime: unexpected call\\n');
process.exit(1);
`;
const FAKE_SKIP = process.platform === 'linux' && (process.getuid() === 0 || process.getgid() === 0)
  ? 'the kernel tier refuses uid or gid 0 (KERNEL_UNPRIVILEGED_CALLER_REQUIRED before onPlan); CI runs as non-root'
  : process.platform !== 'linux' ? 'the report FIFO channel is Linux-only; elsewhere the run is refused (KERNEL_REPORT_CHANNEL_UNSUPPORTED) before the workload, so this fake-runtime flow is not exercised' : false;

// A project under a private HOME with the fake runtime first on PATH. The test
// process's own environment is never changed.
async function fakeRuntimeProject(t, mode) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-fake-runtime-')));
  const bin = path.join(dir, 'bin'), home = path.join(dir, 'fakehome'), root = path.join(home, 'proj');
  fs.mkdirSync(bin);
  fs.mkdirSync(home, { mode: 0o700 });
  fs.mkdirSync(root, { mode: 0o700 });
  const fakeJs = path.join(dir, 'fake-runtime.js');
  fs.writeFileSync(fakeJs, FAKE_RUNTIME);
  for (const name of ['docker', 'colima']) fs.writeFileSync(path.join(bin, name), '#!/bin/sh\nexec "$FAKE_NODE" "$FAKE_JS" "$@"\n', { mode: 0o755 });
  const env = { ...process.env, PATH: bin + path.delimiter + process.env.PATH, HOME: home, FAKE_NODE: process.execPath, FAKE_JS: fakeJs,
    FAKE_LOG: path.join(dir, 'calls.jsonl'), FAKE_REFS: JSON.stringify(Object.values(kernel.IMAGES).map(image => image.ref)), FAKE_MODE: mode, SECVELOPE_BACKEND: 'container', SECVELOPE_BUILD_NATIVE: '1', NO_COLOR: '1', SECVELOPE_TOKEN: '' };
  delete env.SECVELOPE_VM_PROFILE;
  delete env.SECVELOPE_CONTAINER_NAMESPACE;
  t.after(async () => { await command(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(dir, { recursive: true, force: true }); });
  await state.initialize(root, { mode: 'enforce' });
  return { root, env, runsDir: path.join(root, '.secvelope', 'runs') };
}
// A CLI child that is never killed by its caller: closed reports whether it exited before the timer.
function timedCommand(args, { env = { ...process.env, SECVELOPE_TOKEN: '' }, timeoutMs = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', closed = false;
    const timer = setTimeout(() => { if (!closed) child.kill('SIGKILL'); }, timeoutMs);
    const started = Date.now();
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', (code, signal) => { closed = true; clearTimeout(timer); resolve({ code, signal, stdout, stderr, ms: Date.now() - started, beforeTimer: Date.now() - started < timeoutMs }); });
  });
}
function onlyRun(runsDir) {
  const reports = fs.readdirSync(runsDir).filter(name => /^[0-9a-f]{32}\.json$/.test(name));
  assert.equal(reports.length, 1, reports.join(','));
  const runId = reports.at(0).slice(0, 32);
  return { runId, report: JSON.parse(fs.readFileSync(path.join(runsDir, reports.at(0)), 'utf8')), streamFile: path.join(runsDir, `${runId}.ndjson`) };
}
function ndjson(file) { return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line)); }
const REFUSED_FINISH_KEYS = ['at', 'runId', 'type', 'policySha256', 'policySource', 'exitCode', 'signal', 'refused'];

// E3 and E4: a launch refused after onPlan, by the report check.
async function assertRefusedAfterPlan(t, mode, code) {
  const { root, env, runsDir } = await fakeRuntimeProject(t, mode);
  const result = await timedCommand(['run', '--project', root, '--', 'sh', '-c', 'true'], { env, timeoutMs: 90000 });
  assert.equal(result.code, 1, result.stderr);
  assert.equal(JSON.parse(result.stderr.trim().split('\n').at(-1)).error, code, result.stderr);
  const { runId, report, streamFile } = onlyRun(runsDir);
  assert.equal(report.refused.code, code);
  const events = ndjson(streamFile);
  assert.equal(events.at(0).type, 'kernel.ruleset');
  assert.equal(events.at(0).confirmed, false);
  assert.ok(events.slice(1, -1).some(event => /^workload\./.test(event.type)), JSON.stringify(events.map(event => event.type)));
  assert.deepEqual(events.filter(event => event.type === 'run.finished').length, 1);
  const finished = events.at(-1);
  assert.equal(finished.type, 'run.finished');
  assert.deepEqual(Object.keys(finished), REFUSED_FINISH_KEYS);
  assert.deepEqual(finished.refused, { code });
  assert.deepEqual([finished.exitCode, finished.signal], [null, null]);
  // observe <run> must exit on its own: a signal also gives exit 0.
  const observed = await timedCommand(['observe', runId, '--project', root, '--json'], { timeoutMs: 15000 });
  assert.ok(observed.beforeTimer, `observe did not exit by itself within 15 s:\n${observed.stdout}`);
  assert.deepEqual([observed.code, observed.signal], [0, null], observed.stderr);
  const seen = observed.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(seen.find(event => event.type === 'kernel.ruleset').confirmed, false);
  const finish = seen.at(-1);
  assert.equal(finish.type, 'run.finished');
  assert.deepEqual([finish.refused && finish.refused.code, finish.restricted, finish.decision], [code, false, null]);
  const human = await timedCommand(['observe', runId, '--project', root], { timeoutMs: 15000 });
  assert.deepEqual([human.beforeTimer, human.code, human.signal], [true, 0, null], human.stderr);
  const lines = human.stdout.trim().split('\n');
  assert.match(lines.at(0), / {2}started {2}\d+ kernel rules? requested · local policy [0-9a-f]{8}$/);
  assert.ok(lines.at(-1).endsWith(`finished  refused (${code}) · kernel ruleset not confirmed`), lines.at(-1));
  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(listed.code, 0, listed.stderr);
  assert.equal(JSON.parse(listed.stdout).runs.find(run => run.runId === runId).refused.code, code);
  return { root, runId };
}

test('runs: E3 fake runtime, no launcher report: the stream ends with run.finished refused KERNEL_ENFORCEMENT_NOT_ESTABLISHED', { skip: FAKE_SKIP, timeout: 120000 }, async t => {
  await assertRefusedAfterPlan(t, 'no-report', 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED');
});

test('runs: E4 fake runtime, invalid launcher report: refused KERNEL_REPORT_INVALID, and unfiltered observe shows it', { skip: FAKE_SKIP, timeout: 120000 }, async t => {
  const { root } = await assertRefusedAfterPlan(t, 'invalid-report', 'KERNEL_REPORT_INVALID');
  const child = spawn(process.execPath, [cli, 'observe', '--since', '1h', '--project', root], { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '';
  child.stdout.on('data', data => { stdout += data; });
  const closed = new Promise(resolve => child.once('close', code => resolve(code)));
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
  const wanted = /run [0-9a-f]{8} {2}finished {2}refused \(KERNEL_REPORT_INVALID\) · kernel ruleset not confirmed$/m;
  const deadline = Date.now() + 15000;
  while (!wanted.test(stdout) && Date.now() < deadline && child.exitCode === null) await sleep(50);
  assert.match(stdout, wanted);
  child.kill('SIGINT');
  assert.equal(await closed, 0);
});

test('runs: E5 fake runtime, 2 stdout and 2 stderr refusals: report, stream, summary, runs and observe all say 4', { skip: FAKE_SKIP, timeout: 120000 }, async t => {
  const { root, env, runsDir } = await fakeRuntimeProject(t, 'ok');
  const result = await timedCommand(['run', '--project', root, '--', 'sh', '-c', 'true'], { env, timeoutMs: 90000 });
  assert.equal(result.code, 0, result.stderr);
  const { runId, report, streamFile } = onlyRun(runsDir);
  assert.equal(report.denials.count, 4);
  const events = ndjson(streamFile);
  assert.equal(events.at(0).type, 'kernel.ruleset');
  assert.equal(events.at(0).confirmed, false);
  const finished = events.at(-1);
  assert.equal(finished.type, 'run.finished');
  assert.equal(finished.kernel.restricted, true);
  assert.equal(finished.denials.count, 4);
  const summary = result.stderr.trim().split('\n').findLast(line => line.startsWith('secvelope: '));
  assert.ok(summary && summary.includes('4 permission error hints in workload output'), result.stderr);
  const listed = await command(['runs', '--project', root, '--json']);
  assert.equal(JSON.parse(listed.stdout).runs.find(run => run.runId === runId).inferredKernelBlocks, 4);
  const human = await command(['runs', '--project', root]);
  assert.match(human.stdout, /4 lines mention EACCES\/EPERM\/EROFS/);
  const shown = await command(['runs', 'show', runId.slice(0, 10), '--project', root]);
  assert.match(shown.stdout, /4 permission error hints in workload output/);
  const observed = await timedCommand(['observe', runId, '--project', root, '--json'], { timeoutMs: 15000 });
  assert.deepEqual([observed.beforeTimer, observed.code], [true, 0], observed.stderr);
  const seen = observed.stdout.trim().split('\n').map(line => JSON.parse(line));
  const finish = seen.at(-1);
  assert.deepEqual([finish.type, finish.inferredKernelBlocks, finish.inferredFrom, finish.restricted, finish.refused], ['run.finished', 4, 'run', true, null]);
  assert.ok(seen.filter(event => event.type === 'workload.stdout').every(event => event.inferred === false));
  const humanObserve = await timedCommand(['observe', runId, '--project', root], { timeoutMs: 15000 });
  assert.deepEqual([humanObserve.beforeTimer, humanObserve.code], [true, 0], humanObserve.stderr);
  const lines = humanObserve.stdout.trim().split('\n');
  assert.equal(lines.filter(line => / {2}access {2}/.test(line)).length, 2, humanObserve.stdout);
  assert.ok(lines.at(-1).endsWith('finished  exit 0 · kernel ruleset confirmed · 4 permission error hints in workload output'), lines.at(-1));
});

test('runs: E6 fake runtime with --no-events: the synthesized finish takes the count, confirmation and refusal from the report', { skip: FAKE_SKIP, timeout: 120000 }, async t => {
  const ok = await fakeRuntimeProject(t, 'ok');
  const passed = await timedCommand(['run', '--project', ok.root, '--no-events', '--', 'sh', '-c', 'true'], { env: ok.env, timeoutMs: 90000 });
  assert.equal(passed.code, 0, passed.stderr);
  const okRun = onlyRun(ok.runsDir);
  assert.equal(fs.existsSync(okRun.streamFile), false);
  const json = await timedCommand(['observe', okRun.runId, '--project', ok.root, '--json'], { timeoutMs: 15000 });
  assert.deepEqual([json.beforeTimer, json.code], [true, 0], json.stderr);
  const events = json.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(events.length, 1, json.stdout);
  const [made] = events;
  assert.deepEqual([made.type, made.synthesized, made.eventsRecorded, made.inferredKernelBlocks, made.inferredFrom, made.restricted], ['run.finished', true, false, 4, 'run', true]);
  const human = await timedCommand(['observe', okRun.runId, '--project', ok.root], { timeoutMs: 15000 });
  assert.ok(human.stdout.trim().endsWith('finished  exit 0 · kernel ruleset confirmed · 4 permission error hints in workload output · from the run report; no events were recorded'), human.stdout);

  const refused = await fakeRuntimeProject(t, 'no-report');
  const failed = await timedCommand(['run', '--project', refused.root, '--no-events', '--', 'sh', '-c', 'true'], { env: refused.env, timeoutMs: 90000 });
  assert.equal(failed.code, 1, failed.stderr);
  const refusedRun = onlyRun(refused.runsDir);
  const refusedHuman = await timedCommand(['observe', refusedRun.runId, '--project', refused.root], { timeoutMs: 15000 });
  assert.ok(refusedHuman.stdout.trim().endsWith('finished  refused (KERNEL_ENFORCEMENT_NOT_ESTABLISHED) · kernel ruleset not confirmed · from the run report; no events were recorded'), refusedHuman.stdout);
});

test('trust-view separates test traffic, decisions and outcomes across labels and checkpoints', { timeout: 120000 }, async t => {
  const root = await project(t);
  const run = (args, input) => command([...args, '--project', root, '--json'], { input });
  const empty = JSON.parse((await run(['trust-view'])).stdout);
  assert.equal(empty.review, 'no-evidence');
  assert.equal(empty.excludedSelfTests, 3);
  fs.writeFileSync(path.join(root, 'README.md'), 'public sample');
  const read = name => JSON.stringify({ tool: 'read', path: name });
  const ok = await run(['check', '--agent', 'sample'], read('README.md'));
  assert.equal(ok.code, 0, ok.stderr);
  const checkpoint = path.join(root, 'point.json');
  const proof = JSON.parse((await run(['verify'])).stdout);
  fs.writeFileSync(checkpoint, JSON.stringify(proof.cut), { mode: 0o600 });
  assert.equal((await run(['check', '--agent', 'sample'], read('.env'))).code, 2);
  assert.equal((await run(['check', '--session', 'private-session'], read('README.md'))).code, 0);
  await run(['stop']);
  const view = await run(['trust-view', '--agent', 'sample', '--expected-cut', checkpoint]);
  assert.equal(view.code, 0, view.stderr);
  assert.doesNotMatch(view.stdout, /sample|private-session|README|\.env|decisionId/);
  const result = JSON.parse(view.stdout);
  assert.equal(result.verified, true);
  assert.equal(result.externalCutVerified, true);
  assert.equal(result.executionVerified, false);
  assert.equal(result.identityVerified, false);
  assert.equal(result.outcomeVerified, false);
  assert.equal(result.summary.decisions, 2);
  assert.equal(result.summary.protectedReadsRefused, 1);
  assert.deepEqual(result.actions, [{ name: 'reads', allowed: 1, refused: 1, approvalRequired: 0 }]);
  const subset = await run(['trust-view', '--session', 'private-session']);
  assert.equal(JSON.parse(subset.stdout).summary.decisions, 1);
  const text = await command(['trust-view', '--project', root]);
  assert.match(text.stdout, /allowed 2 file reads and refused one file read/);
  assert.match(text.stdout, /whether a tool ran/);
  assert.equal((await command(['trust-view', '--project', root])).stdout, text.stdout);
  assert.doesNotMatch(text.stdout, /private-session|README|\.env/);
  assert.notEqual((await run(['trust-view', '--local-model', 'model'])).code, 0);
  assert.notEqual((await run(['trust-view', '--agent', 'a', '--session', 'b'])).code, 0);
  const other = await project(t);
  const filtered = await run(['trust-view', '--agent', 'missing', '--expected-cut', checkpoint]);
  assert.equal(filtered.code, 0);
  assert.equal(JSON.parse(filtered.stdout).review, 'no-evidence');
  assert.equal(JSON.parse(filtered.stdout).externalCutVerified, true);
  assert.notEqual((await run(['trust-view', '--session', 'unsafe\nname'])).code, 0);
  // A remote model can be identified by the name or the model tag.
  for (const localModel of ['cloud-preview', ['model', 'cloud'].join(':')])
    assert.notEqual((await command(['trust-view', '--project', root, '--local-model', localModel])).code, 0);
  const failed = await command(['trust-view', '--project', other, '--expected-cut', checkpoint, '--json']);
  assert.equal(failed.code, 1, failed.stderr);
  const bad = JSON.parse(failed.stdout);
  assert.equal(bad.error, 'checkpoint-mismatch');
  assert.equal(bad.verified, false);
  assert.equal(bad.summary, undefined);
  assert.equal(bad.actions, undefined);
});

test('trust-view reports audit exposure without claiming execution or a successful outcome', async t => {
  const root = await project(t, { mode: 'audit' });
  const args = ['--project', root, '--json'];
  const request = await command(['check', ...args], { input: JSON.stringify({ tool: 'read', path: '.env' }) });
  assert.equal(request.code, 0);
  await command(['stop', ...args]);
  const report = JSON.parse((await command(['trust-view', ...args])).stdout);
  assert.equal(report.review, 'audit');
  assert.equal(report.summary.audit, 1);
  assert.equal(report.summary.allowedDespiteDenial, 1);
  assert.equal(report.summary.refused, 0);
  assert.equal(report.coverageVerified, false);
  const file = path.join(root, '.secvelope', 'policy.json');
  fs.appendFileSync(file, ' ');
  const changed = JSON.parse((await command(['trust-view', ...args])).stdout);
  assert.equal(changed.review, 'policy-changed');
});

test('trust-view separates enforce advisories from denials and identifies frozen and changed policies', async t => {
  const root = await project(t);
  const args = ['--project', root, '--json'];
  const request = await command(['check', ...args], { input: JSON.stringify({ tool: 'shell', command: 'python3 src/t.py' }) });
  assert.equal(request.code, 0, request.stderr + request.stdout);
  await command(['stop', ...args]);
  const report = JSON.parse((await command(['trust-view', ...args])).stdout);
  assert.equal(report.summary.advisory, 1);
  assert.equal(report.summary.allowedDespiteDenial, 0);
  assert.equal(report.summary.unchecked, 0);
  assert.equal(report.review, 'review');
  const text = await command(['trust-view', '--project', root]);
  assert.match(text.stdout, /allowed one request with an advisory/);
  assert.doesNotMatch(text.stdout, /python3|src|flagged|audit mode/);
  await state.setMode(root, 'frozen');
  const frozen = JSON.parse((await command(['trust-view', ...args])).stdout);
  assert.equal(frozen.review, 'frozen');
  assert.equal(frozen.summary.otherPolicy, 1);
  const empty = JSON.parse((await command(['trust-view', ...args, '--session', 'unmatched'])).stdout);
  assert.equal(empty.review, 'frozen');
  assert.equal(empty.summary.decisions, 0);
  assert.match((await command(['trust-view', '--project', root])).stdout, /refuses all requests/);
});

test('trust-view distinguishes required approval from audit permission without exposing MCP inputs', async t => {
  for (const mode of ['enforce', 'audit']) {
    const root = await project(t, { mode });
    const args = ['--project', root, '--json'];
    state.rewritePolicy(await state.loadState(root), current => ({
      ...current, toolActions: {
        ...current.toolActions, allowed: [...current.toolActions.allowed, 'mcp__payments__charge'],
        argumentRules: [{ tool: 'mcp__payments__charge', argument: 'amount', action: 'approval-required', maxAmount: 500 }],
      },
    }), 'test');
    const input = JSON.stringify({ tool: 'mcp', server: 'payments', name: 'charge', arguments: { amount: 750 } });
    const request = await command(['check', ...args], { input });
    assert.equal(request.code, mode === 'enforce' ? 3 : 0, request.stderr);
    await command(['stop', ...args]);
    const result = await command(['trust-view', ...args]);
    assert.equal(result.code, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.summary.approvalRequired, mode === 'enforce' ? 1 : 0);
    assert.equal(report.summary.allowedDespiteApproval, mode === 'audit' ? 1 : 0);
    assert.equal(report.summary.allowedDespiteDenial, 0);
    assert.equal(report.summary.refused, 0);
    const text = await command(['trust-view', '--project', root]);
    assert.match(text.stdout, mode === 'enforce' ? /required approval for one MCP request/ : /allowed one request that called for approval/);
    assert.doesNotMatch(result.stdout + text.stdout, /payments|charge|750|amount|apr-/);
  }
});

test('trust-view withholds the entire summary on a damaged project, including when the label does not match', async t => {
  const root = await project(t);
  const folder = path.join(root, '.secvelope', 'store', 'receipts');
  const file = path.join(folder, fs.readdirSync(folder).filter(name => /^events-.*\.jsonl$/.test(name)).sort().at(-1));
  fs.truncateSync(file, fs.statSync(file).size - 4);
  const args = ['trust-view', '--project', root, '--agent', 'unrelated'];
  const result = await command([...args, '--json']);
  assert.equal(result.code, 1, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.verified, false);
  assert.equal(report.error, 'history-unverified');
  assert.equal(report.summary, undefined);
  assert.equal(report.actions, undefined);
  const text = await command(args);
  assert.equal(text.code, 1);
  assert.match(text.stdout, /could not verify/);
  assert.doesNotMatch(text.stdout, /allowed|refused|unrelated/);
});

test('trust-view only accepts approved phrases and never sends project facts', async t => {
  const { chooseWords } = require('../../packages/cli/lib/trust-view.cjs');
  const http = require('node:http');
  let capture = '', scenario = 'valid';
  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const data of req) body += data;
    capture = body;
    const fields = JSON.parse(body).format.properties;
    const selected = Object.fromEntries(Object.entries(fields).map(([name, f]) => [name, f.enum.at(0)]));
    if (scenario === 'false') selected.question = 'Everything was approved';
    if (scenario === 'extra') selected.claim = 'Export completed';
    if (scenario === 'malformed') return res.end('{');
    if (scenario === 'incomplete') return res.end(JSON.stringify({ done: false, response: JSON.stringify(selected) }));
    if (scenario === 'oversize') return res.end('x'.repeat(20000));
    if (scenario === 'redirect') { res.writeHead(302, { location: '/other' }); res.end(); return; }
    res.end(JSON.stringify({ done: true, response: JSON.stringify(selected) }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const ask = () => chooseWords('test-model', server.address().port);
  assert.equal((await ask()).question, 'What did Secvelope decide?');
  const first = capture;
  assert.doesNotMatch(first, /sessionId|decisionId|projectPath|inputDigest|\.env|README/);
  for (scenario of ['false', 'extra', 'malformed', 'incomplete', 'oversize', 'redirect']) {
    assert.equal(await ask(), null);
    assert.equal(capture, first);
  }
});
