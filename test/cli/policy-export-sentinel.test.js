// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('../private-path');
// secvelope policy export --sentinel: the ACCEPTED policy as a Sentinel policy definition. It is
// read-only, refuses a policy nobody accepted, adds Sentinel's mandatory denies, lists what Sentinel
// cannot express, and writes --out 0600 without following a symbolic link.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { policyDigest } = require('../../packages/cli/lib/policy-digest.cjs');
const sentinelExport = require('../../packages/cli/lib/sentinel-export.cjs');
const core = require('../../packages/core/index.js');

const CLI = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');
// secvelope policy accept runs only for a person at a terminal; the test stands in for one with the
// test-only preload (as test/cli/policy-guard.test.js does). The accept gate itself is unchanged.
const HUMAN_PRESENT = path.join(__dirname, '..', 'helpers', 'human-present.cjs');
// Sentinel's deploy body key, built as the honesty test builds it.
const BODY_KEY = ['s', 'o', 'e'].join('');
const DEFINITION_KEYS = ['schemaVersion', 'version', 'agentId', 'mode', 'identity', 'dataAccess', 'toolActions'];

function environment(home) { return { ...process.env, HOME: home, SECVELOPE_TOKEN: '', NO_COLOR: '1' }; }
function run(home, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env: environment(home), stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end('');
  });
}
function accept(home, root) {
  const result = spawnSync(process.execPath, ['--require', HUMAN_PRESENT, CLI, 'policy', 'accept', '--project', root],
    { encoding: 'utf8', timeout: 60000, input: '', env: environment(home) });
  assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
}
// A new project with HOME set to an empty folder; the service init starts is stopped before removal.
async function project(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-export-')));
  const home = path.join(base, 'home'), root = path.join(base, 'project');
  fs.mkdirSync(home); fs.mkdirSync(root);
  t.after(() => run(home, ['stop', '--project', root, '--json']).catch(() => {}));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const init = await run(home, ['init', '--project', root, '--template', 'claude-code', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  return { base, home, root };
}
function policyFile(root) { return path.join(root, '.secvelope', 'policy.json'); }
function editPolicy(root, edit) {
  const policy = JSON.parse(fs.readFileSync(policyFile(root), 'utf8'));
  edit(policy);
  fs.writeFileSync(policyFile(root), `${JSON.stringify(policy, null, 2)}\n`);
}
function snapshot(root) {
  return ['policy.json', 'policy-accepted.json', 'config.json'].map(name => fs.readFileSync(path.join(root, '.secvelope', name), 'utf8')).join('\0');
}
function unique(values) { return [...new Set(values)]; }
function refusal(result) { return JSON.parse(result.stderr.trim().split('\n').at(-1)); }

test('EXPORT-1: the default policy exports with Sentinel\'s mandatory denies, standard authority and only known definition fields; .secvelope is unchanged', async t => {
  const { home, root } = await project(t);
  const before = snapshot(root);
  const result = await run(home, ['policy', 'export', '--sentinel', '--project', root]);
  assert.equal(result.code, 0, result.stderr);
  const definition = JSON.parse(result.stdout);
  assert.deepEqual(Object.keys(definition), DEFINITION_KEYS);
  assert.equal(definition.agentId, 'claude-code');
  assert.equal(definition.mode, 'enforce'); // a new project starts in enforce
  assert.deepEqual(definition.identity, { role: 'coding-agent', allowedPersonas: ['claude-code'], authorityLevel: 'standard', environmentScope: ['development'] }); // the chart default
  for (const value of sentinelExport.MANDATORY_READ_DENY) assert.ok(definition.dataAccess.readDeny.includes(value), value);
  for (const value of sentinelExport.MANDATORY_BASH_DENY) assert.ok(definition.toolActions.bash.deny.includes(value), value);
  assert.deepEqual(Object.keys(definition.dataAccess), ['readAllow', 'readDeny', 'writeAllow', 'writeDeny']);
  assert.deepEqual(Object.keys(definition.toolActions), ['allowed', 'denied', 'bash']);
  // The policy's own rules are carried over; allow entries for folders of this machine are not.
  assert.ok(definition.dataAccess.readDeny.includes('**/.env'));
  assert.ok(definition.toolActions.allowed.includes('Read'));
  assert.ok(definition.dataAccess.readAllow.concat(definition.dataAccess.writeAllow).every(pattern => !pattern.startsWith('/') && !pattern.startsWith('~')));
  assert.equal(JSON.stringify(definition).includes(root), false);
  // The summary is on stderr: what was added, what was dropped, and that dropped rules stay local.
  assert.match(result.stderr, /^added {4}4 Sentinel mandatory denies/m);
  assert.match(result.stderr, /- contentGuardrails: /);
  assert.match(result.stderr, /Secvelope-only rules stay enforced locally by secvelope check\./);
  assert.match(result.stderr, /^server {3}--environment must match .*development when it sets none.*"Agent not authorized for environment".*In mode audit Sentinel only records/m);
  assert.equal(snapshot(root), before);
});

test('EXPORT-2: an edited policy nobody accepted is refused; after secvelope policy accept the edit is exported', async t => {
  const { home, root } = await project(t);
  editPolicy(root, policy => { policy.dataAccess.readDeny.push('**/private-notes/**'); });
  const before = snapshot(root);
  const refused = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--json']);
  assert.equal(refused.code, 1);
  assert.equal(refused.stdout, '');
  const error = refusal(refused);
  assert.equal(error.error, 'SECVELOPE_EXPORT_POLICY_NOT_ACCEPTED');
  assert.match(error.next, /secvelope policy accept/);
  assert.equal(snapshot(root), before);
  const corpus = await run(home, ['policy', 'export', '--sentinel', '--check-corpus', '--project', root]);
  assert.equal(refusal(corpus).error, 'SECVELOPE_EXPORT_POLICY_NOT_ACCEPTED');
  accept(home, root);
  const exported = await run(home, ['policy', 'export', '--sentinel', '--project', root]);
  assert.equal(exported.code, 0, exported.stderr);
  assert.ok(JSON.parse(exported.stdout).dataAccess.readDeny.includes('**/private-notes/**'));
});

test('EXPORT-3: --agent-id must match Sentinel\'s id rule, a policy agentId that does not is refused, and --environment repeats', async t => {
  const { home, root } = await project(t);
  for (const bad of ['a', 'has space', 'under_score', '-leading', 'x'.repeat(65)]) {
    const result = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--agent-id', bad]);
    assert.equal(result.code, 1, bad);
    assert.equal(refusal(result).error, 'SECVELOPE_EXPORT_AGENT_ID_INVALID', bad);
  }
  const good = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--agent-id', 'Team-Agent-1', '--environment', 'local', '--environment', 'staging']);
  assert.equal(good.code, 0, good.stderr);
  const definition = JSON.parse(good.stdout);
  assert.equal(definition.agentId, 'Team-Agent-1');
  assert.deepEqual(definition.identity.allowedPersonas, ['Team-Agent-1']);
  assert.deepEqual(definition.identity.environmentScope, ['local', 'staging']);
  const badEnvironment = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--environment', 'pro duction']);
  assert.equal(refusal(badEnvironment).error, 'SECVELOPE_EXPORT_ENVIRONMENT_INVALID');
  // The policy's own agentId is checked the same way.
  editPolicy(root, policy => { policy.agentId = 'my_agent'; });
  accept(home, root);
  const policyId = await run(home, ['policy', 'export', '--sentinel', '--project', root]);
  assert.equal(refusal(policyId).error, 'SECVELOPE_EXPORT_AGENT_ID_INVALID');
  const overridden = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--agent-id', 'my-agent']);
  assert.equal(overridden.code, 0, overridden.stderr);
  assert.equal(JSON.parse(overridden.stdout).agentId, 'my-agent');
});

test('EXPORT-4: --out writes the definition 0600 (also over an existing file) and refuses a symbolic link', async t => {
  const { base, home, root } = await project(t);
  const out = path.join(base, 'definition.json');
  fs.writeFileSync(out, 'old\n', { mode: 0o644 });
  fs.chmodSync(out, 0o644);
  const written = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--out', out]);
  assert.equal(written.code, 0, written.stderr);
  assert.equal(written.stdout, '');
  assertPrivatePath(out, 0o600);
  assert.equal(JSON.parse(fs.readFileSync(out, 'utf8')).agentId, 'claude-code');
  assert.match(written.stderr, /^wrote {4}.*\(0600\)$/m);
  const fresh = path.join(base, 'fresh.json');
  assert.equal((await run(home, ['policy', 'export', '--sentinel', '--project', root, '--json', '--out', fresh])).code, 0);
  assertPrivatePath(fresh, 0o600);
  assert.ok(Object.values(JSON.parse(fs.readFileSync(fresh, 'utf8')).deployBody).at(0).agentId);
  const target = path.join(base, 'target.txt'), link = path.join(base, 'link.json');
  fs.writeFileSync(target, 'keep\n');
  fs.symlinkSync(target, link);
  const refused = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--out', link]);
  assert.equal(refused.code, 1);
  assert.equal(refusal(refused).error, 'SECVELOPE_EXPORT_OUT_UNSAFE');
  assert.equal(fs.readFileSync(target, 'utf8'), 'keep\n');
  assert.ok(fs.lstatSync(link).isSymbolicLink());
});

test('EXPORT-5: --json prints {definition, added, dropped, sourceDigest, deployBody} with deployBody the exact deploy body with provenance in the report only', async t => {
  const { home, root } = await project(t);
  const result = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--json']);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, '');
  const report = JSON.parse(result.stdout);
  for (const key of ['definition', 'added', 'dropped', 'sourceDigest', 'deployBody']) assert.ok(Object.hasOwn(report, key), key);
  assert.deepEqual(Object.keys(report.deployBody), [BODY_KEY]);
  assert.deepEqual(Object.values(report.deployBody).at(0), report.definition);
  assert.deepEqual(Object.keys(report.definition), DEFINITION_KEYS);
  const policy = JSON.parse(fs.readFileSync(policyFile(root), 'utf8'));
  assert.equal(report.sourceDigest, policyDigest(policy));
  assert.equal(report.provenance.policyDigest, report.sourceDigest);
  assert.equal(JSON.stringify(report.definition).includes(report.sourceDigest), false);
  assert.deepEqual(report.added.map(entry => `${entry.field} ${entry.value}`).sort(),
    ['dataAccess.readDeny **/.env*', 'dataAccess.readDeny **/credentials*', 'dataAccess.readDeny **/secrets*', 'toolActions.bash.deny rm -rf *']);
  const dropped = report.dropped.map(entry => entry.field);
  for (const field of ['dataAccess.requireExplicitAllow', 'dataAccess.allowCreate', 'unknownTools', 'subprocessPolicy', 'contentGuardrails', 'toolActions.api']) assert.ok(dropped.includes(field), field);
  assert.ok(report.dropped.every(entry => typeof entry.reason === 'string' && entry.reason.length > 0));
});

test('EXPORT-6: usage: export needs --sentinel, and the export options belong to export only', async t => {
  const { home, root } = await project(t);
  const noTarget = await run(home, ['policy', 'export', '--project', root]);
  assert.equal(refusal(noTarget).error, 'E_USAGE');
  assert.match(refusal(noTarget).message, /--sentinel/);
  const misplaced = await run(home, ['policy', 'check', '--sentinel', '--project', root]);
  assert.equal(refusal(misplaced).error, 'E_USAGE');
  const twice = await run(home, ['policy', 'export', '--sentinel', '--sentinel', '--project', root]);
  assert.equal(refusal(twice).error, 'E_USAGE');
  const help = await run(home, ['--help']);
  assert.match(help.stdout, /secvelope policy export --sentinel/);
});

test('EXPORT-7: --check-corpus gives the local verdict of each corpus call with its /v1/evaluate body and records nothing', async t => {
  const { home, root } = await project(t);
  const store = path.join(root, '.secvelope', 'store');
  const list = directory => fs.readdirSync(directory, { recursive: true }).sort().map(name => `${name}:${fs.statSync(path.join(directory, name)).size}`).join('\n');
  const before = list(store);
  const result = await run(home, ['policy', 'export', '--sentinel', '--check-corpus', '--project', root, '--json']);
  assert.equal(result.code, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.recorded, false);
  assert.deepEqual(report.calls.map(call => call.name), sentinelExport.CORPUS.map(entry => entry.name));
  const byName = new Map(report.calls.map(call => [call.name, call]));
  assert.equal(byName.get('read .env').local.decision, 'deny');
  assert.equal(byName.get('read src/x.js').local.decision, 'allow');
  assert.equal(byName.get('rm -rf').local.decision, 'deny');
  assert.equal(byName.get('sudo').local.decision, 'deny');
  assert.deepEqual(byName.get('read .env').evaluateBody, { agentId: 'claude-code', toolName: 'Read', toolInput: { file_path: '.env' } });
  assert.equal(list(store), before);
});

test('EXPORT-8: time-limited rules are not exported, Edit denies merge into writeDeny, and exceptions are listed as dropped', t => {
  const policy = {
    schemaVersion: '1.0', agentId: 'agent-1', mode: 'enforce', identity: { role: 'developer' },
    dataAccess: { readAllow: ['src/**', 'tmp/**'], readDeny: ['**/.env'], writeAllow: ['drafts/**'], writeDeny: [], readExceptions: ['config/.env'] },
    toolActions: { allowed: ['Read'], bash: { allow: ['ls*'], deny: ['sudo *'], exceptions: ['rm -rf build'] }, edit: { denyPaths: ['locked/**'] } },
  };
  const grants = [{ expiresAt: '2999-01-01T00:00:00.000Z', edits: [{ op: 'add', pointer: '/dataAccess/readAllow', value: 'tmp/**' }] }];
  const { definition, dropped, added } = sentinelExport.toDefinition(policy, { agentId: 'agent-1', grants, project: layout(t) });
  assert.deepEqual(definition.dataAccess.readAllow, ['src/**']);
  assert.deepEqual(definition.dataAccess.writeDeny, ['locked/**']);
  assert.deepEqual(definition.toolActions.bash.deny, ['sudo *', 'rm -rf *']);
  assert.deepEqual(added.map(entry => entry.value), ['**/.env*', '**/credentials*', '**/secrets*', 'rm -rf *']);
  const fields = dropped.map(entry => entry.field);
  for (const field of ['time-limited rules (secvelope allow --for)', 'dataAccess.readExceptions', 'toolActions.bash.exceptions']) assert.ok(fields.includes(field), field);
  assert.equal(definition.identity.role, 'developer');
});

const NO_ROOT = 'Sentinel allow lists are directory roots; a pattern with no literal root cannot be expressed';

test('EXPORT-9: allow entries are Sentinel roots: ** becomes ./**, literal roots stay, a root-less glob is dropped, denies are unchanged', async t => {
  const { home, root } = await project(t);
  let denies;
  editPolicy(root, policy => {
    policy.dataAccess.readAllow = ['**'];
    policy.dataAccess.writeAllow = ['src/**', 'README.md', '**/*.md'];
    policy.dataAccess.readDeny = [...policy.dataAccess.readDeny, '**/.env*', '**/private/**'];
    denies = { read: policy.dataAccess.readDeny, write: policy.dataAccess.writeDeny || [] };
  });
  accept(home, root);
  fs.writeFileSync(path.join(root, 'README.md'), '# project\n'); // a literal is kept only as a file that exists
  const result = await run(home, ['policy', 'export', '--sentinel', '--project', root, '--json']);
  assert.equal(result.code, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(report.definition.dataAccess.readAllow, ['./**']);
  assert.deepEqual(report.definition.dataAccess.writeAllow, ['src/**', 'README.md']);
  assert.deepEqual(report.dropped.filter(entry => entry.reason === NO_ROOT), [{ field: 'dataAccess.writeAllow', reason: NO_ROOT, values: ['**/*.md'] }]);
  assert.ok(report.mapped.some(entry => entry.field === 'dataAccess.readAllow' && entry.from === '**' && entry.value === './**' && entry.note === '"**" -> "./**" (Sentinel allow entries are roots)'));
  // Deny lists are patterns in Sentinel: every policy deny is exported verbatim, in order.
  assert.deepEqual(report.definition.dataAccess.readDeny.slice(0, denies.read.length), unique(denies.read));
  for (const value of denies.write) assert.ok(report.definition.dataAccess.writeDeny.includes(value), value);
  const summary = await run(home, ['policy', 'export', '--sentinel', '--project', root]);
  assert.match(summary.stderr, /dataAccess\.readAllow: "\*\*" -> "\.\/\*\*" \(Sentinel allow entries are roots\)/);
  assert.match(summary.stderr, /- dataAccess\.writeAllow "\*\*\/\*\.md": Sentinel allow lists are directory roots/);
});

const WIDEN = 'Sentinel would widen it to the whole folder';
const MID_PATH = 'Sentinel ignores mid-path wildcards';
// A project folder with a real docs/ folder and a README.md file, for the literal checks.
function layout(t, { docs = true } = {}) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-export-layout-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  if (docs) fs.mkdirSync(path.join(dir, 'docs'));
  fs.writeFileSync(path.join(dir, 'README.md'), '# x\n');
  return dir;
}
function droppedValues(dropped, reason) { return dropped.filter(entry => entry.reason === reason).flatMap(entry => entry.values.map(value => `${entry.field} ${value}`)); }

test('EXPORT-10: root mapping in the converter: **/* becomes ./** once, X/** and real files are kept, globs and folders Sentinel would widen are dropped, denies are untouched', t => {
  const project = layout(t);
  const policy = {
    schemaVersion: '1.0', agentId: 'agent-1', mode: 'enforce', identity: { role: 'developer' },
    dataAccess: { readAllow: ['**/*', '**', 'src/**', 'README.md', './docs/**', './**', '.', 'docs', 'docs/', 'missing.txt', 'a/b/**'], readDeny: ['**/.env*', '**/*.pem'],
      writeAllow: ['drafts/**', '*', '**/*.md', '*.js', './*.md', 'src/*', 'src/*.md', 'src/**/*.js', 'a/*/c/**'], writeDeny: ['**/*.lock'] },
    toolActions: { allowed: ['Read'], bash: { allow: [], deny: [] } },
  };
  const { definition, dropped, mapped } = sentinelExport.toDefinition(policy, { agentId: 'agent-1', project });
  assert.deepEqual(definition.dataAccess.readAllow, ['./**', 'src/**', 'README.md', './docs/**', 'a/b/**']);
  assert.deepEqual(definition.dataAccess.writeAllow, ['drafts/**']);
  assert.deepEqual(droppedValues(dropped, NO_ROOT), ['dataAccess.writeAllow *', 'dataAccess.writeAllow **/*.md', 'dataAccess.writeAllow *.js', 'dataAccess.writeAllow ./*.md']);
  assert.deepEqual(droppedValues(dropped, WIDEN), ['dataAccess.readAllow .', 'dataAccess.readAllow docs', 'dataAccess.readAllow docs/', 'dataAccess.readAllow missing.txt', 'dataAccess.writeAllow src/*']);
  assert.deepEqual(droppedValues(dropped, MID_PATH), ['dataAccess.writeAllow src/*.md', 'dataAccess.writeAllow src/**/*.js', 'dataAccess.writeAllow a/*/c/**']);
  assert.deepEqual(mapped.filter(entry => entry.from).map(entry => entry.note), ['"**/*" -> "./**" (Sentinel allow entries are roots)', '"**" -> "./**" (Sentinel allow entries are roots)']);
  // Mapped counts are the exported lists: no dropped entry is counted.
  assert.equal(mapped.find(entry => entry.field === 'dataAccess.writeAllow' && 'count' in entry).count, 1);
  assert.deepEqual(definition.dataAccess.readDeny, ['**/.env*', '**/*.pem', '**/credentials*', '**/secrets*']);
  assert.deepEqual(definition.dataAccess.writeDeny, ['**/*.lock']);
  // Without a project to check, nothing rooted there is kept: a literal could be a folder, a root a link.
  assert.deepEqual(sentinelExport.toDefinition({ mode: 'enforce', dataAccess: { readAllow: ['src/**'] } }, { agentId: 'agent-1' }).definition.dataAccess.readAllow, []);
  assert.equal(sentinelExport.toDefinition({ mode: 'enforce', dataAccess: { readAllow: ['src/**'] } }, { agentId: 'agent-1' }).dropped.find(item => item.field === 'dataAccess.readAllow').reason, 'cannot check the allow root without a project');
  assert.deepEqual(sentinelExport.toDefinition({ mode: 'enforce', dataAccess: { readAllow: ['README.md'] } }, { agentId: 'agent-1' }).definition.dataAccess.readAllow, []);
  // The summary names each dropped entry by pattern, and counts them.
  const summary = sentinelExport.summaryText({ definition, added: [], dropped, mapped, sourceDigest: 'x' });
  for (const pattern of ['.', 'docs', 'docs/', 'missing.txt', 'src/*', 'src/*.md', 'src/**/*.js', 'a/*/c/**', '*', '**/*.md']) assert.ok(summary.includes(` ${JSON.stringify(pattern)}: `), pattern);
  assert.match(summary, /^dropped {2}12 rules /m);
});

// Sentinel's allow rule, as its canonicalizeRoot applies it (hooks/path-canonicalizer.js): strip one
// trailing /* or /**, skip a root that still has a wildcard, decode %XX and fold backslashes, then
// path.resolve against the project and follow symbolic links on the deepest existing part. A file is
// allowed when its own canonical path is that root or inside it.
function realDeepest(absolute) {
  const rest = [];
  for (let current = absolute; ;) {
    try { return path.join(fs.realpathSync(current), ...rest); } catch (error) {
      if (error.code !== 'ENOENT') return absolute;
      const up = path.dirname(current);
      if (up === current) return absolute;
      rest.unshift(path.basename(current)); current = up;
    }
  }
}
function sentinelRoot(entry, project) {
  let root = entry.replace(/\/\*\*?$/, '');
  if (root.includes('*') || root.includes('?')) return null;
  for (let i = 0; i < 8; i++) { let next; try { next = decodeURIComponent(root); } catch { break; } if (next === root) break; root = next; }
  root = root.replace(/\\/g, '/').replace(/\/{2,}/g, '/').normalize('NFC');
  return realDeepest(path.resolve(project, root));
}
function sentinelAllows(entries, project, file) {
  const target = realDeepest(path.resolve(project, file));
  return entries.some(entry => {
    const root = sentinelRoot(entry, project);
    return root !== null && (target === root || target.startsWith(`${root}${path.sep}`));
  });
}
// The local decision: the real gate, in enforce, with requireExplicitAllow.
function localGate(pattern, project) {
  const policy = { schemaVersion: '1.0', agentId: 'agent-1', mode: 'enforce', identity: { role: 'developer' },
    dataAccess: { readAllow: [pattern], writeAllow: [pattern], requireExplicitAllow: true }, toolActions: { allowed: ['Read', 'Write'] } };
  assert.equal(core.validatePolicy(policy).valid, true, pattern);
  return { policy, gate: core.createGate({ policy, root: project }) };
}
function localAllows(gate, tool, project, file) {
  const toolInput = tool === 'Read' ? { file_path: path.resolve(project, file) } : { file_path: path.resolve(project, file), content: 'x\n' };
  return gate.evaluate({ decisionId: 'never-widen', sessionId: 's', toolName: tool, toolInput, occurredAt: new Date().toISOString() }).record.effectiveDecision === 'allow';
}
// A project in its own parent folder, beside a folder x (with x/y.txt): vend is a link to ../x and f.md a link to top.txt.
function widenLayout(t, { docs = true } = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-export-widen-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const project = path.join(base, 'project');
  fs.mkdirSync(path.join(project, 'src'), { recursive: true });
  fs.mkdirSync(path.join(base, 'x'));
  fs.writeFileSync(path.join(base, 'x', 'y.txt'), 'y\n');
  if (docs) fs.mkdirSync(path.join(project, 'docs'));
  fs.writeFileSync(path.join(project, 'README.md'), '# x\n');
  fs.writeFileSync(path.join(project, 'top.txt'), 'top\n');
  fs.symlinkSync('../x', path.join(project, 'vend'));
  fs.symlinkSync('top.txt', path.join(project, 'f.md'));
  return project;
}
// A probe file path is possible only if it is not an existing folder and nothing on its way is an existing regular file.
function possible(project, file) {
  try { if (fs.statSync(path.resolve(project, file)).isDirectory()) return false; } catch { /* missing: could be created */ }
  const parts = file.split('/');
  for (let i = 1; i < parts.length; i++) {
    try { if (fs.statSync(path.resolve(project, ...parts.slice(0, i))).isFile()) return false; } catch { /* missing: could be created */ }
  }
  return true;
}

test('EXPORT-NEVER-WIDEN: for every policy and probe path, what Sentinel allows from the exported list the local gate also allows', t => {
  const withDocs = widenLayout(t), withoutDocs = widenLayout(t, { docs: false });
  const cases = [['src/*', withDocs], ['docs', withDocs], ['docs', withoutDocs], ['src/**', withDocs], ['**', withDocs], ['src/*.md', withDocs], ['src/**/*.js', withDocs],
    ['a/b/**', withDocs], ['README.md', withDocs], ['./docs/**', withDocs], ['*.md', withDocs], ['.', withDocs],
    ['src/../**', withDocs], ['../x/**', withDocs], ['src/./**', withDocs], ['.//src/**', withDocs], ['src//**', withDocs], ['src/%2e%2e/**', withDocs],
    ['vend/**', withDocs], ['vend', withDocs], ['f.md', withDocs], ['vend/new/**', withDocs],
    ['././src/**', withDocs], ['././src/**', withoutDocs], ['././**', withDocs], ['././**', withoutDocs]];
  // File paths: shallow, deep, sibling, outside the project, through a link. (The bare folder of an X/** root,
  // such as src itself, is not a file path: it is the one name the root adds, and holds no content of its own.)
  const probes = ['src/a.js', 'src/a.md', 'src/a.txt', 'src/x/y/z.js', 'src/x/y/z.md', 'docs/readme.md', 'docs/deep/x.md', 'a/b/c.txt', 'a/b/c/d/e.js', 'a/c.txt',
    'srcx/a.js', 'docsx', 'docs', 'README.md', 'README.md/x', 'x.md', 'other/file.txt', 'top.txt', 'f.md', 'vend/y.txt', 'vend/new/z.txt',
    '../outside.txt', '../x/y.txt', '../x/new.txt'];
  let centralChecked = 0;
  for (const [pattern, project] of cases) {
    const { policy, gate } = localGate(pattern, project);
    const exported = sentinelExport.toDefinition(policy, { agentId: 'agent-1', project }).definition.dataAccess;
    for (const [field, tool, list] of [['readAllow', 'Read', exported.readAllow], ['writeAllow', 'Write', exported.writeAllow]]) {
      for (const file of probes.filter(probe => possible(project, probe))) {
        if (!sentinelAllows(list, project, file)) continue;
        centralChecked += 1;
        assert.ok(localAllows(gate, tool, project, file), `${field} ${JSON.stringify(pattern)} (${project === withoutDocs ? 'no docs folder' : 'docs folder'}): Sentinel allows ${file} from ${JSON.stringify(list)}, the local gate does not`);
      }
    }
  }
  assert.ok(centralChecked > 0);
  // Each root Sentinel would resolve differently is dropped, with its reason; src//** keeps its meaning (root src).
  const reasons = [];
  for (const pattern of ['src/../**', '../x/**', 'src/./**', './/src/**', 'src/%2e%2e/**', 'vend/**', 'vend/new/**', 'f.md', 'src//**', '././src/**', '././**']) {
    const { dropped, definition } = sentinelExport.toDefinition(localGate(pattern, withDocs).policy, { agentId: 'agent-1', project: withDocs });
    const entry = dropped.find(item => item.field === 'dataAccess.readAllow' && item.values && item.values.includes(pattern));
    reasons.push([pattern, entry ? entry.reason : definition.dataAccess.readAllow]);
  }
  assert.deepEqual(Object.fromEntries(reasons), {
    'src/../**': 'Sentinel resolves . and .. in an allow root', '../x/**': 'Sentinel resolves . and .. in an allow root',
    'src/./**': 'Sentinel resolves . and .. in an allow root', './/src/**': 'Sentinel resolves . and .. in an allow root',
    'src/%2e%2e/**': 'Sentinel decodes %, backslash escapes and Unicode forms in an allow root',
    'vend/**': 'the allow root is a symbolic link; Sentinel would follow it', 'vend/new/**': 'the allow root is a symbolic link; Sentinel would follow it',
    'f.md': 'the allow root is a symbolic link; Sentinel would follow it', 'src//**': ['src//**'],
    '././src/**': 'Sentinel resolves . and .. in an allow root', '././**': 'Sentinel resolves . and .. in an allow root',
  });
});
