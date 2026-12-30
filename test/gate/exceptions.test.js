// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Exact-match exceptions. A policy lists single targets its own deny patterns
// should not refuse: canonical project-relative paths for reads and writes and
// whole command lines for Bash. An exception matches exactly one target, never
// lifts a hard, built-in self-protection or secret entry (policy load refuses
// one that would), is refused by the kernel compiler and is listed by
// secvelope policy explain.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const core = require('../../packages/core/index.js');
const exceptions = require('../../packages/core/src/gate/exceptions.js');
const { compileRules: kernelCompile } = require('../../packages/cli/lib/kernel-compile.cjs');
const standard = require('../../packages/cli/lib/standard.cjs');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const template = name => JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8'));
const CLI = path.join(__dirname, '..', '..', 'packages', 'cli', 'bin', 'secvelope.cjs');
const AT = '2026-10-12T00:00:00.000Z';

// before runs ahead of the removal (node:test runs t.after hooks in registration order).
function scratch(t, prefix = 'secvelope-exceptions-', before = null) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  if (before) t.after(() => before(base));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  return base;
}
function project(t) {
  const root = scratch(t);
  for (const name of ['.env', '.env.example', '.env.sample', 'README.md']) fs.writeFileSync(path.join(root, name), 'X=1\n');
  fs.mkdirSync(path.join(root, 'config'));
  return root;
}
// The claude-code template, with a broad .env deny that also refuses
// .env.example, a config folder denied for writes and a publish deny; extra
// fields go on top.
function policyWith({ data = {}, bash = {}, mode = 'enforce' } = {}) {
  const base = template('claude-code');
  return { ...base, mode,
    dataAccess: { ...base.dataAccess, readDeny: [...base.dataAccess.readDeny, '**/.env*'], writeDeny: [...base.dataAccess.writeDeny, 'config/**'], ...data },
    toolActions: { ...base.toolActions, bash: { ...base.toolActions.bash, deny: [...base.toolActions.bash.deny, 'npm publish*'], ...bash } } };
}
function gateFor(root, policy) {
  const gate = core.createGate({ root, policy });
  let counter = 0;
  return (toolName, toolInput) => gate.evaluate({ decisionId: `d-${++counter}`, sessionId: 's-exceptions', toolName, toolInput, occurredAt: AT }).record;
}
const read = (root, name) => ['Read', { file_path: path.join(root, name) }];
const write = (root, name) => ['Write', { file_path: path.join(root, name), content: '{}' }];
const bash = command => ['Bash', { command }];
function invalid(policy) {
  let caught = null;
  try { core.loadPolicy(policy); } catch (error) { caught = error; }
  assert.ok(caught, 'loadPolicy accepted the policy');
  assert.equal(caught.code, 'POLICY_INVALID');
  return caught.detail || '';
}

test('EXC-1: .env.example is readable through an exception while .env stays denied, in enforce and audit', t => {
  const root = project(t);
  // Without the exception the broad deny refuses .env.example too.
  const before = gateFor(root, policyWith());
  assert.equal(before(...read(root, '.env.example')).effectiveDecision, 'deny');
  for (const mode of ['enforce', 'audit']) {
    const evaluate = gateFor(root, policyWith({ data: { readExceptions: ['.env.example'] }, mode }));
    const allowed = evaluate(...read(root, '.env.example'));
    assert.equal(allowed.originalDecision, 'allow', `${mode}: Read .env.example`);
    assert.deepEqual(allowed.reasonCodes, []);
    assert.equal(evaluate(...bash('cat .env.example')).originalDecision, 'allow', `${mode}: cat .env.example`);
    for (const call of [read(root, '.env'), bash('cat .env'), read(root, '.env.sample')]) {
      const denied = evaluate(...call);
      assert.equal(denied.originalDecision, 'deny', `${mode}: ${JSON.stringify(call[1])}`);
      assert.deepEqual(denied.reasonCodes, ['PATH_READDENY']);
    }
    assert.equal(evaluate(...read(root, '.env')).effectiveDecision, mode === 'enforce' ? 'deny' : 'allow');
  }
});

test('EXC-2: an exception that overlaps a protected entry fails loadPolicy with POLICY_INVALID and the gate refuses it', t => {
  const root = project(t);
  const cases = [
    // secret families
    [{ data: { readExceptions: ['.env'] } }, '/dataAccess/readExceptions/0'],
    [{ data: { readExceptions: ['config/.env.production'] } }, '/dataAccess/readExceptions/0'],
    [{ data: { readExceptions: ['keys/server.pem'] } }, '/dataAccess/readExceptions/0'],
    [{ data: { writeExceptions: ['.aws/credentials'] } }, '/dataAccess/writeExceptions/0'],
    // built-in self-protection (HARD_MINIMUM), case-folded as denies match
    [{ data: { readExceptions: ['.secvelope/policy.json'] } }, '/dataAccess/readExceptions/0'],
    [{ data: { readExceptions: ['.SECVELOPE/runtime.json'] } }, '/dataAccess/readExceptions/0'],
    [{ data: { writeExceptions: ['.secvelope/policy-accepted.json'] } }, '/dataAccess/writeExceptions/0'],
    [{ data: { writeExceptions: ['.claude/settings.local.json'] } }, '/dataAccess/writeExceptions/0'],
    [{ data: { writeExceptions: ['.mcp.json'] } }, '/dataAccess/writeExceptions/0'],
    [{ data: { writeExceptions: ['.git/hooks/pre-commit'] } }, '/dataAccess/writeExceptions/0'],
    // a ~/ built-in entry, for a project kept in the home folder itself
    [{ data: { writeExceptions: ['.claude.json'] } }, '/dataAccess/writeExceptions/0'],
    // the policy's own hard section (secvelope.policy.json is hard only in the template)
    [{ data: { writeExceptions: ['secvelope.policy.json'] } }, '/dataAccess/writeExceptions/0'],
    // commands: built-in, token, policy hard and secret families
    [{ bash: { exceptions: ['secvelope init --mode audit'] } }, '/toolActions/bash/exceptions/0'],
    [{ bash: { exceptions: ['sh -c "secvelope hook claude --remove"'] } }, '/toolActions/bash/exceptions/0'],
    [{ bash: { exceptions: ['security find-generic-password -w -s x'] } }, '/toolActions/bash/exceptions/0'],
    [{ bash: { exceptions: ['claude --bare -p hi'] } }, '/toolActions/bash/exceptions/0'],
    [{ bash: { exceptions: ['printenv'] } }, '/toolActions/bash/exceptions/0'],
    [{ bash: { exceptions: ['git show HEAD:.env'] } }, '/toolActions/bash/exceptions/0'],
    [{ bash: { exceptions: ['gh auth token'] } }, '/toolActions/bash/exceptions/0'],
  ];
  for (const [fields, pointer] of cases) {
    const policy = policyWith(fields);
    const detail = invalid(policy);
    assert.ok(detail.startsWith(`${pointer}: `), `${JSON.stringify(fields)}: ${detail}`);
    assert.match(detail, /cannot lift/);
    assert.throws(() => core.createGate({ root, policy }), { code: 'GATE_POLICY_INVALID' }, JSON.stringify(fields));
  }
  // A later entry is named by its own index.
  assert.match(invalid(policyWith({ data: { readExceptions: ['.env.example', 'id_ed25519'] } })), /^\/dataAccess\/readExceptions\/1: /);
  // A read exception is not compared with the write-only entries; a write exception is.
  assert.doesNotThrow(() => core.loadPolicy(policyWith({ data: { readExceptions: ['.mcp.json'] } })));
});

test('EXC-3: the secret families are deny entries of the shipped templates', () => {
  const claude = template('claude-code'), owasp = template('owasp-baseline');
  const files = new Set([...claude.dataAccess.readDeny, ...owasp.dataAccess.readDeny]);
  assert.deepEqual(exceptions.SECRET_FILES.filter(pattern => !files.has(pattern)), []);
  const commands = new Set([...claude.toolActions.bash.deny, ...owasp.toolActions.bash.deny]);
  assert.deepEqual(exceptions.SECRET_COMMANDS.filter(pattern => !commands.has(pattern)), []);
});

test('EXC-4: exceptions are written in one exact form', () => {
  for (const value of ['', './.env.example', '/abs/.env.example', 'config/', 'config//app.json', 'config/../.env.example', '.', '..', '~/notes.txt',
    'docs\\notes.txt', '*.example', 'config/?.json', 'config/[a].json', 'config/{a,b}.json', 'line\nbreak', 'tab\there', 'bidi\u202eexample',
    'para\u2029sep', 'cafe\u0301.txt'])
    invalid(policyWith({ data: { readExceptions: [value] } }));
  for (const value of ['', ' npm publish --dry-run', 'npm publish --dry-run ', 'npm publish\n--dry-run', 'npm publish --dry-run\u202e'])
    invalid(policyWith({ bash: { exceptions: [value] } }));
  // Non-strings and non-arrays fail the schema.
  for (const value of [[3], 'x', [null]]) invalid(policyWith({ data: { writeExceptions: value } }));
  const loaded = core.loadPolicy(policyWith({ data: { readExceptions: ['.env.example', 'caf\u00e9.txt'] }, bash: { exceptions: ['npm publish --dry-run'] } }));
  assert.deepEqual(loaded.dataAccess.readExceptions, ['.env.example', 'caf\u00e9.txt']);
  assert.deepEqual(loaded.toolActions.bash.exceptions, ['npm publish --dry-run']);
  // A policy without exceptions gains no field, so its digest does not change.
  const plain = core.loadPolicy(template('claude-code'));
  assert.equal(Object.hasOwn(plain.toolActions.bash, 'exceptions'), false);
  assert.equal(Object.hasOwn(plain.dataAccess, 'readExceptions'), false);
});

test('EXC-5: a path exception matches only the canonical project-relative path it names, case and all', t => {
  const root = project(t);
  fs.mkdirSync(path.join(root, 'config', 'sub'));
  const evaluate = gateFor(root, policyWith({ data: { writeExceptions: ['config/app.local.json'], readExceptions: ['.env.example'] } }));
  assert.equal(evaluate(...write(root, 'config/app.local.json')).originalDecision, 'allow');
  // The same target through another spelling of the same name is the same file.
  assert.equal(evaluate('Write', { file_path: path.join(root, 'config', '.', 'app.local.json'), content: '{}' }).originalDecision, 'allow');
  for (const name of ['config/APP.local.json', 'config/app.local.JSON', 'config/app.local.json.bak', 'config/sub/app.local.json', 'config/other.json']) {
    const record = evaluate(...write(root, name));
    assert.equal(record.originalDecision, 'deny', name);
    assert.deepEqual(record.reasonCodes, ['PATH_WRITEDENY'], name);
  }
  // A read exception does not lift a write deny, and a write exception does not lift a read deny.
  assert.equal(evaluate(...write(root, '.env.example')).originalDecision, 'deny');
  const readOnly = gateFor(root, policyWith({ data: { writeExceptions: ['.env.example'] } }));
  assert.equal(readOnly(...read(root, '.env.example')).originalDecision, 'deny');
  assert.equal(readOnly(...write(root, '.env.example')).originalDecision, 'allow');
  // A name that leads somewhere else is decided by where it leads.
  fs.symlinkSync('.env', path.join(root, 'env-link'));
  const linked = gateFor(root, policyWith({ data: { readExceptions: ['env-link'] } }));
  assert.equal(linked(...read(root, 'env-link')).originalDecision, 'deny');
  // An exception only skips deny rules: the scope still decides.
  const scoped = gateFor(root, policyWith({ data: { readExceptions: ['.env.example'], readAllow: ['src/**'] } }));
  assert.deepEqual(scoped(...read(root, '.env.example')).reasonCodes, ['PATH_NOT_ALLOWED']);
});

test('EXC-6: a command exception matches only the exact command line it names', t => {
  const root = project(t);
  const evaluate = gateFor(root, policyWith({ bash: { exceptions: ['npm publish --dry-run'] } }));
  const allowed = evaluate(...bash('npm publish --dry-run'));
  assert.equal(allowed.reasonCodes.includes('BASH_DENY'), false, JSON.stringify(allowed.reasonCodes));
  for (const command of ['npm publish', 'npm publish  --dry-run', 'npm publish --dry-run ', ' npm publish --dry-run', 'NPM publish --dry-run',
    'npm publish --dry-run --tag next', 'npm publish --dry-run && npm publish', 'npm publish; npm publish --dry-run']) {
    const record = evaluate(...bash(command));
    assert.equal(record.originalDecision, 'deny', command);
    assert.deepEqual(record.reasonCodes, ['BASH_DENY'], command);
  }
  // The exception lifts only the policy's own command rules: the file a command
  // reads and the built-in environment checks still decide.
  const fileRead = gateFor(root, policyWith({ bash: { exceptions: ['cat .env'] } }));
  assert.deepEqual(fileRead(...bash('cat .env')).reasonCodes, ['PATH_READDENY']);
  const signal = gateFor(root, policyWith({ bash: { exceptions: ['kill -USR1 1'] } }));
  assert.equal(signal(...bash('kill -USR1 1')).originalDecision, 'deny');
  // A ps form that prints another process's environment names self-protection
  // (core self-protection.js protectedToken), so its exception is refused at load.
  assert.throws(() => gateFor(root, policyWith({ bash: { exceptions: ['ps eww -p 1'] } })), error => error.code === 'GATE_POLICY_INVALID');
});

test('EXC-7: hard and secret rules still deny an excepted target the load check cannot see', t => {
  // The project sits in a folder named secrets, so the template's
  // **/secrets/**/*.json reaches config.json only through the absolute path.
  const base = scratch(t);
  const root = path.join(base, 'secrets', 'app');
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(path.join(root, 'config.json'), '{}\n');
  const policy = policyWith({ data: { readDeny: [...template('claude-code').dataAccess.readDeny, '*.json'], readExceptions: ['config.json'] } });
  const record = gateFor(root, policy)(...read(root, 'config.json'));
  assert.equal(record.originalDecision, 'deny');
  assert.equal(record.policyPointer, `/dataAccess/readDeny/${policy.dataAccess.readDeny.indexOf('**/secrets/**/*.json')}`);
  // The same exception lifts the ordinary *.json deny in a project elsewhere.
  const other = scratch(t);
  fs.writeFileSync(path.join(other, 'config.json'), '{}\n');
  assert.equal(gateFor(other, policy)(...read(other, 'config.json')).originalDecision, 'allow');
});

test('EXC-8: inheritance never adds an exception; a child keeps a subset of its parent\'s', () => {
  const parent = policyWith({ data: { readExceptions: ['.env.example', 'notes/.env.local.example'] }, bash: { exceptions: ['npm publish --dry-run'] } });
  const resolveParent = () => parent;
  const child = extra => ({ extends: 'parent', ...extra });
  assert.deepEqual(core.loadPolicy(child({}), { resolveParent }).dataAccess.readExceptions, ['.env.example', 'notes/.env.local.example']);
  assert.deepEqual(core.loadPolicy(child({ dataAccess: { readExceptions: ['.env.example'] } }), { resolveParent }).dataAccess.readExceptions, ['.env.example']);
  assert.deepEqual(core.loadPolicy(child({ dataAccess: { readExceptions: [] } }), { resolveParent }).dataAccess.readExceptions, []);
  for (const extra of [{ dataAccess: { readExceptions: ['README.md'] } }, { dataAccess: { writeExceptions: ['config/app.local.json'] } },
    { toolActions: { bash: { exceptions: ['npm publish --dry-run --tag next'] } } }])
    assert.throws(() => core.loadPolicy(child(extra), { resolveParent }), { code: 'POLICY_INVALID' }, JSON.stringify(extra));
});

test('EXC-9: the kernel compiler refuses a policy with exceptions', t => {
  const root = project(t);
  for (const fields of [{ data: { readExceptions: ['.env.example'] } }, { data: { writeExceptions: ['config/app.local.json'] } },
    { bash: { exceptions: ['npm publish --dry-run'] } }])
    assert.throws(() => kernelCompile(root, policyWith(fields)), { code: 'KERNEL_POLICY_EXCEPTIONS_UNSUPPORTED' }, JSON.stringify(fields));
  let caught = null;
  try { kernelCompile(root, policyWith({ data: { readExceptions: [] } })); } catch (error) { caught = error; }
  assert.notEqual(caught && caught.code, 'KERNEL_POLICY_EXCEPTIONS_UNSUPPORTED');
});

function run(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 30000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

test('EXC-10: secvelope policy explain lists each exception, in text and --json', async t => {
  // init starts the project's service; it is stopped before the folder is removed.
  const root = scratch(t, 'secvelope-exceptions-cli-', folder => run(['stop', '--project', folder, '--json']).catch(() => {}));
  const init = await run(['init', '--project', root, '--template', 'claude-code', '--no-hooks']);
  assert.equal(init.code, 0, init.stderr);
  const file = path.join(root, '.secvelope', 'policy.json');
  const plain = JSON.parse((await run(['policy', 'explain', '--project', root, '--json'])).stdout);
  assert.deepEqual(plain.exceptions, []);
  assert.doesNotMatch((await run(['policy', 'explain', '--project', root])).stdout, /^except /m);
  const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
  policy.dataAccess.readDeny.push('**/.env*');
  policy.dataAccess.readExceptions = ['.env.example'];
  policy.dataAccess.writeExceptions = ['config/app.local.json'];
  policy.toolActions.bash.exceptions = ['npm publish --dry-run'];
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
  const text = await run(['policy', 'explain', '--project', root]);
  assert.equal(text.code, 0, text.stderr);
  const lines = text.stdout.split('\n');
  assert.ok(lines.includes('except   3 exact-match exceptions: this policy\'s own deny patterns skip exactly these targets; hard entries and secret files still deny'), text.stdout);
  assert.ok(lines.includes('  - read  ".env.example"  (dataAccess.readExceptions/0)'), text.stdout);
  assert.ok(lines.includes('  - write "config/app.local.json"  (dataAccess.writeExceptions/0)'), text.stdout);
  assert.ok(lines.includes('  - bash  "npm publish --dry-run"  (toolActions.bash.exceptions/0)'), text.stdout);
  const json = JSON.parse((await run(['policy', 'explain', '--project', root, '--json'])).stdout);
  assert.deepEqual(json.exceptions, [
    { kind: 'read', field: 'dataAccess.readExceptions', index: 0, value: '.env.example' },
    { kind: 'write', field: 'dataAccess.writeExceptions', index: 0, value: 'config/app.local.json' },
    { kind: 'bash', field: 'toolActions.bash.exceptions', index: 0, value: 'npm publish --dry-run' }]);
  // The report is the one standard.explain builds for the loaded policy.
  assert.deepEqual(standard.explain(core.loadPolicy(policy), Buffer.from('x')).exceptions, json.exceptions);
  // A policy with an exception that overlaps a protected entry does not load, so explain refuses it.
  policy.dataAccess.readExceptions = ['.env'];
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
  const refused = await run(['policy', 'explain', '--project', root]);
  assert.notEqual(refused.code, 0);
});
