// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { simulatePolicy } = require('../packages/cli/lib/policy-simulation.cjs');
const state = require('../packages/cli/lib/state.cjs');
const template = require('../packages/cli/lib/templates/claude-code.json');

function example(t) {
  const temp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'draft policy ')));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true, maxRetries: 5 }));
  const project = path.join(temp, 'project');
  fs.mkdirSync(path.join(project, 'src'), { recursive: true });
  fs.writeFileSync(path.join(project, 'README.md'), 'public');
  fs.writeFileSync(path.join(project, '.env'), 'sample');
  fs.writeFileSync(path.join(project, 'src/app.js'), 'original');
  fs.writeFileSync(path.join(temp, 'outside.txt'), 'outside');
  const policy = structuredClone(template);
  policy.mode = 'audit';
  policy.dataAccess.writeAllow = ['src/**'];
  return { project, policy };
}

function snapshot(root) {
  return new Map(fs.readdirSync(root, { recursive: true }).map(name => {
    const file = path.join(root, name);
    return [name, fs.lstatSync(file).isFile() ? fs.readFileSync(file) : null];
  }));
}

test('policy simulation checks Claude Read, Edit, Write and Bash in enforce mode without executing or changing a project', async t => {
  const { project, policy } = example(t);
  await state.initialize(project, { mode: 'audit', template: 'claude-code' });
  const before = snapshot(project);
  const probes = [
    { call: { tool: 'read', path: 'README.md' }, expect: 'allow' },
    { call: { tool: 'read', path: '.env' }, expect: 'deny' },
    { call: { tool: 'edit', path: 'src/app.js' }, expect: 'allow' },
    { call: { tool: 'write', path: 'src/app.js' }, expect: 'allow' },
    { call: { tool: 'write', path: 'src/new.js' }, expect: 'allow' },
    { call: { tool: 'write', path: 'README.md' }, expect: 'deny' },
    { call: { tool: 'edit', path: 'README.md' }, expect: 'deny' },
    { call: { tool: 'read', path: '../outside.txt' }, expect: 'deny' },
    { call: { tool: 'shell', command: 'git status' }, expect: 'allow' },
    { call: { tool: 'shell', command: 'touch src/never-created' }, expect: 'allow' },
    { call: { tool: 'shell', command: 'cat .env' }, expect: 'deny' },
  ];
  const original = structuredClone({ policy, probes });
  const result = await simulatePolicy(project, policy, probes);
  assert.equal(result.passed, true);
  assert.deepEqual(result.rows.map(({ call, expect }) => ({ call, expect })), probes);
  assert.deepEqual(result.rows.map(row => row.actual), probes.map(probe => probe.expect));
  assert.deepEqual(result.rows.map(row => row.code), [null, 'PATH_READDENY', null, null, null,
    'PATH_NOT_ALLOWED', 'PATH_NOT_ALLOWED', 'PATH_OUTSIDE_SCOPE', 'SUBPROCESS_AUDIT', null, 'PATH_READDENY']);
  assert.deepEqual({ policy, probes }, original);
  assert.deepEqual(snapshot(project), before);
});

test('relative probes follow the same physical project boundary as live checks', async t => {
  const { project, policy } = example(t);
  const elsewhere = path.join(path.dirname(project), 'other');
  fs.mkdirSync(elsewhere);
  fs.writeFileSync(path.join(elsewhere, 'app.js'), 'unchanged');
  fs.symlinkSync(elsewhere, path.join(project, 'src/link'), process.platform === 'win32' ? 'junction' : 'dir');
  const result = await simulatePolicy(project, policy, [
    { call: { tool: 'write', path: 'src/link/app.js' }, expect: 'deny' },
    { call: { tool: 'read', path: 'src/link/../outside.txt' }, expect: 'deny' },
  ]);
  assert.equal(result.passed, true);
  assert.ok(result.rows.every(row => row.actual === 'deny'));
  assert.equal(fs.readFileSync(path.join(elsewhere, 'app.js'), 'utf8'), 'unchanged');
});

test('a mismatched expectation, unchecked syntax or required approval prevents a pass', async t => {
  const { project, policy } = example(t);
  const wrong = await simulatePolicy(project, policy, [{ call: { tool: 'read', path: '.env' }, expect: 'allow' }]);
  assert.equal(wrong.passed, false);
  assert.equal(wrong.rows[0].actual, 'deny');
  const unchecked = await simulatePolicy(project, policy, [{ call: { tool: 'shell', command: "echo '" }, expect: 'deny' }]);
  assert.equal(unchecked.passed, false);
  assert.equal(unchecked.rows[0].code, 'BASH_UNSUPPORTED_SYNTAX');
  policy.approvals = { rules: [{ tool: 'Write' }] };
  const approval = await simulatePolicy(project, policy, [{ call: { tool: 'write', path: 'src/app.js' }, expect: 'deny' }]);
  assert.equal(approval.passed, false);
  assert.equal(approval.rows[0].actual, 'approval-required');
  assert.equal(fs.existsSync(path.join(project, '.secvelope')), false);
});

test('an unknown generic tool is refused and malformed or unsupported probes cannot pass', async t => {
  const { project, policy } = example(t);
  const unknown = { call: { tool: 'unknown' }, expect: 'deny' };
  const result = await simulatePolicy(project, policy, [unknown]);
  assert.deepEqual(result.rows, [{ ...unknown, actual: 'deny', code: 'SECVELOPE_CHECK_TOOL_UNKNOWN' }]);
  const read = { call: { tool: 'read', path: 'README.md' }, expect: 'allow' };
  await assert.rejects(simulatePolicy(project, { ...policy, mode: 'frozen' }, [read]));
  for (const probes of [[], Array(257).fill(read), [null], [{ ...read, expect: 'pass' }], [{ ...read, override: true }],
    [{ call: { tool: 'write' }, expect: 'deny' }], [{ call: { tool: 'shell', command: 'ls', cwd: '..' }, expect: 'allow' }],
    [{ call: { tool: 'fetch', url: 'https://example.invalid/' }, expect: 'deny' }]]) {
    await assert.rejects(simulatePolicy(project, policy, probes));
  }
});

test('success and receipt failures both discard the simulation store', async t => {
  const { project, policy } = example(t);
  const probes = [{ call: { tool: 'read', path: 'README.md' }, expect: 'allow' }];
  const stores = [];
  const make = fs.mkdtempSync;
  t.mock.method(fs, 'mkdtempSync', prefix => {
    const folder = make(prefix);
    stores.push(folder);
    return folder;
  });
  assert.equal((await simulatePolicy(project, policy, probes)).passed, true);
  t.mock.method(fs, 'fsyncSync', () => { throw Object.assign(new Error('disk unavailable'), { code: 'EIO' }); });
  await assert.rejects(simulatePolicy(project, policy, probes));
  assert.equal(stores.length, 2);
  for (const folder of stores) assert.equal(fs.existsSync(folder), false);
});
