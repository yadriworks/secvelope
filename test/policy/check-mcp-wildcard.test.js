// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');
// Stands in for a person at a terminal for secvelope policy accept (see the helper's header).
const HUMAN_PRESENT = path.join(__dirname, '..', 'helpers', 'human-present.cjs');

function run(args, { human = false, input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...(human ? ['--require', HUMAN_PRESENT] : []), cli, ...args],
      { env: { ...process.env, SECVELOPE_TOKEN: '', PATH: '/usr/bin:/bin', NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
function tmp(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mcp-wildcard-')));
  // Registered first so it runs first: the service stops while its state directory still exists.
  t.after(() => run(['stop', '--project', root, '--json']).catch(() => {}));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function editAllowed(project, change) {
  const file = path.join(project, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
  policy.toolActions.allowed = change(policy.toolActions.allowed);
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
}
async function check(project, name) {
  const result = await run(['check', '--project', project, '--json'], { input: JSON.stringify({ tool: 'mcp', server: 'my-server', name, arguments: {} }) });
  return { code: result.code, body: JSON.parse(result.stdout.split('\n')[0]) };
}

test('policy check warns on an mcp__<server>__* wildcard', async t => {
  const project = tmp(t);
  fs.writeFileSync(path.join(project, '.mcp.json'), JSON.stringify({ mcpServers: { 'my-server': { command: 'node', args: ['mcpserver.js'] } } }));
  const init = await run(['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stderr);

  // As init leaves it: the server's tools are denied, and policy check has nothing to warn about (the
  // template's own mcp__ccd_session__* is not a configured server's wildcard).
  const fresh = await run(['policy', 'check', '--project', project, '--json']);
  assert.equal(fresh.code, 0, fresh.stderr);
  assert.deepEqual(JSON.parse(fresh.stdout).warnings, []);
  let call = await check(project, 'search');
  assert.equal(call.code, 2);
  assert.equal(call.body.code, 'UNKNOWN_TOOL_DENY');

  // One listed tool, accepted: that tool is allowed and no other.
  editAllowed(project, allowed => [...allowed, 'mcp__my-server__search']);
  const accepted = await run(['policy', 'accept', '--project', project], { human: true });
  assert.equal(accepted.code, 0, accepted.stdout + accepted.stderr);
  call = await check(project, 'search');
  assert.equal(call.code, 0, JSON.stringify(call.body));
  assert.equal(call.body.decision, 'allow');
  call = await check(project, 'delete_all');
  assert.equal(call.code, 2);
  assert.equal(call.body.code, 'UNKNOWN_TOOL_DENY');

  // A policy an earlier init wrote (mcp__my-server__*), accepted: it still loads and still allows every
  // tool of the server, and policy check names the wildcard and how to narrow it.
  editAllowed(project, allowed => [...allowed.filter(entry => entry !== 'mcp__my-server__search'), 'mcp__my-server__*']);
  const legacy = await run(['policy', 'accept', '--project', project], { human: true });
  assert.equal(legacy.code, 0, legacy.stdout + legacy.stderr);
  call = await check(project, 'delete_all');
  assert.equal(call.code, 0, JSON.stringify(call.body));
  assert.equal(call.body.decision, 'allow');
  const WARNING = 'mcp__my-server__* in toolActions.allowed is a wildcard that allows every tool of my-server; to narrow it, replace it with the tools you use (mcp__my-server__<tool>) and run secvelope policy accept, or run secvelope mcp protect my-server';
  const human = await run(['policy', 'check', '--project', project]);
  assert.equal(human.code, 0, human.stderr);
  assert.ok(human.stderr.split('\n').includes(`! ${WARNING}`), human.stderr);
  assert.deepEqual(JSON.parse(human.stdout).warnings, [WARNING]);
  const json = await run(['policy', 'check', '--project', project, '--json']);
  assert.equal(json.code, 0, json.stderr);
  const body = JSON.parse(json.stdout);
  assert.equal(body.valid, true);
  assert.deepEqual(body.warnings, [WARNING]);
  assert.equal(json.stderr, '');
});
