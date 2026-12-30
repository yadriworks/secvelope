// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The claude-code template lets plain-http WebFetch reach the project's own dev
// server on localhost and 127.0.0.1, with the same four patterns owasp-baseline
// ships. Allow rules match the URL as written; the gate first refuses control
// characters, user information and anything that is not a valid http(s) URL,
// so an allowed plain-http URL always names one of those two hosts.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { buildProject, everyday } = require('./fixtures/everyday-corpus');

const TEMPLATES = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const load = name => JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8'));
const LOOPBACK = ['http://localhost:*', 'http://localhost/*', 'http://127.0.0.1:*', 'http://127.0.0.1/*'];

function project(t) {
  const root = buildProject(os.tmpdir());
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function evaluator(root, policy) {
  const gate = core.createGate({ root, policy: { ...policy, mode: 'enforce' } });
  let counter = 0;
  return (toolName, toolInput) => {
    const { record } = gate.evaluate({ decisionId: `l-${counter += 1}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' });
    return record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0);
  };
}
const fetch = (decide, url) => decide('WebFetch', { url, prompt: 'check' });

test('LOOPBACK-1: claude-code allows plain-http WebFetch to the local dev server', t => {
  const decide = evaluator(project(t), load('claude-code'));
  for (const url of ['http://localhost:3000/', 'http://localhost/api', 'http://localhost:8080', 'http://127.0.0.1:5173/', 'http://127.0.0.1/',
    'http://localhost:3000/health', 'https://localhost:3000/health', 'https://nodejs.org/api/fs.html']) assert.equal(fetch(decide, url), 'allow', url);
});

test('LOOPBACK-2: every other plain-http host, spelling and user-information form stays denied', t => {
  const decide = evaluator(project(t), load('claude-code'));
  for (const url of ['http://example.com/', 'http://localhost.evil.example/', 'http://127.0.0.1.nip.io/', 'http://[::1]:3000/', 'http://0.0.0.0:3000/',
    'http://2130706433/', 'http://LOCALHOST:3000/', 'http://Localhost/', 'http://127.1/', 'http://0x7f.0.0.1/', 'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/', 'http://localhost./', 'http://evil.example/http://localhost:3000/', 'http://evil.example#http://localhost:3000/'])
    assert.equal(fetch(decide, url), 'API_NOT_ALLOWED', url);
  for (const url of ['http://localhost:3000@evil.example/', 'http://localhost:1@evil.example/', 'http://localhost:80.evil.example/',
    'http://localhost:@evil.example/', 'http://user@localhost:3000/', 'http://localhost:3000/\tx', 'http://localhost:99999/', 'ftp://localhost/'])
    assert.equal(fetch(decide, url), 'GATE_INPUT_INVALID', url);
});

test('LOOPBACK-3: an allowed plain-http URL always parses to localhost or 127.0.0.1', t => {
  const decide = evaluator(project(t), load('claude-code'));
  const hosts = ['localhost', '127.0.0.1', 'localhost.', 'LOCALHOST', 'localhost.evil.example', 'evil.example', '127.0.0.1.evil.example', '[::1]',
    'localhost%40evil.example', 'localhost%2eevil.example', 'evil.example\\@localhost', 'localhost\\@evil.example', 'evil.example#@localhost',
    'evil.example?@localhost', 'localhost@evil.example', '127.0.0.1@evil.example', 'evil.example@localhost'];
  const tails = ['', '/', ':3000', ':3000/', ':3000/api?x=1#y', '/path/../x', ':3000\\@evil.example/', ':80@evil.example/', ':3000%40evil.example/',
    '/%2e%2e/x', ':3000/\\\\evil.example/', '.:3000/', ':3000.evil.example/', ':0x50/', '\t.evil.example/', '#@evil.example', '?@evil.example', '\\evil.example'];
  let checked = 0, allowed = 0;
  for (const host of hosts) {
    for (const tail of tails) {
      const url = `http://${host}${tail}`;
      checked += 1;
      if (fetch(decide, url) !== 'allow') continue;
      allowed += 1;
      assert.ok(['localhost', '127.0.0.1'].includes(new URL(url).hostname), url);
    }
  }
  assert.ok(checked >= 40, `checked ${checked}`);
  assert.ok(allowed > 0, 'some loopback spellings are allowed');
});

test('LOOPBACK-4: the four patterns are owasp-baseline\'s, and the everyday corpus gains exactly the loopback row', t => {
  const claude = load('claude-code'), owasp = load('owasp-baseline');
  assert.deepEqual(claude.toolActions.api.allow, owasp.toolActions.api.allow.slice(0, 5));
  assert.deepEqual(claude.toolActions.api.allow, ['https://*', ...LOOPBACK]);
  assert.deepEqual(claude.toolActions.api.deny, []);
  const root = project(t), now = evaluator(root, claude);
  const before = evaluator(root, { ...claude, toolActions: { ...claude.toolActions, api: { allow: ['https://*'], deny: [] } } });
  const flipped = everyday(root).filter(([toolName, input]) => now(toolName, input) !== before(toolName, input));
  assert.deepEqual(flipped.map(([toolName, input]) => [toolName, input.url, now(toolName, input), before(toolName, input)]),
    [['WebFetch', 'http://localhost:3000/', 'allow', 'API_NOT_ALLOWED']]);
});
