// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const examples = path.resolve(__dirname, '../examples');
const options = { encoding: 'utf8', timeout: 120000 };
const python = spawnSync('python3', ['--version'], options).status === 0;

test('the Claude Code hook checks both synthetic reads and verifies the new receipts', () => {
  const run = spawnSync(process.execPath, [path.join(examples, 'node/claude-hook.mjs')], options);
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /ALLOW  Read README\.md/);
  assert.match(run.stdout, /DENY   Read \.env   PATH_READDENY/);
  assert.match(run.stdout, /Two additional signed decisions verified/);
});

test('support agent bridge routes the tools and verifies actual side effects', () => {
  const script = path.join(examples, 'node/support-desk.mjs');
  const run = spawnSync(process.execPath, [script, '--stdio'], {
    ...options, input: 'read_case\nexport_customers\nsave_draft\n',
  });
  assert.equal(run.status, 0, run.stderr);
  const [, bulk, draft] = run.stdout.split(/\r?\n/);
  assert.equal(JSON.parse(bulk), 'denied');
  assert.equal(JSON.parse(draft), 'saved');
  assert.match(run.stdout, /1 draft saved, 0 exports, 0 messages sent/);
});

test('four examples run locally without credentials or third-party Python packages', { skip: !python }, () => {
  const run = spawnSync('python3', ['-I', '-B', '-S', path.join(examples, 'four_agents.py'), '--details'], {
    ...options, env: { ...process.env, PATH: path.dirname(process.execPath) + path.delimiter + process.env.PATH },
  });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /Free for personal use/);
  assert.match(run.stdout, /4\/4 passed/);
  assert.match(run.stdout, /weekly CVE fixes/);
  assert.match(run.stdout, /Six signed decisions verified offline/);
  assert.match(run.stdout, /EVIDENCE_REQUIRED/);
  assert.match(run.stdout, /STALE_VERSION/);
  assert.match(run.stdout, /0 exports, 0 messages sent/);
});

test('live OpenAI example refuses a piped key before starting a model or local host', { skip: !python }, () => {
  const run = spawnSync('python3', ['-I', '-B', '-S', path.join(examples, 'openai-agents/booking_agent.py'), '--live'],
    { ...options, input: 'testing-only\n' });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /interactive terminal/);
  assert.doesNotMatch(run.stdout + run.stderr, /testing-only/);
});
