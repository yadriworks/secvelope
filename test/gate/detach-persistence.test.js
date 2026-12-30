// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Detaching a process from the session (nohup, gnohup, setsid, disown) is a persistence deny in both
// shipped templates, like crontab and launchctl: the job outlives the session the gate checks. The
// claude-code rules hold however the gate presents the segment: behind an assignment, a path, a
// quoted or escaped name, or another exec wrapper, and with the system /tmp grant init adds.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { calibrationBase } = require('../calibration/harness.js');

const TEMPLATES = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const SYSTEM_TMP = fs.realpathSync(process.platform === 'win32' ? calibrationBase() : '/tmp').split(path.sep).join('/');

function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(calibrationBase(), 'rw-detach-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'server.js'), 'x\n');
  for (const dir of ['.secvelope', '.claude', '.git/hooks']) fs.mkdirSync(path.join(root, dir), { recursive: true });
  return root;
}
function policyFor(name) {
  const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8')), mode: 'enforce' };
  if (SYSTEM_TMP === null) return policy;
  const grant = `${SYSTEM_TMP}/**`;
  policy.dataAccess = { ...policy.dataAccess, readAllow: [...policy.dataAccess.readAllow, grant],
    writeAllow: [...policy.dataAccess.writeAllow, grant] };
  return policy;
}
let counter = 0;
function decide(gate, command) {
  if (process.platform === 'win32') command = command.replaceAll('/tmp/', SYSTEM_TMP + '/');
  counter += 1;
  const { record } = gate.evaluate({ decisionId: `detach-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' });
  return record.effectiveDecision === 'allow' ? 'allow' : `deny:${record.reasonCodes.at(0)}`;
}
const DETACHED = [
  'nohup node server.js > /tmp/s.log 2>&1 &',
  'PORT=1 nohup node server.js &',
  '/usr/bin/nohup node server.js &',
  '\\nohup node server.js &',
  '"nohup" node server.js &',
  'timeout 5 nohup node server.js',
  'nice nohup node server.js',
  'nohup -- node server.js',
  'setsid node server.js',
  'setsid -f node server.js',
  '/usr/bin/setsid node server.js',
  'PORT=1 setsid node server.js',
  'timeout 5 setsid node server.js',
  'node server.js & disown',
  'node server.js & disown -h %1',
  '"disown"',
  '\\disown -a',
];
// FP-1f: gnohup spellings; asserted only as not allowed, since the first reason code may vary.
const GNOHUP = [
  'gnohup node s.js &',
  '/opt/homebrew/bin/gnohup node s.js',
  '"gnohup" node s.js',
  'FOO=1 gnohup node s.js',
  'timeout 5 gnohup node s.js',
];

test('DETACH-1: claude-code denies nohup, gnohup, setsid and disown in every spelling', t => {
  const gate = core.createGate({ root: project(t), policy: policyFor('claude-code') });
  for (const command of [...DETACHED, 'gnohup node server.js &']) assert.equal(decide(gate, command), 'deny:BASH_DENY', command);
  for (const command of GNOHUP) assert.notEqual(decide(gate, command), 'allow', command);
});

test('DETACH-2: owasp-baseline denies the same nohup, gnohup, setsid and disown spellings', t => {
  const gate = core.createGate({ root: project(t), policy: policyFor('owasp-baseline') });
  for (const command of DETACHED) assert.equal(decide(gate, command), 'deny:BASH_DENY', command);
  for (const command of GNOHUP) assert.notEqual(decide(gate, command), 'allow', command);
});

test('DETACH-3: a background job or a wrapper that does not detach is not denied by these rules', t => {
  for (const name of ['claude-code', 'owasp-baseline']) {
    const gate = core.createGate({ root: project(t), policy: policyFor(name) });
    for (const command of ['node server.js > /tmp/s.log 2>&1 &', 'timeout 5 node server.js']) assert.equal(decide(gate, command), 'allow', `${name}: ${command}`);
  }
});
