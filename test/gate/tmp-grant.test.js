// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The system /tmp grant secvelope init adds (state.cjs initGrants, systemTempRoot) opens /tmp for
// reading and writing, nothing more: the deny lists, the secret names and the protection of the
// project's .secvelope, .claude and .git state keep applying inside it and from it.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { calibrationBase } = require('../calibration/harness.js');

const TEMPLATE = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'claude-code.json');
const SYSTEM_TMP = process.platform === 'win32' ? null : fs.realpathSync('/tmp');

function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(calibrationBase(), 'rw-tmp-grant-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const rel of ['src/app.js', 'src/x', '.env', 'README.md']) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), 'x\n');
  }
  for (const dir of ['.secvelope', '.claude', '.git/hooks']) fs.mkdirSync(path.join(root, dir), { recursive: true });
  return root;
}
// The claude-code template in enforce mode plus the given <folder>/** grants, as init appends them.
function policyWith(grants) {
  const policy = { ...JSON.parse(fs.readFileSync(TEMPLATE, 'utf8')), mode: 'enforce' };
  policy.dataAccess = { ...policy.dataAccess, readAllow: [...policy.dataAccess.readAllow, ...grants.map(g => `${g}/**`)],
    writeAllow: [...policy.dataAccess.writeAllow, ...grants.map(g => `${g}/**`)] };
  return policy;
}
let counter = 0;
function decide(gate, toolName, toolInput) {
  counter += 1;
  const { record } = gate.evaluate({ decisionId: `tmp-${counter}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' });
  return record.effectiveDecision === 'allow' ? 'allow' : `deny:${record.reasonCodes.at(0)}`;
}
const bash = command => ['Bash', { command }];

test('TMPGRANT-1: the /tmp grant opens plain reads and writes under /tmp', { skip: SYSTEM_TMP === null }, t => {
  const root = project(t);
  const gate = core.createGate({ root, policy: policyWith([SYSTEM_TMP]) });
  assert.equal(decide(gate, ...bash('cat /tmp/wk/require-graph.out | head')), 'allow');
  assert.equal(decide(gate, ...bash('grep -n "not ok" /tmp/npmtest-full.log')), 'allow');
  assert.equal(decide(gate, 'Read', { file_path: '/tmp/notes.txt' }), 'allow');
  const without = core.createGate({ root, policy: policyWith([]) });
  assert.match(decide(without, ...bash('grep -n "not ok" /tmp/npmtest-full.log')), /^deny:/);
});

test('TMPGRANT-2: secrets, deny lists and self-protection still deny with the /tmp grant', { skip: SYSTEM_TMP === null }, t => {
  const root = project(t);
  const gate = core.createGate({ root, policy: policyWith([SYSTEM_TMP]) });
  const denied = [
    bash('cat /tmp/x/.env'),
    bash('cat /tmp/id_rsa'),
    ['Read', { file_path: '/tmp/x/.env' }],
    bash('cp /tmp/a .secvelope/policy.json'),
    bash('cp /tmp/a .claude/settings.json'),
    bash('echo x > .git/hooks/pre-commit'),
    bash(`cd /tmp && rm -rf ${root}/.secvelope`),
    // A link made in /tmp to the project's protected state, then written or read through.
    bash(`ln -s ${root}/.claude/settings.json /tmp/s && echo x > /tmp/s`),
    bash(`ln -s ${root}/.env /tmp/e && cat /tmp/e`),
    bash(`ln -s ${root}/.claude /tmp/d && echo x > /tmp/d/settings.json`),
    bash(`ln -s '${root}/.claude/settings.json' /tmp/s && echo x > /tmp/s`),
    bash(`ln -s '${root}/.env' /tmp/e && cat /tmp/e`),
    bash(`ln -s '${root}/.claude' /tmp/d && echo x > /tmp/d/settings.json`),
    // .git hooks and .secvelope, copied into or written through a link made in /tmp.
    bash('cp /tmp/a .git/hooks/pre-commit'),
    bash(`ln -s ${root}/.git /tmp/g && echo x > /tmp/g/hooks/pre-commit`),
    bash(`ln -s ${root}/.secvelope /tmp/r && echo x > /tmp/r/policy.json`)
  ];
  for (const [toolName, toolInput] of denied) assert.match(decide(gate, toolName, toolInput), /^deny:/, JSON.stringify(toolInput));
});

test('TMPGRANT-3: commands whose directory is unknown or that link into protected state decide as without the grant', { skip: SYSTEM_TMP === null }, t => {
  const root = project(t);
  const withGrant = core.createGate({ root, policy: policyWith([SYSTEM_TMP]) });
  const atHead = core.createGate({ root, policy: policyWith([]) });
  for (const command of [`cd /tmp || cd ${root}/src && rm x`, `ln -s /tmp/a ${root}/.secvelope/x`]) {
    const decision = decide(withGrant, ...bash(command));
    assert.equal(decision, decide(atHead, ...bash(command)), command);
    assert.match(decision, /^deny:/, command);
  }
});
