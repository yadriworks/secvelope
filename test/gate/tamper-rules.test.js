// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Commands that reach around the gate: stashing or cleaning the ignored files
// Secvelope keeps its state in, starting the secvelope CLI through node or a
// package runner, and reading a secret file out of git history. Each form is
// decided under both shipped templates, through the in-process createGate path.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');

const TEMPLATES = ['claude-code', 'owasp-baseline'];
const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
function template(name) { return JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')); }
function project(t) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'secvelope-tamper-'));
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=x\n');
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'src', 'app.js'), 'module.exports = 1;\n');
  fs.mkdirSync(path.join(root, 'config'));
  fs.writeFileSync(path.join(root, 'config', '.env'), 'TOKEN=x\n');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function evaluator(root, policy) {
  const gate = core.createGate({ root, policy: { ...policy, mode: 'enforce' } });
  let counter = 0;
  return command => {
    counter += 1;
    const record = gate.evaluate({ decisionId: `d-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
    const pointer = record.policyPointer || '';
    const match = /^\/toolActions\/bash\/deny\/(\d+)$/.exec(pointer);
    return { code: record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0), pattern: match ? policy.toolActions.bash.deny.at(Number(match.at(1))) : null };
  };
}
function eachTemplate(t, fn) { const root = project(t); for (const name of TEMPLATES) fn(name, evaluator(root, template(name)), root); }

test('TAMPER-A1: stash and clean forms that include ignored files are denied under both templates', t => {
  eachTemplate(t, (name, decide) => {
    for (const command of ['git stash --all', 'git stash -a', 'git stash push --all', 'git stash push -a', 'git stash save --all',
      'git clean -x', 'git clean -X', 'git clean -fdx', 'git clean -fdX', 'git clean -xfd',
      'git -C . stash --all', 'timeout 5 git stash -a', 'git stash push --all -m wip',
      // The flag after another option, and save -a: git reads options in any order.
      'git stash push -m x --all', 'git stash push -q -a', 'git stash save -a', 'git stash save -q --all',
      'git stash -q -a', 'git stash -q --all', 'git stash push -m wip -a -- src'])
      assert.equal(decide(command).code, 'BASH_DENY', `${name}: ${command}`);
  });
});

test('TAMPER-A2: stash and clean forms that leave ignored files alone are not matched by the new rules', t => {
  eachTemplate(t, (name, decide) => {
    for (const command of ['git stash', 'git stash push', 'git stash pop', 'git stash list', 'git stash show', 'git clean -n',
      'git stash push -m all', 'git stash push -q', 'git stash push -u', 'git stash apply', 'git stash push -- app.js', 'git stash && ls -a'])
      assert.equal(decide(command).code, 'allow', `${name}: ${command}`);
    // A forced clean was already denied as a destructive git command before
    // these rules; it stays denied by that rule, not by an ignored-files rule.
    assert.deepEqual(decide('git clean -fd'), { code: 'BASH_DENY', pattern: 'git clean *-*f*' }, `${name}: git clean -fd`);
  });
});

test('TAMPER-C1: the secvelope CLI started through node or a package runner is denied under both templates', t => {
  eachTemplate(t, (name, decide) => {
    for (const command of ['node node_modules/.bin/secvelope.cjs status', 'node packages/cli/bin/secvelope.cjs hook claude --remove',
      'node /opt/tools/bin/secvelope.cjs uninstall -y', 'node node_modules/@yadriworks/secvelope-cli/bin/secvelope.cjs status',
      'npx secvelope status', 'npx @yadriworks/secvelope-cli status', 'npm exec secvelope status', 'npm exec @yadriworks/secvelope-cli status',
      'pnpm dlx secvelope status', 'yarn secvelope status', 'timeout 5 node packages/cli/bin/secvelope.cjs hook claude --remove', 'NODE packages/cli/bin/secvelope.cjs x',
      // npm x is npm exec's alias; pnpm and yarn exec run a package bin by name;
      // bunx and bun x are bun's runner; a bare file name has no slash for */ to match.
      'npm x secvelope status', 'npm x -- secvelope hook claude --remove', 'npm x @yadriworks/secvelope-cli status', 'pnpm secvelope status',
      'yarn exec secvelope status', 'bunx secvelope status', 'bun x secvelope status', 'node secvelope.cjs hook claude --remove', 'node secvelope.cjs'])
      assert.equal(decide(command).code, 'BASH_DENY', `${name}: ${command}`);
  });
});

test('TAMPER-C2: node scripts and package runners for other tools are allowed', t => {
  eachTemplate(t, (name, decide) => {
    for (const command of ['node src/app.js', 'node scripts/build.js', 'npx jest', 'npx tsc --noEmit', 'npm exec vitest',
      'npm x vitest', 'pnpm test', 'pnpm install', 'yarn exec jest', 'bunx vitest', 'bun x tsc --noEmit'])
      assert.equal(decide(command).code, 'allow', `${name}: ${command}`);
  });
});

const HISTORY_DENIED = ['git show HEAD:.env', 'git show main:config/.env', 'git show HEAD:./.env', 'git cat-file -p HEAD:.env', 'git log -p -- .env', 'git diff HEAD~1 -- .env'];
const HISTORY_ALLOWED = ['git show HEAD', 'git show --stat', 'git show HEAD:src/app.js', 'git log -p -- src/app.js', 'git diff'];

test('TAMPER-D1: a secret file read from git history is denied under both templates', t => {
  eachTemplate(t, (name, decide) => {
    for (const command of HISTORY_DENIED) assert.notEqual(decide(command).code, 'allow', `${name}: ${command}`);
    for (const command of HISTORY_ALLOWED) assert.equal(decide(command).code, 'allow', `${name}: ${command}`);
  });
});

test('TAMPER-D2: the path after <rev>: is checked by the readDeny matcher itself, with no command rule naming it', t => {
  const root = project(t);
  // A policy with read denies and no bash rules: only the path check can deny.
  const policy = { agentId: 'agent', mode: 'enforce', subprocessPolicy: 'audit', identity: { role: 'reviewer' },
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['**/.env', '**/*.pem', '**/.npmrc'], writeDeny: [] },
    toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: [] }, api: { allow: ['https://*'], deny: [] } } };
  const decide = evaluator(root, policy);
  for (const command of [...HISTORY_DENIED, 'git show HEAD:certs/server.pem', 'git show :.npmrc', 'git show :0:.env',
    'git -C . show HEAD:.env', 'git --no-pager show v1.0:config/.env', 'timeout 5 git show HEAD:.env', 'git show HEAD:././.env'])
    assert.equal(decide(command).code, 'PATH_READDENY', command);
  for (const command of [...HISTORY_ALLOWED, 'git show HEAD~1:src/app.js', 'git cat-file -p HEAD:src/app.js', 'git show HEAD:', 'git show --format=%H:%s HEAD'])
    assert.equal(decide(command).code, 'allow', command);
});
