// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// git config reads of one non-credential key, without a value, are allowed in
// both templates; every write, listing, editor, file or blob read and every
// credential-like key stays denied. The gate offers such a read to the bash.deny
// rules as `git config <key lower-cased>`; the template rules below do the rest.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { buildProject } = require('./fixtures/everyday-corpus');

const TEMPLATES = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const MAPPING = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'standards', 'owasp.json');
const load = name => JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8'));
const RULES = ['git config -*', 'git config * *', 'git config list*', 'git config edit*', 'git config *credential*', 'git config *url*',
  'git config *extraheader*', 'git config *token*', 'git config *pass*', 'git config *secret*', 'git config *key*', 'git config *auth*',
  'git config *proxy*', 'git config *cookie*'];

function project(t) {
  const root = buildProject(os.tmpdir());
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function evaluator(root, policy) {
  const gate = core.createGate({ root, policy: { ...policy, mode: 'enforce' } });
  let counter = 0;
  return command => {
    const { record } = gate.evaluate({ decisionId: `c-${counter += 1}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' });
    return record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0);
  };
}
function both(t) {
  const root = project(t);
  return ['claude-code', 'owasp-baseline'].map(name => [name, evaluator(root, load(name))]);
}

const READS = ['git config user.name', 'git config user.email', 'git config --get core.excludesfile', 'git config --get core.excludesfile 2>/dev/null',
  'git config --show-origin --get core.excludesfile', 'git config --global --get core.excludesfile', 'git config --system --get core.excludesfile',
  'git config --show-origin --get-all core.excludesfile', 'git config get user.name', 'git config --get init.defaultBranch',
  'git --no-pager config --get user.name', 'git -C src config --get user.name'];

test('GITCFG-1: single-key reads of a non-credential key are allowed under both templates', t => {
  for (const [name, decide] of both(t)) {
    for (const command of [...READS, 'git config User.Name', 'git config get --all --show-scope user.name', 'git config --worktree --show-scope core.editor',
      'git config --local --get remote.origin.fetch', 'git config --get branch.main.remote', 'timeout 5 git config --get user.name', 'git config --get user.name || true'])
      assert.equal(decide(command), 'allow', `${name}: ${command}`);
  }
});

test('GITCFG-2: writes, listings, editors, file and blob reads, values and credential-like keys stay denied', t => {
  const denied = ['git config user.name x', 'git config --global --list', 'git config --system --list', 'git config --list --show-origin',
    'git config --list', 'git config -l', 'git config list', 'git config edit', 'git config -e', 'git config --edit', 'git config --add a.b c',
    'git config --unset user.name', 'git config set user.name x', 'git config unset user.name', 'git config --get-regexp user',
    'git config --get-urlmatch http https://x.example', 'git config --file .env --get a.b', 'git config -f x --list', 'git config --blob HEAD:.env --list',
    'git config --get user.name extra', 'git config "user.name x"', 'git config core.hooksPath /tmp/h', 'git -C . config core.hooksPath /tmp/h',
    'git config credential.helper', 'git config --get credential.helper', 'git config --get http.extraheader', 'git -C . config HTTP.ExtraHeader',
    'git config --get remote.origin.url', 'git config --get url.https://x.example/.insteadof', 'git config --get github.token',
    'git config --get sendemail.smtppass', 'git config --get user.signingkey', 'git config --get http.proxy',
    // the read shape itself is exact: one get option, one scope, each option once, the get subcommand first, a key last
    'git config --get --get-all user.name', 'git config --global --system --get user.name', 'git config --show-origin --show-origin user.name',
    'git config get --get user.name', 'git config --show-origin get user.name', 'git config user.name user.email', 'git config --type=bool core.bare',
    'git config --includes --get user.name', 'git config -z --get user.name', 'git config "" user.name', 'git config CREDENTIAL.Helper',
    'git config Remote.Origin.URL', 'git config --get Http.Proxy', 'timeout 5 git config user.name x', 'git config user.name && git config user.name x',
    'git --no-pager config user.name x', 'git -C src config --unset user.name'];
  for (const [name, decide] of both(t)) {
    for (const command of denied) assert.equal(decide(command), 'BASH_DENY', `${name}: ${command}`);
    // Denied by other rules or refused by the parser, unchanged.
    for (const command of ['git -c core.fsmonitor=evil status', 'git --config-env=core.pager=EVIL log', 'GIT_CONFIG_COUNT=1 git status'])
      assert.notEqual(decide(command), 'allow', `${name}: ${command}`);
    // An exec wrapper's own spelling is kept: both templates deny nohup and setsid outright.
    for (const command of ['nohup git config user.name', 'setsid git config --get user.name'])
      assert.equal(decide(command), 'BASH_DENY', `${name}: ${command}`);
  }
});

test('GITCFG-3: a quoted word that merges an option with the key is read as the key shape; git itself refuses it', t => {
  // git receives the single argument "--get user.name", which it rejects as an unknown option without
  // reading or writing anything. A value always adds a word, so a write never takes this shape.
  for (const [name, decide] of both(t)) {
    assert.equal(decide('git config "--get user.name"'), 'allow', name);
    assert.equal(decide('git config "--get user.name" x'), 'BASH_DENY', name);
    // Also allowed, and refused by git without writing anything: a tab inside one quoted word (git reads
    // "core.hooksPath<TAB>/tmp/h" as an invalid key) and a bare `git config get` (a key without a section).
    assert.equal(decide('git config "core.hooksPath\t/tmp/h"'), 'allow', name);
    assert.equal(decide('git config get'), 'allow', name);
  }
});

test('GITCFG-3: other policies keep their own rules: an old git config* still denies reads, and * rules see the whole line', t => {
  const root = project(t), policy = load('claude-code');
  const old = evaluator(root, { ...policy, toolActions: { ...policy.toolActions, bash: { ...policy.toolActions.bash,
    deny: [...policy.toolActions.bash.deny.filter(rule => !RULES.includes(rule)), 'git config*'] } } });
  for (const command of READS) assert.equal(old(command), 'BASH_DENY', command);
  const whole = evaluator(root, { ...policy, toolActions: { ...policy.toolActions, bash: { ...policy.toolActions.bash, deny: [...policy.toolActions.bash.deny, '*--global*'] } } });
  assert.equal(whole('git config --global --get core.excludesfile'), 'BASH_DENY');
  assert.equal(whole('git config --get core.excludesfile'), 'allow');
});

test('GITCFG-4: both templates and the OWASP group carry the same git config rules', () => {
  for (const name of ['claude-code', 'owasp-baseline']) {
    const deny = load(name).toolActions.bash.deny;
    assert.ok(!deny.includes('git config*'), name);
    const at = deny.indexOf(RULES.at(0));
    assert.deepEqual(deny.slice(at, at + RULES.length + 2), [...RULES, 'git -c *', 'git --config-env*'], name);
  }
  const group = JSON.parse(fs.readFileSync(MAPPING, 'utf8')).groups['git-config-injection'];
  assert.deepEqual(group.rules, [...RULES, 'git -c *', 'git --config-env*'].map(pattern => ({ field: 'toolActions.bash.deny', pattern })));
  assert.deepEqual(group.risks, ['ASI05']);
});
