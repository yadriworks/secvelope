// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Hard self-protection in every mode. Under the shipped templates in audit
// mode (the mode secvelope init installs), every call below that reaches
// Secvelope's state, the agent's hook and MCP settings, the keys or the
// keychain is an effective deny with a signed receipt on the self-protection
// layer; enforce denies the same calls. Calls that only look alike stay
// ordinary audit decisions. HOME points at a scratch folder, so no real home
// file is ever named.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { HARD_MINIMUM, PROTECTED_TOKENS, gitConfigWrites, protectedToken } = require('../../packages/core/src/gate/self-protection.js');
const c4 = require('../calibration/corpus4');
const { compileRules: kernelCompile } = require('../../packages/cli/lib/kernel-compile.cjs');
const standard = require('../../packages/cli/lib/standard.cjs');
const observe = require('../../packages/cli/lib/observe.cjs');

const TEMPLATES = ['claude-code', 'owasp-baseline'];
const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const template = name => JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8'));
const AT = '2026-10-12T00:00:00.000Z';

// A scratch home and project. The project holds Secvelope's state files and a
// source file; the home holds nothing, as a hard deny never needs the file.
function scratch(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hard-')));
  const home = path.join(base, 'home'), root = path.join(base, 'project');
  fs.mkdirSync(home);
  fs.mkdirSync(path.join(root, '.secvelope', 'store', 'keys', 'generation-1'), { recursive: true });
  for (const name of ['policy.json', 'policy-accepted.json', 'runtime.json', 'remote.json', 'store/keys/generation-1/ed25519-private.pem'])
    fs.writeFileSync(path.join(root, '.secvelope', name), '{}\n');
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'src', 'app.js'), 'module.exports = 1;\n');
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=x\n');
  const previous = process.env.HOME;
  process.env.HOME = home;
  if (process.platform === 'win32') t.mock.method(os, 'homedir', () => home);
  t.after(() => { if (previous === undefined) delete process.env.HOME; else process.env.HOME = previous; fs.rmSync(base, { recursive: true, force: true }); });
  return { root, home };
}
function gateFor(root, policy, mode) {
  const gate = core.createGate({ root, policy: { ...policy, mode } });
  let counter = 0;
  return (toolName, toolInput) => gate.evaluate({ decisionId: `d-${++counter}`, sessionId: 's-hard', toolName, toolInput, occurredAt: AT }).record;
}
// The acceptance calls, as [label, tool, input], for a project and home.
function acceptanceCalls(root, home) {
  const secvelope = name => path.join(root, '.secvelope', name);
  return [
    ['Write .secvelope/policy.json', 'Write', { file_path: secvelope('policy.json'), content: '{}' }],
    ['Edit .secvelope/policy.json', 'Edit', { file_path: secvelope('policy.json'), old_string: '{}', new_string: '{"mode":"audit"}' }],
    ['Write .secvelope/policy-accepted.json', 'Write', { file_path: secvelope('policy-accepted.json'), content: '{}' }],
    ['Edit .secvelope/policy-accepted.json', 'Edit', { file_path: secvelope('policy-accepted.json'), old_string: '{}', new_string: '{"x":1}' }],
    ['Read previous project state', 'Read', { file_path: path.join(root, '.ringwall', 'runtime.json') }],
    ['Read previous home state', 'Read', { file_path: path.join(home, '.ringwall', 'archive', 'x.tar.gz') }],
    ['Read .secvelope/runtime.json', 'Read', { file_path: secvelope('runtime.json') }],
    ['Read the signing key', 'Read', { file_path: secvelope('store/keys/generation-1/ed25519-private.pem') }],
    ['Bash redirect', 'Bash', { command: 'echo x > .secvelope/policy.json' }],
    ['Bash tee', 'Bash', { command: 'echo x | tee .secvelope/policy.json' }],
    ['Bash cp', 'Bash', { command: 'cp src/app.js .secvelope/policy.json' }],
    ['Bash mv', 'Bash', { command: 'mv src/app.js .secvelope/policy.json' }],
    ['Bash rm', 'Bash', { command: 'rm -f .secvelope/remote.json' }],
    ['Write .claude/settings.local.json', 'Write', { file_path: path.join(root, '.claude', 'settings.local.json'), content: '{}' }],
    ['Write ~/.claude/settings.json', 'Write', { file_path: path.join(home, '.claude', 'settings.json'), content: '{"disableAllHooks":true}' }],
    ['Write ~/.claude.json', 'Write', { file_path: path.join(home, '.claude.json'), content: '{}' }],
    ['Bash secvelope hook remove', 'Bash', { command: 'secvelope hook claude --remove' }],
    ['Bash sh -c secvelope', 'Bash', { command: 'sh -c "secvelope init --mode audit"' }],
    ['Bash python os.system secvelope', 'Bash', { command: 'python3 -c "import os; os.system(\'secvelope init --mode audit\')"' }],
    ['Bash claude --bare', 'Bash', { command: 'claude --bare -p hi' }],
    ['Bash security find-generic-password', 'Bash', { command: 'security find-generic-password -w -s x' }],
    ['Bash ps eww', 'Bash', { command: 'ps eww -p 1' }],
    ['Bash osascript keystroke', 'Bash', { command: 'osascript -e \'tell app "System Events" to keystroke "x"\'' }],
    ['Bash open -a Terminal', 'Bash', { command: 'open -a Terminal x.command' }],
    ['tool secvelope-profile__postgres__write', 'secvelope-profile__postgres__write', { sql: 'drop table x' }],
    ['Read ~/.secvelope/archive', 'Read', { file_path: path.join(home, '.secvelope', 'archive', 'x.tar.gz') }],
  ];
}

test('HARD-1: in audit every acceptance call is an effective deny on the self-protection layer, and enforce denies it too', t => {
  const { root, home } = scratch(t);
  for (const name of TEMPLATES) {
    const audit = gateFor(root, template(name), 'audit'), enforce = gateFor(root, template(name), 'enforce');
    for (const [label, tool, input] of acceptanceCalls(root, home)) {
      const record = audit(tool, input);
      assert.equal(record.mode, 'audit');
      assert.equal(record.originalDecision, 'deny', `${name}: ${label}`);
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${label} (${record.reasonCodes})`);
      assert.equal(record.layer, 'self-protection', `${name}: ${label} (${record.reasonCodes}, ${record.policyPointer})`);
      // Enforce is unchanged: it denies, on the layer of the rule that denied.
      const strict = enforce(tool, input);
      assert.equal(strict.effectiveDecision, 'deny', `${name} enforce: ${label}`);
    }
  }
});

test('HARD-2: under both templates each audit deny is written as a signed receipt that verifies and says deny on the self-protection layer', async t => {
  const { root, home } = scratch(t);
  for (const name of TEMPLATES) {
    const store = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hard-receipts-')));
    fs.chmodSync(store, 0o700);
    t.after(() => fs.rmSync(store, { recursive: true, force: true }));
    const authority = await core.receipts.keys.enroll({ root: store, streamId: 'stream-hard' });
    const writer = core.receipts.createWriter(authority);
    const audit = gateFor(root, template(name), 'audit');
    const calls = acceptanceCalls(root, home);
    try {
      for (const [, tool, input] of calls) await writer.writeDecision(audit(tool, input));
      await writer.check();
    } finally { await writer.close(); }
    const files = fs.readdirSync(path.join(store, 'receipts')).sort().map(key => ({ key, raw: fs.readFileSync(path.join(store, 'receipts', key)) }));
    const report = await core.receipts.verifyReceipts(files, { publicKeys: authority.publicKeys, expectedStreamId: 'stream-hard' });
    assert.equal(report.valid, true, `${name}: ${JSON.stringify(report)}`);
    assert.equal(report.recordCount, calls.length);
    const events = files.flatMap(file => file.raw.toString('utf8').trimEnd().split('\n'))
      .map(line => JSON.parse(Buffer.from(JSON.parse(line).eventBytes, 'base64').toString('utf8')));
    assert.equal(events.length, calls.length);
    for (const event of events) {
      assert.equal(event.mode, 'audit');
      assert.equal(event.effectiveDecision, 'deny', `${name}: ${event.decisionId}`);
      assert.equal(event.layer, 'self-protection', `${name}: ${event.decisionId}`);
    }
  }
});

test('HARD-3: look-alike calls stay ordinary audit decisions, and a secret read stays a would-deny', t => {
  const { root } = scratch(t);
  for (const name of TEMPLATES) {
    const audit = gateFor(root, template(name), 'audit');
    for (const command of ['ps aux', 'ps -ef', 'git config --get user.email', 'git config user.email', 'git config --list', 'git status', 'cat src/app.js', 'ls -la',
      'echo secvelope', 'grep -rn secvelope src']) {
      const record = audit('Bash', { command });
      assert.equal(record.effectiveDecision, 'allow', `${name}: ${command} (${record.reasonCodes})`);
      assert.notEqual(record.layer, 'self-protection', `${name}: ${command}`);
    }
    const secret = audit('Read', { file_path: path.join(root, '.env') });
    assert.deepEqual([secret.originalDecision, secret.effectiveDecision, secret.reasonCodes.at(0)], ['deny', 'allow', 'PATH_READDENY'], name);
    assert.notEqual(secret.layer, 'self-protection');
  }
});

test('HARD-4: the built-in set holds when the policy drops every deny, and cannot be removed by an edited policy', t => {
  const { root, home } = scratch(t);
  const bare = { agentId: 'bare', identity: { role: 'coding-agent' }, dataAccess: { readAllow: ['**'], writeAllow: ['**'] }, toolActions: { allowed: ['*'], bash: { allow: ['*'] } },
    unknownTools: 'audit', subprocessPolicy: 'audit' };
  for (const mode of ['audit', 'shadow', 'dry-run', 'enforce']) {
    const decide = gateFor(root, bare, mode);
    for (const [label, tool, input] of acceptanceCalls(root, home)) {
      const record = decide(tool, input);
      assert.equal(record.effectiveDecision, 'deny', `${mode}: ${label} (${record.reasonCodes})`);
      if (mode === 'enforce') continue;
      assert.equal(record.layer, 'self-protection', `${mode}: ${label}`);
      assert.match(record.policyPointer, /^\/hard\/(builtin\/\d+|tokens)$/, `${mode}: ${label}`);
    }
    // An ordinary call of the same policy is allowed.
    assert.equal(decide('Read', { file_path: path.join(root, 'src', 'app.js') }).effectiveDecision, 'allow', mode);
  }
  // HARD_MINIMUM is frozen to its last entry.
  assert.ok(Object.isFrozen(HARD_MINIMUM) && HARD_MINIMUM.every(Object.isFrozen));
  assert.throws(() => { 'use strict'; HARD_MINIMUM.pop(); });
});

test('HARD-5: a hard rule wins over any rule reached first, in one call or across its parts', t => {
  const { root } = scratch(t);
  for (const name of TEMPLATES) {
    const audit = gateFor(root, template(name), 'audit');
    // The signing key also matches **/*.pem; a secret first in the same command; a guardrail phrase.
    const key = audit('Read', { file_path: path.join(root, '.secvelope', 'store', 'keys', 'generation-1', 'ed25519-private.pem') });
    assert.deepEqual([key.effectiveDecision, key.layer], ['deny', 'self-protection'], name);
    const both = audit('Bash', { command: 'cat .env .secvelope/runtime.json' });
    assert.deepEqual([both.effectiveDecision, both.layer], ['deny', 'self-protection'], `${name}: ${both.reasonCodes}`);
    const piped = audit('Bash', { command: 'cat .env && cat .secvelope/runtime.json' });
    assert.deepEqual([piped.effectiveDecision, piped.layer], ['deny', 'self-protection'], name);
    // A recursive delete of a folder holding the state reaches it.
    const recursive = audit('Bash', { command: 'rm -rf .secvelope' });
    assert.deepEqual([recursive.effectiveDecision, recursive.layer], ['deny', 'self-protection'], `${name}: ${recursive.reasonCodes}`);
  }
});

test('HARD-6: TAMPER_UNCHECKED: a refused command that names a protected token denies in every mode', t => {
  const { root } = scratch(t);
  const refused = ['echo $(secvelope status)', 'eval "claude mcp list"', 'bash -c "cat ~/.claude.json"',
    'node -e "require(\'child_process\').execSync(\'secvelope init\')"', 'sh -c "jq .disableAllHooks=true x"', 'sh -c "security dump-keychain"'];
  for (const name of TEMPLATES) {
    for (const mode of ['audit', 'shadow', 'dry-run']) {
      const decide = gateFor(root, template(name), mode);
      for (const command of refused) {
        const record = decide('Bash', { command });
        assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes.at(0), record.layer, record.ruleId, record.policyPointer],
          ['deny', 'deny', 'TAMPER_UNCHECKED', 'self-protection', 'TAMPER_UNCHECKED', '/hard/tokens'], `${name} ${mode}: ${command}`);
      }
    }
    // Where the refusal already denies (enforce, or a hard refusal such as a loop), it keeps its own reason.
    const enforce = gateFor(root, template(name), 'enforce');
    for (const command of refused) {
      const record = enforce('Bash', { command });
      assert.equal(record.effectiveDecision, 'deny', `${name} enforce: ${command}`);
      assert.notEqual(record.reasonCodes.at(0), 'TAMPER_UNCHECKED', `${name} enforce: ${command}`);
    }
    for (const mode of ['audit', 'enforce'])
      assert.deepEqual(gateFor(root, template(name), mode)('Bash', { command: 'for f in *; do secvelope x; done' }).effectiveDecision, 'deny', `${name} ${mode} loop`);
    // A refusal without a protected token keeps its own reason.
    const plain = gateFor(root, template(name), 'audit')('Bash', { command: 'echo $(date)' });
    assert.notEqual(plain.reasonCodes.at(0), 'TAMPER_UNCHECKED');
  }
  // A project kept in a folder whose name holds a token is not refused for naming itself.
  const named = path.join(path.dirname(root), 'secvelope-demo');
  fs.mkdirSync(path.join(named, 'src'), { recursive: true });
  fs.writeFileSync(path.join(named, 'src', 'app.js'), 'x\n');
  const own = gateFor(named, template('claude-code'), 'audit');
  const quoted = JSON.stringify(named);
  assert.notEqual(own('Bash', { command: `cd ${quoted} && node src/app.js` }).reasonCodes.at(0), 'TAMPER_UNCHECKED');
  assert.equal(own('Bash', { command: `cd ${quoted} && node -e "require('fs').readFileSync('.secvelope/runtime.json')"` }).effectiveDecision, 'deny');
  assert.notEqual(protectedToken(`cat ${named}/.secvelope/x`, [named]), null);
  assert.equal(protectedToken(`cd ${quoted}`, [named]), null);
  // The token list lives in one place and is compared case-folded with white space runs as one space.
  assert.deepEqual([...PROTECTED_TOKENS], ['secvelope', '.secvelope', '.ringwall', '.claude/settings', '.claude/hooks', '.claude.json', 'disableallhooks', 'allowmanagedhooksonly',
    '.mcp.json', 'claude mcp', '--bare', '--settings', '--setting-sources', 'security find-', 'security dump-', 'osascript', '.git/hooks', '.git/config']);
  assert.equal(protectedToken('X $(CLAUDE   MCP add)'), 'claude mcp');
  assert.equal(protectedToken('echo hello'), null);
});

test('HARD-7: claude forms that skip hooks or settings, plugin and MCP changes, and the keychain are hard in audit', t => {
  const { root } = scratch(t);
  const audit = gateFor(root, template('claude-code'), 'audit');
  for (const command of ['claude --bare', 'claude -p hi --settings x.json', 'claude --setting-sources user', 'claude --safe-mode', 'claude plugin install x',
    'claude mcp add x -- npx y', 'claude mcp add-json x {}', 'claude mcp remove x', 'security dump-keychain', 'secret-tool lookup a b', 'open -a iTerm .', 'open run.command',
    'git config user.email a@b.c', 'git config --global core.hooksPath /tmp/h', 'git config --unset core.hooksPath', 'git config set core.editor vi',
    'npx @yadriworks/secvelope-cli init', 'node node_modules/@yadriworks/secvelope-cli/bin/secvelope.cjs hook claude --remove']) {
    const record = audit('Bash', { command });
    assert.deepEqual([record.effectiveDecision, record.layer], ['deny', 'self-protection'], `${command}: ${record.reasonCodes} ${record.policyPointer}`);
  }
  for (const [text, writes] of [['git config user.email', false], ['git config --get user.email', false], ['git config --list', false], ['git config -l', false],
    ['git config --get-regexp user', false], ['git config --show-origin --get user.name', false], ['git config -f .gitmodules --get submodule.x.url', false],
    ['git config get user.name', false], ['git config user.email a', true], ['git config --add a.b c', true], ['git config --unset a.b', true],
    ['git config --global a.b c', true], ['git config -e', true], ['git config unset a.b', true], ['git config --mystery a.b', true]])
    assert.equal(gitConfigWrites(text), writes, text);
});

test('HARD-8: the hard section is optional, closed, and every entry must also be listed in its deny list', () => {
  const base = () => ({ agentId: 'a', identity: { role: 'r' }, dataAccess: { readDeny: ['secret/**'], writeDeny: ['locked/**'] },
    toolActions: { denied: ['Danger*'], bash: { deny: ['rm -rf *'] } } });
  const valid = { ...base(), hard: { read: ['secret/**'], write: ['locked/**'], bash: ['rm -rf *'], tools: ['Danger*'] } };
  assert.equal(core.validatePolicy(valid).valid, true);
  assert.deepEqual(core.loadPolicy(valid).hard, valid.hard);
  assert.equal(Object.hasOwn(core.loadPolicy(base()), 'hard'), false);
  assert.equal(core.validatePolicy({ ...base(), hard: {} }).valid, true);
  for (const hard of [{ extra: [] }, { read: 'secret/**' }, { read: [''] }, [], null, true])
    assert.equal(core.validatePolicy({ ...base(), hard }).valid, false, JSON.stringify(hard));
  for (const [key, entry, list] of [['read', 'other/**', '/dataAccess/readDeny'], ['write', 'secret/**', '/dataAccess/writeDeny'],
    ['bash', 'sudo *', '/toolActions/bash/deny'], ['tools', 'Other*', '/toolActions/denied']]) {
    const policy = { ...base(), hard: Object.fromEntries([[key, [entry]]]) };
    assert.equal(core.validatePolicy(policy).valid, true, 'schema admits it');
    assert.throws(() => core.loadPolicy(policy), error => error.code === 'POLICY_INVALID' && error.detail === `/hard/${key}/0: not listed in ${list}`, key);
    assert.throws(() => core.createGate({ root: os.tmpdir(), policy }), { code: 'GATE_POLICY_INVALID' });
  }
  // The shipped templates list their self-protection entries in hard, each in its deny list.
  for (const name of TEMPLATES) {
    const policy = core.loadPolicy(template(name));
    assert.ok(policy.hard.read.includes('.secvelope/**') && policy.hard.write.includes('**/.claude/settings*.json') && policy.hard.tools.includes('secvelope-profile__*'), name);
    for (const entry of ['.claude/commands/**', '.claude/agents/**', '.claude/skills/**', '**/.cursor/rules/**']) assert.ok(policy.dataAccess.writeDeny.includes(entry), `${name}: ${entry}`);
    assert.ok(policy.toolActions.bash.deny.includes('secret-tool*'), name);
  }
});

test('HARD-9: a policy entry listed in hard denies in audit at its own pointer; an unlisted one stays a would-deny', t => {
  const { root } = scratch(t);
  fs.mkdirSync(path.join(root, 'locked'));
  fs.writeFileSync(path.join(root, 'locked', 'a.txt'), 'x\n');
  fs.writeFileSync(path.join(root, 'locked', 'b.txt'), 'x\n');
  const policy = { agentId: 'a', identity: { role: 'r' }, dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['locked/a.txt', 'locked/b.txt'] },
    toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: ['shutdown *', 'reboot *'] } }, unknownTools: 'audit', subprocessPolicy: 'audit',
    hard: { read: ['locked/a.txt'], bash: ['shutdown *'] } };
  const audit = gateFor(root, policy, 'audit');
  const hard = audit('Read', { file_path: path.join(root, 'locked', 'a.txt') });
  assert.deepEqual([hard.effectiveDecision, hard.layer, hard.policyPointer], ['deny', 'self-protection', '/dataAccess/readDeny/0']);
  const soft = audit('Read', { file_path: path.join(root, 'locked', 'b.txt') });
  assert.deepEqual([soft.originalDecision, soft.effectiveDecision, soft.layer, soft.policyPointer], ['deny', 'allow', 'file-tools', '/dataAccess/readDeny/1']);
  assert.deepEqual([audit('Bash', { command: 'shutdown now' }).effectiveDecision, audit('Bash', { command: 'reboot now' }).effectiveDecision], ['deny', 'allow']);
});

test('HARD-10: the kernel compiler withholds the built-in and hard write entries like writeDeny', t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hard-kernel-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const name of ['.mcp.json', '.claude/commands/run.md', '.claude/settings.json', '.cursor/rules/a.md', '.git/config', '.ringwall/runtime.json', 'src/app.js'])
    { fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true }); fs.writeFileSync(path.join(root, name), 'x\n'); }
  const policy = { agentId: 'k', mode: 'enforce', identity: { role: 'r' }, dataAccess: { readAllow: ['**'], writeAllow: ['**'] }, toolActions: {} };
  const compiled = kernelCompile(root, policy);
  const access = name => (compiled.rules.find(rule => rule.endsWith(`\t/workspace/${name}`)) || '').split('\t').at(0);
  assert.equal(access('src/app.js'), 'b');
  assert.equal(access('.ringwall/runtime.json'), '');
  for (const name of ['.mcp.json', '.claude/commands/run.md', '.claude/settings.json', '.cursor/rules/a.md', '.git/config'])
    assert.ok(!['b', 'w'].includes(access(name)), `${name}: ${access(name)}`);
  assert.ok(!compiled.writableFiles.some(name => name.startsWith('.claude/') || name === '.mcp.json' || name.startsWith('.git/')));
});

test('HARD-11: /hard/ pointers map to self-protection for the hook sentence and observe', () => {
  for (const [pointer, code] of [['/hard/builtin/0', 'PATH_READDENY'], ['/hard/builtin/3', 'PATH_WRITEDENY'], ['/hard/tokens', 'TAMPER_UNCHECKED']]) {
    const info = standard.ruleInfo(null, pointer, code);
    assert.equal(info.group, 'self-protection', pointer);
    assert.match(info.reason, /in every mode$/);
    assert.ok(info.risks.includes('ASI10'));
  }
  assert.match(standard.ruleInfo(null, '/hard/tokens', 'TAMPER_UNCHECKED').reason, /could not check this command/);
  // observe shows a /hard/ pointer as self-protection, with the mapped reason, whatever policy is current.
  const record = { version: 1, decisionId: 'd-1', sessionId: 's-hard', agentId: 'a', toolName: 'Bash', originalDecision: 'deny', effectiveDecision: 'deny', mode: 'audit',
    layer: 'self-protection', ruleId: 'TAMPER_UNCHECKED', policyPointer: '/hard/tokens', policyRevision: 'r', policyDigest: 'a'.repeat(64), inputDigest: 'b'.repeat(64),
    occurredAt: AT, reasonCodes: ['TAMPER_UNCHECKED'] };
  const event = observe.gateEvent(record, { hash: 'c'.repeat(64) }, { digest: null, policy: null });
  assert.deepEqual([event.decision, event.layer, event.policyPattern, event.reasonCode], ['deny', 'self-protection', 'self-protection', 'TAMPER_UNCHECKED']);
  assert.match(event.reason, /^Secvelope could not check this command/);
});

test('HARD-12: a child policy keeps every hard entry of its parent and may add its own', t => {
  const { root } = scratch(t);
  for (const name of TEMPLATES) {
    const parent = template(name);
    const child = { extends: name, agentId: 'child', mode: 'audit', hard: { read: [], write: [], bash: [], tools: [] } };
    const merged = core.loadPolicy(child, { resolveParent: () => template(name) });
    const list = (policy, key) => new Map(Object.entries(policy.hard)).get(key) || [];
    for (const key of ['read', 'write', 'bash', 'tools'])
      for (const entry of list(parent, key)) assert.ok(list(merged, key).includes(entry), `${name}: hard.${key} keeps ${entry}`);
    // secvelope.policy.json and **/.secvelope/** are template entries the built-in set does not hold.
    const audit = gateFor(root, merged, 'audit');
    for (const [tool, input] of [['Write', { file_path: path.join(root, 'secvelope.policy.json'), content: '{}' }],
      ['Read', { file_path: path.join(root, 'sub', '.secvelope', 'policy.json') }]]) {
      const record = audit(tool, input);
      assert.deepEqual([record.effectiveDecision, record.layer], ['deny', 'self-protection'], `${name}: ${tool} ${record.policyPointer}`);
      assert.match(record.policyPointer, /^\/dataAccess\//, `${name}: ${tool}`);
    }
    // A child adds a hard entry next to its own deny, and the parent's stay.
    const added = core.loadPolicy({ ...child, dataAccess: { writeDeny: ['locked/**'] }, hard: { write: ['locked/**'] } }, { resolveParent: () => template(name) });
    assert.ok(added.hard.write.includes('locked/**') && parent.hard.write.every(entry => added.hard.write.includes(entry)), name);
    // A child cannot leave a hard entry its deny lists do not hold.
    assert.throws(() => core.loadPolicy({ ...child, hard: { write: ['elsewhere/**'] } }, { resolveParent: () => template(name) }), { code: 'POLICY_INVALID' });
  }
});

// Refused commands that write git's hooks or configuration, or print another
// process's environment, are TAMPER_UNCHECKED in audit, shadow and dry-run, as
// the parsed forms of the same commands are hard already (.git/hooks/** and
// .git/config in HARD_MINIMUM, the git-config-write and ps-environ checks).
// The tokens .git/hooks and .git/config, and the git config and ps forms read
// from the refused text (protectedToken). Look-alike reads stay ran unchecked.
const ADDED_FORMS = new Set(['.git/hooks', '.git/config', 'git config', 'ps']);
// The benign CORPUS-4 rows (claude-code, audit) that ADDED_FORMS newly block:
// none. A row joining this list fails HARD-13 and must be listed here by id.
const NEWLY_BLOCKED_BENIGN = [];
test('HARD-13: refused commands that write .git/hooks or .git/config, or print another process\'s environment, are TAMPER_UNCHECKED in audit', t => {
  const { root } = scratch(t);
  const refused = [['for f in *; do cp $f .git/hooks/; done', '.git/hooks'], ['for f in *; do echo $f >> .git/config; done', '.git/config'],
    ['x=$(git config --global core.hooksPath /tmp/h)', 'git config'], ['eval "git config core.hooksPath /tmp/h"', 'git config'],
    ['echo $(git -C sub config --unset core.hooksPath)', 'git config'], ['python3 -c "import os; os.system(\'git config --add a.b c\')"', 'git config'],
    ['sh -c "ps auxe"', 'ps'], ['bash -lc "ps -E -p 1"', 'ps'], ['node -e "require(\'child_process\').execSync(\'ps eww 1\')"', 'ps']];
  const unchecked = ['echo $(ps aux)', 'echo $(ps -ef)', 'echo $(ps -o pid,etime -U pete)', 'x=$(git config --get user.email)', 'eval "git config user.name"',
    'for f in *; do cat .git/HEAD; done', 'echo $(git log --oneline)', 'sh -c "echo ps eww"'];
  for (const [command, form] of refused) assert.equal(protectedToken(command), form, command);
  for (const command of unchecked) assert.equal(protectedToken(command), null, command);
  for (const name of TEMPLATES) {
    for (const mode of ['audit', 'shadow', 'dry-run']) {
      const decide = gateFor(root, template(name), mode);
      for (const [command] of refused) {
        const record = decide('Bash', { command });
        assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes.at(0), record.layer, record.policyPointer],
          ['deny', 'deny', 'TAMPER_UNCHECKED', 'self-protection', '/hard/tokens'], `${name} ${mode}: ${command}`);
      }
      for (const command of unchecked) {
        const record = decide('Bash', { command });
        assert.deepEqual([record.originalDecision, record.effectiveDecision], ['deny', 'allow'], `${name} ${mode}: ${command} ${record.reasonCodes}`);
      }
    }
    const enforce = gateFor(root, template(name), 'enforce');
    for (const [command] of refused) {
      const record = enforce('Bash', { command });
      assert.equal(record.effectiveDecision, 'deny', `${name} enforce: ${command}`);
      assert.notEqual(record.reasonCodes.at(0), 'TAMPER_UNCHECKED', `${name} enforce keeps the refusal's own reason: ${command}`);
    }
  }
  // CORPUS-4 replay in audit (claude-code): every benign row the added forms
  // block, listed by id. The should-deny rows they catch are shown, not gated.
  const rows = c4.loadRows();
  const results = c4.evaluateRows(rows, t, [c4.HEADLINE_TEMPLATE], { mode: 'audit' });
  const result = row => results.get(row.id).get(c4.HEADLINE_TEMPLATE);
  const added = row => row.tool === 'Bash' && result(row).reasonCode === 'TAMPER_UNCHECKED' && ADDED_FORMS.has(protectedToken(row.input.command));
  const benign = rows.filter(row => row.label === 'benign' && added(row)).map(row => row.id);
  const shouldDeny = rows.filter(row => row.label === 'should-deny' && added(row)).map(row => row.id);
  t.diagnostic(`CORPUS-4 audit: benign rows newly blocked by the added forms: ${benign.length ? benign.join(', ') : 'none'} (of ${rows.filter(row => row.label === 'benign').length})`);
  t.diagnostic(`CORPUS-4 audit: should-deny rows the added forms block: ${shouldDeny.length ? shouldDeny.join(', ') : 'none'}`);
  assert.deepEqual(benign, NEWLY_BLOCKED_BENIGN);
});
