// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// grep -r --include: the subtree walk checks only the files grep reads. grep's
// --include is an fnmatch glob, where braces and a leading ! are literal, so
// only single-extension includes (*.js, **/*.js) give extension credit. The
// parser does not record --include yet, so end to end nothing changes here.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { walk, walkSpec, profileKey, decideSubtree } = require('../../packages/core/src/gate/subtree-index.js');
const { compileRules } = require('../../packages/core/src/gate/file-tools.js');

function tmpRoot(t, files) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'grep-include-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const rel of files) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), 'synthetic\n');
  }
  return root;
}
const grep = extra => ({ klass: 'content', profile: 'grep-r', ...extra });

test('GREPINC-1: extension credit only when every include is a single-extension glob', () => {
  const today = walkSpec(grep({}));
  assert.equal(today.ext, null);
  assert.deepEqual(walkSpec(grep({ includes: [] })), today);
  assert.deepEqual(walkSpec(grep({ includes: ['*.js'] })).ext, ['js']);
  assert.deepEqual(walkSpec(grep({ includes: ['*.ts', '*.js'] })).ext, ['js', 'ts']);
  assert.deepEqual(walkSpec(grep({ includes: ['**/*.py'] })).ext, ['py']);
  assert.deepEqual(walkSpec(grep({ includes: ['*.JS', '**/*.js'] })).ext, ['js']);
  for (const includes of [['*.{js,ts}'], ['*.js', '.env*'], ['!x', '*.js'], ['!*.js'], ['*'], ['src/*.js'], ['*.tar.gz'], ['*.js', '*'], ['.env'], [7]]) {
    assert.deepEqual(walkSpec(grep({ includes })), today, JSON.stringify(includes));
  }
  assert.deepEqual(walkSpec(grep({ includes: '*.js' })), today);
  const excluded = walkSpec(grep({ excludeDirs: ['b', 'a', 'a'], includes: ['*.js'] }));
  assert.deepEqual(excluded, { ...today, excludeDirs: ['a', 'b'], ext: ['js'] });
  assert.deepEqual(walkSpec(grep({ excludeDirs: ['b', 'a'] })).excludeDirs, ['a', 'b']);
  assert.notEqual(profileKey(grep({ includes: ['*.js'] }), walkSpec(grep({ includes: ['*.js'] }))), profileKey(grep({}), today));
  assert.equal(profileKey(grep({ includes: ['*.js'] }), walkSpec(grep({ includes: ['*.js'] }))), 'content/grep-r/ext=js');
  // Only grep -r reads includes; a write walk never skips and the other profiles keep their own fields.
  assert.equal(walkSpec({ klass: 'write', profile: 'grep-r', includes: ['*.js'] }).ext, null);
  assert.equal(walkSpec({ klass: 'content', profile: 'grep-tool', includes: ['*.js'] }).ext, null);
  assert.equal(walkSpec({ klass: 'content', profile: 'plain', includes: ['*.js'] }).ext, null);
});

test('GREPINC-2: the walk checks exactly the files the includes let grep read', t => {
  const root = tmpRoot(t, ['.env', 'a.js', 'sub/b.js', 'sub/.env.js']);
  const decide = (includes, readDeny = ['**/.env']) => {
    const rules = compileRules(core.loadPolicy({ agentId: 'a', identity: { role: 'r' }, dataAccess: { readAllow: ['**'], readDeny }, toolActions: {} }));
    const subtree = grep(includes ? { includes } : {}), spec = walkSpec(subtree);
    const walked = walk(root, spec, root);
    assert.equal(walked.ok, true);
    const decision = decideSubtree({ directory: root, subtree, spec, walked, rules, projectRoot: root, externalGrants: [] });
    return decision.deny ? decision.deny.reasonCode : 'allow';
  };
  assert.equal(decide(null), 'PATH_READDENY');
  assert.equal(decide([]), 'PATH_READDENY');
  assert.equal(decide(['*.js']), 'allow');
  assert.equal(decide(['**/*.js', '*.ts']), 'allow');
  assert.equal(decide(['*.env']), 'PATH_READDENY');
  assert.equal(decide(['*.{js,ts}']), 'PATH_READDENY');
  assert.equal(decide(['!*.env']), 'PATH_READDENY');
  // A file grep does read is still checked: .env.js is a .js file.
  assert.equal(decide(['*.js'], ['**/.env', '**/.env.*']), 'PATH_READDENY');
});

test('GREPINC-3: end to end, recursive grep honours a single-extension --include and nothing wider', t => {
  const policy = { agentId: 'a', mode: 'enforce', identity: { role: 'r' }, subprocessPolicy: 'audit',
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['**/.env'] }, toolActions: { allowed: ['*'], bash: { allow: ['*'] } } };
  const decide = (root, command) => {
    const { record } = core.createGate({ root, policy }).evaluate({ decisionId: 'g', sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' });
    return record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0);
  };
  const exposed = tmpRoot(t, ['.env', 'src/a.js']);
  assert.equal(decide(exposed, 'grep -rn x .'), 'PATH_READDENY');
  // With the bash.js producer and the subtree consumer both present, a single-extension --include
  // limits the walk to *.js files, so .env is never read; an --include that grep would read .env through still denies.
  assert.equal(decide(exposed, 'grep -rn x --include="*.js" .'), 'allow');
  assert.equal(decide(exposed, 'grep -rn x --include="*.env" --include=".env" .'), 'PATH_READDENY');
  assert.equal(decide(exposed, 'grep -rn x --include="*.js" --exclude="*.md" .'), 'PATH_READDENY');
  const tucked = tmpRoot(t, ['secrets/.env', 'src/a.js']);
  assert.equal(decide(tucked, 'grep -rn x .'), 'PATH_READDENY');
  assert.equal(decide(tucked, 'grep -rn x --exclude-dir=secrets .'), 'allow');
});
