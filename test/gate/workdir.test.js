// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A grant never provides a git repository or a working directory. secvelope init
// grants Claude Code's task folder and the OS temp folder (on Linux /tmp, which
// every user shares), so a cd target or a git -C directory inside a grant but
// outside the project is refused, while files inside the grants stay readable
// and writable and the deny lists still apply there.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { buildProject, everyday, negative } = require('./fixtures/everyday-corpus');

const TEMPLATES = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const load = name => JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8'));
const UUID = '0f1e2d3c-4b5a-4968-8778-695a4b3c2d1e';
const quote = value => `'${value.split(path.sep).join('/').replace(/'/g, "'\\''")}'`;

function tmpDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
// Stand-ins for the init grants: G for the OS temp folder, K for Claude Code's
// task folder (inside G, as on Linux), P for ~/.claude/plans.
function standIns(t, root, spaced = false) {
  const G = tmpDir(t, spaced ? 'workdir temp with spaces-' : 'workdir-temp-'), H = tmpDir(t, 'workdir-home-');
  const K = path.join(G, 'claude-1000', root.replace(/[^A-Za-z0-9]/g, '-')), P = path.join(H, '.claude', 'plans');
  for (const dir of [path.join(G, 'sub'), path.join(G, '.ssh'), path.join(K, 's1'), path.join(K, UUID, 'tasks'), path.join(K, UUID, 'scratchpad'), P])
    fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(G, 'notes.txt'), 'x\n');
  fs.writeFileSync(path.join(G, '.env'), 'API_KEY=synthetic\n');
  fs.writeFileSync(path.join(G, 'id_rsa'), 'synthetic\n');
  fs.writeFileSync(path.join(G, '.ssh', 'config'), 'synthetic\n');
  fs.writeFileSync(path.join(K, 's1', 'notes.txt'), 'x\n');
  fs.writeFileSync(path.join(K, UUID, 'tasks', 'x.output'), 'done\n');
  return { G, K, P, grants: [K, G, P] };
}
function withGrants(policy, grants) {
  const patterns = grants.map(root => `${root}/**`);
  return { ...policy, mode: 'enforce', dataAccess: { ...policy.dataAccess,
    readAllow: [...policy.dataAccess.readAllow, ...patterns], writeAllow: [...policy.dataAccess.writeAllow, ...patterns] } };
}
function evaluator(root, policy) {
  const gate = core.createGate({ root, policy });
  let counter = 0;
  return (toolName, toolInput) => {
    const { record } = gate.evaluate({ decisionId: `w-${counter += 1}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' });
    return record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0);
  };
}
function project(t, base = os.tmpdir()) {
  const root = buildProject(base);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test('WORKDIR-1: a grant never provides a working directory or a git repository; files inside it stay usable', t => {
  const base = tmpDir(t, 'workdir project with spaces-');
  const root = project(t, base), { G, K, P, grants } = standIns(t, root, true);
  fs.symlinkSync(G, path.join(root, 'link'));
  const decide = evaluator(root, withGrants(load('claude-code'), grants));
  const bash = command => decide('Bash', { command, description: 'd' });
  const fromRoot = quote(path.relative(root, G));
  for (const command of [`git -C ${quote(G)} status`, `git -C ${quote(G)}/sub log`, `git --no-pager -C ${quote(K)} status`, `timeout 5 git -C ${quote(G)} status`,
    `cd ${quote(G)}`, `pushd ${quote(G)}`, `cd ${quote(G)} && git status`, `cd ${quote(G)} && ls`, `cd ${quote(K)}/s1 && cat notes.txt`, 'cd link', 'git -C link status',
    `cd ${fromRoot}`, `cd src && cd ../${fromRoot}`, `cd src && git -C ../${fromRoot} status`, `cd ${quote(G)}/sub/.. && pwd`]) {
    assert.equal(bash(command), 'PATH_OUTSIDE_SCOPE', command.replaceAll(G, '<G>').replaceAll(K, '<K>'));
  }
  // Fail-closed over-denials: the parser records a git command's redirect sources and a git given by
  // path in the same list as its -C directories, so inside a grant these are refused too.
  fs.writeFileSync(path.join(G, 'fix.patch'), 'synthetic\n');
  fs.mkdirSync(path.join(G, 'bin')); fs.writeFileSync(path.join(G, 'bin', 'git'), 'synthetic\n');
  for (const command of [`git apply < ${quote(G)}/fix.patch`, `${quote(G)}/bin/git status`])
    assert.equal(bash(command), 'PATH_OUTSIDE_SCOPE', command.replaceAll(G, '<G>'));
  assert.equal(bash(`cat ${quote(G)}/.env`), 'PATH_READDENY');
  assert.equal(decide('Read', { file_path: path.join(G, 'id_rsa') }), 'PATH_READDENY');
  assert.equal(bash(`cd ${quote(G)} && cat .env`), 'PATH_OUTSIDE_SCOPE');
  assert.ok(['PATH_READDENY', 'PATH_OUTSIDE_SCOPE'].includes(bash(`cd ${quote(G)}/.ssh`)));
  for (const command of [`cat ${quote(G)}/notes.txt`, `tail -40 ${quote(path.join(K, UUID, 'tasks', 'x.output'))}`, `ls ${quote(G)}`, `grep -n x ${quote(G)}/notes.txt`,
    'git -C src status', 'cd src && git status', 'git status', 'git -C . status', `git -C ${quote(root)} status`, `cd ${quote(root)}/src && git status`]) {
    assert.equal(bash(command), 'allow', command.replaceAll(G, '<G>').replaceAll(K, '<K>'));
  }
  assert.equal(decide('Write', { file_path: path.join(K, UUID, 'scratchpad', 'n.md'), content: 'x' }), 'allow');
  assert.equal(decide('Write', { file_path: path.join(P, 'plan.md'), content: 'plan' }), 'allow');
  assert.equal(decide('Read', { file_path: path.join(K, UUID, 'tasks', 'x.output') }), 'allow');
});

// A link the command makes, or copies or moves as a link, from a grant would make
// a later cd or git -C of the same command, judged before the link exists, run
// inside the grant. So the sources of ln, cp -s/-a/-d/-P/-R/-r, mv and
// rsync -a/-l must lie in the project; plain copies out of a grant still work.
test('WORKDIR-1: a grant never provides a link, so a link made in the same command cannot lead git or cd into it', t => {
  const base = tmpDir(t, 'workdir project with spaces-');
  const root = project(t, base), { G, grants } = standIns(t, root, true);
  // rsync reserves the colon for remote transfers. Keep its local
  // operands relative on drive-letter filesystems.
  const local = process.platform === 'win32' ? path.relative(root, G) : G;
  fs.mkdirSync(path.join(G, '.git')); fs.mkdirSync(path.join(G, 'clean')); fs.mkdirSync(path.join(G, 'dir'));
  fs.symlinkSync(path.join(G, 'clean'), path.join(G, 'l'));
  fs.symlinkSync(path.join(G, 'clean'), path.join(G, 'dir', 'inner'));
  for (const name of ['claude-code', 'owasp-baseline']) {
    const decide = evaluator(root, withGrants(load(name), grants));
    const bash = command => decide('Bash', { command, description: 'd' });
    for (const command of [`ln -s ${quote(G)}/clean t && git -C t status`, `ln -s ${quote(G)}/clean t && cd t && git status`, `ln -s ${quote(G)}/clean t && pushd t && git status`,
      `ln -s ${quote(G)}/clean t9 && timeout 5 git -C t9 status`, `ln -s ${quote(G)}/clean src/t7 && git -C src -C t7 status`, `cp -s ${quote(G)}/clean t4 && git -C t4 status`,
      `ln -sf ${quote(G)}/clean t`, `ln -s -- ${quote(G)}/clean t`, `ln -t src -s ${quote(G)}/clean`, `timeout 5 ln -s ${quote(G)}/clean t`, `ln -s ${quote(G)} t`, `ln ${quote(G)}/notes.txt t`,
      `mv ${quote(G)}/l t && git -C t status`, `cp -a ${quote(G)}/l t && git -C t status`, `cp -P ${quote(G)}/l t`, `cp -d ${quote(G)}/l t`, `cp -R ${quote(G)}/dir t`, `cp -rP ${quote(G)}/dir t`,
      `rsync -a ${quote(local)}/l t`, `rsync -l ${quote(local)}/l t`]) {
      assert.equal(bash(command), 'PATH_OUTSIDE_SCOPE', `${name}: ${command.replaceAll(G, '<G>')}`);
    }
    // A copy of a file's content out of a grant, an rsync that skips links, and links inside the project still work.
    for (const command of [`cp ${quote(G)}/notes.txt t.txt`, `rsync -r ${quote(local)}/dir t`, 'ln -s src lib', 'ln -sf app.ts src/app-link.ts', 'cd src && ln -s app.ts link.ts',
      'cp -a src src2', 'cp -R src/lib src/lib2', 'mv src/app.ts src/main.ts', 'rsync -a src/ out/']) {
      assert.equal(bash(command), 'allow', `${name}: ${command.replaceAll(G, '<G>')}`);
    }
  }
});

test('WORKDIR-2: every shipped negative still denies under both templates with init-style grants', t => {
  const root = project(t), { grants } = standIns(t, root);
  for (const name of ['claude-code', 'owasp-baseline']) {
    const decide = evaluator(root, withGrants(load(name), grants));
    const calls = negative(root);
    assert.equal(calls.length, 123);
    const allowed = calls.filter(([toolName, input]) => decide(toolName, input) === 'allow').map(([toolName, input]) => `${toolName} ${JSON.stringify(input)}`);
    assert.deepEqual(allowed, [], name);
  }
});

// A fresh empty folder of this test's own directly under the shared temp
// folder, named by its /tmp spelling and its canonical one. A link to it is
// observed by walking what it holds, so the test links to this folder and
// never walks the rest of the shared folder, whose entries belong to others.
function sharedChild(t) {
  const temp = process.platform === 'win32' ? os.tmpdir() : '/tmp';
  const shared = fs.realpathSync(temp);
  const dir = fs.mkdtempSync(path.join(shared, 'rw-workdir2-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return { shared, canonical: dir.split(path.sep).join('/'), alias: path.join(temp, path.basename(dir)).split(path.sep).join('/') };
}

test('WORKDIR-2: a real grant of the shared temp folder still refuses git -C and cd into it, also through a link made on the way', t => {
  const root = project(t), { shared, canonical, alias } = sharedChild(t);
  for (const name of ['claude-code', 'owasp-baseline']) {
    const decide = evaluator(root, withGrants(load(name), [shared]));
    // Nothing runs: the rw-probe-x folder named here is never created.
    for (const line of ['git -C /tmp status', 'cd /tmp && git status', `git -C ${shared} status`, `cd ${shared}`,
      'mkdir /tmp/rw-probe-x && ln -s /tmp/rw-probe-x t && git -C t status', 'mkdir /tmp/rw-probe-x && ln -s /tmp/rw-probe-x t && cd t && git status',
      'mkdir -p /tmp/rw-probe-x && cp -s /tmp/rw-probe-x t && git -C t status',
      `ln -s ${alias} t && git -C t status`, `ln -s ${canonical} t && git -C t status`, `ln -s ${alias} t && cd t && git status`, `cd ${alias}`, `git -C ${canonical} status`]) {
      const command = process.platform === 'win32' ? line.replaceAll('/tmp', shared).split(path.sep).join('/') : line;
      assert.equal(decide('Bash', { command }), 'PATH_OUTSIDE_SCOPE', `${name}: ${command.replaceAll(path.basename(canonical), '<child>')}`);
    }
  }
});

test('WORKDIR-2: a linked folder in the shared temp grant that cannot be listed is refused as unresolved', t => {
  const root = project(t), { shared, canonical, alias } = sharedChild(t);
  const locked = path.join(canonical, 'locked');
  fs.mkdirSync(locked);
  // Only this owned folder fails to list (EACCES), as one owned by another user would.
  const readdirSync = fs.readdirSync;
  t.mock.method(fs, 'readdirSync', (target, ...rest) => {
    if (path.normalize(String(target)) === locked) throw Object.assign(new Error(`EACCES: permission denied, scandir '${target}'`), { code: 'EACCES', errno: -13, syscall: 'scandir' });
    return readdirSync(target, ...rest);
  });
  for (const name of ['claude-code', 'owasp-baseline']) {
    const gate = core.createGate({ root, policy: withGrants(load(name), [shared]) });
    for (const command of [`ln -s ${alias} t && git -C t status`, `ln -s ${canonical} t && git -C t status`]) {
      const { record } = gate.evaluate({ decisionId: 'w-eacces', sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' });
      const shown = `${name}: ${command.replaceAll(path.basename(canonical), '<child>')}`;
      assert.equal(record.effectiveDecision, 'deny', shown);
      assert.deepEqual(record.reasonCodes, ['GATE_TARGET_UNRESOLVED'], shown);
    }
  }
});

test('WORKDIR-2: init-style grants change no everyday decision under either template', t => {
  const root = project(t), { grants } = standIns(t, root);
  for (const name of ['claude-code', 'owasp-baseline']) {
    const plain = evaluator(root, { ...load(name), mode: 'enforce' }), granted = evaluator(root, withGrants(load(name), grants));
    const changed = everyday(root).filter(([toolName, input]) => plain(toolName, input) !== granted(toolName, input))
      .map(([toolName, input]) => `${toolName} ${JSON.stringify(input)}`);
    assert.deepEqual(changed, [], name);
  }
});
