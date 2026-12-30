// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// scripts/check-identity.js and scripts/check-scrub.js scan one scope: every commit reachable
// from HEAD (the commit under test), through every parent. Author and committer identity,
// object integrity, commit schema and content scrub scans apply to those commits; a commit
// only on another ref (a remote branch a full fetch brings in) is not read. These tests
// build small repositories with exact identities, messages and trees and check that scope.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { checkIdentity } = require('../scripts/check-identity');
const { checkScrub } = require('../scripts/check-scrub');
const { opaqueId } = require('../scripts/lib/scan-utils');

const ROOT = path.resolve(__dirname, '..');
const CANON = { name: 'YadriWorks', email: 'support@yadriworks.ai' };
const BOT = { name: 'dependabot[bot]', email: '49699333+dependabot[bot]@users.noreply.github.com' };
const HOSTED = { name: 'GitHub', email: 'noreply@github.com' };
// Built at run time so this file holds no literal the scrub gate would report.
const MACHINE_PATH = ['', 'Users', 'someone', 'work', 'repo'].join('/');
const TICKET = `${['s', 'o', 'e'].join('')}-4242`;

function baseEnv() {
  return { PATH: process.env.PATH, HOME: os.tmpdir(), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
}
function gitIn(root, args, { env = {}, input } = {}) {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', input,
    env: { ...baseEnv(), ...env }, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
}

let clock = 1767225600;
function commit(repo, message, { parents = [], author = CANON, committer = CANON } = {}) {
  clock += 60;
  const env = { GIT_AUTHOR_NAME: author.name, GIT_AUTHOR_EMAIL: author.email, GIT_AUTHOR_DATE: `${clock} +0000`,
    GIT_COMMITTER_NAME: committer.name, GIT_COMMITTER_EMAIL: committer.email, GIT_COMMITTER_DATE: `${clock} +0000` };
  return gitIn(repo.root, ['commit-tree', repo.tree, ...parents.flatMap(p => ['-p', p]), '-F', '-'], { env, input: `${message}\n` });
}
function setRef(repo, ref, id) { gitIn(repo.root, ['update-ref', ref, id]); }
function setHead(repo, id) { setRef(repo, 'refs/heads/main', id); }
function detach(repo, id) { gitIn(repo.root, ['update-ref', '--no-deref', 'HEAD', id]); }

// A repository with the pinned scrub policy committed, and a canonical root commit on main.
function fixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-identity-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  gitIn(root, ['init', '-q', '-b', 'main']);
  fs.mkdirSync(path.join(root, 'scripts', 'lib'), { recursive: true });
  for (const rel of ['scripts/scrub-policy.json', 'scripts/check-identity.js', 'scripts/check-scrub.js', 'scripts/lib/scan-utils.js'])
    fs.copyFileSync(path.join(ROOT, rel), path.join(root, rel));
  gitIn(root, ['add', '-A']);
  const repo = { root, tree: gitIn(root, ['write-tree']) };
  repo.base = commit(repo, 'chore: initial');
  setHead(repo, repo.base);
  return repo;
}
const finding = (rule, id) => ({ rule, fileId: opaqueId(id) });
const sorted = list => [...list].sort((a, b) => `${a.fileId}${a.rule}`.localeCompare(`${b.fileId}${b.rule}`));
function assertFindings(root, expected) { assert.deepEqual(sorted(checkIdentity(root)), sorted(expected)); }
function gateCode(root, check = checkIdentity) {
  try { check(root); } catch (e) { return e.code; }
  return null;
}
const reachable = repo => gitIn(repo.root, ['rev-list', 'HEAD', '--']).split('\n');
const onSomeRef = repo => gitIn(repo.root, ['rev-list', '--all']).split('\n');

test('a canonical release passes', t => {
  const repo = fixture(t);
  setHead(repo, commit(repo, 'feat: second', { parents: [repo.base] }));
  assertFindings(repo.root, []);
});

test('a noncanonical author or committer on HEAD fails', t => {
  const repo = fixture(t);
  const byBot = commit(repo, 'build: bump', { parents: [repo.base], author: BOT });
  setHead(repo, byBot);
  assertFindings(repo.root, [finding('author', byBot)]);
  const byHost = commit(repo, 'build: bump', { parents: [repo.base], committer: HOSTED });
  setHead(repo, byHost);
  assertFindings(repo.root, [finding('committer', byHost)]);
});

test('a noncanonical identity on any ancestor of HEAD fails, however deep', t => {
  const repo = fixture(t);
  const bad = commit(repo, 'build: bump', { parents: [repo.base], author: BOT, committer: HOSTED });
  let tip = bad;
  for (let i = 0; i < 3; i++) tip = commit(repo, `feat: step ${i}`, { parents: [tip] });
  setHead(repo, tip);
  assertFindings(repo.root, [finding('author', bad), finding('committer', bad)]);
});

test('a noncanonical commit merged through a second parent is part of the release and fails', t => {
  const repo = fixture(t);
  const side = commit(repo, 'build: bump', { parents: [repo.base], author: BOT, committer: HOSTED });
  const main = commit(repo, 'feat: main line', { parents: [repo.base] });
  const merge = commit(repo, 'merge: side', { parents: [main, side] });
  setHead(repo, merge);
  assertFindings(repo.root, [finding('author', side), finding('committer', side)]);
  // A merge commit made by the hosting service fails on its own.
  const hosted = commit(repo, 'Merge pull request', { parents: [main, side], author: BOT, committer: HOSTED });
  setHead(repo, hosted);
  assertFindings(repo.root, [finding('author', side), finding('committer', side), finding('author', hosted), finding('committer', hosted)]);
});

test('an unrelated bot branch that HEAD does not contain is not scanned and does not fail the gate', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  const bump = commit(repo, 'build(deps-dev): bump a parser\n\nSigned-off-by: dependabot[bot] <support@github.com>',
    { parents: [repo.base], author: BOT, committer: HOSTED });
  setRef(repo, 'refs/remotes/origin/dependabot/npm_and_yarn/parser-9.9.9', bump);
  setRef(repo, 'refs/heads/side', commit(repo, 'wip: other', { parents: [repo.base], author: BOT }));
  setRef(repo, 'refs/tags/side-tag', commit(repo, 'wip: tagged', { parents: [repo.base], committer: HOSTED }));
  assert.ok(onSomeRef(repo).includes(bump), 'the bot commit is on a ref of the repository');
  assert.ok(!reachable(repo).includes(bump), 'the bot commit is not reachable from HEAD');
  assertFindings(repo.root, []);
  // The release is HEAD, not a branch name: check out the bot commit and it fails.
  detach(repo, bump);
  assertFindings(repo.root, [finding('author', bump), finding('committer', bump)]);
});

test('a sensitive commit message fails once HEAD reaches it, and not while it is only on another ref', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  const leakPath = commit(repo, `chore: notes\n\nBuilt in ${MACHINE_PATH}`, { parents: [repo.base] });
  setRef(repo, 'refs/remotes/origin/dependabot/leak', leakPath);
  const leakTicket = commit(repo, `fix: follow-up for ${TICKET}`, { parents: [repo.base] });
  setRef(repo, 'refs/tags/leak', leakTicket);
  assertFindings(repo.root, []);
  // Merged into HEAD through a second parent, the side commit is part of the release.
  const merged = commit(repo, 'merge: notes', { parents: [head, leakPath] });
  setHead(repo, merged);
  assertFindings(repo.root, [finding('machine-path', leakPath)]);
  // The same on HEAD itself: the content finding plus the identity finding.
  const shipped = commit(repo, `fix: follow-up for ${TICKET}`, { parents: [merged], author: BOT });
  setHead(repo, shipped);
  assertFindings(repo.root, [finding('machine-path', leakPath), finding('internal-ticket', shipped), finding('author', shipped)]);
});

test('commit objects reachable from HEAD are decoded and schema-checked; those on other refs are not read', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  const carriageReturn = commit(repo, 'chore: line\r\nending', { parents: [repo.base] });
  setRef(repo, 'refs/heads/cr', carriageReturn);
  assert.equal(gateCode(repo.root), null);
  setHead(repo, commit(repo, 'merge: cr', { parents: [head, carriageReturn] }));
  assert.equal(gateCode(repo.root), 'noncanonical-newline');
  setHead(repo, head);
  const stamp = `${clock} +0000`;
  const twoAuthors = gitIn(repo.root, ['hash-object', '-t', 'commit', '-w', '--literally', '--stdin'], { input:
    `tree ${repo.tree}\nparent ${repo.base}\nauthor YadriWorks <support@yadriworks.ai> ${stamp}\n` +
    `author ${BOT.name} <${BOT.email}> ${stamp}\ncommitter YadriWorks <support@yadriworks.ai> ${stamp}\n\nchore: two authors\n` });
  setRef(repo, 'refs/heads/schema', twoAuthors);
  assert.equal(gateCode(repo.root), null);
  detach(repo, twoAuthors);
  assert.equal(gateCode(repo.root), 'commit-schema');
});

test('an alternate object store is refused by both gates', t => {
  const repo = fixture(t);
  setHead(repo, commit(repo, 'feat: release', { parents: [repo.base] }));
  assert.equal(gateCode(repo.root), null);
  const info = path.join(repo.root, '.git', 'objects', 'info');
  fs.mkdirSync(info, { recursive: true });
  for (const name of ['alternates', 'http-alternates']) {
    const file = path.join(info, name);
    fs.writeFileSync(file, `${os.tmpdir()}\n`);
    assert.equal(gateCode(repo.root), 'alternate-object-store', name);
    assert.equal(gateCode(repo.root, checkScrub), 'alternate-object-store', name);
    fs.rmSync(file);
  }
  assert.equal(gateCode(repo.root), null);
});

test('the history bound applies to the history reachable from HEAD, not to other refs', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  // 10001 canonical commits on a side ref, in one fast-import stream.
  const lines = [];
  for (let i = 1; i <= 10001; i++) {
    lines.push('commit refs/heads/long', `mark :${i}`,
      `author YadriWorks <support@yadriworks.ai> ${clock + i} +0000`,
      `committer YadriWorks <support@yadriworks.ai> ${clock + i} +0000`,
      `data ${`step ${i}\n`.length}`, `step ${i}`, i === 1 ? `from ${repo.base}` : `from :${i - 1}`, '');
  }
  gitIn(repo.root, ['fast-import', '--quiet'], { input: `${lines.join('\n')}\n` });
  const long = gitIn(repo.root, ['rev-parse', 'refs/heads/long']);
  assert.equal(gateCode(repo.root), null);
  assert.equal(gateCode(repo.root, checkScrub), null);
  detach(repo, long);
  assert.equal(gateCode(repo.root), 'history-bounds');
  assert.equal(gateCode(repo.root, checkScrub), 'history-bounds');
});

// A tree holding one extra file, written straight into the object store.
function treeWith(repo, rel, content) {
  const blob = gitIn(repo.root, ['hash-object', '-w', '--stdin'], { input: content });
  const rows = gitIn(repo.root, ['ls-tree', repo.tree]).split('\n');
  rows.push(`100644 blob ${blob}\t${rel}`);
  return { blob, tree: gitIn(repo.root, ['mktree'], { input: `${rows.join('\n')}\n` }) };
}

test('scrub: an offending file on a side branch HEAD does not reach passes; merged into HEAD it fails', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  assert.deepEqual(checkScrub(repo.root), []);
  const { blob, tree } = treeWith(repo, 'notes.txt', `built in ${MACHINE_PATH}\n`);
  const side = commit({ ...repo, tree }, 'docs: notes', { parents: [repo.base] });
  setRef(repo, 'refs/remotes/origin/side', side);
  assert.ok(onSomeRef(repo).includes(side) && !reachable(repo).includes(side));
  assert.deepEqual(checkScrub(repo.root), []);
  // The merge keeps HEAD's tree, so only the side commit's history carries the file.
  setHead(repo, commit(repo, 'merge: side', { parents: [head, side] }));
  assert.deepEqual(sorted(checkScrub(repo.root)), sorted([finding('machine-path', blob)]));
});

test('scrub: the command passes beside an offending unrelated ref and exits 1 once HEAD reaches it', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  const leak = commit(repo, `fix: follow-up for ${TICKET}`, { parents: [repo.base] });
  setRef(repo, 'refs/remotes/origin/leak', leak);
  gitIn(repo.root, ['checkout', '-q', '-f', 'main']);
  const run = () => spawnSync(process.execPath, [path.join(repo.root, 'scripts', 'check-scrub.js')],
    { cwd: repo.root, encoding: 'utf8', env: baseEnv() });
  let result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, 'scrub: OK\n');
  setHead(repo, commit(repo, 'merge: leak', { parents: [head, leak] }));
  result = run();
  assert.equal(result.status, 1);
  assert.deepEqual(result.stderr.trim().split('\n').map(line => JSON.parse(line)),
    [{ gate: 'scrub', rule: 'internal-ticket', fileId: opaqueId(leak) }]);
});

test('a shallow or grafted history is refused, since it hides part of the release', t => {
  const repo = fixture(t);
  let tip = repo.base;
  for (let i = 0; i < 3; i++) tip = commit(repo, `feat: step ${i}`, { parents: [tip] });
  setHead(repo, tip);
  gitIn(repo.root, ['checkout', '-q', '-f', 'main']);
  const shallow = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-identity-shallow-')));
  t.after(() => fs.rmSync(shallow, { recursive: true, force: true }));
  execFileSync('git', ['clone', '-q', '--depth', '1', `file://${repo.root}`, shallow], { env: baseEnv(), stdio: 'ignore' });
  assert.equal(gateCode(shallow), 'incomplete-history');
  const grafts = path.join(repo.root, '.git', 'info', 'grafts');
  fs.mkdirSync(path.dirname(grafts), { recursive: true });
  fs.writeFileSync(grafts, `${tip}\n`);
  assert.equal(gateCode(repo.root), 'incomplete-history');
});

test('the command reports the release identity finding and exits 1, and passes beside an unrelated bot ref', t => {
  const repo = fixture(t);
  const head = commit(repo, 'feat: release', { parents: [repo.base] });
  setHead(repo, head);
  const bump = commit(repo, 'build: bump', { parents: [repo.base], author: BOT, committer: HOSTED });
  setRef(repo, 'refs/remotes/origin/dependabot/npm_and_yarn/parser-9.9.9', bump);
  const run = () => spawnSync(process.execPath, [path.join(repo.root, 'scripts', 'check-identity.js')],
    { cwd: repo.root, encoding: 'utf8', env: baseEnv() });
  let result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, 'identity: OK\n');
  detach(repo, bump);
  result = run();
  assert.equal(result.status, 1);
  assert.deepEqual(result.stderr.trim().split('\n').map(line => JSON.parse(line)).sort((a, b) => a.rule.localeCompare(b.rule)), [
    { gate: 'identity', rule: 'author', fileId: opaqueId(bump) },
    { gate: 'identity', rule: 'committer', fileId: opaqueId(bump) },
  ]);
});

test('scrub: newly staged paths are scanned even though they do not exist in HEAD', t => {
  const repo = fixture(t);
  const rel = 'new-source.txt';
  const file = path.join(repo.root, rel);
  fs.writeFileSync(file, 'example\n');
  gitIn(repo.root, ['add', '--', rel]);
  assert.deepEqual(checkScrub(repo.root), []);
  fs.writeFileSync(file, `built in ${MACHINE_PATH}\n`);
  gitIn(repo.root, ['add', '--', rel]);
  assert.deepEqual(checkScrub(repo.root), [finding('machine-path', rel)]);
});

test('scrub: staging deletion does not exempt an unsupported HEAD blob', t => {
  const repo = fixture(t);
  const { tree } = treeWith(repo, 'old.bin', Buffer.from([0, 1, 2]));
  setHead(repo, commit({ ...repo, tree }, 'test: fixture', { parents: [repo.base] }));
  assert.equal(gateCode(repo.root, checkScrub), 'unsupported-artifact');
});
