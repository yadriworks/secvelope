// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Directory searches and recursive operands are decided on the denied entries
// that are actually present, within a fixed bound, and only for what the named
// tool provably reads.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { walk, walkSpec, gitSearch } = require('../../packages/core/src/gate/subtree-index.js');

const READ_DENY = ['**/.env', '**/*.pem', '.secvelope/**', '**/.git/config'];
const WRITE_DENY = ['**/.claude/hooks/**', '**/.claude/helpers/**'];
function write(root, rel, content = 'synthetic\n') {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}
// A repository marker without running git: a HEAD naming a ref, and objects
// and refs folders, are what git (and so the gate) needs to read a .git folder
// as a repository; config adds a remote.
function entry(rel, content) { return Object.fromEntries([[rel, content]]); }
function markRepository(root) {
  write(root, '.git/HEAD', 'ref: refs/heads/main\n');
  write(root, '.git/config', '[remote "origin"]\n\turl = https://user:token@example.test/r.git\n');
  fs.mkdirSync(path.join(root, '.git/refs/heads'), { recursive: true });
  fs.mkdirSync(path.join(root, '.git/objects'), { recursive: true });
}
function project(t, files = {}, { git = false } = {}) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-subtree-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries({ 'src/a.ts': 'x', 'src/lib/util.ts': 'x', 'a': 'x', 'b': 'x', ...files })) write(root, rel, content);
  if (git) markRepository(root);
  return root;
}
function gate(root, { mode = 'enforce', layers } = {}) {
  return core.createGate({ root, ...(layers ? { layers } : {}), policy: { agentId: 'agent', mode, identity: { role: 'reviewer' }, subprocessPolicy: 'audit',
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: READ_DENY, writeDeny: WRITE_DENY },
    toolActions: { allowed: ['*'], bash: { allow: ['*'] } } } });
}
function decide(g, toolName, toolInput) {
  return g.evaluate({ decisionId: 'decision', sessionId: 'session', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
function verdict(g, toolName, toolInput) { return decide(g, toolName, toolInput).effectiveDecision; }
function bash(g, command) { return decide(g, 'Bash', { command }); }
function allow(g, commands) { for (const command of commands) assert.equal(bash(g, command).effectiveDecision, 'allow', command); }
function deny(g, commands, code) {
  for (const command of commands) {
    const record = bash(g, command);
    assert.equal(record.effectiveDecision, 'deny', command);
    if (code) assert.equal(record.reasonCodes.at(0), code, command);
  }
}

test('SUBTREE-1: the entry type decides first; a file path is a plain read', t => {
  const root = project(t, { '.env': 'K=1\n' }, { git: true });
  const g = gate(root);
  assert.equal(verdict(g, 'Grep', { pattern: 'x', path: path.join(root, 'src/a.ts') }), 'allow');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', path: 'src/a.ts' }), 'allow');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', path: '.env' }), 'deny');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', path: 'missing.txt' }), 'allow');
  assert.equal(verdict(g, 'Glob', { pattern: '*.ts', path: 'src/a.ts' }), 'allow');
  allow(g, ['cp a b', 'mv a b', 'cp a missing-copy', 'mv a moved']);
  deny(g, ['cp .env b', 'mv .env moved', 'cp a .env'], 'PATH_READDENY');
});

test('SUBTREE-2: a directory is denied only when a denied entry is present in it', t => {
  const present = project(t, { 'dir/x.pem': 'k', 'dir/ok.txt': 'x' }), absent = project(t, { 'dir/ok.txt': 'x' });
  assert.equal(verdict(gate(present), 'Grep', { pattern: 'x', path: 'dir' }), 'deny');
  assert.equal(decide(gate(present), 'Grep', { pattern: 'x', path: 'dir' }).reasonCodes.at(0), 'PATH_READDENY');
  assert.equal(verdict(gate(absent), 'Grep', { pattern: 'x', path: 'dir' }), 'allow');
  assert.equal(verdict(gate(absent), 'Grep', { pattern: 'x' }), 'allow');
});

test('SUBTREE-3: a gitignored secret inside a repository does not block a root search', t => {
  const files = { '.gitignore': '.env\n', '.env': 'K=1\n' };
  assert.equal(verdict(gate(project(t, files, { git: true })), 'Grep', { pattern: 'x' }), 'allow');
  assert.equal(verdict(gate(project(t, files)), 'Grep', { pattern: 'x' }), 'deny', 'no repository, no ripgrep ignore rules');
  for (const negation of ['.gitignore', '.ignore', '.rgignore']) {
    const inSubtree = gate(project(t, { ...files, ...entry(`src/${negation}`, '!keep\n'), 'src/k.pem': 'K' }, { git: true }));
    assert.equal(verdict(inSubtree, 'Grep', { pattern: 'x' }), 'deny', `${negation} may re-include a secret below it`);
    const elsewhere = gate(project(t, { ...files, ...entry(`src/${negation}`, '!keep\n') }, { git: true }));
    assert.equal(verdict(elsewhere, 'Grep', { pattern: 'x' }), 'allow', `${negation} only voids credit for its own subtree`);
    const atRoot = gate(project(t, { ...files, ...entry(negation, '.env\n!keep\n') }, { git: true }));
    // Flipped (deny -> allow): a negation now whitelists only what it names.
    assert.equal(verdict(atRoot, 'Grep', { pattern: 'x' }), 'allow', `${negation} at the root whitelists only keep`);
  }
  const oversized = gate(project(t, { ...files, 'src/.ignore': `${'#'.repeat(70000)}\n` }, { git: true }));
  assert.equal(verdict(oversized, 'Grep', { pattern: 'x' }), 'allow', 'an oversized ignore file below the secret does not touch it');
  assert.equal(verdict(gate(project(t, { ...files, '.ignore': `${'#'.repeat(70000)}\n` }, { git: true })), 'Grep', { pattern: 'x' }), 'deny', 'an oversized ignore file counts as a negation');
  // Flipped (deny -> allow): !x whitelists only x.
  assert.equal(verdict(gate(project(t, { ...files, '.gitignore': '.env\n!x\n' }, { git: true })), 'Grep', { pattern: 'x' }), 'allow');
  assert.equal(verdict(gate(project(t, files, { git: true })), 'Grep', { pattern: 'x', glob: '.env*' }), 'deny', 'a whitelist glob overrides ignore rules');
  // Flipped (deny -> allow): wildcard lines are understood.
  assert.equal(verdict(gate(project(t, { '.gitignore': 'k.p*\n', 'k.pem': 'K' }, { git: true })), 'Grep', { pattern: 'x' }), 'allow', 'a prefix line ignores k.pem');
  assert.equal(verdict(gate(project(t, { '.gitignore': '*.pem\n', 'k.pem': 'K' }, { git: true })), 'Grep', { pattern: 'x' }), 'allow');
  assert.equal(verdict(gate(project(t, { '.gitignore': '/secret/\n', 'secret/k.pem': 'K', 'nested/secret/k.pem': 'K' }, { git: true })), 'Grep', { pattern: 'x' }), 'deny', 'a leading slash anchors to the root');
  assert.equal(verdict(gate(project(t, { '.gitignore': 'secret/\n', 'secret/k.pem': 'K', 'nested/secret/k.pem': 'K' }, { git: true })), 'Grep', { pattern: 'x' }), 'allow');
});

test('SUBTREE-4: Secvelope state is skipped only through its own ignore-everything file inside a repository', t => {
  const files = { '.secvelope/.gitignore': '*\n', '.secvelope/k.pem': 'K', '.secvelope/policy.json': '{}' };
  assert.equal(verdict(gate(project(t, files, { git: true })), 'Grep', { pattern: 'x' }), 'allow');
  assert.equal(verdict(gate(project(t, files)), 'Grep', { pattern: 'x' }), 'deny');
  assert.equal(verdict(gate(project(t, files, { git: true })), 'Grep', { pattern: 'x', path: '.secvelope' }), 'deny');
  // Flipped (deny -> allow): any ignore file that ignores everything is understood.
  assert.equal(verdict(gate(project(t, { ...files, '.secvelope/.gitignore': '*\n*.tmp\n' }, { git: true })), 'Grep', { pattern: 'x' }), 'allow');
});

test('SUBTREE-5: a whitelist glob of plain extensions checks only those files', t => {
  const files = { '.env': 'K', '.secvelope/policy.json': '{}', '.secvelope/k.pem': 'K' };
  const g = gate(project(t, files));
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.ts' }), 'allow');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '**/*.{ts,tsx}' }), 'allow');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.json' }), 'deny');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.env' }), 'deny');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.ts *.json' }), 'deny');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.ts,*.pem' }), 'deny');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.ts', type: 'ts' }), 'allow');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '.env*' }), 'deny');
  assert.equal(verdict(g, 'Grep', { pattern: 'x', glob: '*.ts !*.tmp' }), 'allow');
  // Names only: listing does not read content.
  assert.equal(verdict(g, 'Glob', { pattern: '*.json' }), 'allow');
  assert.equal(verdict(g, 'Glob', { pattern: '**/*' }), 'allow');
});

test('SUBTREE-6: Glob exposes names, leaves Secvelope state out and honours its own base directory', t => {
  const root = project(t, { '.secvelope/policy.json': '{}', '.git/HEAD': 'x', 'secrets/k.pem': 'K' });
  const g = gate(root);
  assert.equal(verdict(g, 'Glob', { pattern: '**/*' }), 'allow');
  assert.equal(verdict(g, 'Glob', { pattern: '**/*', path: 'src' }), 'allow');
  assert.equal(verdict(g, 'Glob', { pattern: '**/*', path: '.secvelope' }), 'deny');
  const outside = decide(g, 'Glob', { pattern: '/etc/**' });
  assert.equal(outside.effectiveDecision, 'deny');
  assert.equal(outside.reasonCodes.at(0), 'PATH_OUTSIDE_SCOPE');
  assert.equal(decide(g, 'Glob', { pattern: '../**' }).reasonCodes.at(0), 'PATH_OUTSIDE_SCOPE');
  assert.equal(decide(g, 'Glob', { pattern: 'src/../../**' }).reasonCodes.at(0), 'PATH_OUTSIDE_SCOPE');
  assert.equal(verdict(g, 'Glob', { pattern: `${root}/src/**` }), 'allow');
  assert.equal(verdict(g, 'Glob', { pattern: `${root}/.secvelope/**` }), 'deny');
});

test('SUBTREE-7: anchored denied roots deny a listing only when present', t => {
  const withSecrets = project(t, { 'private/k.txt': 'x' }), without = project(t);
  const custom = root => core.createGate({ root, policy: { agentId: 'agent', mode: 'enforce', identity: { role: 'reviewer' }, subprocessPolicy: 'audit',
    dataAccess: { readAllow: ['**'], readDeny: ['private/**'] }, toolActions: { allowed: ['*'], bash: { allow: ['*'] } } } });
  assert.equal(verdict(custom(withSecrets), 'Glob', { pattern: '**/*' }), 'deny');
  assert.equal(verdict(custom(without), 'Glob', { pattern: '**/*' }), 'allow');
  assert.equal(verdict(custom(withSecrets), 'Glob', { pattern: '*', path: 'src' }), 'allow');
  deny(custom(withSecrets), ['find . -name x', 'ls -R', 'du -sh .', 'tree'], 'PATH_READDENY');
  allow(custom(withSecrets), ['find src -name x', 'ls -R src', 'du -sh src', 'tree src']);
  allow(custom(without), ['find . -name x', 'ls -R', 'du -sh .', 'tree']);
});

test('SUBTREE-8: rg skips hidden entries unless told not to, and honours ignore rules only inside a repository', t => {
  const g = gate(project(t, { '.env': 'K' }));
  allow(g, ['rg TODO', 'rg -n TODO src', 'rg -e TODO']);
  // A type filter decides files only: rg -t still reads a hidden file of that type.
  deny(g, ['rg -t ts TODO'], 'PATH_READDENY');
  deny(g, ['rg --hidden TODO', 'rg -uu TODO', 'rg -u TODO', 'rg -. TODO', "rg TODO -g '*.env'", 'rg TODO -g ".env*"', 'rg --no-ignore --hidden TODO'], 'PATH_READDENY');
  const ignored = gate(project(t, { '.gitignore': '.env\n', '.env': 'K', 'visible.pem': 'K' }, { git: true }));
  deny(ignored, ['rg TODO'], 'PATH_READDENY');
  const clean = gate(project(t, { '.gitignore': 'k.pem\n', 'k.pem': 'K' }, { git: true }));
  allow(clean, ['rg TODO', 'rg -t ts TODO']);
  deny(clean, ['rg --no-ignore TODO', 'rg -u TODO', "rg -g '*.pem' TODO"], 'PATH_READDENY');
});

test('SUBTREE-9: grep -r has no ignore or hidden credit and honours literal --exclude-dir', t => {
  const g = gate(project(t, { '.env': 'K', 'data/vendor/k.pem': 'K', 'data/a.txt': 'x' }, { git: true }));
  deny(g, ['grep -r x .', 'grep -rn x --exclude-dir=node_modules .', 'grep -r x data', 'grep -r x --exclude-dir="v*" data', 'grep -r x --exclude-dir=vendor/x data', 'grep -r x --include="*.pem" data'], 'PATH_READDENY');
  // A single-extension --include limits what grep reads, so data/vendor/k.pem is never opened.
  allow(g, ['grep -r x src', 'grep -rn x --exclude-dir=.git src', 'grep -r x --exclude-dir=vendor data', 'grep -r x --exclude-dir vendor data', 'grep -rn x src --include="*.ts"', 'grep -r x --include="*.txt" data']);
});

test('SUBTREE-10: deletes and directory transfers check every entry they reach', t => {
  const g = gate(project(t, { '.secvelope/policy.json': '{}', '.env': 'K', 'keys/a.pem': 'K', 'dist/index.js': 'x', 'scripts/build.js': 'x', '.claude/settings.json': '{}' }));
  allow(g, ['rm -rf dist', 'rm dist/index.js', 'cp -R src/lib src/lib2', 'cp -R scripts scripts-copy', 'mv scripts scripts-moved']);
  deny(g, ['rm -rf keys', 'rm -rf .', 'rm -r .secvelope', 'chmod -R 700 keys', 'rm -rf .env'], 'PATH_READDENY');
  for (const command of ['cp -R scripts .claude/hooks', 'mv scripts .claude/helpers', 'cp -R scripts .claude/helpers/x']) {
    const record = bash(g, command);
    assert.equal(record.effectiveDecision, 'deny', command);
    assert.equal(record.reasonCodes.at(0), 'PATH_WRITEDENY', command);
    assert.match(record.policyPointer, /^\/dataAccess\/writeDeny\/\d+$/, command);
  }
  deny(g, ['cp -R keys keys-copy'], 'PATH_READDENY');
});

test('SUBTREE-11: symlinks are never followed, except by zip which follows them', t => {
  const outside = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-subtree-out-')));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  write(outside, 'external.txt');
  const root = project(t, { '.env': 'K' });
  fs.symlinkSync('../.env', path.join(root, 'src/link'));
  const g = gate(root);
  deny(g, ['zip -r out.zip src'], 'PATH_READDENY');
  allow(g, ['grep -r x src', 'rg x src', 'tar -czf o.tgz src', 'cp -rP src src-copy', 'ls -R src', 'du src']);
  const escape = project(t);
  fs.symlinkSync(outside, path.join(escape, 'src/out'));
  fs.symlinkSync(path.join(escape, 'missing-target'), path.join(escape, 'src/dangling'));
  const h = gate(escape);
  deny(h, ['zip -r out.zip src'], 'PATH_OUTSIDE_SCOPE');
  allow(h, ['grep -r x src', 'rg x src', 'tar -czf o.tgz src', 'cp -rP src src-copy']);
  const safe = project(t, { 'lib/ok.ts': 'x' });
  fs.symlinkSync('../lib', path.join(safe, 'src/lib-link'));
  fs.symlinkSync('..', path.join(safe, 'src/loop'));
  assert.equal(bash(gate(safe), 'zip -r out.zip lib').effectiveDecision, 'allow');
});

// The gate-level limit (enforce, audit, Grep and Glob) is in subtree-bound.test.js (BOUND-7).
test('SUBTREE-12: a walk past its entry bound overflows; exactly the bound is examined', t => {
  const root = project(t);
  const big = path.join(root, 'big');
  fs.mkdirSync(big);
  for (let index = 0; index < 50; index += 1) fs.writeFileSync(path.join(big, `f${index}`), '');
  const spec = walkSpec({ klass: 'content', profile: 'grep-r' });
  const exact = walk(big, spec, root, { maxEntries: 50 });
  assert.equal(exact.ok, true);
  assert.equal(exact.overflow, false, 'exactly the bound is examined');
  assert.equal(exact.count, 50);
  fs.writeFileSync(path.join(big, 'one-more'), '');
  const over = walk(big, spec, root, { maxEntries: 50 });
  assert.equal(over.ok, true);
  assert.equal(over.overflow, true);
  assert.equal(walk(big, spec, root).overflow, false, 'the default bound is far larger');
});

test('SUBTREE-13: the index fact commits to a count and a digest, never to entry names', t => {
  const root = project(t, { 'src/private-name-marker.ts': 'x' });
  let seen = null;
  const g = gate(root, { layers: { riskReader: fact => { seen = fact; return null; } } });
  assert.equal(bash(g, 'grep -r x src').effectiveDecision, 'allow');
  const facts = seen.observations.filter(item => item.request.kind === 'index');
  assert.equal(facts.length, 1);
  assert.equal(facts[0].request.path, path.join(root, 'src'));
  assert.equal(typeof facts[0].request.profile, 'string');
  assert.equal(facts[0].result.ok, true);
  assert.equal(facts[0].result.entries, 4);
  assert.match(facts[0].result.digest, /^[0-9a-f]{64}$/);
  assert.equal(JSON.stringify(seen).includes('private-name-marker'), false);
  assert.deepEqual(Object.keys(facts[0].result).sort(), ['digest', 'entries', 'ok']);
});

// Whether a .git entry of any kind is in a folder or above it. The gate reads
// only a valid one as a work tree, so where there is none a folder is outside
// one for the gate too; where there is one, the rows that need that are skipped.
function inWorkTree(folder) {
  for (let current = folder; ; current = path.dirname(current)) {
    if (fs.existsSync(path.join(current, '.git'))) return true;
    if (current === path.dirname(current)) return false;
  }
}
test('SUBTREE-14: git grep walks nothing in its index inside a work tree; --no-index and --untracked are walked, crediting only the .gitignore init writes in .secvelope', t => {
  const files = { '.env': 'K', '.gitignore': '.env\n', '.secvelope/.gitignore': '*\n', '.secvelope/policy.json': '{}' };
  const repo = gate(project(t, files, { git: true }));
  // In its index git reads only the files it tracks, which the gate does not see.
  allow(repo, ['git grep x', 'git grep -n x -- src', 'git grep x -- .']);
  deny(repo, ['git grep x -- .env'], 'PATH_READDENY');
  // No .gitignore line is credited: git and ripgrep read some lines differently.
  deny(repo, ['git grep --untracked x', 'git grep --no-index x', 'git grep --no-index --exclude-standard x'], 'PATH_READDENY');
  const state = gate(project(t, { '.secvelope/.gitignore': '*\n', '.secvelope/policy.json': '{}' }, { git: true }));
  allow(state, ['git grep --untracked x', 'git grep --no-index --exclude-standard x']);
  deny(state, ['git grep --untracked --no-exclude-standard x', 'git grep --no-index x', 'git grep --untracked x -- .secvelope'], 'PATH_READDENY');
  deny(gate(project(t, { '.secvelope/.gitignore': '*\n!policy.json\n', '.secvelope/policy.json': '{}' }, { git: true })), ['git grep --untracked x'], 'PATH_READDENY');
  // git does not read a .gitignore that is a symbolic link.
  const linked = project(t, { 'ignore-all': '*\n', '.secvelope/policy.json': '{}' }, { git: true });
  fs.symlinkSync('../ignore-all', path.join(linked, '.secvelope/.gitignore'));
  deny(gate(linked), ['git grep --untracked x'], 'PATH_READDENY');
  // Outside a work tree git fails unless grep.fallbackToNoIndex makes it search like --no-index.
  const loose = project(t, files);
  if (inWorkTree(loose)) t.diagnostic('the temporary folder is in a git work tree, so the search outside one is not checked');
  else deny(gate(loose), ['git grep x'], 'PATH_READDENY');
});

// A linked work tree as `git worktree add` lays it out: the project's .git file
// names a folder in the repository's .git/worktrees holding HEAD and a
// commondir file that names the repository's .git.
function linkedWorkTree(t, files) {
  const repository = project(t, {}, { git: true }), root = project(t, files);
  write(repository, '.git/worktrees/x/HEAD', 'ref: refs/heads/x\n');
  write(repository, '.git/worktrees/x/commondir', '../..\n');
  write(root, '.git', `gitdir: ${path.join(repository, '.git/worktrees/x')}\n`);
  return root;
}
test('SUBTREE-15: git grep finds the work tree as git does: a .git that git does not read as a repository is passed over', t => {
  const files = { '.env': 'K', 'keys/deploy.pem': 'K' };
  const index = walkSpec({ klass: 'content', profile: 'git-grep', index: true });
  // A valid repository is unchanged: its index searches walk nothing.
  const repo = project(t, files, { git: true });
  allow(gate(repo), ['git grep x', 'git grep -n x -- .', 'git grep x -- keys']);
  deny(gate(repo), ['git grep x -- .env'], 'PATH_READDENY');
  assert.deepEqual(gitSearch(repo), { index: true }, 'git uses a valid repository');
  assert.equal(walk(repo, index, repo).count, 0, 'nothing is walked in the index');
  // A .git file that starts with gitdir: is a linked work tree (git fails when it names no repository).
  allow(gate(project(t, { ...files, '.git': 'gitdir: ../repository/.git/worktrees/x\n' })), ['git grep x', 'git grep x -- keys']);
  allow(gate(linkedWorkTree(t, files)), ['git grep x', 'git grep x -- keys']);
  // An invalid marker in the project does not hide a valid repository above it.
  const outer = project(t, {}, { git: true }), inner = path.join(outer, 'inner');
  write(inner, '.env', 'K');
  fs.mkdirSync(path.join(inner, '.git'));
  allow(gate(inner), ['git grep x']);
  // Each marker git does not accept, in a project with no repository above it, is searched like --no-index.
  const markers = [
    ['an empty .git folder', root => fs.mkdirSync(path.join(root, '.git'))],
    ['an empty .git file', root => write(root, '.git', '')],
    ['a .git file that is no gitdir: link', root => write(root, '.git', 'gitdir:../repository/.git\n')],
    ['a .git folder without objects', root => { markRepository(root); fs.rmdirSync(path.join(root, '.git/objects')); }],
    ['a .git folder without refs', root => { markRepository(root); fs.rmSync(path.join(root, '.git/refs'), { recursive: true }); }],
    ['a .git folder without HEAD', root => { markRepository(root); fs.rmSync(path.join(root, '.git/HEAD')); }],
    ['a .git folder whose HEAD names no ref', root => { markRepository(root); write(root, '.git/HEAD', 'main\n'); }],
    ['a .git folder whose HEAD is a folder', root => { markRepository(root); fs.rmSync(path.join(root, '.git/HEAD')); fs.mkdirSync(path.join(root, '.git/HEAD')); }],
    ['a .git link to a repository, which is not followed', root => { const target = project(t, {}, { git: true }); fs.symlinkSync(path.join(target, '.git'), path.join(root, '.git')); }],
  ];
  for (const [label, make] of markers) {
    const root = project(t, files);
    make(root);
    if (inWorkTree(path.dirname(root))) { t.diagnostic(`the temporary folder is in a git work tree, so ${label} is not checked`); continue; }
    deny(gate(root), ['git grep x', 'git grep -n x -- .', 'git grep x -- keys'], 'PATH_READDENY');
    allow(gate(root), ['git grep x -- src']);
    assert.deepEqual(gitSearch(root), { from: root }, `${label}: the folder is searched like --no-index`);
  }
  // A detached HEAD (an object id) is a valid HEAD.
  const detached = project(t, files, { git: true });
  write(detached, '.git/HEAD', `${'0123456789abcdef'.repeat(2)}01234567\n`);
  allow(gate(detached), ['git grep x']);
});

// What a repository's config declares, in a .git folder that git otherwise reads as a repository.
function declare(root, config) { write(root, '.git/config', config); }
test('SUBTREE-16: git grep reads the repository format as git does, searches from the folder git runs in, and reads links inside .git as git does', t => {
  const files = { '.env': 'K', 'keys/deploy.pem': 'K' };
  const outside = root => {
    if (!inWorkTree(path.dirname(root))) return true;
    t.diagnostic('the temporary folder is in a git work tree, so a search outside one is not checked');
    return false;
  };
  // Formats every git release reads: no version (git checks nothing), version 0 with extensions that need no version 1, version 1 with ones git 2.39 knows.
  for (const config of ['', '[extensions]\n\trefStorage = files\n', '[core]\n\trepositoryformatversion = 0\n[extensions]\n\tworktreeConfig = true\n',
    '[CORE]\n\tRepositoryFormatVersion = "1" # sha1\n[extensions]\n\tobjectFormat = sha1\n\tpartialClone = origin\n']) {
    const root = project(t, files, { git: true });
    declare(root, config);
    assert.deepEqual(gitSearch(root), { index: true }, JSON.stringify(config));
    allow(gate(root), ['git grep x', 'git grep x -- keys']);
  }
  // Formats a release refuses, where git searches like --no-index from the folder holding the repository, also when it runs in a folder
  // below it: git 2.49 an extension that needs version 1 at version 0 (what git init --template writes from a template config that sets
  // one), git 2.39 (xcrun git) the ones it does not know, every release a subsection or an unknown extension at version 1 and a version
  // past 1, and a config git cannot read.
  for (const config of ['[extensions]\n\trefStorage = files\n[core]\n\trepositoryformatversion = 0\n',
    '[core]\n\trepositoryformatversion = 1\n[extensions]\n\trefStorage = reftable\n', '[core]\n\trepositoryformatversion = 1\n[extensions]\n\trelativeWorktrees = true\n',
    '[core]\n\trepositoryformatversion = 1\n[extensions "x"]\n\ty = 1\n', '[core]\n\trepositoryformatversion = 1\n[extensions]\n\tfuture = 1\n',
    '[core]\n\trepositoryformatversion = 2\n', '[core]\n\trepositoryformatversion\n', '[core\n']) {
    const root = project(t, files, { git: true });
    declare(root, config);
    assert.deepEqual(gitSearch(root), { from: root }, JSON.stringify(config));
    assert.deepEqual(gitSearch(path.join(root, 'keys')), { from: root }, JSON.stringify(config));
    deny(gate(root), ['git grep x', 'git grep -n x -- .', 'git grep x -- keys', 'git -C keys grep x', 'git -C src grep x', 'cd src && git grep x -- lib',
      'git -C src grep --no-index x'], 'PATH_READDENY');
    allow(gate(root), ['git grep x -- src', 'git grep --no-index x -- src']);
  }
  // A line continued past its end is still the value it continues.
  const continued = project(t, files, { git: true });
  declare(continued, '[remote "o"]\n\turl = a \\\n[extensions]\n\trefStorage = files\n[core]\n\trepositoryformatversion = 0\n');
  assert.deepEqual(gitSearch(continued), { index: true });
  // A repository git refuses inside one it uses: git run in it refuses it, and git run above it uses the outer one.
  const refusing = [
    ['a .git folder', root => { markRepository(root); declare(root, '[core]\n\trepositoryformatversion = 2\n'); }],
    ['a bare repository', root => {
      write(root, 'HEAD', 'ref: refs/heads/main\n');
      write(root, 'config', '[core]\n\trepositoryformatversion = 2\n');
      for (const name of ['objects', 'refs']) fs.mkdirSync(path.join(root, name));
    }],
    ['a .git file naming a git directory git refuses', root => {
      const separate = path.join(path.dirname(root), 'separate');
      write(separate, 'HEAD', 'ref: refs/heads/main\n');
      write(separate, 'config', '[extensions]\n\trefStorage = files\n[core]\n\trepositoryformatversion = 0\n');
      for (const name of ['objects', 'refs']) fs.mkdirSync(path.join(separate, name));
      write(root, '.git', 'gitdir: ../separate\n');
    }],
  ];
  for (const [label, make] of refusing) {
    const outer = project(t, { ...files, 'keys/sub/a': 'x' }, { git: true });
    make(path.join(outer, 'keys'));
    assert.deepEqual(gitSearch(path.join(outer, 'keys')), { from: path.join(outer, 'keys') }, label);
    assert.deepEqual(gitSearch(path.join(outer, 'keys/sub')), { from: path.join(outer, 'keys') }, label);
    // git run below the refused repository moves to its folder and searches all of it, with --no-index too.
    deny(gate(outer), ['git -C keys grep x', 'cd keys && git grep x', 'git -C keys/sub grep x', 'git -C keys/sub grep --no-index x'], 'PATH_READDENY');
    allow(gate(outer), ['git grep x', 'git grep x -- keys', 'git -C src grep --no-index x']);
  }
  // Where git runs decides, not the folder searched: outside a repository git searches like --no-index a folder that is a repository of
  // its own, and git run in that folder uses it.
  const loose = project(t, files);
  markRepository(path.join(loose, 'keys'));
  allow(gate(loose), ['git -C keys grep x']);
  if (outside(loose)) deny(gate(loose), ['git grep x -- keys', 'git grep -n x -- src keys'], 'PATH_READDENY');
  // Links inside .git are read as git reads them: a HEAD that links into refs/ (core.preferSymlinkRefs), and objects, refs and config
  // linked from another repository (git-new-workdir). A HEAD that links elsewhere is no HEAD.
  const symbolic = project(t, files, { git: true });
  fs.rmSync(path.join(symbolic, '.git/HEAD'));
  fs.symlinkSync('refs/heads/main', path.join(symbolic, '.git/HEAD'));
  allow(gate(symbolic), ['git grep x', 'git grep x -- keys']);
  const shared = project(t, {}, { git: true }), workdir = project(t, files);
  fs.mkdirSync(path.join(workdir, '.git'));
  for (const name of ['objects', 'refs', 'config']) fs.symlinkSync(path.join(shared, '.git', name), path.join(workdir, '.git', name));
  write(workdir, '.git/HEAD', 'ref: refs/heads/main\n');
  allow(gate(workdir), ['git grep x', 'git grep x -- keys']);
  const stray = project(t, files, { git: true });
  fs.rmSync(path.join(stray, '.git/HEAD'));
  fs.symlinkSync('../HEAD', path.join(stray, '.git/HEAD'));
  if (outside(stray)) deny(gate(stray), ['git grep x'], 'PATH_READDENY');
  // A .git that is itself a link is not followed, so it never counts as a repository, and one git uses above it does not hide it.
  const holder = project(t, files, { git: true }), linked = project(t, {}, { git: true });
  fs.symlinkSync(path.join(linked, '.git'), path.join(holder, 'keys/.git'));
  assert.deepEqual(gitSearch(path.join(holder, 'keys')), { from: path.join(holder, 'keys') });
  deny(gate(holder), ['git -C keys grep x'], 'PATH_READDENY');
  allow(gate(holder), ['git grep x -- keys']);
});
// A recursive operand whose walk meets a directory it cannot read is never
// allowed by policy. A command a bash.deny rule names is still denied by that
// rule (its id and sentence); other commands keep the unresolved refusal.
// Enforce denies both; audit records both as would-denies, and the
// named rule's record also carries the refusal it stands for.
test('a bash.deny command is denied by its rule even when a directory under its target cannot be read', t => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) { t.skip('the superuser reads every directory'); return; }
  const root = project(t, { 'locked/inner/x': 'x' });
  const inner = path.join(root, 'locked', 'inner');
  const denyGate = mode => core.createGate({ root, policy: { agentId: 'agent', mode, identity: { role: 'reviewer' }, subprocessPolicy: 'audit',
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: READ_DENY, writeDeny: WRITE_DENY },
    toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: ['rm -rf *'] } } } });
  if (process.platform === 'win32') {
    const read = fs.readdirSync;
    t.mock.method(fs, 'readdirSync', (file, ...args) => {
      if (path.normalize(String(file)) === inner) throw Object.assign(new Error('unreadable'), { code: 'EACCES' });
      return read(file, ...args);
    });
  } else fs.chmodSync(inner, 0o000);
  try {
    for (const mode of ['enforce', 'audit']) {
      const g = denyGate(mode);
      const effective = mode === 'enforce' ? 'deny' : 'allow';
      const named = bash(g, 'rm -rf locked');
      assert.deepEqual([named.originalDecision, named.effectiveDecision], ['deny', effective], mode);
      assert.deepEqual(named.reasonCodes, mode === 'enforce' ? ['BASH_DENY'] : ['BASH_DENY', 'GATE_TARGET_UNRESOLVED'], mode);
      assert.match(named.ruleId, /^R-bashDeny-[0-9a-f]+$/, mode);
      assert.equal(named.policyPointer, '/toolActions/bash/deny/0', mode);
      const unnamed = bash(g, 'rm -r locked');
      assert.deepEqual([unnamed.originalDecision, unnamed.effectiveDecision], ['deny', effective], mode);
      assert.deepEqual(unnamed.reasonCodes, ['GATE_TARGET_UNRESOLVED'], mode);
    }
  } finally { fs.chmodSync(inner, 0o755); }
});
