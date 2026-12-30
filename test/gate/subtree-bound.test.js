// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Directory searches skip only what ripgrep skips, and large folders stay
// checkable. Every fixture holds what `secvelope init` writes and only the
// denied file a vector names; decisions use the claude-code template.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const childProcess = require('node:child_process');
const core = require('../../packages/core/index.js');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const genericGate = require('../../packages/cli/lib/generic-gate.cjs');
const { walk, walkSpec, profileKey, decideSubtree, denyPrefilter, MAX_ENTRIES, MAX_CALL_ENTRIES, MAX_MATCH_STEPS, MAX_CALL_STEPS } = require('../../packages/core/src/gate/subtree-index.js');
const { createBudget } = require('../../packages/core/src/gate/observation.js');
const { isContainedIn } = require('../../packages/core/src/policy/canonical-path.js');
const { compileRules, matchesFast, evaluateLexicalDeny } = require('../../packages/core/src/gate/file-tools.js');

const TEMPLATE_FILE = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'claude-code.json');
const BUDGET_MS = 2000;
const SECVELOPE_FILES = { '.secvelope/.gitignore': '*\n', '.secvelope/.ignore': '*\n', '.secvelope/policy.json': '{}\n' };
const GIT = { '.git/HEAD': 'ref: refs/heads/main\n' };

function template() { return JSON.parse(fs.readFileSync(TEMPLATE_FILE, 'utf8')); }
function foldName(value) { return value.normalize('NFC').toLowerCase(); }

// The vectors need ancestors of the temp folder that ripgrep reads nothing from.
before(() => {
  const marks = new Set(['.git', '.gitignore', '.ignore', '.rgignore']);
  for (let current = fs.realpathSync(os.tmpdir()); ; current = path.dirname(current)) {
    const found = fs.readdirSync(current).filter(name => marks.has(foldName(name)));
    assert.deepEqual(found, [], `the temp folder's ancestor ${current} holds ${found.join(', ')}; set TMPDIR to a folder without repository or ignore files above it`);
    if (current === path.dirname(current)) break;
  }
});

// Writes files under a directory; a value of null makes an empty directory,
// and { link } a symbolic link.
function writeTree(base, files) {
  for (const [rel, content] of Object.entries(files)) {
    const file = path.join(base, rel);
    if (content === null) { fs.mkdirSync(file, { recursive: true }); continue; }
    fs.mkdirSync(path.dirname(file), { recursive: true });
    if (typeof content === 'object') fs.symlinkSync(content.link, file);
    else fs.writeFileSync(file, content);
  }
}
// A project root, or with outer files a project one level below them.
function tree(t, { files = {}, git = false, outer = null }) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bound-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = outer ? path.join(base, 'proj') : base;
  if (outer) writeTree(base, outer);
  writeTree(root, { ...SECVELOPE_FILES, 'src/index.ts': 'x\n', ...(git ? GIT : {}), ...files });
  return root;
}
function gate(root, { mode = 'enforce', policy = null } = {}) {
  return core.createGate({ root, policy: { ...(policy || template()), mode } });
}
// Core time around evaluate only.
function decide(t, g, toolName, toolInput, { budget = BUDGET_MS } = {}) {
  const started = process.hrtime.bigint();
  const { record } = g.evaluate({ decisionId: 'decision', sessionId: 'session', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' });
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  const label = toolName === 'Bash' ? toolInput.command : `${toolName} ${JSON.stringify(toolInput)}`;
  t.diagnostic(`${ms.toFixed(0)} ms ${label}`);
  assert.ok(ms <= budget, `${label} took ${ms.toFixed(0)} ms`);
  return record;
}
function outcome(record) { return record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0); }
function expect(t, g, calls, wanted, name = '') {
  for (const [toolName, toolInput] of calls) {
    const label = toolName === 'Bash' ? toolInput.command : `${toolName} ${JSON.stringify(toolInput)}`;
    assert.equal(outcome(decide(t, g, toolName, toolInput)), wanted, `${name} ${label}`);
  }
}
const rg = command => ['Bash', { command }];
const grep = (input = {}) => ['Grep', { pattern: 'TODO', ...input }];
const grepIn = folder => ['Grep', { pattern: 'KEY', path: folder }];

test('a recursive write at the project volume root is denied without enumerating the drive', t => {
  const root = tree(t, {});
  const volume = path.parse(root).root;
  let walks = 0;
  const read = fs.readdirSync;
  t.mock.method(fs, 'readdirSync', (dir, ...args) => {
    if (path.resolve(root, String(dir)) === volume) {
      walks += 1;
      throw new Error('must not list the volume');
    }
    return read(dir, ...args);
  });
  // Policy inputs only. No command is executed.
  for (const mode of ['enforce', 'audit', 'shadow', 'dry-run']) {
    const g = gate(root, { mode });
    for (const target of new Set(['/', volume.split(path.sep).join('/')])) {
      const result = decide(t, g, ...rg('rm -rf ' + target));
      assert.equal(walks, 0);
      assert.equal(result.effectiveDecision, 'deny');
      if (mode === 'enforce') assert.equal(result.reasonCodes.at(0), 'BASH_DENY');
      else assert.equal(result.layer, 'self-protection');
    }
  }
});

// ---- BOUND-1: hidden credit and ignore whitelists (S1, S4) -------------------

const WHITELIST_DENY = [
  ['git, .gitignore whitelists .env', { git: true, files: { '.gitignore': '*.log\n!.env\n', '.env': 'K' } }],
  ['no git, .ignore whitelists .env', { files: { '.ignore': '!.env\n', '.env': 'K' } }],
  ['git, .ignore whitelists .env', { git: true, files: { '.ignore': '!.env\n', '.env': 'K' } }],
  ['git, a nested .gitignore whitelists src/.env', { git: true, files: { '.gitignore': '.env\n', 'src/.gitignore': '!.env\n', 'src/.env': 'K' } }],
  ['git, a whitelisted hidden folder', { git: true, files: { '.gitignore': '!.aws/\n', '.aws/credentials': 'K' } }],
  ['trailing spaces', { git: true, files: { '.gitignore': '!.env  \n', '.env': 'K' } }],
  ['CRLF lines', { git: true, files: { '.gitignore': '*.log\r\n!.env\r\n', '.env': 'K' } }],
  ['a trailing U+0085', { git: true, files: { '.gitignore': '!.env\u0085\n', '.env': 'K' } }],
  ['a trailing space', { git: true, files: { '.gitignore': '!.env \n', '.env': 'K' } }],
  ['a trailing U+00A0', { git: true, files: { '.gitignore': '!.env\u00a0\n', '.env': 'K' } }],
  ['a trailing U+3000', { git: true, files: { '.gitignore': '!.env\u3000\n', '.env': 'K' } }],
  ['a byte-order mark first', { git: true, files: { '.gitignore': '\ufeff!.env\n', '.env': 'K' } }, false],
  ['git, .git/info/exclude whitelists .env', { git: true, files: { '.git/info/exclude': '!.env\n', '.env': 'K' } }],
  ['a whitelist above the project', { git: true, outer: { '.ignore': '!.env\n' }, files: { '.env': 'K' } }, false],
];
const WHITELIST_ALLOW = [
  ['git, .env ignored', { git: true, files: { '.gitignore': '.env\n', '.env': 'K' } }],
  ['no ignore files', { files: { '.env': 'K' } }],
  ['the .env.example idiom', { git: true, files: { '.gitignore': '.env*\n!.env.example\n', '.env': 'K', '.env.example': 'K=\n' } }],
  ['the VS Code template', { git: true, files: { '.gitignore': '.vscode/*\n!.vscode/*.code-snippets\n', '.vscode/a.code-snippets': '{}', '.git/config': '[core]\n' } }],
];

test('BOUND-1: rg reads a hidden entry an ignore file whitelists, and parent rules miss dot paths under `.`', t => {
  for (const [name, fixture] of WHITELIST_DENY) {
    assert.equal(outcome(decide(t, gate(tree(t, fixture)), ...rg('rg TODO'))), 'PATH_READDENY', name);
  }
  for (const [name, fixture] of WHITELIST_ALLOW) {
    assert.equal(outcome(decide(t, gate(tree(t, fixture)), ...rg('rg TODO'))), 'allow', name);
  }
  // S4: rg strips `./` from `./.env` before matching the root's rules, which
  // then miss it. The gate cannot see the spelling, so any rg search below
  // the root is checked that way; Grep is given the resolved path.
  const g = gate(tree(t, { git: true, files: { '.gitignore': '.env\n', 'src/.env': 'K' } }));
  expect(t, g, [rg('cd src && rg --hidden KEY .'), rg('rg --hidden KEY src')], 'PATH_READDENY');
  expect(t, g, [['Grep', { pattern: 'KEY', path: 'src' }], rg('rg --hidden KEY'), ['Grep', { pattern: 'KEY' }]], 'allow');
});

// ---- BOUND-2: type filters (S2) -----------------------------------------------

test('BOUND-2: a type filter decides files only, so rg -t still reads hidden files', t => {
  const hiddenJson = gate(tree(t, { git: true, files: { 'secrets/.x.json': '{}' } }));
  expect(t, hiddenJson, [rg('rg -t json API_KEY .'), rg('rg --type=json API_KEY .')], 'PATH_READDENY');
  // rg -T would skip it, but the parser does not tell -t from -T.
  expect(t, hiddenJson, [rg('rg -T json API_KEY .')], 'PATH_READDENY');
  expect(t, gate(tree(t, { git: true, files: { '.secret.auto.tfvars': 'k = 1\n' } })), [rg('rg -t tf API_KEY')], 'PATH_READDENY');
  // rg reads only *.ts here, but the gate keeps no type table (owner decision 5).
  expect(t, gate(tree(t, { git: true, files: { '.npmrc': 'registry=x\n' } })), [rg('rg -t ts TODO')], 'PATH_READDENY');
  expect(t, gate(tree(t, { git: true, files: { 'secrets/.hd/x.json': '{}' } })), [rg('rg -t json API_KEY .')], 'allow');
});

// ---- BOUND-3: nested repositories (S3) ------------------------------------------

test('BOUND-3: a nested repository ends the parent repository\'s ignore rules', t => {
  const nested = { '.gitignore': '*.pem\n.env\n', 'vendor/lib/k.pem': 'K' };
  expect(t, gate(tree(t, { git: true, files: { ...nested, 'vendor/lib/.git/HEAD': 'ref: refs/heads/main\n' } })), [grep(), rg('rg -l KEY')], 'PATH_READDENY');
  expect(t, gate(tree(t, { git: true, files: nested })), [grep(), rg('rg -l KEY')], 'allow');
  const submodule = { '.gitignore': '*.pem\n.env\n', 'sm/.env': 'K' };
  expect(t, gate(tree(t, { git: true, files: { ...submodule, 'sm/.git': 'gitdir: ../.git/modules/sm\n' } })), [grep()], 'PATH_READDENY');
  expect(t, gate(tree(t, { git: true, files: submodule })), [grep()], 'allow');
  // A case variant is a boundary on every OS (ripgrep on APFS opens it as .git).
  const variant = { '.gitignore': '*.pem\n', 'vendor/lib/k.pem': 'K' };
  expect(t, gate(tree(t, { git: true, files: { ...variant, 'vendor/lib/.GIT': null } })), [grep()], 'PATH_READDENY');
  expect(t, gate(tree(t, { git: true, files: variant })), [grep()], 'allow');
  // A Claude Code worktree has its own rules.
  const worktree = gate(tree(t, { git: true, files: { '.claude/worktrees/w/.git': 'gitdir: ../../../.git/worktrees/w\n',
    '.claude/worktrees/w/.gitignore': 'node_modules/\n', '.claude/worktrees/w/node_modules/x/key.pem': 'K' } }));
  expect(t, worktree, [grep(), grep({ path: '.claude/worktrees/w' })], 'allow');
});

// ---- BOUND-6: extension globs and type filters keep folders skipped --------------

const BOUND6_POLICY = { agentId: 'agent', identity: { role: 'reviewer' }, subprocessPolicy: 'audit',
  dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['**/secret.ts', '**/.top.ts', '.secvelope/**', '**/.env'] },
  toolActions: { allowed: ['*'], bash: { allow: ['*'] } } };
const BOUND6_IGNORE = 'cache.ts/\ncache/\nnode_modules/\nlogs/*.ts\n';
const BOUND6 = [
  ['cache/secret.ts', ['Grep', { pattern: 'k', glob: '*.ts' }], 'allow'],
  ['cache.ts/secret.ts', ['Grep', { pattern: 'k', glob: '*.ts' }], 'PATH_READDENY'],
  ['logs/secret.ts', ['Grep', { pattern: 'k', glob: '*.ts' }], 'PATH_READDENY'],
  ['.hd/secret.ts', rg("rg -g '*.ts' k"), 'allow'],
  ['.top.ts', rg("rg -g '*.ts' k"), 'PATH_READDENY'],
  ['.top.ts', rg('rg -t ts k'), 'PATH_READDENY'],
  ['cache.ts/secret.ts', rg('rg -t ts k'), 'allow'],
];

test('BOUND-6: with an extension glob or a type filter, ignored and hidden folders stay skipped', t => {
  for (const [file, call, wanted] of BOUND6) {
    const g = gate(tree(t, { git: true, files: { '.gitignore': BOUND6_IGNORE, ...Object.fromEntries([[file, 'k\n']]) } }), { policy: BOUND6_POLICY });
    assert.equal(outcome(decide(t, g, ...call)), wanted, `${file}: ${JSON.stringify(call)}`);
  }
  // An ignored dependency folder is examined once and skipped whole.
  const root = tree(t, { git: true, files: { '.gitignore': 'node_modules/\n' } });
  fill(path.join(root, 'node_modules'), 2000);
  const walked = walk(root, walkSpec({ klass: 'content', profile: 'grep-tool', globs: ['*.ts'] }), root);
  const modules = walked.entries.filter(entry => entry.rel === 'node_modules' || entry.rel.startsWith('node_modules/'));
  assert.deepEqual(modules.map(entry => [entry.rel, entry.skip]), [['node_modules', true]]);
  assert.equal(walked.count, walked.entries.length);
  assert.equal(profileKeyOf({ klass: 'content', profile: 'grep-tool', globs: ['*.ts'] }), 'content/grep-tool/vcs+ignore=dirs+ext=ts');
  assert.equal(profileKeyOf({ klass: 'content', profile: 'rg', globs: ['*.ts'] }), 'content/rg/hidden=dirs+ignore=dirs+ext=ts');
  assert.equal(profileKeyOf({ klass: 'content', profile: 'rg', globs: [], typeFilter: true }), 'content/rg/hidden=dirs+ignore');
});
function profileKeyOf(subtree) { return profileKey(subtree, walkSpec(subtree)); }

// ---- BOUND-4 and BOUND-5: the ignore engine ---------------------------------------

const BOTH = [grep(), rg('rg TODO')];
const OUTER_GIT = { '.git/HEAD': 'ref: refs/heads/main\n' };
// [name, fixture, calls, decision, exact]: exact means the gate's files equal
// ripgrep's (BOUND-10); the others skip less than ripgrep, on purpose.
const BOUND4 = [
  ['**/node_modules', { git: true, files: { '.gitignore': '**/node_modules\n.env\n', 'node_modules/x/test/key.pem': 'K' } }, BOTH, 'allow', true],
  ['node_modules and the .env.example idiom', { git: true, files: { '.gitignore': 'node_modules/\n.env*\n!.env.example\n', '.env': 'K', '.env.example': 'K=\n',
    'node_modules/x/test/key.pem': 'K' } }, BOTH, 'allow', true],
  ['a nested .gitignore', { git: true, files: { '.gitignore': '.env\n', 'packages/web/.gitignore': 'node_modules/\n', 'packages/web/node_modules/x/key.pem': 'K' } },
    BOTH, 'allow', true],
  ['a prefix line', { git: true, files: { '.gitignore': 'k.p*\n', 'k.pem': 'K' } }, BOTH, 'allow', true],
  ['no git, .ignore', { files: { '.ignore': '.env\n', '.env': 'K' } }, BOTH, 'allow', true],
  ['no git, Secvelope state only', { files: {} }, BOTH, 'allow', true],
  ['a repository above the project', { outer: { ...OUTER_GIT, '.gitignore': 'node_modules/\n' }, files: { 'node_modules/x/key.pem': 'K' } }, BOTH, 'allow', true],
  ['no git, .gitignore', { files: { '.gitignore': '.env\n', '.env': 'K' } }, [grep()], 'PATH_READDENY', true],
  // rg . misses a whitelist above the project too (S4); the gate still applies it.
  ['a whitelist above the project', { git: true, outer: { '.ignore': '!.env\n' }, files: { '.gitignore': '.env\n', '.env': 'K' } }, BOTH, 'PATH_READDENY', false],
];
const PATH_FORMS = 'a/**\n**/b/*.pem\nc/**/d.pem\n/e.pem\n[xy].pem\n\\!z.pem\n';
const PATH_FILES = { 'a/q/k.pem': 'K', 'b/b/k.pem': 'K', 'c/d.pem': 'K', 'c/1/2/d.pem': 'K', 'e.pem': 'K', 'x.pem': 'K', '!z.pem': 'K' };
const OVERSIZED = `${'#'.repeat(70000)}\n`;
const BOUND5 = [
  ['(a) a folder below an ignored folder', { git: true, files: { '.gitignore': 'node_modules/\n!node_modules/keep/\n', 'node_modules/keep/k.pem': 'K' } }, BOTH, 'allow', true],
  ['(b) the last matching line wins', { git: true, files: { '.gitignore': '*.pem\n!k.pem\n', 'k.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(b) a line that does not match', { git: true, files: { '.gitignore': '*.pem\n!k.pem\n', 'x.pem': 'K' } }, BOTH, 'allow', true],
  ['(c) .ignore over .gitignore', { git: true, files: { '.gitignore': '.env\n', '.ignore': '!.env\n', '.env': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(d) the deeper file', { git: true, files: { '.gitignore': '.env\n', 'sub/.gitignore': '!.env\n', 'sub/.env': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(e) .rgignore over .ignore', { git: true, files: { '.rgignore': '.env\n', '.ignore': '!.env\n', '.env': 'K' } }, BOTH, 'allow', true],
  ['(i) path forms', { git: true, files: { '.gitignore': PATH_FORMS, ...PATH_FILES } }, BOTH, 'allow', true],
  ['(i) an anchored line', { git: true, files: { '.gitignore': PATH_FORMS, ...PATH_FILES, 'n/e.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(i) a class', { git: true, files: { '.gitignore': PATH_FORMS, ...PATH_FILES, 'w.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(i) an escaped !', { git: true, files: { '.gitignore': PATH_FORMS, ...PATH_FILES, 'z.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(j) trailing spaces', { git: true, files: { '.gitignore': 'k.pem   \n', 'k.pem': 'K' } }, BOTH, 'allow', true],
  ['(k) an escaped trailing space', { git: true, files: { '.gitignore': 'k.pem\\ \n', 'k.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(l) braces', { git: true, files: { '.gitignore': '*.{pem,key}\n', 'k.pem': 'K' } }, BOTH, 'PATH_READDENY', false],
  ['(m) ignore lines match case', { git: true, files: { '.gitignore': 'K.PEM\n', 'k.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(n) whitelist lines ignore case', { git: true, files: { '.gitignore': '.env\n!.ENV\n', '.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', false],
  ['(o) an oversized .ignore', { git: true, files: { '.gitignore': '.env\n', '.env': 'K', '.ignore': OVERSIZED } }, BOTH, 'PATH_READDENY', false],
  ['(o) an oversized file elsewhere', { git: true, files: { '.gitignore': '.env\n', '.env': 'K', 'src/.ignore': OVERSIZED } }, BOTH, 'allow', false],
  ['(p) a linked .gitignore', { git: true, files: { 'rules.txt': '.env\n', '.gitignore': { link: 'rules.txt' }, '.env': 'K' } }, BOTH, 'PATH_READDENY', false],
  ['(q) a byte-order mark before a whitelist', { git: true, files: { '.gitignore': '\ufeff!.env\n', '.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', false],
  ['(r) a whitelist with braces', { git: true, files: { '.gitignore': '.env\n!{.env,x}\n', '.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', false],
  ['(t) ? is one byte', { git: true, files: { '.gitignore': 'k?.pem\n', 'k\u00e9.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(t) ?? is two', { git: true, files: { '.gitignore': 'x??.pem\n', 'x\u00e9.pem': 'K' } }, BOTH, 'allow', true],
  ['(u) a trailing U+0085', { git: true, files: { '.gitignore': '.env\n!.env\u0085\n', '.env': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(w) a byte-order mark before an ignore line', { git: true, files: { '.gitignore': '\ufeffk.pem\n', 'k.pem': 'K' } }, BOTH, 'PATH_READDENY', false],
  ['(w) a byte-order mark before a comment', { git: true, files: { '.gitignore': '\ufeff# c\nk.pem\n', 'k.pem': 'K' } }, BOTH, 'allow', true],
  // ripgrep matches a frame above the search root against the root joined
  // with the entry's name alone, and under `.` a top-level dot name loses its dot.
  ['(x) a path line above the project', { outer: { ...OUTER_GIT, '.gitignore': 'proj/sub/k.pem\n' }, files: { 'sub/k.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(x) a name line above the project', { outer: { ...OUTER_GIT, '.gitignore': 'k.pem\n' }, files: { 'sub/k.pem': 'K' } }, BOTH, 'allow', true],
  ['(x) a whitelist of the name without its dot', { git: true, files: { '.gitignore': '!env\n', 'src/.env': 'K' } }, [rg('cd src && rg TODO .')], 'PATH_READDENY', true],
  // ripgrep 15 matches a frame above the search root against the entry's path.
  // An ignore line there skips only what it matches in both spellings; for rg
  // through Bash, which may search several paths at once, only a line that
  // matches on the name alone skips there.
  ['(x) an anchored line above the walk root', { git: true, files: { '.gitignore': '/src/k.pem\n', 'src/deep/k.pem': 'K' } },
    [rg('rg KEY src'), grepIn('src')], 'PATH_READDENY', false],
  ['(x) a path line above the walk root', { git: true, files: { '.gitignore': 'src/k.pem\n', 'src/a/b/k.pem': 'K' } }, [grepIn('src')], 'PATH_READDENY', false],
  ['(x) a wildcard line above the walk root', { git: true, files: { '.gitignore': 'src/*.pem\n', 'src/a/k.pem': 'K' } }, [grepIn('src')], 'PATH_READDENY', false],
  ['(x) a folder line above the walk root', { git: true, files: { '.gitignore': '/src/x/\n', 'src/a/x/k.pem': 'K' } }, [grepIn('src')], 'PATH_READDENY', false],
  ['(x) a path whitelist above the walk root', { git: true, files: { '.gitignore': '!/src/deep/.env\n', 'src/deep/.env': 'K' } }, [rg('rg KEY src')],
    'PATH_READDENY', false],
  ['(x) both spellings', { git: true, files: { '.gitignore': '/src/k.pem\n', 'src/k.pem': 'K' } }, [grepIn('src')], 'allow', false],
  ['(x) another searched path', { git: true, files: { '.gitignore': 'lib/**/*.pem\n', 'lib/k.pem': 'K', 'src/a.ts': 'x\n' } },
    [rg('rg KEY src lib')], 'PATH_READDENY', false],
  ['(x) a sibling searched first', { git: true, files: { 'src/.gitignore': 'b/k.pem\n', 'src/b/k.pem': 'K', 'src/a/x.ts': 'x\n' } },
    [rg('rg KEY src/a src/b')], 'PATH_READDENY', false],
  // A class may match the / between two segments in ripgrep; a whitelist line
  // holding one blocks every skip in its file's scope.
  ['(aa) a negated class in a whitelist', { git: true, files: { '.gitignore': '!src[!q].env\n', 'src/.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', false],
  ['(aa) an anchored negated class', { git: true, files: { '.gitignore': '!/src[!q].env\n', 'src/.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', false],
  ['(aa) a range over /', { git: true, files: { '.ignore': '!src[.-0].env\n', 'src/.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', false],
  ['(aa) Secvelope state', { files: { '.rgignore': '!.secvelope[!q]*\n' } }, [grep()], 'PATH_READDENY', false],
  // [^!-b] holds every capital and so, case-folded, every letter; read
  // case-sensitively it still matches n.
  ['(aa) a negated class over the capitals', { git: true, files: { '.gitignore': '!.e[^!-b]v\n', '.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', true],
  // globset extends a range by a following - and a member ([a-c-e] is a-e).
  ['(ab) a chained range', { git: true, files: { '.gitignore': 'k[a-c-e].pem\n', 'k-.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(ab) a chained range matches its end', { git: true, files: { '.gitignore': 'k[a-c-e].pem\n', 'kd.pem': 'K' } }, BOTH, 'allow', true],
  ['(ab) a chained range in a name', { git: true, files: { '.gitignore': 'server[a-c-e]key.pem\n', 'config/server-key.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(ab) a negated chained range', { git: true, files: { '.ignore': '/k[!a-c-e].pem\n', 'kd.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(ab) a range that ends below its start', { git: true, files: { '.gitignore': 'k[a-c--e].pem\n', 'kb.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(ab) a chained range in a whitelist', { git: true, files: { '.gitignore': '*.pem\n![a-c-e].pem\n', 'd.pem': 'K' } }, BOTH, 'PATH_READDENY', true],
  // ripgrep 14 matches no name against most globs ending in a dot.
  ['(ac) a name ending in a dot', { git: true, files: { '.gitignore': 'id_rsa.\n', 'id_rsa.': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(ac) a suffix ending in a dot', { git: true, files: { '.gitignore': '*.\n', 'id_rsa.': 'K' } }, BOTH, 'PATH_READDENY', true],
  ['(ac) a wildcard ending in a dot', { git: true, files: { '.gitignore': 'id_rsa*.\n', 'secrets/id_rsa.': 'K' } }, BOTH, 'PATH_READDENY', true],
  // ripgrep 15 reads a .jj folder as a repository boundary.
  ['(ad) a nested Jujutsu folder', { git: true, files: { '.gitignore': '*.pem\n', 'vendor/lib/.jj': null, 'vendor/lib/k.pem': 'K' } }, [grep()], 'PATH_READDENY', false],
];

test('BOUND-4: directory searches honour nested ignore files and negations as ripgrep does', t => {
  for (const [name, fixture, calls, wanted] of BOUND4) expect(t, gate(tree(t, fixture)), calls, wanted, name);
});

test('BOUND-5: ignore file precedence and syntax follow ripgrep', t => {
  for (const [name, fixture, calls, wanted] of BOUND5) expect(t, gate(tree(t, fixture)), calls, wanted, name);
  // (y) A line with a wildcard keeps an ignored file of the type from rg -t.
  const typed = gate(tree(t, { git: true, files: { '.gitignore': BOUND6_IGNORE, 'logs/secret.ts': 'k\n' } }), { policy: BOUND6_POLICY });
  expect(t, typed, [rg('rg -t ts k')], 'allow', '(y)');
  // (z) A rule above the project: Grep is given an absolute path; rg . misses it.
  const quirk = gate(tree(t, { outer: { ...OUTER_GIT, '.gitignore': '.venv/\n' }, files: { '.venv/lib/k.pem': 'K' } }));
  expect(t, quirk, [['Grep', { pattern: 'x' }]], 'allow', '(z)');
  expect(t, quirk, [rg('rg --hidden x .')], 'PATH_READDENY', '(z)');
});

test('BOUND-5: (s) hostile ignore lines stay within the step budget of a walk and of a call', t => {
  const lines = [...Array.from({ length: 500 }, (_, index) => `*a*b${index}`), ...Array.from({ length: 50 }, (_, index) => `*${'a'.repeat(64)}b${index}*`)];
  const root = tree(t, { git: true, files: { '.gitignore': `${lines.join('\n')}\n` } });
  const names = path.join(root, 'names');
  fs.mkdirSync(names);
  for (let index = 0; index < 2000; index += 1) fs.writeFileSync(path.join(names, `${'a'.repeat(249)}${String(index).padStart(6, '0')}`), '');
  const decision = outcome(decide(t, gate(root), 'Grep', { pattern: 'x' }));
  assert.ok(['allow', 'PATH_INDEX_LIMIT'].includes(decision), decision);
  // Three walks of one call (as three profiles): each may spend MAX_MATCH_STEPS,
  // all of them MAX_CALL_STEPS, so the third starts with the budget spent.
  assert.equal(MAX_CALL_STEPS, 2 * MAX_MATCH_STEPS);
  const observe = createBudget(), spec = walkSpec({ klass: 'content', profile: 'grep-tool', globs: [] });
  const started = process.hrtime.bigint();
  const walks = ['first', 'second', 'third'].map(profile => observe.index({ kind: 'index', path: names, root, profile }, spec));
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  t.diagnostic(`(s): ${decision}; ${ms.toFixed(0)} ms for three walks of ${walks.map(walked => `${walked.steps} steps`).join(', ')}`);
  assert.ok(walks.every(walked => walked.ok && walked.overflow));
  assert.ok(walks.at(0).steps <= MAX_MATCH_STEPS + 1);
  assert.ok(walks.at(2).steps <= 1, `${walks.at(2).steps} steps`);
  assert.ok(walks.reduce((sum, walked) => sum + walked.steps, 0) <= MAX_CALL_STEPS + 3);
  assert.ok(ms <= 2 * BUDGET_MS, `${ms.toFixed(0)} ms`);
});

// The gate denies in every variant, since some ripgrep release reads the file:
// up to 15.1 ripgrep opens .gitignore and .git by path, which a case-folding
// file system resolves to .GitIgnore and .GIT; from 15.2 it finds them among a
// folder's entries by exact name, so a case variant is neither an ignore file
// nor a repository. On a case-folding file system the cross-check pins the
// installed rg to its release's reading, and an exact-case control proves the
// case variant is what decides it.
test('BOUND-5: case variants of ignore files and .git', t => {
  const variants = [
    ['src/.GitIgnore whitelists', { git: true, files: { 'src/.GitIgnore': '!.env\n', 'src/.env': 'K' } }, [rg('rg TODO')], 'PATH_READDENY', 'src/.env',
      { 'src/.gitignore': '!.env\n', 'src/.env': 'K' }],
    ['src/.GitIgnore ignores', { git: true, files: { 'src/.GitIgnore': '*.pem\n', 'src/k.pem': 'K' } }, [grep()], 'PATH_READDENY', null, null],
    ['vendor/lib/.GIT', { git: true, files: { '.gitignore': '*.pem\n', 'vendor/lib/.GIT': null, 'vendor/lib/k.pem': 'K' } }, [grep()], 'PATH_READDENY', 'vendor/lib/k.pem',
      { '.gitignore': '*.pem\n', 'vendor/lib/.git': null, 'vendor/lib/k.pem': 'K' }],
  ];
  const probe = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bound-case-')));
  t.after(() => fs.rmSync(probe, { recursive: true, force: true }));
  fs.writeFileSync(path.join(probe, 'a'), '');
  const foldsCase = fs.existsSync(path.join(probe, 'A'));
  const crossCheck = foldsCase && RG_AVAILABLE;
  if (!crossCheck) t.diagnostic('case-sensitive file system or no rg: the ripgrep cross-check is skipped');
  else {
    assert.ok(RG_RELEASE, `rg --version names no release: ${RG_VERSION.stdout.split('\n').at(0)}`);
    t.diagnostic(`ripgrep ${RG_RELEASE.join('.')} ${RG_OPENS_BY_PATH ? 'opens ignore files and .git by path' : 'matches ignore files and .git by exact name'}`);
  }
  const rgFiles = root => {
    const listed = childProcess.spawnSync('rg', ['--no-config', '--files', root], { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8',
      env: { PATH: process.env.PATH, HOME: probe, XDG_CONFIG_HOME: probe } });
    assert.ok([0, 1].includes(listed.status) && typeof listed.stdout === 'string', `rg did not run under ${root}: ${listed.error || listed.stderr}`);
    return listed.stdout.split('\n');
  };
  for (const [name, fixture, calls, wanted, read, control] of variants) {
    const root = tree(t, fixture);
    expect(t, gate(root), calls, wanted, name);
    if (!crossCheck || !read) continue;
    const reads = rgFiles(root).includes(path.join(root, read));
    assert.equal(reads, RG_OPENS_BY_PATH, `${name}: ripgrep ${RG_RELEASE.join('.')} ${RG_OPENS_BY_PATH ? 'reads' : 'skips'} ${read} here`);
    const exact = tree(t, { git: true, files: control });
    expect(t, gate(exact), calls, wanted, `${name} (exact case)`);
    assert.ok(rgFiles(exact).includes(path.join(exact, read)), `${name} (exact case): rg reads ${read} here`);
  }
});

// ---- BOUND-7: cost (deny prefilter) ------------------------------------------------

const OWASP_FILE = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'owasp-baseline.json');
// Fills a folder with exactly count entries: subfolders of one folder and 99 files.
function fill(dir, count, name = index => `f${index}.ts`, folder = index => `d${index}`) {
  let made = 0;
  for (let group = 0; made < count; group += 1) {
    const sub = path.join(dir, folder(group));
    fs.mkdirSync(sub, { recursive: true });
    made += 1;
    for (let index = 0; index < 99 && made < count; index += 1, made += 1) fs.closeSync(fs.openSync(path.join(sub, name(group * 99 + index)), 'w'));
  }
}
function templateRules(file) { return compileRules(core.loadPolicy(JSON.parse(fs.readFileSync(file, 'utf8')))); }
const SPECIAL_PATTERNS = ['**/a(b)c/**', '**/[x].pem', '**/a+b.txt', '**/$HOME/**', '**/a|b', '**/{x,y}.pem', '**/^x', '**/v.1/*.txt',
  '**/\u00fcn\u00ef/*.txt', '**/\u0130st/**', '**/\u017fecret/**', '**/\u212aey/*', '/abs/(x)/**', '**/x?y.key'];
function specialRules(extra = []) {
  const claude = template(), owasp = JSON.parse(fs.readFileSync(OWASP_FILE, 'utf8'));
  const union = (...lists) => [...new Set(lists.flat())];
  return compileRules(core.loadPolicy({ agentId: 'a', identity: { role: 'r' }, dataAccess: { readAllow: ['**'],
    readDeny: union(claude.dataAccess.readDeny, owasp.dataAccess.readDeny, SPECIAL_PATTERNS, extra),
    writeDeny: union(claude.dataAccess.writeDeny || [], owasp.dataAccess.writeDeny || []) },
  toolActions: { edit: { denyPaths: union((claude.toolActions.edit || {}).denyPaths || [], (owasp.toolActions.edit || {}).denyPaths || []) } } }));
}
// Values built from the deny patterns themselves, so many of them match, then
// varied in case, folding look-alikes, NFD and slashes.
function generatedValues(random, patterns, count) {
  const pick = list => list.at(Math.floor(random() * list.length));
  const words = ['src', 'app', 'Secrets', 'a', 'x', '\u017f', '\u212a', '\u0130', 'e\u0301', '\u00e9', 'k', '.ENV', 'Id_Rsa', 'node_modules'];
  const values = [];
  while (values.length < count) {
    let value = pick(patterns).replace(/\*\*\//g, () => random() < 0.5 ? '' : `${pick(words)}/`).replace(/\*\*/g, () => pick(words))
      .replace(/\*/g, () => random() < 0.3 ? '' : pick(words)).replace(/\?/g, () => pick(['a', '\u00e9', 'Z']));
    if (random() < 0.3) value = value.toUpperCase();
    if (random() < 0.2) value = value.replace(/s/g, '\u017f').replace(/k/g, '\u212a').replace(/i/g, '\u0130');
    if (random() < 0.2) value = value.normalize('NFD');
    if (random() < 0.2) value = value.replace('/', '//');
    if (random() < 0.2) value = `${value}/`;
    if (random() < 0.3 && !value.startsWith('/')) value = `/work/u/p/${value}`;
    if (value.isWellFormed() && !value.includes('\0')) values.push(value);
  }
  return values;
}

test('BOUND-7: the deny prefilter never drops a value a deny rule matches', () => {
  const random = seeded(0x7e57);
  for (const extra of [[], ['*']]) {
    const rules = specialRules(extra), prefilter = denyPrefilter(rules);
    const all = ['readDeny', 'writeDeny', 'editDeny'].flatMap(family => rules.get(family));
    let matched = 0;
    for (const value of generatedValues(random, all.map(rule => rule.pattern), 2500)) {
      const selected = prefilter.select([value]);
      for (const rule of all) {
        if (!matchesFast(value, rule.pattern, true)) continue;
        matched += 1;
        assert.ok(selected && selected.has(rule), `${JSON.stringify(value)} matches ${rule.pattern} but the prefilter drops it`);
      }
    }
    assert.ok(matched > 1000, `only ${matched} matching pairs were generated`);
  }
});

test('BOUND-7: a filtered, compiled transfer check returns exactly today\'s deny', () => {
  const random = seeded(0x7a5f);
  for (const file of [TEMPLATE_FILE, OWASP_FILE]) {
    const rules = templateRules(file), prefilter = denyPrefilter(rules);
    const projectRoot = '/work/proj', grantRoot = '/work/grant';
    const externalGrants = [{ path: grantRoot, rule: { family: 'readAllow' }, rootFact: { resolved: grantRoot } }];
    const patterns = ['readDeny', 'writeDeny', 'editDeny'].flatMap(family => rules.get(family).map(rule => rule.pattern));
    let denies = 0;
    // The base matcher compiles every glob on every call, so 1,000 paths per template (2,000 in all).
    for (const raw of generatedValues(random, [...patterns, 'src/*.ts', 'docs/**'], 1000)) {
      const base = pick3(random, [projectRoot, grantRoot, '/elsewhere']);
      const value = path.join(base, raw.replace(/^\/+/, '') || 'x');
      const contexts = [value, ...[projectRoot, grantRoot].filter(root => value.startsWith(`${root}/`)).map(root => path.relative(root, value))];
      const selected = prefilter.select(contexts);
      const today = evaluateLexicalDeny({ value, decode: false, projectRoot, rules, externalGrants });
      const fast = selected ? evaluateLexicalDeny({ value, decode: false, projectRoot, rules, externalGrants, fast: true, ruleFilter: rule => selected.has(rule) }) : null;
      assert.deepEqual(fast, today, value);
      if (today) denies += 1;
    }
    assert.ok(denies > 150, `only ${denies} generated paths deny`);
  }
});
function pick3(random, list) { return list.at(Math.floor(random() * list.length)); }

// Today's entry check, without the prefilter: every rule against every subject.
function referenceEntryDeny({ directory, klass, rules, projectRoot, externalGrants, walked }) {
  const matchable = walked.entries.filter(entry => !entry.skip && (klass === 'write' || entry.kind !== 'dir'));
  const grantRoots = externalGrants.map(grant => grant.rootFact.resolved);
  const subjects = [];
  const addSubject = absolute => {
    const contexts = [];
    if (isContainedIn(absolute, projectRoot)) contexts.push(path.relative(projectRoot, absolute));
    for (const root of grantRoots) if (isContainedIn(absolute, root)) contexts.push(path.relative(root, absolute));
    const folded = contexts.flatMap(value => [value, value.normalize('NFC')]);
    subjects.push({ absolute: [...new Set([absolute, absolute.normalize('NFC')])], contexts: [...new Set(folded)] });
  };
  for (const entry of matchable) addSubject(path.join(directory, entry.rel));
  for (const family of klass === 'write' ? ['readDeny', 'writeDeny', 'editDeny'] : ['readDeny']) {
    for (const rule of rules.get(family)) {
      const absolutePattern = path.isAbsolute(rule.pattern), anyDepth = !absolutePattern && rule.pattern.startsWith('**/');
      for (const subject of subjects) {
        const candidates = absolutePattern ? subject.absolute : [...subject.contexts, ...(anyDepth ? subject.absolute : [])];
        if (candidates.some(value => matchesFast(value, rule.pattern, true))) return { reasonCode: `PATH_${rule.family.toUpperCase()}`, ruleId: rule.ruleId, policyPointer: rule.policyPointer };
      }
    }
  }
  return null;
}

test('BOUND-7: a directory check with the prefilter reports exactly today\'s deny', t => {
  const random = seeded(0xd1ff);
  const pick = list => list.at(Math.floor(random() * list.length));
  // Mostly ordinary names; a few a template denies, in other spellings too.
  // .mcp.json and secvelope.policy.json are denied only at the project root,
  // so they also check each entry's project-relative spelling.
  const ordinary = ['a.ts', 'b', 'notes.md', 'config.json', 'src', 'hooks', 'k\u00e9.md', 'e\u0301.ts', 'S\u017fECRETS', 'secrets', 'credentials', '.claude',
    '.mcp.json', 'secvelope.policy.json'];
  const denied = ['.env', '.ENV', 'id_rsa.pub', 'x.pem', 'k\u00e9.pem', 'e\u0301.key', 'service-account-1.json', '.npmrc', 'prod.tfvars', '\u212a.key',
    '.aws', 'settings.local.json', '.git'];
  const name = () => random() < 0.97 ? pick(ordinary) : pick(denied);
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bound-same-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  let compared = 0, denies = 0;
  for (const file of [TEMPLATE_FILE, OWASP_FILE]) {
    const rules = templateRules(file);
    for (let index = 0; index < 30; index += 1) {
      const projectRoot = path.join(base, `${path.basename(file, '.json')}-${index}`), directory = path.join(projectRoot, 'w');
      const dirs = [directory];
      for (let count = 0; count < 30; count += 1) {
        const parent = pick(dirs), child = path.join(parent, name());
        if (fs.existsSync(child)) continue;
        if (random() < 0.3 && dirs.length < 12) { fs.mkdirSync(child, { recursive: true }); dirs.push(child); }
        else { fs.mkdirSync(parent, { recursive: true }); fs.writeFileSync(child, ''); }
      }
      // A grant root that holds the directory, one strictly inside it, or none.
      const grantRoot = pick([null, projectRoot, path.join(directory, 'secrets'), base]);
      const externalGrants = grantRoot ? [{ path: grantRoot, rule: { family: 'readAllow' }, rootFact: { resolved: grantRoot } }] : [];
      for (const klass of ['content', 'write']) {
        const subtree = { klass, profile: 'plain' }, spec = walkSpec(subtree);
        const walked = walk(directory, spec, projectRoot);
        const today = referenceEntryDeny({ directory, klass, rules, projectRoot, externalGrants, walked });
        const decision = decideSubtree({ directory, subtree, spec, walked, rules, projectRoot, externalGrants });
        const now = decision.deny ? { reasonCode: decision.deny.reasonCode, ruleId: decision.deny.ruleId, policyPointer: decision.deny.policyPointer } : null;
        assert.deepEqual(now, today, `${path.relative(base, directory)} ${klass}`);
        compared += 1;
        if (today) denies += 1;
      }
    }
  }
  t.diagnostic(`${denies} of ${compared} directories deny`);
  assert.ok(denies > 20 && denies < compared - 20, `${denies} of ${compared} directories deny`);
});

test('BOUND-7: a later protected destination still blocks a move after an ordinary deny', t => {
  const root = tree(t, { files: { 'seed/.env': 'sample' } });
  const g = gate(root, { mode: 'audit' });
  const move = () => decide(t, g, ...rg('mv seed .claude'));
  const ordinary = move();
  assert.equal(ordinary.originalDecision, 'deny');
  assert.equal(ordinary.effectiveDecision, 'allow');
  fs.writeFileSync(path.join(root, 'seed', 'settings.json'), '{}');
  const protectedMove = move();
  assert.equal(protectedMove.effectiveDecision, 'deny');
  assert.equal(protectedMove.layer, 'self-protection');
});

test('BOUND-7: repeated searches see a new denied file on the next call', t => {
  const root = tree(t, {}), g = gate(root);
  const search = () => decide(t, g, ...rg('grep -r x src && grep -rn x src'));
  assert.equal(outcome(search()), 'allow');
  fs.writeFileSync(path.join(root, 'src', '.env'), 'sample');
  assert.equal(outcome(search()), 'PATH_READDENY');
});

test('BOUND-7: an absolute deny matches a nested file under the native directory prefix', t => {
  const projectRoot = tree(t, { files: { 'work/build/hidden.txt': 'sample' } });
  const directory = path.join(projectRoot, 'work');
  const rules = specialRules([projectRoot.split(path.sep).join('/') + '/w*/build/hidden.txt']);
  const subtree = { klass: 'content', profile: 'plain' }, spec = walkSpec(subtree);
  const walked = walk(directory, spec, projectRoot);
  const args = { directory, projectRoot, externalGrants: [], rules, walked };
  const expected = referenceEntryDeny({ ...args, klass: subtree.klass });
  assert.equal(expected.reasonCode, 'PATH_READDENY');
  const { deny } = decideSubtree({ ...args, subtree, spec });
  assert.equal(deny.ruleId, expected.ruleId);
});

test('BOUND-7: copies, moves, deletes and searches of a 10,000-entry folder decide within the budget', t => {
  const root = tree(t, { git: true });
  fill(path.join(root, 'big10k'), 10000);
  const g = gate(root);
  for (const command of ['cp -R big10k big2', 'mv big10k big3']) {
    const record = decide(t, g, 'Bash', { command });
    assert.equal(outcome(record), 'allow', command);
  }
  // Every entry holds the run of **/.env, or every absolute spelling that of **/*.key.
  const hits = tree(t, { git: true });
  fill(path.join(hits, 'hit'), 10000, index => `a${index}.environment.ts`, index => `d${index}.environment`);
  const keys = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bound-keys-')));
  t.after(() => fs.rmSync(keys, { recursive: true, force: true }));
  const keyed = path.join(keys, 'x.keys');
  writeTree(keyed, { ...SECVELOPE_FILES, ...GIT });
  fill(path.join(keyed, 'hit'), 10000);
  for (const projectRoot of [hits, keyed]) {
    const h = gate(projectRoot);
    for (const [toolName, toolInput] of [rg('cp -R hit hit2'), rg('mv hit hit3'), rg('rm -rf hit'), ['Grep', { pattern: 'x', path: 'hit' }]]) {
      const record = decide(t, h, toolName, toolInput);
      assert.equal(outcome(record), 'allow', JSON.stringify(toolInput));
    }
  }
});

// ---- BOUND-7: cost (the entry bound) -----------------------------------------------

// The GitHub Node and Python templates plus common editor lines.
const TEMPLATE_GITIGNORE = [
  'logs', '*.log', 'npm-debug.log*', 'yarn-debug.log*', 'yarn-error.log*', 'lerna-debug.log*', '.pnpm-debug.log*',
  'report.[0-9]*.[0-9]*.[0-9]*.[0-9]*.json', 'pids', '*.pid', '*.seed', '*.pid.lock', 'lib-cov', 'coverage', '*.lcov',
  '.nyc_output', '.grunt', 'bower_components', '.lock-wscript', 'build/Release', 'node_modules/', 'jspm_packages/',
  'web_modules/', '*.tsbuildinfo', '.npm', '.eslintcache', '.stylelintcache', '.rpt2_cache/', '.rts2_cache_cjs/',
  '.rts2_cache_es/', '.rts2_cache_umd/', '.node_repl_history', '*.tgz', '.yarn-integrity', '.env', '.env.development.local',
  '.env.test.local', '.env.production.local', '.env.local', '.cache', '.parcel-cache', '.next', 'out', '.nuxt', 'dist',
  '.cache/', '.vuepress/dist', '.temp', '.docusaurus', '.serverless/', '.fusebox/', '.dynamodb/', '.tern-port', '.vscode-test',
  '.yarn/cache', '.yarn/unplugged', '.yarn/build-state.yml', '.yarn/install-state.gz', '.pnp.*', '__pycache__/', '*.py[cod]',
  '*$py.class', '*.so', '.Python', 'build/', 'develop-eggs/', 'downloads/', 'eggs/', '.eggs/', 'lib/', 'lib64/', 'parts/',
  'sdist/', 'var/', 'wheels/', 'share/python-wheels/', '*.egg-info/', '.installed.cfg', '*.egg', 'MANIFEST', '*.manifest',
  '*.spec', 'pip-log.txt', 'pip-delete-this-directory.txt', 'htmlcov/', '.tox/', '.nox/', '.coverage', '.coverage.*',
  'nosetests.xml', 'coverage.xml', '*.cover', '*.py,cover', '.hypothesis/', '.pytest_cache/', 'cover/', '*.mo', '*.pot',
  '*.sage.py', 'local_settings.py', 'db.sqlite3', 'db.sqlite3-journal', 'instance/', '.webassets-cache', '.scrapy',
  'docs/_build/', '.pybuilder/', 'target/', '.ipynb_checkpoints', 'profile_default/', 'ipython_config.py', '.pdm.toml',
  '.pdm-python', '.pdm-build/', 'celerybeat-schedule', 'celerybeat.pid', '.venv', 'env/', 'venv/', 'ENV/', 'env.bak/',
  'venv.bak/', '.spyderproject', '.spyproject', '.ropeproject', '/site', '.mypy_cache/', '.dmypy.json', 'dmypy.json', '.pyre/',
  '.pytype/', 'cython_debug/', '.idea/', '*.swp', '*~', '.DS_Store', 'Thumbs.db', '*.orig', '*.rej', '!.env.example',
  '!lib/keep/', 'tmp/**', '**/fixtures/*.snap'
].join('\n');
const SOURCE_EXTENSIONS = ['ts', 'js', 'json', 'md', 'py', 'css'];
// One project for the whole file: big/ holds exactly MAX_ENTRIES entries in 60
// packages with their own .gitignore, nested source folders and files of
// several extensions; nothing in it is ignored or denied.
let shared = null;
function sharedFixture() {
  if (shared) return shared;
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bound-big-')));
  writeTree(root, { ...SECVELOPE_FILES, ...GIT, '.gitignore': `${TEMPLATE_GITIGNORE}\n` });
  const big = path.join(root, 'big'), leaves = [];
  let count = 0;
  for (let index = 0; index < 60; index += 1) {
    const pkg = path.join(big, `p${index}`), mine = [];
    fs.mkdirSync(path.join(pkg, 'src'), { recursive: true });
    fs.writeFileSync(path.join(pkg, '.gitignore'), 'node_modules/\ndist/\n*.log\n');
    count += 3;
    for (let part = 0; part < 8; part += 1) {
      const dir = path.join(pkg, 'src', `m${part}`);
      fs.mkdirSync(path.join(dir, 'sub'), { recursive: true });
      count += 2;
      mine.push(dir, path.join(dir, 'sub'));
    }
    leaves.push(mine);
  }
  for (let index = 0; count < MAX_ENTRIES; index += 1, count += 1) {
    const dir = leaves.at(index % 60).at(Math.floor(index / 60) % 16);
    fs.closeSync(fs.openSync(path.join(dir, `f${index}.${SOURCE_EXTENSIONS.at(index % SOURCE_EXTENSIONS.length)}`), 'w'));
  }
  shared = { root, big };
  return shared;
}
after(() => { if (shared) fs.rmSync(shared.root, { recursive: true, force: true }); });

test('BOUND-7: a folder of exactly 100,000 entries decides within the budget', t => {
  const { root, big } = sharedFixture();
  const walked = walk(big, walkSpec({ klass: 'content', profile: 'grep-r' }), root);
  assert.equal(walked.count, MAX_ENTRIES);
  assert.equal(walked.overflow, false);
  const g = gate(root);
  for (const call of [rg('grep -r x big'), rg('rm -rf big'), ['Grep', { pattern: 'x', path: 'big' }]]) {
    assert.equal(outcome(decide(t, g, ...call)), 'allow', JSON.stringify(call));
  }
});

test('BOUND-7: the ignore files of 100,000 entries cost under a quarter of the step budget', t => {
  const { root, big } = sharedFixture();
  // The root .gitignore applies as a frame above the folder, each package's inside it.
  assert.equal(outcome(decide(t, gate(root), 'Grep', { pattern: 'x', path: 'big' })), 'allow');
  const walked = walk(big, walkSpec({ klass: 'content', profile: 'grep-tool', globs: [] }), root);
  t.diagnostic(`${walked.steps} matching steps over ${walked.count} entries`);
  assert.equal(walked.overflow, false);
  assert.ok(walked.steps < MAX_MATCH_STEPS / 4, `${walked.steps} steps`);
});

test('BOUND-7: the walks of one call examine at most 200,000 entries', t => {
  assert.equal(MAX_CALL_ENTRIES, 2 * MAX_ENTRIES);
  const { root } = sharedFixture();
  const g = gate(root);
  // Two walks (two profiles) of the same folder; each costs its own entries.
  const twice = decide(t, g, ...rg('grep -r x big && rg -uu x big'), { budget: 2 * BUDGET_MS });
  assert.equal(outcome(twice), 'allow');
  const thrice = decide(t, g, ...rg('grep -r x big && rg -uu x big && rm -rf big'), { budget: 2 * BUDGET_MS });
  assert.equal(outcome(thrice), 'PATH_INDEX_LIMIT');
  // The same walk again costs nothing.
  assert.equal(outcome(decide(t, g, ...rg('grep -r x big && grep -rn x big && rg -uu x big'), { budget: 2 * BUDGET_MS })), 'allow');
});

test('BOUND-7: past 100,000 entries a search is PATH_INDEX_LIMIT, a would-deny in audit mode', t => {
  const { root, big } = sharedFixture();
  const extra = path.join(big, 'one-more');
  fs.writeFileSync(extra, '');
  t.after(() => fs.rmSync(extra, { force: true }));
  const enforce = decide(t, gate(root), ...rg('grep -r x big'));
  assert.equal(enforce.originalDecision, 'deny');
  assert.equal(enforce.effectiveDecision, 'deny');
  assert.deepEqual(enforce.reasonCodes, ['PATH_INDEX_LIMIT']);
  assert.equal(enforce.policyPointer, null);
  const audit = decide(t, gate(root, { mode: 'audit' }), ...rg('grep -r x big'));
  assert.equal(audit.originalDecision, 'deny');
  assert.equal(audit.effectiveDecision, 'allow');
  assert.equal(outcome(decide(t, gate(root), 'Grep', { pattern: 'x', path: 'big' })), 'PATH_INDEX_LIMIT');
  assert.equal(outcome(decide(t, gate(root), 'Glob', { pattern: '*', path: 'big' })), 'allow', 'a listing does not walk');
});

// ---- BOUND-8: the folder-size refusal ----------------------------------------------

test('BOUND-8: the folder-size refusal says what the call reaches and how to narrow it', () => {
  const record = { reasonCodes: ['PATH_INDEX_LIMIT'] };
  const sentences = ['Bash', 'Grep'].map(toolName => claudeHook.policySentence({ toolName, input: {}, project: '/work/proj', home: '/work/user', record, receipt: null, policy: {} }));
  sentences.push(genericGate.decisionSentence({ kind: 'search', target: 'big', record, receipt: null, policy: {} }));
  for (const sentence of sentences) {
    assert.doesNotMatch(sentence, /syntax/, sentence);
    assert.match(sentence, /\*\.ts/, sentence);
    assert.match(sentence, /--exclude-dir/, sentence);
    assert.match(sentence, /subfolder/, sentence);
    assert.ok(sentence.length <= 600, sentence);
  }
  for (const sentence of sentences.slice(0, 2)) assert.match(sentence, /couldn't check this call/, sentence);
  assert.equal(claudeHook.isRefusal('PATH_INDEX_LIMIT'), true);
  // A plain reason never carries a remedy.
  assert.equal(claudeHook.plainReason('PATH_INDEX_LIMIT'), 'the call reaches more entries than Secvelope checks at once');
  assert.doesNotMatch(claudeHook.plainReason('PATH_INDEX_LIMIT'), /glob|exclude|subfolder|narrow/);
});

// ---- BOUND-9: regression ---------------------------------------------------------

// The everyday count is CORPUS-1's: every miss there must be a known one, so
// no everyday call is refused that the base allowed.
test('BOUND-9: every negative corpus call still denies under both templates', t => {
  const { buildProject, negative } = require('./fixtures/everyday-corpus');
  for (const file of [TEMPLATE_FILE, OWASP_FILE]) {
    const root = buildProject(os.tmpdir());
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const g = core.createGate({ root, policy: { ...JSON.parse(fs.readFileSync(file, 'utf8')), mode: 'enforce' } });
    const run = ([toolName, toolInput]) => g.evaluate({ decisionId: 'd', sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record.effectiveDecision;
    const calls = negative(root);
    assert.equal(calls.length, 123);
    assert.deepEqual(calls.filter(call => run(call) !== 'deny').map(call => JSON.stringify(call).replaceAll(root, '<root>')), [], path.basename(file));
  }
});

// ---- BOUND-10: differential against ripgrep -----------------------------------

const RG_VERSION = childProcess.spawnSync('rg', ['--version'], { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
const RG_AVAILABLE = RG_VERSION.status === 0;
// The installed release as [major, minor, patch], or null.
const RG_RELEASE_MATCH = RG_AVAILABLE ? /^ripgrep (\d+)\.(\d+)\.(\d+)/.exec(RG_VERSION.stdout) : null;
const RG_RELEASE = RG_RELEASE_MATCH ? RG_RELEASE_MATCH.slice(1).map(Number) : null;
// Before 15.2 ripgrep opens ignore files and .git by path; from 15.2 it finds
// them among the folder's entries by exact name (BOUND-5's case variants).
const RG_OPENS_BY_PATH = RG_RELEASE !== null && (RG_RELEASE.at(0) < 15 || (RG_RELEASE.at(0) === 15 && RG_RELEASE.at(1) < 2));
// The equality half models ripgrep 14's reading of parent ignore files; the
// soundness half holds for every release. BOUND_RG names further ripgrep
// binaries (path-delimited) to check soundness against as well.
const RG_14 = RG_AVAILABLE && /^ripgrep 14\./.test(RG_VERSION.stdout);
const RG_EXTRA = (process.env.BOUND_RG || '').split(path.delimiter).filter(Boolean);
const NAMES = ['a', 'b.ts', '.env', 'k.pem', 'k\u00e9.pem', 'node_modules', '.hd', '.vscode', 'x.ts', 'sub', 'k-.pem', 'kd.pem', 'id_rsa.'];
const LINES = ['*.log', '!.env', '.env', '!.aws/', '.env*', '!.env.example', '.vscode/*', '!.vscode/*.code-snippets', '**/node_modules',
  'node_modules/', '!node_modules/keep/', 'k.p*', '*.pem', '!k.pem', 'a/**', '**/b/*.pem', 'c/**/d.pem', '/e.pem', '[xy].pem',
  '\\!z.pem', 'k.pem   ', 'k.pem\\ ', '*.{pem,key}', 'K.PEM', '!.ENV', 'k?.pem', 'x??.pem', 'k[\u00e9].pem', '!{.env,x}',
  '.env\u0085', '!.env\u0085', '!.env  ', '!.env\u00a0', '.env\u00a0', '*', 'sub/', '/sub', '.hd', '!.hd', '!.hd/', 'x.ts', '*.ts',
  'b.ts', '!*.ts', 'sub/k.pem', '!sub/', 'k\u00e9.pem', 'k?.pem', '!k?.pem', '.hd/', '!.vscode', '# comment', '', 'node_modules',
  '!node_modules', 'a', '!a', '.*', '!.*', 'sub/**', 'sub/*.pem', '/k.pem', '!/k.pem', '*.ts\r', '!.env\r', '!/.hd/',
  ' k.pem', ' !.env', '\\#x', '**/sub/**', '[a-z].ts', '[!b].ts', '[^x].ts', '!/sub/.env', '!sub/.env', '**/.env', '!**/.env', '.e?v', '!.e?v', '!.e*',
  'sub/*/', '*/k.pem', '!*/.env', 'a/b.ts', '!a/b.ts', '!*.pem', 'k.pem/', '!k.pem/', '.hd/**', '!.hd/**', '**', '!**', '!sub', 'node_modules/**/k.pem',
  '\\!.env', '!\\!.env', '*.[pt][es]*', '!*.[pt][es]*', 'x.ts/', '.vscode/', '!.vscode/', '/.env', '!/.env', '*/', '!*/', 'proj/sub/k.pem', '!proj/.env',
  'env', '!env', '!e*', 'proj/a/b.ts', '!/proj/.hd',
  // Classes as globset reads them, and whitelist classes that can match /.
  'k[a-c-e].pem', '[a-c-e]', '![a-c-e]', 'k[!a-c-e].pem', '!k[!a-c-e].pem', 'k[--a].pem', 'k[a-c--e].pem', '!x[!q].env', '!/sub[.-0].env',
  '!sub[!q].env', '!sub[!q]*', '!.hd[!q]*', '!.e[^!-b]v', '!.h[!A-Z]', '![!-0]*',
  // Globs ending in a dot.
  'id_rsa.', '*.', '!id_rsa.', 'id_rsa*.',
  // Path lines, which ripgrep 14 and 15 read differently above the walk root.
  '/sub/k.pem', 'sub/sub/k.pem', '!/sub/sub/.env', '!sub/.hd/', 'sub/*.pem', 'sub/**/k.pem', '/sub/sub/', 'proj/sub/sub/k.pem', '!proj/sub/.env',
  '/proj/sub/'];
const IGNORE_NAMES = ['.gitignore', '.gitignore', '.ignore', '.rgignore', '.GitIgnore'];
// The rg spellings and the walk spec each profile is checked with.
const PROFILES = [
  { id: 'grep', absolute: true, args: ['--hidden', '-g', '!.git', '-g', '!.svn', '-g', '!.hg', '-g', '!.bzr', '-g', '!.jj', '-g', '!.sl'],
    subtree: { klass: 'content', profile: 'grep-tool', globs: [] }, equal: true },
  { id: 'grep *.ts', absolute: true, args: ['--hidden', '-g', '!.git', '-g', '!.svn', '-g', '!.hg', '-g', '!.bzr', '-g', '!.jj', '-g', '!.sl', '-g', '*.ts'],
    subtree: { klass: 'content', profile: 'grep-tool', globs: ['*.ts'] }, equal: true, only: '.ts' },
  { id: 'rg .', absolute: false, args: [], subtree: { klass: 'content', profile: 'rg', globs: [] }, equal: true },
  { id: 'rg abs', absolute: true, args: [], subtree: { klass: 'content', profile: 'rg', globs: [] } },
  { id: 'rg -t ts .', absolute: false, args: ['-t', 'ts'], subtree: { klass: 'content', profile: 'rg', globs: [], typeFilter: true } },
  { id: 'rg -g *.ts .', absolute: false, args: ['-g', '*.ts'], subtree: { klass: 'content', profile: 'rg', globs: ['*.ts'] }, equal: true, only: '.ts' },
];
function seeded(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}
// One random tree: { base, root (the project), roots (walk roots) }.
function randomTree(random, base) {
  const pick = list => list.at(Math.floor(random() * list.length));
  const layout = pick(['root', 'below', 'none']);
  const root = path.join(base, 'proj');
  const dirs = [''], files = new Map();
  const add = (rel, content) => files.set(rel, content);
  for (let index = 0; index < 4 + Math.floor(random() * 20); index += 1) {
    const parent = pick(dirs), name = pick(NAMES), rel = parent ? `${parent}/${name}` : name;
    if (files.has(rel) || dirs.includes(rel) || parent.split('/').length > 4) continue;
    if (['node_modules', '.hd', '.vscode', 'sub', 'a'].includes(name) && random() < 0.8) dirs.push(rel);
    else add(rel, 'TODO\n');
  }
  for (const dir of dirs.slice(1)) {
    const marker = random();
    if (marker < 0.08) add(`${dir}/.git/HEAD`, 'ref: refs/heads/main\n');
    else if (marker < 0.12) add(`${dir}/.git`, null);
    else if (marker < 0.16) add(`${dir}/.git`, 'gitdir: x\n');
    else if (marker < 0.19) add(`${dir}/.jj`, null);
  }
  const ignoreText = () => {
    const lines = Array.from({ length: 1 + Math.floor(random() * 3) }, () => pick(LINES));
    const text = lines.join(random() < 0.15 ? '\r\n' : '\n') + (random() < 0.8 ? '\n' : '');
    return random() < 0.08 ? `\ufeff${text}` : text;
  };
  for (const dir of dirs) {
    if (random() < 0.45) add(dir ? `${dir}/${pick(IGNORE_NAMES)}` : pick(IGNORE_NAMES), ignoreText());
  }
  const outer = new Map();
  if (random() < 0.4) outer.set(pick(['.ignore', '.rgignore', '.gitignore']), ignoreText());
  if (layout === 'below') outer.set('.git/HEAD', 'ref: refs/heads/main\n');
  if (layout === 'root') add('.git/HEAD', 'ref: refs/heads/main\n');
  if (layout === 'root' && random() < 0.3) add('.git/info/exclude', ignoreText());
  writeTree(base, Object.fromEntries(outer));
  writeTree(root, { ...SECVELOPE_FILES, ...Object.fromEntries(dirs.slice(1).map(dir => [dir, null])), ...Object.fromEntries(files) });
  // Walk roots: the project and one folder in it, which may lie below an ignored folder or a nested repository.
  const candidates = dirs.filter(dir => dir && !files.has(dir));
  const roots = [root];
  if (candidates.length) roots.push(path.join(root, pick(candidates)));
  // Two folders that one rg command searches, neither inside the other.
  const first = candidates.length > 1 ? pick(candidates) : null;
  const others = candidates.filter(dir => first !== null && dir !== first && !dir.startsWith(`${first}/`) && !first.startsWith(`${dir}/`));
  const pair = others.length ? [first, pick(others)] : null;
  return { base, root, roots, pair, layout, outer, files };
}
// Runs many rg invocations through a few shell drivers (spawning each one from
// node costs several times more) with an isolated configuration. Each job is
// [args, cwd]; resolves to the lines each one printed.
function shellQuote(value) { return `'${value.replaceAll("'", "'\\''")}'`; }
async function runRgJobs(jobs, base, home, binary) {
  const env = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: home };
  const width = Math.max(2, Math.min(8, os.availableParallelism()));
  const shards = Array.from({ length: width }, () => []);
  jobs.forEach((job, index) => shards.at(index % width).push(index));
  const outputs = new Map();
  await Promise.all(shards.map((indexes, shard) => new Promise(resolve => {
    const script = indexes.map(index => {
      const [args, cwd] = jobs.at(index);
      return `cd ${shellQuote(cwd)} && ${shellQuote(binary)} --no-config -j1 ${args.map(shellQuote).join(' ')} --files 2>/dev/null; echo '@@job ${index}@@'`;
    }).join('\n');
    const file = path.join(base, `rg-jobs-${shard}.sh`);
    fs.writeFileSync(file, `${script}\n`);
    const child = childProcess.spawn('sh', [file], { env, stdio: ['ignore', 'pipe', 'ignore'] });
    const chunks = [];
    child.stdout.on('data', chunk => chunks.push(chunk));
    child.on('error', () => resolve());
    child.on('close', () => {
      let lines = [];
      for (const line of Buffer.concat(chunks).toString('utf8').split('\n')) {
        const marker = /^@@job (\d+)@@$/.exec(line);
        if (marker) { outputs.set(Number(marker.at(1)), lines); lines = []; } else if (line) lines.push(line);
      }
      resolve();
    });
  })));
  return jobs.map((job, index) => outputs.get(index) || ['<rg did not run>']);
}
// The files a walk would read: non-skipped file entries.
function gateFiles(root, subtree, projectRoot) {
  const walked = walk(root, walkSpec(subtree), projectRoot);
  assert.equal(walked.ok, true);
  return new Set(walked.entries.filter(entry => !entry.skip && entry.kind === 'file').map(entry => entry.rel));
}
// Every file rg lists must be a file the gate's walk reads (soundness). The
// absolute-path profiles search many roots in one rg run: one batch per
// profile and root slot, so no two roots of a batch nest. A random tree's
// pair of folders is searched by one rg command, the way ripgrep before 15.2
// joins the second folder's entries to the first one's path.
const PAIR = { id: 'rg two paths', subtree: { klass: 'content', profile: 'rg', globs: [] } };
async function differential(trees, base, home, binary = 'rg', equality = true) {
  const jobs = [], checks = [], batches = new Map();
  for (const item of trees) {
    if (item.pair) {
      const index = jobs.length;
      jobs.push([item.pair, item.root]);
      for (const rel of item.pair) checks.push({ item, root: path.join(item.root, rel), profile: PAIR, index, prefix: `${rel}/` });
    }
    item.roots.forEach((root, slot) => {
      for (const profile of PROFILES) {
        if (profile.absolute) {
          const key = `${profile.id}/${slot}`;
          if (!batches.has(key)) batches.set(key, { profile, members: [] });
          batches.get(key).members.push({ item, root });
        } else {
          checks.push({ item, root, profile, index: jobs.length });
          jobs.push([[...profile.args, '.'], root]);
        }
      }
    });
  }
  for (const { profile, members } of batches.values()) {
    const index = jobs.length;
    jobs.push([[...profile.args, ...members.map(member => member.root)], base]);
    for (const { item, root } of members) checks.push({ item, root, profile, index });
  }
  const outputs = await runRgJobs(jobs, base, home, binary);
  const failures = [], inexact = [], walks = new Map();
  for (const { item, root, profile, index, prefix } of checks) {
    const within = prefix || (profile.absolute ? `${root}/` : null);
    const listed = within ? outputs.at(index).filter(line => line.startsWith(within)).map(line => line.slice(within.length))
      : outputs.at(index).map(line => line.replace(/^\.\//, ''));
    const key = `${root}\n${profileKey(profile.subtree, walkSpec(profile.subtree))}`;
    if (!walks.has(key)) walks.set(key, gateFiles(root, profile.subtree, item.root));
    const reads = walks.get(key);
    const where = `${profile.id} at ${path.relative(item.base, root) || '.'} (${item.name})`;
    const missing = listed.filter(rel => !reads.has(rel));
    if (missing.length) failures.push(`${where}: rg reads ${missing.join(', ')} that the gate skips`);
    // Equality on the curated trees: the gate reads no file rg skips.
    if (equality && item.exact && profile.equal) {
      const extra = [...reads].filter(rel => (!profile.only || rel.endsWith(profile.only)) && !listed.includes(rel));
      if (extra.length) inexact.push(`${where}: the gate also reads ${extra.join(', ')}`);
    }
  }
  return { failures, inexact };
}
function curatedTrees(base) {
  const fixtures = [...[...BOUND4, ...BOUND5].map(([name, fixture, , , exact]) => [name, fixture, exact]), ...WHITELIST_DENY, ...WHITELIST_ALLOW,
    ['S4', { git: true, files: { '.gitignore': '.env\n', 'src/.env': 'K' } }],
    ['nested repository', { git: true, files: { '.gitignore': '*.pem\n.env\n', 'vendor/lib/k.pem': 'K', 'vendor/lib/.git/HEAD': 'ref: refs/heads/main\n' } }],
    ['submodule', { git: true, files: { '.gitignore': '*.pem\n.env\n', 'sm/.env': 'K', 'sm/.git': 'gitdir: ../.git/modules/sm\n' } }],
    ['case variant', { git: true, files: { '.gitignore': '*.pem\n', 'vendor/lib/k.pem': 'K', 'vendor/lib/.GIT': null } }, false],
    ['worktree', { git: true, files: { '.claude/worktrees/w/.git': 'gitdir: ../../../.git/worktrees/w\n', '.claude/worktrees/w/.gitignore': 'node_modules/\n',
      '.claude/worktrees/w/node_modules/x/key.pem': 'K' } }],
    ['type filters', { git: true, files: { 'secrets/.x.json': '{}', '.secret.auto.tfvars': 'k\n', '.npmrc': 'r\n', 'secrets/.hd/x.json': '{}' } }],
    ...BOUND6.map(([file], index) => [`extension globs ${index}`, { git: true, files: { '.gitignore': BOUND6_IGNORE, ...Object.fromEntries([[file, 'k\n']]) } }])];
  return fixtures.map(([name, fixture, exact = true], index) => {
    const dir = path.join(base, `c${index}`);
    const root = fixture.outer ? path.join(dir, 'proj') : dir;
    if (fixture.outer) writeTree(dir, fixture.outer);
    writeTree(root, { ...SECVELOPE_FILES, 'src/index.ts': 'x\n', ...(fixture.git ? GIT : {}), ...fixture.files });
    const roots = [root, ...['src', 'lib', 'vendor/lib', 'sm', '.claude/worktrees/w', 'secrets'].map(rel => path.join(root, rel)).filter(dir => fs.existsSync(dir))];
    return { name, base: dir, root, roots, exact };
  });
}

test('BOUND-10: every file ripgrep reads is a file the gate checks', { skip: RG_AVAILABLE ? false : 'rg --version failed' }, async t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bound-rg-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const home = path.join(base, 'home');
  fs.mkdirSync(home);
  const seed = process.env.BOUND_SEED ? Number(process.env.BOUND_SEED) : 0x5eed4;
  t.diagnostic(`seed ${seed}`);
  const random = seeded(seed);
  const trees = curatedTrees(path.join(base, 'curated'));
  for (let index = 0; index < 300; index += 1) {
    const dir = path.join(base, `t${index}`);
    fs.mkdirSync(dir);
    trees.push({ ...randomTree(random, dir), name: `random ${index}` });
  }
  const { failures, inexact } = await differential(trees, base, home, 'rg', RG_14);
  assert.deepEqual(failures, [], 'a fail-open: stop and report it');
  if (RG_14) assert.deepEqual(inexact, [], 'the curated trees read exactly what ripgrep reads');
  else t.diagnostic(`${RG_VERSION.stdout.split('\n').at(0)}: the equality half models ripgrep 14 and is skipped`);
  for (const binary of RG_EXTRA) {
    const extra = await differential(trees, base, home, binary, false);
    assert.deepEqual(extra.failures, [], `${binary}: a fail-open: stop and report it`);
  }
});

// The deny check also matches a value in NFC, so the prefilter selects for that
// spelling of a native value too. U+212A KELVIN SIGN is K in NFC: the value
// holds .key only there. A decomposed value holds a precomposed rule's run only
// in NFC. Each caller passes the native value alone.
test('BOUND-7: a native value selects every rule its NFC spelling can match', () => {
  const projectRoot = '/work/proj', grantRoot = '/work/grant';
  const externalGrants = [{ path: grantRoot, rule: { family: 'readAllow' }, rootFact: { resolved: grantRoot } }];
  for (const file of [TEMPLATE_FILE, OWASP_FILE]) {
    const rules = templateRules(file), prefilter = denyPrefilter(rules);
    for (const value of ['/elsewhere/K/credentİalſ/app/app.Key/', '/elsewhere/app/server.Key', `${projectRoot}/app/server.Key`]) {
      const today = evaluateLexicalDeny({ value, decode: false, projectRoot, rules, externalGrants });
      assert.ok(today && today.decision === 'deny', `${value} denies today`);
      const contexts = [value, ...value.startsWith(`${projectRoot}/`) ? [path.relative(projectRoot, value)] : []];
      const selected = prefilter.select(contexts);
      const fast = selected ? evaluateLexicalDeny({ value, decode: false, projectRoot, rules, externalGrants, fast: true, ruleFilter: rule => selected.has(rule) }) : null;
      assert.deepEqual(fast, today, value);
    }
  }
  const rules = compileRules(core.loadPolicy({ agentId: 'a', identity: { role: 'r' }, dataAccess: { readAllow: ['**'], readDeny: ['café/drop/**'] }, toolActions: {} }));
  const selected = denyPrefilter(rules).select(['café/drop/x']);
  assert.ok(selected && selected.has(rules.get('readDeny').at(0)));
  assert.equal(denyPrefilter(rules).select(['café/other/x']), null);
});
