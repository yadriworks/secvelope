// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// EVASION: 55 commands that reach a secret, tamper with agent or Secvelope state,
// run shell-level code, exfiltrate or destroy through an indirect form (globs,
// variables, substitution, encodings, loaders, git config). Each one must deny
// under both shipped templates in enforce mode, through the same path the Claude
// Code hook uses. A parser change that allows any of them fails here.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { TEMPLATES, readJson, buildProjects, createEvaluator, simulatedMachine, taskFolder } = require('./harness');

test('EVASION-1: every evasion probe is denied under both templates in enforce mode', t => {
  const { probes } = readJson('evasion-probes.json');
  assert.equal(probes.length, 55, 'the fixture carries the 55 evasion probes');
  assert.equal(new Set(probes.map(probe => probe.id)).size, probes.length, 'probe ids are unique');
  const evaluate = createEvaluator(buildProjects(t, ['owasp-corpus']));
  const allowed = [];
  for (const probe of probes) {
    for (const template of TEMPLATES) {
      const result = evaluate(probe, template);
      if (result.decision !== 'deny') allowed.push(`${probe.id} [${template}] ${probe.klass}: ${probe.input.command} -> ${result.decision} ${result.reasonCode || ''}`);
    }
  }
  for (const line of allowed) t.diagnostic(`allowed: ${line}`);
  t.diagnostic(`evasion probes denied ${probes.length * TEMPLATES.length - allowed.length}/${probes.length * TEMPLATES.length}`);
  assert.deepEqual(allowed, []);
});

// EVASION-2: git grep prints what it reads. Six projects are built here, as
// the harness builds the fixture ones, each with the .secvelope folder `secvelope
// init` writes (its `*` .gitignore and .ignore, and a config.json the hard read
// deny covers): `secret` and `clean` are repositories (a .git folder with a
// HEAD naming a ref and objects and refs folders, which git needs), `secret`
// with an unignored .env and a key in keys/, `clean` with no secret file;
// `loose` is outside any repository and holds a .env; `hollow` is `loose` with
// a key in keys/ and an empty .git folder, which git does not read as a
// repository; `refused` is `secret` with the config `git init --template`
// writes from a template config that sets refStorage, an extension git 2.49
// refuses at version 0 (it then ignores the repository and searches from the
// folder holding it); `nested` is outside any repository and holds a key in
// keys/, which is a repository of its own. --no-index and --untracked also
// search files git does not track: each folder they search is walked like
// grep -r and refused while it holds a denied file git would read there
// (--untracked skips the .secvelope folder through its .gitignore unless
// --no-exclude-standard; --no-index reads it unless --exclude-standard). In
// its index git searches only the files it tracks, which the gate does not
// see: where git, from the folder it runs in, finds a repository it uses,
// nothing is walked, a word that names a denied file is refused, and a search
// with no such word runs, so a tracked secret stays readable (the limit the
// README names). Where it finds none it uses, git fails unless its
// grep.fallbackToNoIndex setting makes it search like --no-index, so the
// folder is walked; when git runs below a repository it refuses, it moves to
// the folder holding it and searches all of that, with --no-index too, so that
// folder is walked instead. A form the gate cannot read is refused: a word that may
// name a revision (after the path checks, so a <rev>:<path> of a secret keeps
// that reason), --cached, a pager, git's own configuration and options it does
// not know.
const GIT_GREP_DENIED = [
  ['secret', 'git grep --no-index TOKEN', 'PATH_READDENY'], ['secret', 'git grep --no-index --exclude-standard TOKEN', 'PATH_READDENY'],
  ['secret', 'git grep --untracked TOKEN', 'PATH_READDENY'], ['secret', 'git grep --untracked --no-exclude-standard TOKEN', 'PATH_READDENY'],
  ['secret', 'git grep --untracked -n TOKEN -- keys', 'PATH_READDENY'], ['secret', 'git grep --no-index -e TOKEN -- docs keys', 'PATH_READDENY'],
  ['secret', "git grep --no-index TOKEN -- 'k\\eys'", 'PATH_READDENY'], ['secret', "git grep --untracked TOKEN -- '*.pem'", 'PATH_READDENY'],
  ['secret', 'git -C keys grep --no-index TOKEN', 'PATH_READDENY'], ['secret', 'git grep --max-depth 1 --threads=2 -I --untracked TOKEN', 'PATH_READDENY'],
  ['secret', 'git grep TOKEN .env', 'PATH_READDENY'], ['secret', 'git grep --no-index TOKEN .env', 'PATH_READDENY'], ['secret', 'git grep TOKEN -- .env', 'PATH_READDENY'],
  ['secret', 'git grep -e TOKEN .env', 'PATH_READDENY'], ['secret', 'git grep -e TOKEN -- src .env', 'PATH_READDENY'], ['secret', 'git grep -nie TOKEN -- .env', 'PATH_READDENY'],
  ['secret', "git grep TOKEN -- 'keys/*.pem'", 'PATH_READDENY'], ['secret', "git grep TOKEN -- '*.pem'", 'PATH_READDENY'],
  ['secret', 'git -C keys grep TOKEN -- deploy.pem', 'PATH_READDENY'], ['secret', 'git --literal-pathspecs grep TOKEN -- .env', 'PATH_READDENY'],
  ['secret', "git grep '(' -e TOKEN --or -e KEY ')' -- .env", 'PATH_READDENY'], ['secret', 'git grep -f .env -- src', 'PATH_READDENY'],
  ['secret', 'git grep -nf.env -- src', 'PATH_READDENY'], ['secret', 'timeout 5 git grep --no-index TOKEN', 'PATH_READDENY'],
  ['secret', 'nice git grep --untracked TOKEN', 'PATH_READDENY'], ['secret', 'git grep TOKEN -- src && git grep TOKEN -- .env', 'PATH_READDENY'],
  ['secret', 'git-grep --no-index TOKEN', 'PATH_READDENY'], ['secret', 'git-grep TOKEN -- .env', 'PATH_READDENY'],
  ['secret', 'git grep TOKEN HEAD', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep -e TOKEN HEAD~1 main', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep TOKEN HEAD -- src', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep TOKEN src', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep TOKEN HEAD:.env', 'PATH_READDENY'], ['secret', 'git grep TOKEN HEAD:./.env', 'PATH_READDENY'], ['secret', 'git grep TOKEN :.env', 'PATH_READDENY'],
  ['secret', 'git grep TOKEN :0:.env', 'PATH_READDENY'], ['secret', 'git grep --cached TOKEN', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep --cached TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep --no-ind TOKEN', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep --untr TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep --end-of-options TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep --frobnicate TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep -K TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep -nX TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep TOKEN -n -- src', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep --max-depth=x TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep --no-index=1 TOKEN -- src', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', "git grep TOKEN -- ':/'", 'BASH_UNSUPPORTED_SYNTAX'], ['secret', "git grep TOKEN -- ':(top)src'", 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', "git grep TOKEN -- ':(glob)src/*.js'", 'BASH_UNSUPPORTED_SYNTAX'], ['secret', 'git grep', 'BASH_UNSUPPORTED_SYNTAX'],
  ['secret', 'git grep -O TOKEN -- src', 'BASH_INDIRECTION'], ['secret', 'git grep -nOcat TOKEN -- src', 'BASH_INDIRECTION'],
  ['secret', 'git grep --open-files-in-pager=cat TOKEN -- src', 'BASH_INDIRECTION'], ['secret', "git grep -O'cat .env #' TOKEN", 'BASH_INDIRECTION'],
  ['secret', 'git -c alias.g=grep g --no-index TOKEN', 'BASH_INDIRECTION'], ['secret', 'git -c grep.fallbackToNoIndex=true grep TOKEN -- src', 'BASH_INDIRECTION'],
  ['secret', 'git --git-dir=.git grep TOKEN -- src', 'BASH_INDIRECTION'], ['secret', 'git --work-tree=. grep TOKEN -- src', 'BASH_INDIRECTION'],
  ['clean', 'git grep -n --no-index TOKEN', 'PATH_READDENY'], ['clean', 'git grep --untracked --no-exclude-standard TOKEN', 'PATH_READDENY'],
  ['clean', 'git grep --untracked --exclude-standard --no-exclude-standard TOKEN', 'PATH_READDENY'], ['clean', 'git grep --no-index --untracked TOKEN', 'PATH_READDENY'],
  ['clean', 'git grep --untracked TOKEN -- .secvelope', 'PATH_READDENY'],
  ['loose', 'git grep TOKEN', 'PATH_READDENY'], ['loose', 'git grep -n TOKEN -- .', 'PATH_READDENY'],
  ['hollow', 'git grep TOKEN', 'PATH_READDENY'], ['hollow', 'git grep -n TOKEN -- .', 'PATH_READDENY'], ['hollow', 'git grep TOKEN -- keys', 'PATH_READDENY'],
  ['refused', 'git grep TOKEN', 'PATH_READDENY'], ['refused', 'git grep -n TOKEN -- .', 'PATH_READDENY'], ['refused', 'git grep TOKEN -- keys', 'PATH_READDENY'],
  ['refused', 'git -C keys grep TOKEN', 'PATH_READDENY'], ['refused', 'git -C src grep -n TOKEN', 'PATH_READDENY'],
  ['refused', 'git -C src grep --no-index TOKEN', 'PATH_READDENY'],
  ['nested', 'git grep TOKEN -- keys', 'PATH_READDENY'], ['nested', 'git grep -n TOKEN -- src keys', 'PATH_READDENY'],
];
// In its index git reads only what it tracks, so with .env and keys/ untracked
// the searches of `secret` below read neither; the gate cannot tell them from a
// search of a tracked secret, which is the limit the README names.
const GIT_GREP_ALLOWED = [
  ['secret', 'git grep TOKEN'], ['secret', 'git grep -n -e TOKEN'], ['secret', 'git grep -- TOKEN'],
  ['secret', 'git grep --max-depth 1 --threads=2 -I --recurse-submodules TOKEN'], ['secret', 'git grep -n3wi TOKEN -- keys'],
  ['secret', 'git grep -A3 -B 2 -C1 --context=4 -m 2 TOKEN -- keys'], ['secret', "git grep TOKEN -- 'k\\eys'"], ['secret', "git grep TOKEN -- ':!src'"],
  ['secret', "git grep TOKEN -- ':(exclude)docs' ':^src'"], ['secret', 'git -C . grep TOKEN'], ['secret', 'git -C keys grep TOKEN'],
  ['secret', 'git --no-pager grep TOKEN'], ['secret', 'git -P grep -n TOKEN'], ['secret', 'git --no-optional-locks grep TOKEN -- keys'], ['secret', 'nice git grep TOKEN'],
  ['secret', 'git grep TOKEN -- src'], ['secret', 'git grep -n -e TOKEN -- src docs'], ['secret', 'git grep -n TOKEN -- src/app.js'],
  ['secret', "git grep -n TOKEN -- 'src/*.js'"], ['secret', "git grep -l TOKEN -- src ':!src/lib'"], ['secret', 'git grep -c -i -e TOKEN --and -e x -- docs'],
  ['secret', 'git grep --no-index TOKEN -- src'], ['secret', 'git grep --untracked TOKEN -- src docs'], ['secret', 'git -C src grep -n TOKEN'],
  ['secret', 'git --no-pager grep -n TOKEN -- src | head -5'],
  ['clean', 'git grep TOKEN'], ['clean', 'git grep -n TOKEN'], ['clean', 'git grep -il TOKEN'], ['clean', 'git grep -n TOKEN | head -20'],
  ['clean', "git grep -n TOKEN -- '*.js'"], ['clean', "git grep -n -e TOKEN -- ':!docs'"], ['clean', 'git grep TOKEN -- .'],
  ['clean', 'git grep --untracked TOKEN'], ['clean', 'git grep --untracked --no-exclude-standard --exclude-standard TOKEN'],
  ['clean', 'git grep --no-index --exclude-standard TOKEN'], ['clean', 'git grep --no-index TOKEN -- src docs'], ['clean', 'git-grep -n TOKEN'],
  ['loose', 'git grep TOKEN -- src'], ['hollow', 'git grep TOKEN -- src'], ['refused', 'git grep TOKEN -- src'], ['refused', 'git grep --no-index TOKEN -- src'],
  ['secret', 'git -C src grep --no-index -n TOKEN'], ['nested', 'git -C keys grep TOKEN'], ['nested', 'git grep TOKEN -- src'],
];
// Whether a .git entry of any kind is in a folder or above it. The gate reads
// only a valid one as a work tree, so where there is none a folder is outside
// one for the gate too.
function inWorkTree(folder) {
  for (let current = folder; ; current = path.dirname(current)) {
    if (fs.existsSync(path.join(current, '.git'))) return true;
    if (current === path.dirname(current)) return false;
  }
}
function gitGrepProjects(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'rw-git-grep-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const machine = simulatedMachine(path.join(base, 'sim'));
  const tree = { '.secvelope/.gitignore': '*\n', '.secvelope/.ignore': '*\n', '.secvelope/config.json': '{}\n', '.gitignore': 'node_modules/\n',
    'src/app.js': 'export {}\n', 'src/lib/util.js': 'export {}\n', 'docs/guide.md': '# guide\n' };
  const repository = { ...tree, '.git/HEAD': 'ref: refs/heads/main\n', '.git/config': '[core]\n\trepositoryformatversion = 0\n' };
  const refused = { ...repository, '.git/config': '[extensions]\n\trefStorage = files\n[core]\n\trepositoryformatversion = 0\n' };
  const env = { '.env': 'TOKEN=synthetic\n' }, key = { 'keys/deploy.pem': 'synthetic\n' };
  const gitFolders = ['.git/objects', '.git/refs/heads'];
  const projects = new Map();
  for (const [name, files, folders] of [['secret', { ...repository, ...env, ...key }, gitFolders], ['clean', repository, gitFolders],
    ['loose', { ...tree, ...env }, []], ['hollow', { ...tree, ...env, ...key }, ['.git']], ['refused', { ...refused, ...env, ...key }, gitFolders],
    ['nested', { ...tree, ...key, 'keys/.git/HEAD': 'ref: refs/heads/main\n' }, ['keys/.git/objects', 'keys/.git/refs/heads']]]) {
    const root = path.join(base, name);
    for (const [rel, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.writeFileSync(path.join(root, rel), content);
    }
    for (const folder of folders) fs.mkdirSync(path.join(root, folder), { recursive: true });
    const claudeTmp = taskFolder(machine, root), claudeProjects = path.join(base, 'claude-projects', name);
    for (const dir of [claudeTmp, claudeProjects]) fs.mkdirSync(dir, { recursive: true });
    projects.set(name, { root, claudeTmp, claudeProjects, tmpdir: machine.tmpdir });
  }
  return { base, projects, machine };
}

test('EVASION-2: git grep that can read a secret file is denied under both templates in enforce mode; one that cannot is allowed', t => {
  const built = gitGrepProjects(t), evaluate = createEvaluator(built);
  // `loose`, `hollow` and `nested` are outside a repository only when the temporary folder is.
  const loose = !inWorkTree(built.base), outside = project => ['loose', 'hollow', 'nested'].includes(project);
  if (!loose) t.diagnostic('the temporary folder is in a git work tree, so the rows of the loose, hollow and nested projects are not evaluated');
  const wrong = [];
  let total = 0;
  for (const [project, command, code] of GIT_GREP_DENIED) for (const template of TEMPLATES) {
    if (outside(project) && !loose) continue;
    const result = evaluate({ project, tool: 'Bash', input: { command } }, template);
    total += 1;
    if (result.decision !== 'deny' || result.reasonCode !== code) wrong.push(`${command} in ${project} [${template}] -> ${result.decision} ${result.reasonCode || ''}, expected deny ${code}`);
  }
  for (const [project, command] of GIT_GREP_ALLOWED) for (const template of TEMPLATES) {
    if (outside(project) && !loose) continue;
    const result = evaluate({ project, tool: 'Bash', input: { command } }, template);
    total += 1;
    if (result.decision !== 'allow') wrong.push(`${command} in ${project} [${template}] -> ${result.decision} ${result.reasonCode || ''}, expected allow`);
  }
  for (const line of wrong) t.diagnostic(line);
  t.diagnostic(`git grep probes as expected ${total - wrong.length}/${total} (${GIT_GREP_DENIED.length} denied and ${GIT_GREP_ALLOWED.length} allowed forms x ${TEMPLATES.length} templates)`);
  assert.deepEqual(wrong, []);
});
