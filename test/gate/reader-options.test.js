// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// READER-OPTIONS: documented option forms of read-only tools that the parser
// refused: cut LIST and delimiter values, grep -o, node -c, find -newerXt,
// ls --time-style, xargs -I after find and time(1) options. Each
// allowed form reads only its operands, so the deny lists and the project scope
// still apply to them, a value that fails its grammar is refused rather than
// read as a path, and a file an option writes is checked as a write.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { analyzeBash } = require('../../packages/core/src/gate/bash');
const { buildProject } = require('./fixtures/everyday-corpus');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const TEMPLATES = ['claude-code', 'owasp-baseline'];

function project(t) {
  const root = buildProject(os.tmpdir());
  fs.writeFileSync(path.join(root, 'a.csv'), 'a,b,c\n');
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'function x() {}\n');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
// Both shipped templates in enforce mode, and each again with subprocessPolicy
// deny, under which an opaque or interpreter call is refused.
function engines(root, extra = {}) {
  return TEMPLATES.map(name => {
    const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')), mode: 'enforce', ...extra };
    return [name, core.createGate({ root, policy })];
  });
}
let counter = 0;
function decide(gate, command) {
  counter += 1;
  return gate.evaluate({ decisionId: `reader-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
// Allowed with no reason at all: the command is read as a transparent file
// command, not an opaque subprocess, so subprocessPolicy deny allows it too.
function allowsPlain(root, commands) {
  for (const list of [engines(root), engines(root, { subprocessPolicy: 'deny' })]) {
    for (const [name, gate] of list) {
      for (const command of commands) {
        const record = decide(gate, command);
        assert.equal(record.effectiveDecision, 'allow', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
        assert.deepEqual(record.reasonCodes, [], `${name}: ${JSON.stringify(command)}`);
      }
    }
  }
}
// Allowed in enforce mode under both templates, with no reason or only the
// subprocess advisory that another word of the command (sed, node) carries.
function allows(root, commands) {
  for (const [name, gate] of engines(root)) {
    for (const command of commands) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'allow', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
      assert.ok(record.reasonCodes.every(code => code === 'SUBPROCESS_AUDIT'), `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
    }
  }
}
// Denied in enforce mode under both templates with the given reason.
function deniesWith(root, cases) {
  for (const [name, gate] of engines(root)) {
    for (const [command, reasonCode] of cases) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
      assert.deepEqual(record.reasonCodes, [reasonCode], `${name}: ${JSON.stringify(command)}`);
    }
  }
}
// The read operands the parser records for a one-segment command.
function readsOf(command) {
  const analysis = analyzeBash(command);
  assert.equal(analysis.ok, true, `${command} -> ${analysis.reasonCode}`);
  return analysis.segments.at(-1).reads;
}

test('RO-1 cut: a LIST attached, separate or long, and a one-character delimiter, are read; every file operand is still a read', t => {
  const root = project(t);
  allowsPlain(root, [
    'cut -c1-400 README.md', 'cut -c380- README.md', 'cut -c1-200,300- README.md', 'cut -c-5 README.md', 'cut -c 1-5 README.md', 'cut -b1-3 README.md',
    'tail -20 CHANGELOG.md | cut -c1-200', 'cut -d: -f1 README.md', 'cut -d , -f 2-3 a.csv', 'cut -d, -f2,3 a.csv',
    'cut "-d " -f1 README.md', "cut -d'\"' -f1 README.md", 'cut --delimiter=, --fields=1 a.csv', 'cut --delimiter , --fields 1 a.csv',
    'cut --bytes=1-4 README.md', 'cut --characters=1-4 README.md', 'cut -f1 -s a.csv', 'cut -sz -f1 a.csv', 'cut -n -b1-2 README.md',
    'cut --complement -c1-2 README.md', 'cut --output-delimiter=" | " -d, -f1,2 a.csv', 'cut -d, -f1 a.csv README.md', 'cut -c1-3 -- README.md',
    'grep -n x src/a.js | cut -d: -f1',
  ]);
  allows(root, ['sed -n 1,10p README.md | cut -c1-200', 'sed -n 137p src/a.js | cut -c380-']);
  // A value is never an operand: only the files are recorded as reads.
  assert.deepEqual(readsOf('cut -c1-400 README.md'), ['README.md']);
  assert.deepEqual(readsOf('cut -d , -f 2-3 a.csv src/a.js'), ['a.csv', 'src/a.js']);
  assert.deepEqual(readsOf('cut --fields 1 -- -c1'), ['-c1']);
  // In a substitution whose value only a printing command uses.
  allowsPlain(root, ['echo "$(grep -n x src/a.js | cut -d: -f1)"']);
});

test('RO-2 cut: a denied, outside or linked operand still denies, and a value that fails its grammar is refused', t => {
  const root = project(t);
  deniesWith(root, [
    ['cut -c1-10 .env', 'PATH_READDENY'], ['cut -d= -f2 .env', 'PATH_READDENY'], ['cut -c1-10 src/env-link', 'PATH_READDENY'],
    ['cut -c1-10 README.md .env', 'PATH_READDENY'], ['cut -f1 -- .env', 'PATH_READDENY'], ['cut -c1-10 .secvelope/runtime.json', 'PATH_READDENY'],
    ['cut -c1-10 ../outside.txt', 'PATH_OUTSIDE_SCOPE'], ['cut -c1-10 /etc/hosts', 'PATH_OUTSIDE_SCOPE'],
    // LIST and delimiter grammar: a path, a word or an empty value is not a LIST.
    ['cut -f.env', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -f .env README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -c../x README.md', 'BASH_UNSUPPORTED_SYNTAX'],
    ['cut --fields=.env README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -c README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -c', 'BASH_UNSUPPORTED_SYNTAX'],
    ['cut -c1-a README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -c1,,2 README.md', 'BASH_UNSUPPORTED_SYNTAX'], ["cut -d '' -f1 README.md", 'BASH_UNSUPPORTED_SYNTAX'],
    ["cut -d '\\t' -f1 README.md", 'BASH_UNSUPPORTED_SYNTAX'], ['cut --delimiter=ab -f1 README.md', 'BASH_UNSUPPORTED_SYNTAX'],
    // cut has no --file option, and bundles that mix a value option with flags are not read.
    ['cut --file=README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut --file README.md', 'BASH_UNSUPPORTED_SYNTAX'],
    ['cut -sd: -f1 README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -sf1 README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['cut -w -f1 README.md', 'BASH_UNSUPPORTED_SYNTAX'],
    ['cut --output-delimiter , -f1 README.md', 'BASH_UNSUPPORTED_SYNTAX'],
    // Writes and redirects keep their checks.
    ['cut -c1-3 README.md > .mcp.json', 'PATH_WRITEDENY'],
  ]);
  // The historical substitution example: sed is not a command a substituted
  // value may reach, so it keeps today's refusal with cut modelled.
  deniesWith(root, [[`sed -n "$(grep -n '^function x' src/a.js | cut -d: -f1),+30p" src/a.js`, 'BASH_INDIRECTION']]);
});

test('RO-3 grep -o: the only-matching flag reads like every other grep flag, alone and in bundles', t => {
  const root = project(t);
  allowsPlain(root, [
    'grep -o foo README.md', 'grep -noE "[A-Z]+" src/a.js', `grep -ohE "'(PATH)_[A-Z]+'" src/*.js`, 'grep -oh x README.md src/a.js',
    'egrep -o x README.md', 'fgrep -oh x README.md', 'grep -o -e x README.md', 'grep -o x -- README.md', 'cat README.md | grep -o x',
  ]);
  assert.deepEqual(readsOf('grep -noE "[A-Z]+" src/a.js'), ['src/a.js']);
  deniesWith(root, [
    ['grep -o x .env', 'PATH_READDENY'], ['grep -o x .secvelope/policy.json', 'PATH_READDENY'], ['egrep -o x .env', 'PATH_READDENY'],
    ['fgrep -oh x README.md .env', 'PATH_READDENY'], ['grep -o x src/env-link', 'PATH_READDENY'], ['grep -o -f .env README.md', 'PATH_READDENY'],
    ['grep -o -e x -- .env', 'PATH_READDENY'], ['grep -ro x .', 'PATH_READDENY'], ['grep -o x ../outside.txt', 'PATH_OUTSIDE_SCOPE'],
    // A value-taking letter inside the bundle is not read as a flag.
    ['grep -of .env README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['grep -oe x README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['grep -om1 x README.md', 'BASH_UNSUPPORTED_SYNTAX'],
    ['grep -oR x src', 'BASH_UNSUPPORTED_SYNTAX'],
  ]);
});

test('RO-4 node -c/--check FILE is a read of FILE, not interpreter code, under node and nodejs only', t => {
  const root = project(t);
  allowsPlain(root, ['node -c src/a.js', 'node --check src/a.js', 'node -c -- src/a.js', 'node --check -- src/a.js', 'nodejs -c src/a.js',
    'node -c src/a.js && echo ok', 'node -c src/a.js && node -c scripts/build.js', 'nice node -c src/a.js']);
  const analysis = analyzeBash('node -c src/a.js');
  assert.equal(analysis.ok, true);
  const segment = analysis.segments.at(0);
  assert.deepEqual(segment.reads, ['src/a.js']);
  assert.equal(segment.interpreter, false);
  assert.equal(segment.opaque, false);
  assert.equal(segment.codePaths, undefined);
  deniesWith(root, [
    ['node -c .env', 'PATH_READDENY'], ['node --check .env', 'PATH_READDENY'], ['node -c -- .env', 'PATH_READDENY'], ['node -c src/env-link', 'PATH_READDENY'],
    ['node -c .secvelope/runtime.json', 'PATH_READDENY'], ['node -c ../outside.js', 'PATH_OUTSIDE_SCOPE'], ['node -c /etc/hosts', 'PATH_OUTSIDE_SCOPE'],
  ]);
});

test('RO-5 node -c neighbours keep their decisions: code options, preloads, stdin, extra operands, other names and other families', t => {
  const root = project(t);
  deniesWith(root, [
    [`node -ce 'require("fs")'`, 'BASH_INDIRECTION'], ["node -c -e 'x'", 'BASH_INDIRECTION'], ['node --check --eval x', 'BASH_INDIRECTION'],
    ['node -c --require ./x.js src/a.js', 'BASH_INDIRECTION'], ['node -c -r ./x.js src/a.js', 'BASH_INDIRECTION'], ['node -c --import ./x.js src/a.js', 'BASH_INDIRECTION'],
    ['cat src/a.js | node -c', 'BASH_INDIRECTION'], ['echo x | node -c src/a.js', 'BASH_INDIRECTION'], ['node -c', 'BASH_INDIRECTION'],
    ['node -c -', 'BASH_INDIRECTION'], ['node -c -- -', 'BASH_INDIRECTION'], ['node -c src/a.js scripts/build.js', 'BASH_INDIRECTION'],
    ['node src/a.js -c', 'BASH_INDIRECTION'], ['node22 -c src/a.js', 'BASH_INDIRECTION'], ['./node -c src/a.js', 'BASH_INDIRECTION'],
    ['/srv/bin/node -c src/a.js', 'BASH_INDIRECTION'], ['/usr/bin/../../srv/bin/node -c src/a.js', 'BASH_INDIRECTION'], ["node -c src/a.js <<'EOF'\nx\nEOF", 'BASH_INDIRECTION'],
    ['/opt/homebrew/bin/node -c .env', 'PATH_READDENY'],
    ['ruby -c src/a.js', 'BASH_INDIRECTION'],
    // Checking the Secvelope CLI's syntax does not run it; running it stays denied.
    ['node -c packages/cli/bin/secvelope.cjs && node packages/cli/bin/secvelope.cjs status', 'BASH_DENY'],
  ]);
  // node named by its path in a standard system bin folder is node (SHELL-A6).
  allowsPlain(root, ['/opt/homebrew/bin/node -c src/a.js', '/usr/local/bin/node --check src/a.js']);
  // Python's -c is code and --check= is not the narrow form: both keep today's
  // interpreter classification, refused under subprocessPolicy deny.
  allows(root, ['python3 -c "print(1)"', 'node --check=src/a.js']);
  for (const [name, gate] of engines(root, { subprocessPolicy: 'deny' })) {
    for (const command of ['python3 -c "print(1)"', 'node --check=src/a.js', 'node src/a.js']) {
      assert.deepEqual(decide(gate, command).reasonCodes, ['SUBPROCESS_DENY'], `${name}: ${command}`);
    }
  }
});

test('RO-6 git: the version verb and git --version are queries, and a global option before the verb keeps its decision', t => {
  const root = project(t);
  allows(root, ['git version', 'git version --build-options', 'git version && git status', 'git --version', 'git --version --build-options', 'git --version && git status']);
  // git --version is classified as git version is: an opaque query, refused
  // under subprocessPolicy deny exactly as git version is.
  for (const [name, gate] of engines(root, { subprocessPolicy: 'deny' })) {
    for (const command of ['git version', 'git --version', 'git --version --build-options']) {
      assert.deepEqual(decide(gate, command).reasonCodes, ['SUBPROCESS_DENY'], `${name}: ${command}`);
    }
  }
  deniesWith(root, [
    ['git --version --build-options --build-options', 'BASH_INDIRECTION'], ['git --version=x', 'BASH_INDIRECTION'], ['git --version -C src', 'BASH_INDIRECTION'],
    ['git --version --no-pager', 'BASH_INDIRECTION'], ['git --version version', 'BASH_INDIRECTION'],
    ['git --exec-path=/tmp status', 'BASH_INDIRECTION'], ['git --exec-path', 'BASH_INDIRECTION'], ['git --version status', 'BASH_INDIRECTION'],
    ['git --build-options --version', 'BASH_INDIRECTION'], ['git --no-pager --version', 'BASH_INDIRECTION'], ['git --version --exec-path=/tmp', 'BASH_INDIRECTION'],
    ['git --git-dir=.git status', 'BASH_INDIRECTION'], ['git --work-tree=.. status', 'BASH_INDIRECTION'], ['git -c core.pager=cat log', 'BASH_INDIRECTION'],
    ['git -v', 'BASH_INDIRECTION'],
  ]);
});

test('RO-7 find -newerXt takes a literal time and ls --time-style a literal format; neither is a path', t => {
  const root = project(t);
  allowsPlain(root, [
    'find . -newermt "2026-01-01" -name "*.js"', 'find src -newermt "2026-09-27 09:01:30" -type f', 'find . -newerct yesterday',
    'find . -newerat "1 hour ago" -print', 'find . -newerBt "2026-09-27 09:01:39"', 'find src -newermt .env',
    'ls -la --time-style=+%T README.md', 'ls --time-style=long-iso src', 'ls -l --time-style=+%Y-%m-%d src/a.js',
  ]);
  assert.deepEqual(readsOf('find src -newermt .env'), ['src']);
  assert.deepEqual(readsOf('ls -la --time-style=+%T README.md'), ['README.md']);
  deniesWith(root, [
    // -newer FILE reads the file; the other -newerXY forms name a file and stay refused.
    ['find . -newer .env', 'PATH_READDENY'], ['find src -newer src/env-link', 'PATH_READDENY'], ['find . -newermm .env', 'BASH_UNSUPPORTED_SYNTAX'],
    ['find . -newerma README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['find . -newertt 2026-01-01', 'BASH_UNSUPPORTED_SYNTAX'], ['find . -newermt', 'BASH_UNSUPPORTED_SYNTAX'],
    ['find .env -newermt 2026-01-01', 'PATH_READDENY'], ['find ../outside -newermt 2026-01-01', 'PATH_OUTSIDE_SCOPE'],
    ['ls --time-style=+%T .env', 'PATH_READDENY'], ['ls -la --time-style=+%T ../outside', 'PATH_OUTSIDE_SCOPE'],
    ['ls --time-style= README.md', 'BASH_UNSUPPORTED_SYNTAX'], ['ls --time-style +%T README.md', 'BASH_UNSUPPORTED_SYNTAX'],
  ]);
});

test('RO-8 xargs -I TOKEN after find: basename and dirname of each line; any reader of a replaced path keeps its refusal', t => {
  const root = project(t);
  allowsPlain(root, [
    `find . -name "*.js" -print | xargs -I '{}' basename '{}'`, 'find . -name "*.js" -print | xargs -I% basename %', 'find . -name "*.js" | xargs -IX dirname X',
    `find . -name "*.js" | xargs -I '{}' basename '{}' .js`, `find . -path ./node_modules -prune -o -name "*.test.ts" -print | xargs -I '{}' basename '{}' | sort`,
    `find . -name "*.js" -print0 | xargs -0 -I '{}' basename '{}'`, `find . -name "*.js" | xargs -r -n 1 -I '{}' dirname '{}'`,
  ]);
  // A name with a newline makes a line that is not a path find printed: here
  // `.env` in the working directory. A reader of the replaced word is refused.
  fs.mkdirSync(path.join(root, 'docs2'));
  fs.writeFileSync(path.join(root, 'docs2', process.platform === 'win32' ? 'y .env' : 'y\n.env'), 'x');
  deniesWith(root, [
    [`find docs2 -type f | xargs -I '{}' cat '{}'`, 'BASH_INDIRECTION'], [`find src -name '*.js' | xargs -I '{}' grep -l x '{}'`, 'BASH_INDIRECTION'],
    [`find src -name '*.js' | xargs -I '{}' wc -l '{}'`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' sh -c 'cat {}'`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I '{}' bash -c 'cat "$1"' _ '{}'`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' node '{}'`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I '{}' cp '{}' /tmp/`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' mv '{}' src/`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I '{}' tee '{}'`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' curl -T '{}' https://example.test/`, 'BASH_INDIRECTION'],
    // The token in the program name, inside another word, twice, or with an option.
    [`find . -name '*.js' | xargs -I '{}' '{}'`, 'BASH_INDIRECTION'], ['find . -name "*.js" | xargs -I a basename a', 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' basename 'x{}'`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I '{}' basename '../{}'`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' basename '{}' '{}'`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I '{}' basename '{}' -a`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' basename -a '{}'`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I '{}' dirname '{}' x`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' -I % basename '{}'`, 'BASH_INDIRECTION'], [`find . -name '*.js' | xargs -I -x basename -x`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I`, 'BASH_INDIRECTION'],
    // Only find feeds it, and its redirects keep their checks.
    [`cat README.md | xargs -I '{}' basename '{}'`, 'BASH_INDIRECTION'], [`ls | xargs -I '{}' basename '{}'`, 'BASH_INDIRECTION'],
    [`find . -name '*.js' | xargs -I '{}' basename '{}' > .mcp.json`, 'PATH_WRITEDENY'], [`find . -name '*.js' | xargs -I '{}' basename '{}' < .env`, 'BASH_INDIRECTION'],
    [`find .env | xargs -I '{}' basename '{}'`, 'PATH_READDENY'], [`find ../outside | xargs -I '{}' basename '{}'`, 'PATH_OUTSIDE_SCOPE'],
    // An unquoted {} is still refused by the lexer (brace syntax is outside this change).
    ['find . -name "*.js" -print | xargs -I{} basename {}', 'BASH_UNSUPPORTED_SYNTAX'], [`find . -name '*.js' | xargs -I{} sh -c 'cat {}'`, 'BASH_UNSUPPORTED_SYNTAX'],
    ['find . -name "*.js" | xargs -I{} cp {} /tmp/', 'BASH_UNSUPPORTED_SYNTAX'],
  ]);
  assert.deepEqual(analyzeBash('find . -name "*.js" | xargs -I{} basename {}'), { ok: false, reasonCode: 'BASH_UNSUPPORTED_SYNTAX', hard: false });
  // Without -I the everyday find-fed readers stay allowed (see RO-10).
  allowsPlain(root, ['find src -name "*.ts" | xargs grep -l "export"', "find src -name '*.ts' | xargs wc -l"]);
});

test('RO-10 xargs after find: every name find prints is one word for the reader, and every link the reader reaches is read through', t => {
  const root = project(t), outside = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'reader-out-')));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  fs.writeFileSync(path.join(outside, 'note.txt'), 'outside');
  const put = (rel, text = 'x') => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text); };
  const link = (target, rel) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.symlinkSync(target, path.join(root, rel)); };
  // Names xargs splits into another path (.env here), or reads as quotes or an escape.
  put('docs2/x .env'); put('docs2/y'); put("docs5/it's");
  // Newlines, tabs, quotes and literal backslashes are not legal Windows filename characters.
  if (process.platform === 'win32') {
    put('docs3/y .env'); put('docs4/x .env'); put("docs6/back'slash"); put("docs7/x'.env");
  } else {
    put('docs3/y\n.env'); put('docs4/x\t.env'); put('docs6/back\\slash'); put('docs7/x".env');
  }
  put('safe/a.txt'); put('safe/b.ts'); put('safe2/a.ts'); put('safe2/my dir/b.txt'); put('sp ace/a.ts'); put('dash/-n');
  // Links to a denied file, outside the project, to a folder, back to their own folder.
  put('lnk/plain.ts'); link('../.env', 'lnk/cfg'); put('lnk2/plain.ts'); link('../.env', 'lnk2/cfg.ts');
  link(path.join(outside, 'note.txt'), 'lnk3/out'); link('../safe', 'lnk4/dir'); link('.', 'lnk4/loop'); link('../src', 'lnk5/srcdir');
  // A folder find prints by its name holds a link a recursive reader opens.
  link('../../.env', 'lnk6/x.ts/cfg'); put('lnk6/b.txt'); link('../.env', 'lnk8.ts/cfg');
  allowsPlain(root, [
    'find safe | xargs cat', 'find safe -type f | xargs cut -c1-100', 'find safe -type f | xargs grep -ho x', 'find safe | xargs grep -o x', 'find dash | xargs cat',
    'find safe -print0 | xargs -0 cat', 'find safe -print0 | xargs --null -n 1 cut -c1-100', 'find safe -type f -print | xargs -r -n 2 -P 2 wc -l',
    // With -print0 and -0 a name is one word whatever it holds.
    'find docs2 -print0 | xargs -0 cat', 'find docs3 -print0 | xargs -0 grep -o x', 'find "sp ace" -print0 | xargs -0 cat',
    // find tests a link itself: -type f and a -name the link does not end with never print it.
    'find lnk -type f | xargs cat', 'find lnk -name "*.ts" | xargs cat', 'find lnk2 -type f -name "*.ts" | xargs cat', 'find lnk6 -type f | xargs cat',
    'find lnk3 -type f | xargs cat', 'find safe2 -name "*.ts" | xargs cat', 'find src -name "*.ts" -type f -print0 | xargs -0 wc -l',
    // A link to a folder in the project, and one back to its own folder.
    'find lnk4 | xargs cat',
  ]);
  deniesWith(root, [
    ['find docs2 | xargs cat', 'BASH_INDIRECTION'], ['find docs2 | xargs cut -c1-100', 'BASH_INDIRECTION'], ['find docs2 -type f | xargs grep -ho x', 'BASH_INDIRECTION'],
    ['find docs2 | xargs grep -o x', 'BASH_INDIRECTION'], ['find docs3 | xargs cat', 'BASH_INDIRECTION'], ['find docs3 -type f | xargs wc -l', 'BASH_INDIRECTION'],
    ['find docs4 | xargs cat', 'BASH_INDIRECTION'], ['find docs5 | xargs cat', 'BASH_INDIRECTION'], ['find docs6 | xargs cat', 'BASH_INDIRECTION'],
    ['find docs7 | xargs cat', 'BASH_INDIRECTION'], ['find safe2 -type f | xargs cat', 'BASH_INDIRECTION'], ['find "sp ace" | xargs cat', 'BASH_INDIRECTION'],
    // A link find prints, or one below a folder it prints, is read as cat reads it by name.
    ['find src -type l | xargs cat', 'PATH_READDENY'], ['find src -type l | xargs cut -c1-100', 'PATH_READDENY'], ['find src -type l -print0 | xargs -0 cat', 'PATH_READDENY'],
    ['find src -print0 | xargs -0 cat', 'PATH_READDENY'], ['find lnk | xargs cat', 'PATH_READDENY'], ['find lnk2 -name "*.ts" | xargs cat', 'PATH_READDENY'],
    ['find lnk2 -name "*.ts" -print0 | xargs -0 cat', 'PATH_READDENY'], ['find lnk2 -iname "*.ts" | xargs cat', 'PATH_READDENY'],
    ['find lnk2 ! -name "*.js" | xargs cat', 'PATH_READDENY'], ['find lnk2 -name "*.js" -o -name "*.ts" | xargs cat', 'PATH_READDENY'],
    ['find lnk5 | xargs grep -l x', 'PATH_READDENY'], ['find lnk3 | xargs cat', 'PATH_OUTSIDE_SCOPE'],
    ['find lnk6 -name "*.ts" | xargs diff -r', 'PATH_READDENY'], ['find lnk6 -type d | xargs diff -r', 'PATH_READDENY'], ['find lnk8.ts -name "*.ts" | xargs diff -r', 'PATH_READDENY'],
    // Only -print0 with -0 is NUL-ended; a mismatch, two actions, an action before a test, `--` or GNU -d are refused.
    ['find safe -print0 | xargs cat', 'BASH_INDIRECTION'], ['find safe | xargs -0 cat', 'BASH_INDIRECTION'], ['find safe | xargs --null cat', 'BASH_INDIRECTION'],
    ['find safe -print -print0 | xargs -0 cat', 'BASH_INDIRECTION'], ['find safe -print0 -print | xargs cat', 'BASH_INDIRECTION'],
    ['find safe -print0 -name x | xargs -0 cat', 'BASH_INDIRECTION'], ['find safe -print -name x | xargs cat', 'BASH_INDIRECTION'], ['find -- safe | xargs cat', 'BASH_INDIRECTION'],
    ['find safe | xargs -d x cat', 'BASH_INDIRECTION'],
    // Denied and outside roots keep their decision.
    ['find .env | xargs cat', 'PATH_READDENY'], ['find .secvelope | xargs cat', 'PATH_READDENY'], [`find ${outside.split(path.sep).join('/')} | xargs cat`, 'PATH_OUTSIDE_SCOPE'],
    [`find ${outside.split(path.sep).join('/')} -print0 | xargs -0 cat`, 'PATH_OUTSIDE_SCOPE'], ['find safe | xargs cat .env', 'PATH_READDENY'],
  ]);
  // What the walk is told: the delimiter and, for a plain -name/-type conjunction, what find can print.
  const subtrees = command => analyzeBash(command).segments.at(-1).readSubtrees;
  assert.deepEqual(subtrees('find src -print0 | xargs -0 cat'), [{ path: 'src', klass: 'content', profile: 'plain', xargs: { split: false, select: null } }]);
  assert.deepEqual(subtrees('find src -name "*.ts" -type f | xargs cat'), [{ path: 'src', klass: 'content', profile: 'plain', xargs: { split: true, select: { suffixes: ['.ts'], type: 'f' } } }]);
  assert.deepEqual(subtrees('find src -name "*.ts" -o -type f | xargs cat'), [{ path: 'src', klass: 'content', profile: 'plain', xargs: { split: true, select: null } }]);
});

// Denied with the given reason under both templates in enforce mode and again
// with subprocessPolicy deny.
function deniesEverywhere(root, cases) {
  for (const list of [engines(root), engines(root, { subprocessPolicy: 'deny' })]) {
    for (const [name, gate] of list) {
      for (const [command, reasonCode] of cases) {
        const record = decide(gate, command);
        assert.equal(record.effectiveDecision, 'deny', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
        assert.deepEqual(record.reasonCodes, [reasonCode], `${name}: ${JSON.stringify(command)}`);
      }
    }
  }
}

test('RO-11 xargs after find: only the names find prints reach the reader, appended names are never outputs, and either root order reads alike', t => {
  const root = project(t);
  const put = (rel, text = 'x') => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text); };
  const link = (target, rel) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.symlinkSync(target, path.join(root, rel)); };
  put('safe/a.txt'); put('safe/b.ts'); put('list', '.env\n'); put('names0', '.env\0');
  put('.claude/settings.json.gz', 'synthetic'); put('gz/a.txt.gz', 'synthetic');
  link('../.env', 'plainsrc/cfg'); put('plainsrc/a.ts'); link('plainsrc', 'lnk.ts'); put('other.ts/cfg');
  put('tsdir/a.ts'); put('tsdir/b.ts'); link('tsdir', 'tslink.ts');
  // R1F2-1: an input redirect on xargs replaces find as the source of names.
  deniesEverywhere(root, [
    ['find safe | xargs cat < list', 'BASH_INDIRECTION'], ['find safe | xargs cat 0< list', 'BASH_INDIRECTION'], ['find safe | xargs -n 1 cat < list', 'BASH_INDIRECTION'],
    ['find safe -print0 | xargs -0 cat < names0', 'BASH_INDIRECTION'], ['find safe | xargs cat <> list', 'BASH_INDIRECTION'], ['find safe | xargs cat 0<> list', 'BASH_INDIRECTION'],
    ['find safe | xargs cat <&0', 'BASH_INDIRECTION'], ['find safe | xargs cat < /dev/null', 'BASH_INDIRECTION'], ['find safe | nice xargs cat < list', 'BASH_INDIRECTION'],
    ['find safe | xargs -I X basename X < list', 'BASH_INDIRECTION'], ['find safe -print0 | xargs -0 -I X basename X < names0', 'BASH_INDIRECTION'],
    ['find safe | xargs cat <<< x', 'BASH_HEREDOC'], ["find safe | xargs cat <<'EOF'\n.env\nEOF", 'BASH_INDIRECTION'],
    ['find safe | xargs cat > .mcp.json', 'PATH_WRITEDENY'],
  ]);
  // R1F2-2: uniq and xxd write their second operand, rsync its last and gunzip
  // each FILE.gz in place, so xargs may not append names to them; gunzip -c
  // writes to stdout only.
  deniesEverywhere(root, [
    ['find .claude -type f | xargs -n 2 uniq', 'BASH_INDIRECTION'], ['find safe -type f | xargs -n 2 uniq', 'BASH_INDIRECTION'], ['find safe -type f | xargs uniq', 'BASH_INDIRECTION'],
    ['find .claude -type f | xargs -n 2 xxd', 'BASH_INDIRECTION'], ['find safe -type f | xargs -n 2 xxd', 'BASH_INDIRECTION'], ['find safe -type f | xargs xxd', 'BASH_INDIRECTION'],
    [`find .claude -name '*.gz' | xargs gunzip`, 'BASH_INDIRECTION'], [`find gz -name '*.gz' | xargs gunzip`, 'BASH_INDIRECTION'],
    [`find gz -name '*.gz' | xargs gunzip -f`, 'BASH_INDIRECTION'], [`find gz -name '*.gz' | xargs gunzip -l`, 'BASH_INDIRECTION'],
    [`find gz -name '*.gz' | xargs gunzip -- -c`, 'BASH_INDIRECTION'], ['find safe -type f | xargs rsync a.csv README.md', 'BASH_INDIRECTION'],
  ]);
  // R1F2-3: lnk.ts is printed by -name '*.ts' and diff -r reads it whole,
  // through plainsrc/cfg, whichever spelling of the folder comes first.
  deniesEverywhere(root, [
    [`find lnk.ts plainsrc -name '*.ts' | xargs diff -r`, 'PATH_READDENY'], [`find plainsrc lnk.ts -name '*.ts' | xargs diff -r`, 'PATH_READDENY'],
    [`find plainsrc lnk.ts other.ts -name '*.ts' | xargs diff -r`, 'PATH_READDENY'], [`find lnk.ts plainsrc other.ts -name '*.ts' | xargs diff -r`, 'PATH_READDENY'],
    [`find plainsrc lnk.ts -name '*.ts' -print0 | xargs -0 diff -r`, 'PATH_READDENY'], [`find lnk.ts plainsrc -name '*.ts' -print0 | xargs -0 diff -r`, 'PATH_READDENY'],
  ]);
  // R1F2-4: find's other output in the pipe becomes names; only /dev/null
  // redirects keep the pipe to the names find prints.
  deniesEverywhere(root, [
    ['find nonexist 2>&1 | xargs cat', 'BASH_INDIRECTION'], ['find safe 2>&1 | xargs cat', 'BASH_INDIRECTION'], ['find safe -print0 2>&1 | xargs -0 cat', 'BASH_INDIRECTION'],
    ['find safe >&2 | xargs cat', 'BASH_INDIRECTION'], ['find safe 1>&2 | xargs cat', 'BASH_INDIRECTION'], ['find safe 2>/dev/stdout | xargs cat', 'BASH_INDIRECTION'],
    ['find safe 2>/dev/fd/1 | xargs cat', 'BASH_INDIRECTION'], ['find safe &>/dev/null | xargs cat', 'BASH_INDIRECTION'], ['find safe < list | xargs cat', 'BASH_INDIRECTION'],
    ['find safe 2>err.txt | xargs cat', 'BASH_INDIRECTION'], ['find safe 2>&1 | xargs -I X basename X', 'BASH_INDIRECTION'],
  ]);
  // R1F2-5: a test's value spelled -print0 is not an action, so find prints
  // lines; only a real trailing -print0 pairs with -0.
  deniesEverywhere(root, [
    ['find safe -name -print0 | xargs -0 cat', 'BASH_INDIRECTION'], ['find safe -path -print0 | xargs -0 cat', 'BASH_INDIRECTION'],
    ['find safe -iname -print0 | xargs -0 cat', 'BASH_INDIRECTION'], ['find safe -newermt -print0 | xargs -0 cat', 'BASH_INDIRECTION'],
    ['find safe -print0 -print | xargs -0 cat', 'BASH_INDIRECTION'], ['find safe -print0 -name x | xargs -0 cat', 'BASH_INDIRECTION'],
    ['find safe -name -print0 -print | xargs -0 cat', 'BASH_INDIRECTION'],
  ]);
  const xargsOf = command => analyzeBash(command).segments.at(-1).readSubtrees.map(item => item.xargs);
  assert.deepEqual(xargsOf('find safe -name -print0 | xargs cat'), [{ split: true, select: null }]);
  assert.deepEqual(xargsOf('find safe -name -print0 -print0 | xargs -0 cat'), [{ split: false, select: null }]);
  assert.deepEqual(analyzeBash('find safe -path -print0 | xargs -0 cat'), { ok: false, reasonCode: 'BASH_INDIRECTION', hard: false });
  allowsPlain(root, [
    'find safe | xargs cat', 'find safe -print0 | xargs -0 cat', 'find safe | xargs cat > out.txt', 'find safe | xargs cat 2>/dev/null',
    'find safe | xargs -I X basename X', 'find safe -print0 | xargs -0 -I X basename X',
    `find gz -name '*.gz' | xargs gunzip -c`, `find gz -name '*.gz' | xargs gunzip -fc`, `find gz -name '*.gz' | xargs gunzip -c -f`, `find gz -name '*.gz' | xargs zcat`,
    `find src -name '*.ts' | xargs wc -l`, 'find src -name "*.ts" | xargs grep -l export', 'find safe -type f | xargs cut -c1-10', 'find safe -type f | xargs sort',
    `find tsdir tslink.ts -name '*.ts' | xargs wc -l`, `find tslink.ts tsdir -name '*.ts' | xargs wc -l`, `find tsdir tslink.ts -name '*.ts' | xargs diff -r`,
    `find tslink.ts tsdir -name '*.ts' -print0 | xargs -0 diff -r`, `find safe tsdir -name '*.ts' | xargs cat`, `find plainsrc plainsrc -name '*.ts' | xargs wc -l`,
    'find safe 2>/dev/null | xargs cat', 'find safe -print0 2>/dev/null | xargs -0 cat', 'find safe 2>/dev/null | xargs -I X basename X',
    'find safe -name x -print0 | xargs -0 cat', `find safe -name '*.ts' -print0 | xargs -0 cat`, 'find safe -print | xargs cat',
    'find safe -name -print0 | xargs cat', 'find safe -name -print0 -print0 | xargs -0 cat',
  ]);
});

test('RO-9 time(1) -l, -p and -v run the command; -o FILE is a write the deny lists and the hard-link check see; the time keyword stays refused', t => {
  const root = project(t);
  fs.linkSync(path.join(root, '.claude', 'settings.local.json'), path.join(root, 'build.log'));
  allowsPlain(root, ['/usr/bin/time -l cat README.md', '/usr/bin/time -p cat README.md', '/usr/bin/time -v cat README.md', '/usr/bin/time -lp cat README.md',
    'gtime -v cat README.md', '/usr/bin/time -o time.txt cat README.md', '/usr/bin/time --output=time.txt cat README.md', '/usr/bin/time --output time.txt cat README.md',
    '/usr/bin/time -l -- cat README.md']);
  allows(root, ['/usr/bin/time -l node src/a.js', '/usr/bin/time -l node -c src/a.js']);
  const analysis = analyzeBash('/usr/bin/time -o time.txt cat README.md');
  assert.equal(analysis.ok, true);
  assert.deepEqual(analysis.segments.at(0).writes, ['time.txt']);
  assert.equal(analysis.segments.at(0).write, true);
  deniesWith(root, [
    ['/usr/bin/time -o .mcp.json true', 'PATH_WRITEDENY'], ['/usr/bin/time --output=.mcp.json true', 'PATH_WRITEDENY'], ['gtime -o .mcp.json true', 'PATH_WRITEDENY'],
    ['/usr/bin/time --output .claude/settings.local.json cat README.md', 'PATH_WRITEDENY'], ['/usr/bin/time -o ../outside.txt true', 'PATH_OUTSIDE_SCOPE'],
    ['/usr/bin/time -o .env true', 'PATH_READDENY'], ['/usr/bin/time -l cat .env', 'PATH_READDENY'], [`/usr/bin/time -p node -e "require('child_process')"`, 'BASH_INDIRECTION'],
    // Options that are not modelled: append, format, human, an attached file and a dash-led file.
    ['/usr/bin/time -a -o time.txt true', 'BASH_INDIRECTION'], ['/usr/bin/time -f %e true', 'BASH_INDIRECTION'], ['/usr/bin/time -h true', 'BASH_INDIRECTION'],
    ['/usr/bin/time -otime.txt true', 'BASH_INDIRECTION'], ['/usr/bin/time -lo time.txt true', 'BASH_INDIRECTION'], ['/usr/bin/time -o -l true', 'BASH_INDIRECTION'],
    ['/usr/bin/time -o *.md true', 'BASH_INDIRECTION'], ['/usr/bin/time -l', 'BASH_INDIRECTION'],
    // The shell keyword is compound syntax, refused hard as before.
    ['time -l node src/a.js', 'BASH_UNSUPPORTED_SYNTAX'], ['time -o .mcp.json true', 'BASH_UNSUPPORTED_SYNTAX'],
  ]);
  for (const [name, gate] of engines(root)) {
    const record = decide(gate, '/usr/bin/time -o build.log true');
    assert.equal(record.effectiveDecision, 'deny', name);
    assert.equal(record.ruleId, 'PATH_HARDLINK_ALIAS', name);
  }
  assert.deepEqual(analyzeBash('time -l node src/a.js'), { ok: false, reasonCode: 'BASH_UNSUPPORTED_SYNTAX', hard: true });
});
