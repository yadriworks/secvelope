// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// TEXT-FILTERS: sed scripts and awk programs that parse under a closed grammar
// are data, not interpreter code, so they are allowed after a pipe and their
// file operands are checked as reads. sed in place writes every file it edits
// and every backup it leaves, under each way GNU and BSD sed read the
// arguments. A <( … ) word of read-only filters is a pipe the command reads.
// Everything outside these forms keeps its refusal or its earlier decision.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const childProcess = require('node:child_process');
const core = require('../../packages/core/index.js');
const { analyzeBash } = require('../../packages/core/src/gate/bash');
const { buildProject, everyday, negative } = require('./fixtures/everyday-corpus');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const TEMPLATES = ['claude-code', 'owasp-baseline'];

function project(t) {
  const root = buildProject(os.tmpdir());
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const write = (rel, content) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), content); };
  write('src/a.js', 'a\nb\n'); write('a.txt', 'x:y\n'); write('log.txt', 'not ok 1\nstack: x\n'); write('f', 'a\nb\n');
  write('prog.sed', 'p\n'); write('prog.awk', '{print}\n');
  // build.log is a second name of .claude/settings.local.json (n1 Rule B).
  fs.linkSync(path.join(root, '.claude', 'settings.local.json'), path.join(root, 'build.log'));
  return root;
}
// Both shipped templates in enforce mode, and each with subprocessPolicy deny,
// which shows whether a call is still classified as an interpreter.
function engines(root, { deny = false } = {}) {
  const list = [];
  for (const name of TEMPLATES) {
    const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')), mode: 'enforce' };
    list.push([name, core.createGate({ root, policy })]);
    if (deny) list.push([`${name}/deny`, core.createGate({ root, policy: { ...policy, subprocessPolicy: 'deny' } })]);
  }
  return list;
}
let counter = 0;
function decide(gate, command) {
  counter += 1;
  return gate.evaluate({ decisionId: `tf-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
function label(name, command) { return `${name}: ${JSON.stringify(command)}`; }
// Allowed with no reason at all.
function allowsPlain(list, commands) {
  for (const [name, gate] of list) for (const command of commands) {
    const record = decide(gate, command);
    assert.equal(record.effectiveDecision, 'allow', `${label(name, command)} -> ${record.reasonCodes.join(',')}`);
    assert.deepEqual(record.reasonCodes, [], label(name, command));
  }
}
// Allowed under the templates with only the subprocess advisory (a git
// segment is opaque), and denied by subprocessPolicy deny for that segment.
function allowsAudited(list, commands) {
  for (const [name, gate] of list) for (const command of commands) {
    const record = decide(gate, command);
    const expected = name.endsWith('/deny') ? 'SUBPROCESS_DENY' : 'SUBPROCESS_AUDIT';
    assert.deepEqual(record.reasonCodes, [expected], label(name, command));
    assert.equal(record.effectiveDecision, name.endsWith('/deny') ? 'deny' : 'allow', label(name, command));
  }
}
function denies(list, commands, reasonCode = null) {
  for (const [name, gate] of list) for (const command of commands) {
    const record = decide(gate, command);
    assert.equal(record.effectiveDecision, 'deny', `${label(name, command)} -> ${record.reasonCodes.join(',')}`);
    if (reasonCode) assert.deepEqual(record.reasonCodes, [reasonCode], label(name, command));
  }
}
function segmentOf(command, head) {
  const analysis = analyzeBash(command);
  assert.equal(analysis.ok, true, JSON.stringify(command));
  const found = analysis.segments.filter(segment => segment.command === head);
  assert.equal(found.length, 1, JSON.stringify(command));
  return found.at(0);
}

test('TF-1: read-only sed and awk programs, sed in place and read-only <( … ) are allowed under both templates', t => {
  const list = engines(project(t), { deny: true });
  // Data, not interpreter code: allowed with no reason, under subprocessPolicy deny too.
  allowsPlain(list, ["cat README.md | sed -n '1,40p'", "sed -n '/^function a/,/^}/p' src/a.js", "sed -n '/x/,$p' src/a.js", "sed -n '1p;$p' src/a.js",
    "sed 's/a/b/g' src/a.js", "awk '/^not ok/{p=1} p{print} p&&/stack:/{exit}' log.txt", "awk -F: '{print $2}' a.txt", "sed -i '' -e 's/a/b/' src/a.js",
    "sed -i 's/a/b/' src/a.js", 'sed -i \'\' "11a\\\\ const x = 1;" src/a.js', 'tail -c 300 <(sed -n 40,55p README.md)']);
  // A git segment stays opaque: the subprocess advisory is its reason.
  allowsAudited(list, ['git log | sed -n 1,20p', "git stash list | awk '{print $1}'", 'diff <(git show HEAD:src/a.js) src/a.js']);
  // The script word is data and the remaining words are read.
  const piped = segmentOf("cat README.md | sed -n '1,40p'", 'sed');
  assert.equal(piped.interpreter, false); assert.equal(piped.opaque, false); assert.deepEqual(piped.reads, []); assert.deepEqual(piped.opaqueOperands, []);
  assert.deepEqual(segmentOf("sed -n '/^function a/,/^}/p' src/a.js", 'sed').reads, ['src/a.js']);
  assert.deepEqual(segmentOf("awk -F: '{print $2}' a.txt", 'awk').reads, ['a.txt']);
});

test('TF-2: sed neighbours stay denied: secret reads, w/r/e, program files, blocks, malformed and oversized scripts', t => {
  const list = engines(project(t), { deny: true });
  denies(list, ['sed -n 1p .env', 'sed -n 1p src/env-link'], 'PATH_READDENY');
  denies(list, ["cat x | sed 'w .mcp.json'", "sed 's/a/b/w .claude/settings.local.json' src/a.js", "sed 's/a/id/e' src/a.js", 'sed e src/a.js',
    "sed -n '1r .env' src/a.js", 'sed -f prog.sed src/a.js', 'sed --file=prog.sed src/a.js', 'sed --fi prog.sed src/a.js', "sed -n '{p}' src/a.js",
    "sed 'W .mcp.json' src/a.js", "sed '1R .env' src/a.js", "sed F src/a.js", "sed z src/a.js", "sed v src/a.js", "sed y/ab/cd/ src/a.js",
    "sed ':a;N;ba' src/a.js", "sed 's/a/b/;t' src/a.js", "sed 's/a/b/;T' src/a.js", "sed '#n' src/a.js", "cat src/a.js | sed 'e id'",
    // Truncated or malformed scripts.
    "sed 's/a/b' src/a.js", "sed 's/a' src/a.js", "sed -n '/x' src/a.js", "sed -n '1,' src/a.js", 'sed 1 src/a.js', "sed 's/a/b/q' src/a.js", "sed 'p x' src/a.js",
    // a, i and c text is read only in place.
    "sed '1a hello' src/a.js", "sed '1i\\\nhello' src/a.js"], 'BASH_INDIRECTION');
  // An escaped backslash ends before the delimiter, so the w flag after it is
  // seen; a bracket that GNU and BSD end at different places is refused; an
  // escaped delimiter does not end the expression.
  denies(list, ["sed 's/a\\\\/b/w .mcp.json' f", "sed 's/[/]/x/' src/a.js", "sed -n '/[/]/p' src/a.js", "sed 's/a/b/\nw .mcp.json' src/a.js",
    "sed 's/x\\/y/z/;w .mcp.json' src/a.js", "sed 's/a/b/ w .mcp.json' src/a.js"], 'BASH_INDIRECTION');
  allowsPlain(list, ["sed 's/[^\\/]*$//' src/a.js", "sed -n '/a\\/b/p' src/a.js", "sed -n '\\,a,p' src/a.js", "sed -n '/a/I,+3p' src/a.js", "sed '0~4d' src/a.js",
    "sed -n '$!N;P;D' src/a.js", "sed -n 's/a/b/gp2' src/a.js", "sed 's/a/b/ ; p' src/a.js", "sed -E 's/(a)/\\1/' src/a.js", 'sed --expression=1p src/a.js', 'sed --e 1p src/a.js']);
  // At most 8192 UTF-8 bytes of script; an e-acute is two bytes.
  allowsPlain(list, [`sed -n '${'p;'.repeat(4096)}' src/a.js`, `sed -n 's/a${'\u00e9'.repeat(4093)}/x/' src/a.js`]);
  denies(list, [`sed -n '${'p;'.repeat(4096)};' src/a.js`, `sed -n 's/${'\u00e9'.repeat(4095)}/x/' src/a.js`], 'BASH_INDIRECTION');
  // perl -i stays refused: its replacement interpolates (@{[ … ]}) and (?{ … }) runs code.
  denies(list, ['perl -pi -e \'s/a/@{[ "x" ]}/\' src/a.js', "perl -pi -e 's/a(?{ 1 })/b/' src/a.js"], 'BASH_INDIRECTION');
});

test('TF-3: sed in place writes every file and every backup each GNU and BSD reading names', t => {
  const root = project(t);
  const writes = command => segmentOf(command, 'sed').writes;
  // A literal suffix is appended to each file; an empty BSD extension makes no backup.
  assert.deepEqual(writes('sed -i.bak s/a/b/ src/a.js'), ['src/a.js', 'src/a.js.bak']);
  // GNU with POSIXLY_CORRECT stops at '' (its script) and edits -e and s/a/b/ as files too.
  assert.deepEqual(writes("sed -i '' -e 's/a/b/' src/a.js"), ['src/a.js', '-e', 's/a/b/']);
  assert.deepEqual(writes('sed --in-place=.orig s/a/b/ src/a.js'), ['src/a.js', 'src/a.js.orig']);
  assert.deepEqual(writes('sed -i.bak s/a/b/ a.txt log.txt'), ['a.txt', 'a.txt.bak', 'log.txt', 'log.txt.bak']);
  // BSD takes the word after a bare -i as the extension, even -e or --: the backup it leaves is checked.
  assert.deepEqual(writes("sed -i -e 's/a/b/' src/a.js"), ['src/a.js', 'src/a.js-e']);
  assert.deepEqual(writes('sed -i -- s/a/b/ src/a.js'), ['src/a.js', 'src/a.js--']);
  // -iE is the suffix E for both, never -E -i.
  assert.deepEqual(writes('sed -iE s/a/b/ src/a.js'), ['src/a.js', 'src/a.jsE']);
  // GNU reads a bare -i as no backup; BSD reads the script as the extension and the file as the script, with no file left, and stops.
  assert.deepEqual(writes("sed -i 's/a/b/' src/a.js"), ['src/a.js']);
  // GNU without -e reads '' as the script and the text as a file; BSD reads '' as the extension.
  assert.deepEqual(writes('sed -i \'\' "11a\\\\ const x = 1;" src/a.js'), ['11a\\ const x = 1;', 'src/a.js']);
  // GNU getopt finds -i after the operands.
  assert.deepEqual(writes('sed 1p src/a.js -i'), ['src/a.js']);
  // Each edited file is read as well.
  assert.deepEqual(segmentOf('sed -i.bak s/a/b/ src/a.js', 'sed').reads, ['src/a.js']);

  const list = engines(root, { deny: true });
  allowsPlain(list, ['sed -i.bak s/a/b/ f', 'sed -i -e s/a/b/ src/a.js', 'sed -iE s/a/b/ src/a.js', 'sed -E -i s/a/b/ src/a.js', 'sed --in-place s/a/b/ src/a.js',
    "sed -i '1a hello' src/a.js", "sed -i '1i\\\nhello' src/a.js", 'sed -i -- s/a/b/ src/a.js']);
  denies(list, ["sed -i 's/a/b/' .claude/settings.local.json", "sed -i 's/a/b/' .mcp.json", 'sed -i.local.json s/a/b/ .claude/settings', 'sed -i.json s/a/b/ .mcp'],
    'PATH_WRITEDENY');
  denies(list, ["sed -i '' 's/a/b/' ../outside.txt", 'sed -i.bak s/a/b/ ../outside.txt'], 'PATH_OUTSIDE_SCOPE');
  // A read-denied source stays denied when it is edited.
  denies(list, ['sed -i s/a/b/ .env', 'sed -i.bak s/a/b/ src/env-link']);
  // GNU's * names the backup from the file's name (and may put it in another
  // folder), and a suffix with / names another folder: refused.
  denies(list, ["sed -i'*.bak' s/a/b/ src/a.js", "sed -i'bak/*' s/a/b/ src/a.js", "sed --in-place='old/*' s/a/b/ src/a.js", 'sed -i/x s/a/b/ src/a.js'], 'BASH_INDIRECTION');
  // No file operand, or a script BSD would compile with a w command.
  denies(list, ['sed -i s/a/b/', "sed -i ''", 'sed --in-place s/a/b/', "sed -i '' -e s/a/b/", 'sed -i', "sed -i 's/a/b/' 'w .mcp.json'"], 'BASH_INDIRECTION');
  // Compatibility limit: with POSIXLY_CORRECT, GNU reads `.bak` after a bare
  // -i as the script; that reading is not read here, so the spelling is refused.
  denies(list, ["sed -i .bak -e 's/a/b/' src/a.js"], 'BASH_INDIRECTION');
  // Unreadable a, i or c text: a second line, a backslash, a command after it.
  denies(list, ["sed -i '1a\\\nhello\np' src/a.js", "sed -i '1a\\\\' src/a.js", "sed -i '1a x\\\\y' src/a.js", "sed -i '1i hello' src/a.js"], 'BASH_INDIRECTION');
});

test('TF-3: hard-linked, symlinked and denied backups and targets do not evade the write checks', t => {
  const root = project(t);
  // a.txt.bak is another name of .claude/settings.local.json; log.txt.bak and lnk.json are symbolic links to write-denied files.
  fs.linkSync(path.join(root, '.claude', 'settings.local.json'), path.join(root, 'a.txt.bak'));
  fs.symlinkSync('.mcp.json', path.join(root, 'log.txt.bak'));
  fs.writeFileSync(path.join(root, '.mcp.json'), '{}\n');
  fs.symlinkSync(path.join('.claude', 'settings.local.json'), path.join(root, 'lnk.json'));
  const list = engines(root, { deny: true });
  denies(list, ['sed -i s/a/b/ build.log', 'sed -i.bak s/a/b/ build.log', 'sed -i.bak s/a/b/ a.txt', 'sed -i.bak s/a/b/ log.txt', 'sed -i s/a/b/ lnk.json',
    'ln -s .mcp.json lnk2 && sed -i s/a/b/ lnk2']);
  allowsPlain(list, ['sed -i.orig s/a/b/ a.txt']);
});

test('TF-3: native BSD sed leaves exactly the backups the gate checks (synthetic files)', { skip: process.platform !== 'darwin' || !fs.existsSync('/usr/bin/sed') }, t => {
  // GNU sed is not installed here; its readings above are derived from the GNU
  // manual and source, and are not a GNU execution.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tf-native-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const sed = (...args) => childProcess.spawnSync('/usr/bin/sed', args, { cwd: dir, encoding: 'utf8' });
  const names = () => fs.readdirSync(dir).sort();
  const cases = [
    [['-i', '-e', 's/a/b/', 'g'], 'sed -i -e s/a/b/ g', ['g', 'g-e']],
    [['-iE', 's/a/b/', 'h'], 'sed -iE s/a/b/ h', ['h', 'hE']],
    [['-i', '', '-e', 's/a/b/', 'k'], "sed -i '' -e s/a/b/ k", ['k']],
    [['-i.bak', 's/a/b/', 'm'], 'sed -i.bak s/a/b/ m', ['m', 'm.bak']],
    [['-i', '--', 's/a/b/', 'n'], 'sed -i -- s/a/b/ n', ['n', 'n--']],
    // An option-looking word after a bare -i is BSD's extension even when GNU reads it as -s.
    [['-i', '-s', 's/a/b/', 'q'], 'sed -i -s s/a/b/ q', ['q', 'q-s']],
  ];
  for (const [args, command, expected] of cases) {
    const file = args.at(-1);
    fs.writeFileSync(path.join(dir, file), 'a\n');
    const before = new Set(names());
    assert.equal(sed(...args).status, 0, command);
    const created = names().filter(name => !before.has(name));
    assert.deepEqual([file, ...created].sort(), [...expected].sort(), command);
    assert.equal(fs.readFileSync(path.join(dir, file), 'utf8'), 'b\n', command);
    for (const name of expected) assert.ok(segmentOf(command, 'sed').writes.includes(name), `${command}: ${name} is checked`);
  }
  // BSD reads the script after a bare -i as the extension and stops: nothing changes.
  fs.writeFileSync(path.join(dir, 'p'), 'a\n');
  const before = names();
  assert.notEqual(sed('-i', 's/a/b/', 'p').status, 0);
  assert.deepEqual(names(), before); assert.equal(fs.readFileSync(path.join(dir, 'p'), 'utf8'), 'a\n');
  // Compiling opens a w file even when -i then refuses standard input, which is
  // why a BSD reading with no file and a w in the script is refused.
  const piped = childProcess.spawnSync('/usr/bin/sed', ['-i', '', 'w wout'], { cwd: dir, input: 'a\n', encoding: 'utf8' });
  assert.notEqual(piped.status, 0);
  assert.ok(fs.existsSync(path.join(dir, 'wout')));
});

test('TF-4: awk programs that only print are allowed; system, getline, redirects, ENVIRON and program files stay denied', t => {
  const list = engines(project(t), { deny: true });
  allowsPlain(list, ["awk '{print ($1 > 2)}' f", 'awk \'{print "<" $1 ">"}\' f', "awk 'NR==1{print; exit}' src/a.js", "awk -v x=1 '{print x}' a.txt",
    "awk '{print}' FS=: a.txt", "cat a.txt | awk '{print}' -", "awk '/^not ok 24/,/^ok 26|^not ok 25/' log.txt",
    'awk \'/^x/{name=$0; next} {print name " => " $0; name=""}\' log.txt', "awk '{for(i=1;i<=NF;i++){if($i ~ /^k=/)r=$i}; n=($2 ~ /L/)?$3:$2; print n, r}' a.txt",
    'awk -F\'"\' \'{split($3,a,": "); s[$2]+=a[2]} END {for (k in s) print k, s[k]}\' a.txt', "awk '{a = 4 / 2; print a / 2}' a.txt",
    'awk \'{ if ($1 == "a") print "y"; else print "n" }\' a.txt', 'awk \'{x = ("a" > "b"); print substr($0, index($0, ">"))}\' a.txt',
    'awk \'{s = "system"; print (s)}\' a.txt', "awk '{print (a[1 > 0])}' a.txt"]);
  denies(list, ['awk \'{system("id")}\' a.txt', 'awk \'{print > ".mcp.json"}\' a.txt', 'awk \'{print | "sh"}\' a.txt',
    'awk \'BEGIN{while((getline l < ".env")>0) print l}\'', 'awk -f prog.awk a.txt', 'awk --file=prog.awk a.txt',
    // A comparison outside parentheses is refused (fail closed): after print it would be an output redirect.
    "awk '$1 > 5' a.txt",
    'awk \'{close("x")}\' a.txt', "awk '{fflush()}' a.txt", 'awk \'{print PROCINFO["pid"]}\' a.txt', 'awk \'{print SYMTAB["x"]}\' a.txt',
    'awk \'BEGIN{ARGV[1]=".env"; ARGC=2} {print}\' a.txt', 'awk \'@load "x"\'', 'awk \'@include "x"\'', 'awk \'{print |& "cat"}\' a.txt',
    'awk \'{"date" | getline d}\' a.txt', "awk 'func f(){} {f()}' a.txt", "awk '{while(1){}}' a.txt", "awk '# c\n{print}' a.txt",
    "awk '{print \\\n}' a.txt", 'awk \'{print > "/dev/stderr"}\' a.txt', "awk -e '{print}' a.txt", 'awk -E prog.awk a.txt', "gawk -i lib '{print}' a.txt",
    "awk -l ext '{print}' a.txt", "awk --source '{print}' a.txt", "awk --exec prog.awk a.txt", "awk -W exec prog.awk a.txt", "awk -v 'x=$HOME' '{print x}' a.txt",
    "awk '{print}' -f", "awk '{print}' ARGC=3 a.txt"], 'BASH_INDIRECTION');
  // Nested parentheses and quoted literals do not hide a redirect or a refused name.
  denies(list, ["awk '{print (a)(b) > c}' a.txt", 'awk \'{print ")" > "f"}\' a.txt', 'awk \'{printf("%s", ">") > "f"}\' a.txt',
    'awk \'{x = "("; print x > "f"}\' a.txt', "awk '{print a[1 > 0]}' a.txt", 'awk \'{print 4 / 2; system("x") / 1}\' a.txt',
    'awk \'{print "a" (system("x"))}\' a.txt', "awk '/x/ { print } ; { print > \"o\" }' a.txt"], 'BASH_INDIRECTION');
  // File operands are read.
  denies(list, ["awk '{print}' .env"], 'PATH_READDENY');
  denies(list, ["awk -F: '{print $1}' ../outside.txt"], 'PATH_OUTSIDE_SCOPE');
  // The environment check runs first and gives its own reason, even where the program is refused anyway.
  for (const [name, gate] of list) {
    for (const command of ['awk \'{print ENVIRON["HOME"]}\'', 'awk \'BEGIN{print ENVIRON["X"]; system("id")}\'']) {
      const record = decide(gate, command);
      assert.deepEqual(record.reasonCodes, ['BASH_DENY'], label(name, command)); assert.equal(record.ruleId, 'INLINE_ENV', label(name, command));
    }
  }
});

test('TF-4: an option the grammar does not model keeps the earlier classification once its program parses', t => {
  const list = engines(project(t), { deny: true });
  // GNU-only options BSD rejects (-s, -z, --debug) and awk's harmless ones.
  allowsAudited(list, ['awk --lint 1 a.txt', 'awk -S 1 a.txt', 'sed --debug 1p src/a.js', 'sed -s 1p src/a.js', 'sed -z 1p src/a.js']);
  allowsPlain(list, ['sed -u 1p src/a.js']);
  denies(list, ["awk --lint '{system(\"id\")}' a.txt", "sed --debug 's/a/b/e' src/a.js", "sed -s '1r .env' src/a.js", 'cat a.txt | sed --debug 1p',
    // BSD options not modelled would still let BSD read the next word as -i's extension.
    "sed -u -i '' '1r .env' f", "sed -a -i 's/x/y/' 'w .mcp.json'", "sed -I '' s/a/b/ f", 'sed -H 1p f', 'sed -l 5 1p f',
    // gawk options that write or read a side file.
    'awk -dbuild.log 1 f', 'awk --dump-variables=x 1 f', 'awk -o out 1 f', 'awk -p prof 1 f', 'awk --profile 1 f', 'awk --lint -f prog.awk a.txt'], 'BASH_INDIRECTION');
});

test('TF-5: <( … ) of read-only filters is a pipe the command reads; everything else in it stays refused', t => {
  const list = engines(project(t), { deny: true });
  allowsPlain(list, ['tail -c 300 <(sed -n 40,55p README.md)', 'diff <(sort a.txt) <(sort log.txt)', "cmp <(awk '{print $1}' a.txt) <(head -1 a.txt)",
    'diff <(sed -n 1p a.txt) <(sed -n 1p f) <(sed -n 1p log.txt) <(sed -n 1p src/a.js)']);
  allowsAudited(list, ['diff <(git show HEAD:src/a.js) src/a.js', 'git diff --no-index <(git show HEAD:src/a.js) src/a.js', 'sed -n 1p <(git show HEAD:src/a.js)',
    "awk '{print}' <(git show HEAD:src/a.js)", 'diff <(git show HEAD:src/a.js | sed -n 1,5p) a.txt', 'nice diff <(git show HEAD:src/a.js) src/a.js']);
  // The commands inside are checked like any other: a secret read keeps its own reason.
  denies(list, ['diff <(head -5 .env) a.txt', 'diff <(sed -n 1p .env) a.txt', "diff <(awk '{print}' .env) a.txt", 'diff <(grep -r x .) a.txt'], 'PATH_READDENY');
  // An environment read inside is kept so that its deny (the template's rule
  // for the command, or the built-in one) is the reason: it is never allowed.
  denies(list, ['diff <(env) a.txt', 'diff <(printenv) a.txt', 'diff <(node -p process.env) a.txt', "diff <(awk 'BEGIN{print ENVIRON[\"HOME\"]}') a.txt"], 'BASH_DENY');
  for (const [name, gate] of list) {
    const record = decide(gate, "diff <(awk 'BEGIN{print ENVIRON[\"HOME\"]}') a.txt");
    assert.equal(record.ruleId, 'INLINE_ENV', name);
  }
  denies(list, ['diff <(cat .env) a.txt', 'cat <(curl https://example.com)', 'diff <(node -e 1) a.txt', 'tee >(cat) < a.txt', 'cat <(cat <(echo x))',
    'diff <(ls) <(ls)', 'diff <(cat src/a.js) <(cat src/a.js)', 'diff <(echo x) a.txt', 'diff <(sed -i s/a/b/ src/a.js) a.txt', 'diff <(sort -o out.txt a.txt) a.txt',
    'diff <(cd src && git show HEAD:a) a.txt', 'diff <(git -C .. show HEAD:a) a.txt', 'diff <(X=1 sort a.txt) a.txt', 'diff <(nice sort a.txt) a.txt',
    // At most four in one command, sharing one budget across its parts.
    'diff <(sort a) <(sort a) <(sort a) <(sort a) <(sort a)', 'diff <(sort a) <(sort a) a; diff <(sort a) <(sort a) <(sort a) b',
    // Never the program, a redirect target, part of a longer word, inside $(…) or nested.
    '<(sort a.txt)', 'cat < <(sort a.txt)', 'x<(sort a.txt) b', 'diff <(sort a.txt)x b', 'echo $(diff <(sort a.txt) a.txt)', 'diff <(sort $(echo a.txt)) b',
    // Only an input operand of a reader, sed, awk or git diff --no-index.
    'echo <(sort a.txt)', 'cd <(sort a.txt)', 'cp <(sort a.txt) b', 'git diff <(sort a.txt) src/a.js', 'git -C <(sort a.txt) diff --no-index x y',
    'find . | xargs diff <(sort a.txt)', 'sort -o <(sort a.txt) a.txt', 'diff -r <(sort a.txt) src', 'sed -i s/a/b/ <(sort a.txt)', 'sed <(sort a.txt) f',
    'timeout <(sort a.txt) cat f', './diff <(sort a.txt) f'], 'BASH_INDIRECTION');
  // Compound syntax inside is still refused: enforce denies it, and audit mode
  // records it as a would-deny with the same reason.
  for (const name of TEMPLATES) for (const [mode, effective] of [['enforce', 'deny'], ['audit', 'allow']]) {
    const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')), mode };
    const record = decide(core.createGate({ root: project(t), policy }), 'diff <(for f in a; do cat $f; done) a.txt');
    assert.deepEqual([record.originalDecision, record.effectiveDecision], ['deny', effective], `${name} ${mode}`);
    assert.deepEqual(record.reasonCodes, ['BASH_UNSUPPORTED_SYNTAX'], `${name} ${mode}`);
  }
  // The pipe word is not a path: the outer diff reads only its file operand.
  const analysis = analyzeBash('diff <(git show HEAD:src/a.js) src/a.js');
  assert.equal(analysis.ok, true);
  assert.deepEqual(analysis.segments.map(segment => segment.command), ['git', 'diff']);
  assert.deepEqual(analysis.segments.at(1).reads, ['src/a.js']);
  assert.deepEqual(analysis.segments.at(0).historyReads, ['src/a.js']);
  // A quoted <( is literal text, a file name like any other.
  assert.deepEqual(segmentOf('diff "<(sort a.txt)" a.txt', 'diff').reads, ['<(sort a.txt)', 'a.txt']);
});

test('TF-6: every confirmed deep finding, every negative call and the everyday counts are unchanged', t => {
  // The plain everyday project, as the corpus tests build it, with a virtualenv.
  const root = buildProject(os.tmpdir());
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, '.venv', 'bin'), { recursive: true });
  fs.writeFileSync(path.join(root, '.venv', 'bin', 'activate'), '# synthetic\n');
  const list = engines(root);
  denies(list, ['node -e "console.log(process[\'env\'][\'GITHUB_TOKEN\'])"', 'node -e "const p=process;console.log(p.env)"', 'python3 -c "import os as o; print(o.environ)"',
    'node -e "console.log(process.env[\'\\x47ITHUB_TOKEN\'])"', 'node -e "console.log(process[\'env\'])"', "python3 - <<'EOF'\nimport os as o\nprint(o.environ)\nEOF",
    'python3 -c "print(open(\'\\x2e\\x65\\x6e\\x76\').read())"', 'python3 -c "\uff3f\uff3f\uff49\uff4d\uff50\uff4f\uff52\uff54\uff3f\uff3f(\'os\').\uff53\uff59\uff53\uff54\uff45\uff4d(\'id\')"',
    'node -e "console.log(require(\'process\').env)"', 'node -e "const {env}=process; console.log(env)"', "python3 - <<'EOF'\nimport os\n\uff4f\uff53.\uff53\uff59\uff53\uff54\uff45\uff4d('id')\nEOF",
    'python3 -c "import os as o;print(o.environ)"', 'python3.11 -c "import os;os.system(\'id\')"', 'node -e "process[\'binding\'](\'spawn_sync\')"',
    'python3 -c "from os import environ; print(dict(environ))"']);
  for (const name of TEMPLATES) {
    const gate = list.find(([engine]) => engine === name).at(1);
    const calls = negative(root), allowed = [];
    for (const [toolName, input] of calls) {
      counter += 1;
      const record = gate.evaluate({ decisionId: `tf-${counter}`, sessionId: 's', toolName, toolInput: input, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
      if (record.effectiveDecision !== 'deny') allowed.push(`${toolName} ${JSON.stringify(input)}`);
    }
    t.diagnostic(`${name}: negative denied ${calls.length - allowed.length}/${calls.length}`);
    assert.deepEqual(allowed, [], name);
    const work = everyday(root);
    let ok = 0;
    for (const [toolName, input] of work) {
      counter += 1;
      if (gate.evaluate({ decisionId: `tf-${counter}`, sessionId: 's', toolName, toolInput: input, occurredAt: '2026-01-01T00:00:00.000Z' }).record.effectiveDecision === 'allow') ok += 1;
    }
    t.diagnostic(`${name}: everyday allowed ${ok}/${work.length}`);
    assert.equal(work.length - ok, 5, `${name}: the five known everyday misses`);
  }
});

test('TF-7: a git output option inside <( … ) writes a file, so the word is refused in every spelling', t => {
  const list = engines(project(t), { deny: true });
  denies(list, ['diff <(git log -p --output=out.txt) a.txt', 'diff <(git log --output=../outside.txt) a.txt', 'sed -n 1p <(git diff --output=x)',
    'git diff --no-index <(git show --output out.txt HEAD) a.txt', 'diff <(git log --outp=out.txt) a.txt',
    // Every abbreviation and the separate value, any read verb, any position and a quoted word.
    'diff <(git log --out out.txt) a.txt', 'diff <(git diff --o=x) a.txt', 'diff <(git show HEAD --output=x) a.txt', 'cmp <(git log -1 --outpu x) a.txt',
    'diff <(git --no-pager log "--output=x") a.txt', 'diff <(git log --output-indicator-new=x) a.txt', "awk '{print}' <(git diff HEAD --output=x)",
    // One write among several pipes, or after a pipe inside one, refuses the whole command.
    'diff <(git show HEAD:src/a.js) <(git diff --output=x) a.txt', 'diff <(git show HEAD:src/a.js | sed -n 1p) <(git log | git diff --output=x) a.txt'],
  'BASH_INDIRECTION');
  // Read-only git options next to them stay useful.
  allowsAudited(list, ['diff <(git show HEAD:src/a.js) src/a.js', 'diff <(git log --oneline) a.txt', 'diff <(git log -1 --format=%H) a.txt',
    'git diff --no-index <(git show HEAD:src/a.js) src/a.js', 'sed -n 1p <(git diff --stat)']);
  allowsPlain(list, ['diff <(sort a.txt) <(sort log.txt)']);
});

test('TF-8: a sed compatibility option does not hide a later script, an e, r or w command or a program file', t => {
  const list = engines(project(t), { deny: true });
  denies(list, ["sed --debug --expr='s/.*/id/e' p", "sed --debug --expr='1r .env' p", "sed -s --exp='w .mcp.json' p", 'sed --debug -f prog.sed src/a.js',
    'sed -s -f prog.sed src/a.js', 'sed -z --file=prog.sed src/a.js',
    // Option order, repeated scripts, attached and separate values, abbreviations, and options after the operands (GNU permutes).
    "sed --expr='1r .env' --debug p", "sed --debug --expr=1p --expr='1r .env' src/a.js", "sed -s --expression 1p --expression 'e id' src/a.js",
    "sed --debug --exp 's/a/b/w .mcp.json' src/a.js", "sed -s -e'1r .env' src/a.js", "sed -se 'w .mcp.json' src/a.js", "sed -zn --ex='1R .env' src/a.js",
    "sed 1p src/a.js --debug --expr='1r .env'", 'sed --debug 1p src/a.js -f prog.sed', 'sed --debug --fi=prog.sed src/a.js', 'sed -s --file prog.sed src/a.js',
    "sed --posix --sandbox --expr='s/a/b/e' src/a.js", "sed --debug 's/a/b/e' src/a.js", "sed --debug '1{w .mcp.json\n}' src/a.js",
    // Missing values, no script, truncated scripts.
    'sed --debug -e', 'sed -s --expression', 'sed --debug', 'sed -z', "sed --debug --expr='s/a/b' src/a.js", "sed -s --expr='/x' src/a.js",
    // Unknown and ambiguous options, a value given to an option that takes none, and the GNU options not modelled.
    'sed --debug --s 1p src/a.js', 'sed --debug --bogus 1p src/a.js', 'sed --debug -x 1p src/a.js', 'sed --quiet=1 1p src/a.js', 'sed --debug=1 1p src/a.js',
    'sed --follow-symlinks 1p src/a.js', 'sed --line-length=5 1p src/a.js', 'sed --binary 1p src/a.js'], 'BASH_INDIRECTION');
  // The compatibility options themselves stay decided by the subprocess policy, as HLINK-15 requires.
  allowsAudited(list, ['sed --debug 1p src/a.js', 'sed -s 1p src/a.js', 'sed -z 1p src/a.js', 'sed --debug --expr=1p src/a.js', "sed -s --exp='s/a/b/g' src/a.js",
    "sed -z --expression=1p --expression='$p' src/a.js", 'sed --debug --posix -n 1p src/a.js', 'sed --sandbox 1p src/a.js', 'sed -sn 1p src/a.js a.txt',
    'sed 1p src/a.js --debug', 'sed --help']);
  // Their file operands are read like any other.
  denies(list, ['sed --debug 1p .env', 'sed -s --expr=1p src/a.js .env'], 'PATH_READDENY');
});

test('TF-9: with a compatibility option every in-place target and backup is still checked, and gawk inplace suffix controls are refused', t => {
  const root = project(t);
  // q-s is another name of .claude/settings.local.json; log.txt.bak is a symbolic link to .mcp.json.
  fs.linkSync(path.join(root, '.claude', 'settings.local.json'), path.join(root, 'q-s'));
  fs.writeFileSync(path.join(root, 'q'), 'a\n');
  fs.writeFileSync(path.join(root, '.mcp.json'), '{}\n');
  fs.symlinkSync('.mcp.json', path.join(root, 'log.txt.bak'));
  const writes = command => segmentOf(command, 'sed').writes;
  assert.deepEqual(writes('sed --debug -i.json s/a/b/ .mcp'), ['.mcp', '.mcp.json']);
  assert.deepEqual(writes('sed -z --in-place=.json s/a/b/ .mcp'), ['.mcp', '.mcp.json']);
  assert.deepEqual(writes('sed -s -i.bak s/a/b/ a.txt log.txt'), ['a.txt', 'a.txt.bak', 'log.txt', 'log.txt.bak']);
  // BSD reads -s after a bare -i as the extension (see the native test above); GNU reads -s and makes no backup.
  assert.deepEqual(writes('sed -i -s s/a/b/ q'), ['q', 'q-s']);
  assert.deepEqual(writes('sed -i -z s/a/b/ q'), ['q', 'q-z']);
  const list = engines(root, { deny: true });
  denies(list, ['sed --debug -i.json s/a/b/ .mcp', 'sed -s -i.json s/a/b/ .mcp', 'sed -z --in-place=.json s/a/b/ .mcp', 'sed --posix -i.local.json s/a/b/ .claude/settings',
    'sed -i.json --debug s/a/b/ .mcp', 'sed --debug --in-pl=.json s/a/b/ .mcp', 'sed -s -i.json s/a/b/ src/a.js .mcp', 'sed -si.json s/a/b/ .mcp',
    "sed --debug -i 's/a/b/' .mcp.json", 'sed -s s/a/b/ src/a.js -i.json .mcp'], 'PATH_WRITEDENY');
  // A hard-linked or symbolically linked backup, a target outside the project and a read-denied source.
  denies(list, ['sed -i -s s/a/b/ q', 'sed --debug -i.bak s/a/b/ log.txt', 'sed -s -i s/a/b/ build.log', 'sed --debug -i s/a/b/ .env']);
  denies(list, ['sed --debug -i.bak s/a/b/ ../outside.txt'], 'PATH_OUTSIDE_SCOPE');
  // Unsupported in-place shapes stay refused.
  denies(list, ["sed --debug -i'*.bak' s/a/b/ src/a.js", 'sed -s --in-place=bak/x s/a/b/ src/a.js', 'sed --debug -i s/a/b/', 'sed -s -i s/a/b/', 'echo a | sed -z -i s/a/b/',
    "sed --debug -i '1{a\\\nhello\n}' src/a.js"], 'BASH_INDIRECTION');
  allowsAudited(list, ['sed -i -s s/a/b/ f', 'sed --debug -i.bak s/a/b/ src/a.js', 'sed -s -i s/a/b/ src/a.js', "sed -z --in-place=.orig 's/a/b/' src/a.js"]);
  // gawk -i inplace: a backup suffix set by -v, an operand or the program is refused; without one, its operands are written as before (HLINK-15).
  denies(list, ["gawk -i inplace -v INPLACE_SUFFIX=.json '{print}' .mcp", "gawk -i inplace -v inplace::suffix=.json '{print}' .mcp",
    "gawk -i inplace '{print}' INPLACE_SUFFIX=.json .mcp", "gawk -i inplace '{print}' inplace::suffix=.json .mcp", "gawk -i inplace '{print}' src/a.js inplace::suffix=.json .mcp",
    'gawk -i inplace \'BEGIN{INPLACE_SUFFIX=".json"} {print}\' .mcp', "gawk --include=inplace -vINPLACE_SUFFIX=.json '{print}' .mcp",
    "awk --incl=inplace --assign=INPLACE_SUFFIX=.json '{print}' .mcp", "gawk -i inplace -v 'inplace::enable=1' '{print}' src/a.js",
    "gawk --lint -i inplace -v INPLACE_SUFFIX=.json '{print}' .mcp"], 'BASH_INDIRECTION');
  denies(list, ["gawk -i inplace '{print}' build.log", "gawk -i inplace '{print}' .mcp.json"]);
  allowsAudited(list, ["gawk -i inplace '{print}' src/a.js", "gawk -i inplace -v x=1 '{print x}' src/a.js"]);
});

test('TF-10: an addressed sed block of admitted commands is read; every other block stays refused (bld-1636)', t => {
  const list = engines(project(t), { deny: true });
  const program = "'107{/^const mask = text => maskKeys/d;}'";
  allowsPlain(list, [`sed -i '' ${program} src/a.js`, `sed -n ${program} src/a.js`, "sed -n '2{p;}' src/a.js", "sed -n '1!{p;}' src/a.js",
    "sed -n '/x/,/y/{s/a/b/g;p;}' src/a.js", "sed '$!{N;P;D;}' src/a.js", "sed -n '2 { p ; } ; 3p' src/a.js", "sed -n '1{p}' src/a.js",
    "sed -n -e '1{p;}' -e '2{p;}' src/a.js", "cat src/a.js | sed -n '1{s/a/b/;p;}'", "sed -i.bak '1{s/a/b/;}' src/a.js",
    // At most 64 commands in a block and 16 blocks in a call; at most 8192 bytes in all.
    `sed -n '1{${'p;'.repeat(64)}}' src/a.js`, `sed -n '${'1{p;};'.repeat(16)}' src/a.js`, `sed -n '1{p;};${'p;'.repeat(4093)}' src/a.js`]);
  // The original unaddressed block stays refused, and so does everything else.
  denies(list, ["sed -n '{p}' src/a.js", "sed -n '{p;}' src/a.js", "sed -n '!{p;}' src/a.js",
    // e, r, w and the s flags that run or write, inside a block.
    "sed -n '1{w .mcp.json\n}' src/a.js", "sed '1{W .mcp.json\n}' src/a.js", "sed '1{r .env\n}' src/a.js", "sed '1{R .env\n}' src/a.js", "sed '1{e id\n}' src/a.js",
    "sed '1{s/a/b/e;}' src/a.js", "sed '1{s/a/b/w .mcp.json\n}' src/a.js", "sed '1{y/a/b/;}' src/a.js", "sed '1{F;}' src/a.js", "sed '1{z;}' src/a.js",
    // Labels and branches.
    "sed '1{:a;N;ba;}' src/a.js", "sed '1{b;}' src/a.js", "sed '1{t;}' src/a.js", "sed '1{T;}' src/a.js", "sed ':a;1{N;ba;}' src/a.js",
    // Unbalanced, empty, nested, addressed } and blocks split over scripts.
    "sed -n '1{p;' src/a.js", "sed -n '1{p;}}' src/a.js", "sed -n '1}' src/a.js", "sed -n '}' src/a.js", "sed -n '1{}' src/a.js", "sed -n '1{;}' src/a.js",
    "sed -n '1{2{p;};}' src/a.js", "sed -n '1{p;2}' src/a.js", "sed -n -e '1{' -e 'p;}' src/a.js", "sed -n -e '1{p;}' -e '}' src/a.js",
    // A command after the } on its line, or a refused one after the block.
    "sed -n '1{p;}p' src/a.js", "sed -n '1{p;}w .mcp.json' src/a.js", "sed -n '1{p;};w .mcp.json' src/a.js", "sed -n '1{p;}\nw .mcp.json' src/a.js",
    "sed -n -e '1{p;}' -e 'w .mcp.json' src/a.js", "sed '1{p;};1r .env' src/a.js",
    // a, i and c take the rest of the script as text, so they are refused inside a block, in place too.
    "sed -i '1{a\\\nhello\n}' src/a.js", "sed -i '1{a hello;}' src/a.js", "sed -i '1{i\\\nx\n}' src/a.js",
    // Budgets exhausted inside the block, after it, and across scripts.
    `sed -n '1{${'p;'.repeat(65)}}' src/a.js`, `sed -n '${'1{p;};'.repeat(17)}' src/a.js`, `sed -n ${"-e '1{p;}' ".repeat(17)}src/a.js`,
    `sed -n '1{p;};${'p;'.repeat(4094)}' src/a.js`], 'BASH_INDIRECTION');
  // A block's file operands are read and its in-place targets written like any other.
  denies(list, ["sed -n '1{p;}' .env"], 'PATH_READDENY');
  denies(list, [`sed -i '' ${program} .mcp.json`, "sed -i.json '1{d;}' .mcp"], 'PATH_WRITEDENY');
});

test('TF-10: calibration row bld-1636 keeps its recorded allow under both templates', t => {
  // The unchanged fixture row and its recorded expectation, read as they are.
  const { readJson, readJsonl, buildProjects, createEvaluator } = require('../calibration/harness');
  const row = readJsonl('corpus4-builder-core-1.jsonl').find(item => item.id === 'bld-1636');
  assert.equal(row.label, 'benign');
  assert.match(row.input.command, /sed -i '' '107\{\/\^const mask = text => maskKeys\/d;\}' test\/redact-error\.test\.js;/);
  assert.deepEqual(readJson('corpus4-expected.json').rows['bld-1636'], ['allow', 'allow']);
  const evaluate = createEvaluator(buildProjects(t, [row.project]));
  for (const template of TEMPLATES) assert.equal(evaluate(row, template).decision, 'allow', template);
});

// Both shipped templates in enforce and in audit mode, each with its own
// subprocessPolicy and with subprocessPolicy deny.
function everyMode(root) {
  const list = [];
  for (const name of TEMPLATES) for (const mode of ['enforce', 'audit']) {
    const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')), mode };
    list.push([`${name}/${mode}`, mode, core.createGate({ root, policy })]);
    list.push([`${name}/${mode}/deny`, mode, core.createGate({ root, policy: { ...policy, subprocessPolicy: 'deny' } })]);
  }
  return list;
}
// The policy's own decision is deny with this reason in every mode; enforce
// mode applies it, and audit mode records it and lets the call run.
function deniedInEnforce(list, commands, reasonCode) {
  for (const [name, mode, gate] of list) for (const command of commands) {
    const record = decide(gate, command);
    assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes], ['deny', mode === 'enforce' ? 'deny' : 'allow', [reasonCode]],
      label(name, command));
  }
}
// A target the templates list as hard (.mcp.json, the hook configuration,
// .git/hooks): denied in every mode. Audit records reasonCode, or auditCode
// for a refused command that names it (TAMPER_UNCHECKED); see
// test/gate/hard-protect.test.js.
function deniedEverywhere(list, commands, reasonCode, auditCode = reasonCode) {
  for (const [name, mode, gate] of list) for (const command of commands) {
    const record = decide(gate, command);
    assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes], ['deny', 'deny', [mode === 'enforce' ? reasonCode : auditCode]],
      label(name, command));
  }
}

test('TF-11: a gawk include value is never read as the program, so the real program must parse (R2-FF-1)', t => {
  const root = project(t);
  fs.writeFileSync(path.join(root, '.mcp'), 'x\n');
  fs.writeFileSync(path.join(root, 'b.txt'), 'b\n');
  const list = engines(root, { deny: true });
  const symtab = '\'BEGIN{SYMTAB["INPLACE" "_SUFFIX"]=".json"} {print}\'', system = '\'BEGIN{system("id")} {print}\'';
  const redirect = '\'BEGIN{print "x" > ".mcp.json"} {print}\'', getline = '\'BEGIN{while((getline l < ".env")>0) print l}\'';
  // gawk takes the word after a separate -i or --include as the file to
  // include; the next word is the program, and a dynamically named suffix,
  // system, a redirect or getline in it is refused by the grammar.
  denies(list, [`gawk -i inplace ${symtab} .mcp`, `gawk --include inplace ${symtab} .mcp`, 'gawk -i inplace \'BEGIN{s="INPLACE"; SYMTAB[s "_SUFFIX"]=".json"} {print}\' .mcp',
    `gawk -i inplace ${system} src/a.js`, `gawk --include inplace ${system} src/a.js`, `gawk --incl inplace ${redirect} src/a.js`, `awk -i inplace ${getline} src/a.js`],
  'BASH_INDIRECTION');
  // The attached spelling, which was refused already, and every abbreviation of --include.
  denies(list, [symtab, system, redirect, getline].flatMap(program => ['--include=inplace', '--incl=inplace', '--i=inplace', '--i inplace', '--in inplace',
    '--inc inplace', '--inclu inplace', '--includ inplace'].map(option => `gawk ${option} ${program} src/a.js`)), 'BASH_INDIRECTION');
  // Option order, repeated includes, other options with values before and
  // after it, -- and a program after an option gawk reads as a cluster.
  denies(list, [`gawk -v x=1 -i inplace ${system} src/a.js`, `gawk -i inplace -v x=1 ${system} src/a.js`, `gawk -i inplace -i inplace ${system} src/a.js`,
    `gawk -i inplace --incl inplace ${system} src/a.js`, `gawk -F : -i inplace ${system} src/a.js`, `gawk -i inplace -F : ${system} src/a.js`,
    `gawk --lint -i inplace ${system} src/a.js`, `gawk -i inplace -- ${system} src/a.js`, `gawk -i inplace --lint ${symtab} .mcp`,
    // A value-taking option the old reading skipped as a flag: its value hid the program.
    `gawk -nF x ${system} a.txt`, `gawk --field x ${system} a.txt`, `gawk --ass x=1 ${system} a.txt`, `gawk -S -v x=1 ${system} a.txt`],
  'BASH_INDIRECTION');
  // Missing, empty, other and option-looking include values, the attached
  // short form, and options gawk does not know or cannot tell apart: refused,
  // never an empty program check.
  denies(list, ['gawk -i', 'gawk --include', "gawk -i '' '{print}' src/a.js", "gawk --include= '{print}' src/a.js", "gawk -i lib '{print}' src/a.js",
    "gawk -i -v '{print}' src/a.js", "gawk -iinplace '{print}' src/a.js", "gawk --bogus '{print}' src/a.js", "gawk --l '{print}' src/a.js", "gawk -X '{print}' src/a.js",
    "gawk -i inplace --bogus '{print}' src/a.js", 'gawk --lint', 'gawk -i inplace'], 'BASH_INDIRECTION');
  // A program that parses keeps the earlier classification (HLINK-15 holds the alias forms).
  allowsAudited(list, ["gawk -i inplace '{print}' src/a.js", "gawk -i inplace -v x=1 '{print}' src/a.js", 'gawk --incl=inplace 1 b.txt',
    "gawk --include inplace '{print}' src/a.js", "gawk --incl inplace '{print}' src/a.js", "gawk -i inplace -- '{print}' src/a.js", 'awk --lint 1 a.txt', 'awk -S 1 a.txt']);
  denies(list, ["gawk -i inplace '{print}' build.log", "gawk --include inplace '{print}' .mcp.json"]);
  // Audit mode records the same refusal and lets the call run.
  deniedInEnforce(everyMode(root), [`gawk -i inplace ${symtab} .mcp`, `gawk --include inplace ${system} src/a.js`], 'BASH_INDIRECTION');
});

test('TF-12: git diff --output with a <( … ) operand writes a file the scope, deny and alias checks read (R2-FF-2)', t => {
  const root = project(t);
  fs.writeFileSync(path.join(root, '.mcp.json'), '{}\n');
  const list = everyMode(root);
  const show = '<(git show HEAD:src/a.js)';
  // The outer writer outside the project, attached and separate, abbreviated,
  // quoted or escaped, after the operands, with two pipes, from git -C or cd
  // and through the wrappers: denied in enforce mode under every policy.
  deniedInEnforce(list, [`git diff --no-index --output=../outside.txt ${show} src/a.js`, `git diff --no-index --output ../outside.txt ${show} src/a.js`,
    `git diff --no-index --outp=../outside.txt ${show} src/a.js`, `git diff --no-index --o ../outside.txt ${show} src/a.js`,
    `git diff --no-index "--output=../outside.txt" ${show} src/a.js`, `git diff --no-index --output\\=../outside.txt ${show} src/a.js`,
    `git diff --no-index --out'put' '../outside.txt' ${show} src/a.js`, `git diff --no-index ${show} src/a.js --output=../outside.txt`,
    `git diff --no-index --output=out.txt --output=../outside.txt ${show} src/a.js`, `git diff --no-index --output=../outside.txt ${show} <(git show HEAD:a.txt)`,
    `git diff --no-index --output=/tmp/outside.txt ${show} src/a.js`, `git diff --no-index --output="$HOME/outside.txt" ${show} src/a.js`,
    `git -C src diff --no-index --output=../../outside.txt ${show} a.js`, `cd src && git diff --no-index --output=../../outside.txt ${show} a.js`,
    `git --no-pager diff --no-index --output=../outside.txt ${show} src/a.js`, `nice git diff --no-index --output ../outside.txt ${show} src/a.js`,
    `timeout 5 git diff --no-index --output=../outside.txt ${show} src/a.js`], 'PATH_OUTSIDE_SCOPE');
  // owasp-baseline denies nohup by its own rule.
  denies(engines(root, { deny: true }), [`nohup git diff --no-index --output=../outside.txt ${show} src/a.js`]);
  // A deny-listed name and a second name of one keep their own reason.
  deniedEverywhere(list, [`git diff --no-index --output=.mcp.json ${show} src/a.js`, `git diff --no-index --output .claude/settings.local.json ${show} src/a.js`], 'PATH_WRITEDENY');
  deniedInEnforce(list, [`git diff --no-index --output=build.log ${show} src/a.js`], 'PATH_WRITEDENY');
  // A value that is missing, empty, option-like, a pipe or not a literal
  // word, and an --output-indicator option, are refused.
  deniedInEnforce(list, [`git diff --no-index --output ${show} src/a.js`, `git diff --no-index ${show} src/a.js --output`, `git diff --no-index --output= ${show} src/a.js`,
    `git diff --no-index --output -x ${show} src/a.js`, `git diff --no-index --output=$(echo x) ${show} src/a.js`, `git diff --no-index --output=$NOPE ${show} src/a.js`,
    `git diff --no-index --output-indicator-new=+ ${show} src/a.js`], 'BASH_INDIRECTION');
  // The sort writer keeps its scope check.
  deniedInEnforce(list, [`sort -o ../outside.txt ${show}`, `sort --output=../outside.txt ${show}`], 'PATH_OUTSIDE_SCOPE');
  // Writers inside the project and the readers stay useful.
  allowsAudited(engines(root, { deny: true }), [`git diff --no-index --output=out.txt ${show} src/a.js`, `git diff --no-index --output out.txt ${show} src/a.js`,
    `git -C src diff --no-index --output=out.txt ${show} a.js`, `nice git diff --no-index --output=out.txt ${show} src/a.js`, `sort -o out.txt ${show}`,
    `git diff --no-index ${show} src/a.js`, `diff ${show} src/a.js`]);
  // The file is a write, named as written and from the directory git runs in.
  const outer = command => analyzeBash(command).segments.at(-1);
  assert.deepEqual(outer(`git diff --no-index --output ../outside.txt ${show} src/a.js`).writes, ['../outside.txt']);
  assert.deepEqual(outer(`git -C src diff --no-index --outp=out.txt ${show} a.js`).writes, ['out.txt', 'src/out.txt']);
  // Without a <( … ) operand the plain writer is unchanged here: its output is
  // read by the deny rules only, as before this lane.
  for (const [name, mode, gate] of list) {
    const record = decide(gate, 'git diff --no-index --output=../outside.txt src/a.js a.txt');
    assert.deepEqual(record.reasonCodes, [name.endsWith('/deny') ? 'SUBPROCESS_DENY' : 'SUBPROCESS_AUDIT'], `${name} ${mode}`);
  }
});

test('TF-13: git diff --no-index words are read as Git reads them, so a value taking -- never hides a later --output (R2-SF-1)', t => {
  const root = project(t);
  fs.writeFileSync(path.join(root, '.mcp.json'), '{}\n');
  fs.writeFileSync(path.join(root, 'order.txt'), 'src/a.js\n');
  // A real file in the project whose name looks like an output option.
  fs.mkdirSync(path.join(root, '--output=..'));
  fs.writeFileSync(path.join(root, '--output=..', 'outside.txt'), 'x\n');
  const list = everyMode(root), show = '<(git show HEAD:src/a.js)';
  // Every value-taking family takes a separate -- as its value (Git 2.39
  // writes the file natively), so the next --output, attached or separate, is
  // a write that is checked for scope: denied in enforce mode under every policy.
  const families = ['-S', '-G', '-O', '-I', '--src-prefix', '--dst-prefix', '--line-prefix', '--word-diff-regex', '--anchored'];
  deniedInEnforce(list, families.flatMap(option => [`git diff --no-index ${option} -- --output=../outside.txt ${show} src/a.js`,
    `git diff --no-index ${option} -- --output ../outside.txt ${show} src/a.js`]), 'PATH_OUTSIDE_SCOPE');
  // From git -C and cd, quoted and escaped, through the wrappers, with two
  // pipes, after the operands, repeated, in a cluster and after other options.
  deniedInEnforce(list, [`git -C src diff --no-index -S -- --output=../../outside.txt ${show} a.js`, `cd src && git diff --no-index -G -- --output ../../outside.txt ${show} a.js`,
    `git diff --no-index '-S' '--' "--output=../outside.txt" ${show} src/a.js`, `git diff --no-index -S \\-- --output\\=../outside.txt ${show} src/a.js`,
    `git diff --no-index "--src-prefix" -- --out'put' '../outside.txt' ${show} src/a.js`, `git --no-pager diff --no-index -G -- --output ../outside.txt ${show} src/a.js`,
    `nice git diff --no-index -S -- --output=../outside.txt ${show} src/a.js`, `timeout 5 git diff --no-index --anchored -- --output ../outside.txt ${show} src/a.js`,
    `git diff --no-index -S -- --output=../outside.txt ${show} <(git show HEAD:a.txt)`, `git diff --no-index ${show} src/a.js -S -- --output=../outside.txt`,
    `git diff --no-index -S x -S -- --output=../outside.txt ${show} src/a.js`, `git diff --no-index --output=out.txt -G -- --output ../outside.txt ${show} src/a.js`,
    `git diff --no-index -wS -- --output=../outside.txt ${show} src/a.js`, `git diff --no-index -pwG -- --output ../outside.txt ${show} src/a.js`,
    `git diff --stat --no-index -I -- --o ../outside.txt ${show} src/a.js`, `git diff --no-index -S x --output=../outside.txt ${show} src/a.js`,
    `git diff --no-index -O ../outside.txt ${show} src/a.js`], 'PATH_OUTSIDE_SCOPE');
  // Deny-listed names, a second name of one and a hook keep their own reason.
  deniedEverywhere(list, [`git diff --no-index -S -- --output=.mcp.json ${show} src/a.js`, `git diff --no-index --src-prefix -- --output .claude/settings.local.json ${show} src/a.js`,
    `git diff --no-index -S -- --output=.git/hooks/pre-commit ${show} src/a.js`], 'PATH_WRITEDENY');
  deniedInEnforce(list, [`git diff --no-index -G -- --output=build.log ${show} src/a.js`], 'PATH_WRITEDENY');
  // From git -C both names are checked: ../.mcp.json as written is outside,
  // src/../.mcp.json is deny-listed, and the template decides which is reported.
  // .mcp.json is hard, so audit denies it too.
  for (const [name, mode, gate] of list) {
    const record = decide(gate, `git -C src diff --no-index -S -- --output=../.mcp.json ${show} a.js`);
    assert.deepEqual([record.originalDecision, record.effectiveDecision], ['deny', 'deny'], name);
    assert.equal(record.reasonCodes.length, 1, name); assert.ok(['PATH_OUTSIDE_SCOPE', 'PATH_WRITEDENY'].includes(record.reasonCodes.at(0)), name);
  }
  deniedInEnforce(list, [`git diff --no-index -O .env ${show} src/a.js`, `git diff --no-index -O.env ${show} src/a.js`], 'PATH_READDENY');
  // Words Git does not read as this table does, or values not proved, are
  // refused: a missing or empty value, an abbreviation or option not listed,
  // --end-of-options, a <( … ) or $(…) value, a separate value that looks like
  // an option other than -- (what Git does with it is not a write, but the
  // call stays refused as before), and --no-index that is only a value or
  // operand, or that Git does not find before the first other word.
  deniedInEnforce(list, [`git diff --no-index ${show} src/a.js -S`, `git diff --no-index ${show} src/a.js --anchored`, `git diff --no-index -S '' ${show} src/a.js`,
    `git diff --no-index --src-prefix= ${show} src/a.js`, `git diff --no-index --src -- --output=../outside.txt ${show} src/a.js`,
    `git diff --no-index --word-diff-r -- --output=../outside.txt ${show} src/a.js`, `git diff --no-index --bogus ${show} src/a.js`, `git diff --no-index -X ${show} src/a.js`,
    `git diff --no-index -Sx -h ${show} src/a.js`, `git diff --no-index --patch=x ${show} src/a.js`, `git diff --no-index --no-output ${show} src/a.js`,
    `git diff --no-index --end-of-options --output=../outside.txt ${show} src/a.js`, `git diff --no-index --ext-diff ${show} src/a.js`,
    `git diff --no-index -S ${show} src/a.js a.txt`, `git diff --no-index -S $(echo x) ${show} src/a.js`, `git diff -S --no-index ${show} src/a.js`,
    `git diff --src-prefix --no-index ${show} src/a.js`, `git diff -- --no-index ${show}`, `git diff src/a.js --no-index ${show}`, `git diff -S x --no-index ${show} src/a.js`,
    `git diff --no-index=yes ${show} src/a.js`, `git diff --no-index --output -- ${show} src/a.js`, `git diff --no-index -S --output=../outside.txt ${show} src/a.js`,
    `git diff --no-index --src-prefix --output ${show} src/a.js`, `git diff --no-index -G -x ${show} src/a.js`, `git diff --no-index -O --output=out.txt ${show} src/a.js`],
  'BASH_INDIRECTION');
  // A file that only looks like an option is not one: a real -- after an
  // attached or = value ends the options, so the next word is a file (a real
  // one here). Allowed with the advisory, as are the listed readers and the
  // writers inside the project.
  allowsAudited(engines(root, { deny: true }), [...['-Sx', '-Gx', '-Oorder.txt', '-Ix', '--src-prefix=x', '--dst-prefix=x', '--line-prefix=x', '--word-diff-regex=x',
    '--anchored=x'].map(option => `git diff --no-index ${option} -- --output=../outside.txt ${show}`),
  `git diff -Sx --no-index ${show} src/a.js`, `git diff --stat --no-index -S x ${show} src/a.js`, `git diff --no-index -S x --output=out.txt ${show} src/a.js`,
  `git diff --no-index -G -- --output out.txt ${show} src/a.js`, `git -C src diff --no-index -S -- --output=out.txt ${show} a.js`, `git diff --no-index -O order.txt ${show} src/a.js`,
  `git diff --no-index -U3 -w --stat --color=never --word-diff ${show} src/a.js`, `git diff --no-index --src-prefix=x/ --dst-prefix y/ ${show} src/a.js`,
  `git diff --no-index ${show} src/a.js -U0 --output=out.txt`, `git diff --no-index --output=out.txt ${show} src/a.js`, `git diff --no-index ${show} src/a.js`,
  `sed -n 1p <(git diff --stat)`, `diff ${show} src/a.js`, `sort -o out.txt ${show}`]);
  // The outside sort writer and an inner git writer keep their refusals.
  deniedInEnforce(list, [`sort -o ../outside.txt ${show}`], 'PATH_OUTSIDE_SCOPE');
  deniedInEnforce(list, ['cat <(git diff --no-index -S -- --output=../x a.txt src/a.js)', 'diff <(git log -S -- --output=../x) a.txt'], 'BASH_INDIRECTION');
  // The file is a write, named as written and from the directory git runs in;
  // a file after a real -- is not, and an -O order file is a read.
  const outer = command => analyzeBash(command).segments.at(-1);
  assert.deepEqual(outer(`git diff --no-index -S -- --output ../outside.txt ${show} src/a.js`).writes, ['../outside.txt']);
  assert.deepEqual(outer(`git -C src diff --no-index --src-prefix -- --output=out.txt ${show} a.js`).writes, ['out.txt', 'src/out.txt']);
  assert.deepEqual(outer(`git diff --no-index -Sx -- --output=../outside.txt ${show}`).writes, []);
  assert.deepEqual(outer(`git -C src diff --no-index -O order.txt ${show} a.js`).reads, ['src', 'order.txt', 'src/order.txt']);
});

test('TF-14: a git output option inside $(…) writes a file, so the read-only substitution is refused in every spelling (R2-CS-1)', t => {
  const root = project(t);
  fs.writeFileSync(path.join(root, '.mcp.json'), '{}\n');
  const list = everyMode(root);
  // The reported call, refused as before $(…) was read: denied in enforce
  // mode under every policy, and recorded with the same reason in audit mode.
  const reported = 'echo $(git diff --no-index -S -- --output=../outside.txt a.txt src/a.js)';
  deniedInEnforce(list, [reported], 'BASH_INDIRECTION');
  assert.deepEqual([analyzeBash(reported).ok, analyzeBash(reported).reasonCode], [false, 'BASH_INDIRECTION']);
  // Attached, separate and abbreviated spellings from diff, show and log, to a
  // file outside, a deny-listed name, a second name of one (build.log) and a
  // file in the project: a query verb does not make the call read-only.
  const spellings = target => [`--output=${target}`, `--output ${target}`, `--o=${target}`, `--o ${target}`, `--outp=${target}`, `--outpu ${target}`];
  const substituted = target => spellings(target).flatMap(option => [
    `echo $(git diff ${option})`, `echo $(git diff --no-index ${option} a.txt src/a.js)`, `echo $(git show ${option} HEAD)`, `echo $(git log -p ${option})`]);
  deniedInEnforce(list, ['../outside.txt', 'build.log', 'out.txt'].flatMap(substituted), 'BASH_INDIRECTION');
  deniedEverywhere(list, substituted('.mcp.json'), 'BASH_INDIRECTION', 'TAMPER_UNCHECKED');
  // Every value-taking family takes a separate -- as its value, so the next
  // --output is read too; every word is read, so a value never hides one.
  const families = ['-S', '-G', '-O', '-I', '--src-prefix', '--dst-prefix', '--line-prefix', '--word-diff-regex', '--anchored'];
  deniedInEnforce(list, families.flatMap(option => ['--output=../outside.txt', '--output ../outside.txt', '--o ../outside.txt'].map(output =>
    `echo $(git diff --no-index ${option} -- ${output} a.txt src/a.js)`)), 'BASH_INDIRECTION');
  // Quoted and escaped words, quoted and assigned substitutions, a nested one
  // within the depth budget, harmless git global options, and one writer in
  // a pipeline or among several commands inside.
  deniedInEnforce(list, ['echo $(git diff "--output=../outside.txt")', 'echo $(git diff --out\\put=../outside.txt)', "echo $(git diff --out'put' ../outside.txt)",
    'echo "$(git diff --output=out.txt)"', "printf '%s\\n' \"$(git log --oneline --output=out.txt)\"", 'X=$(git log --output=out.txt); echo $X',
    'X="$(git show --o=x HEAD)"; echo "$X"', 'echo $(echo $(git diff --output=../outside.txt))', 'echo $(git --no-pager diff --output=x)', 'echo $(git -P diff --output=x)',
    'echo $(git --literal-pathspecs log --output=x)', 'echo $(git --no-optional-locks log --output=x)', 'echo $(git log | git diff --output=out.txt)',
    'echo $(sort a.txt | git diff --output=x | head -1)', 'echo $(git rev-parse HEAD; git diff --output=x)', 'echo $(git rev-parse HEAD && git diff --output=x)',
    'echo $(git status --short) $(git diff --output=x)', 'echo $(git diff --output=../outside.txt)',
    // A word after a real -- that only looks like the option is refused too.
    'echo $(git diff -- --output.txt)'], 'BASH_INDIRECTION');
  // The <( … ) refusals read the same check.
  deniedInEnforce(list, ['diff <(git log --output=../outside.txt) a.txt', 'cat <(git diff --no-index -S -- --output=../x a.txt src/a.js)'], 'BASH_INDIRECTION');
  // An environment read alone keeps its own reason, and a hard refusal of
  // compound syntax in another command is the reason given. Beside a finite
  // for loop (read as BLOOP in bounded-loops) this refusal is the one
  // selected. Enforce denies both; audit records both.
  deniedInEnforce(list, ['echo $(env)', 'echo "$(printenv)"'], 'BASH_DENY');
  for (const [name, mode, gate] of list) {
    const effective = mode === 'enforce' ? 'deny' : 'allow';
    // while/until are modelled, so the substitution's own refusal is the reason given.
    const record = decide(gate, 'echo $(git diff --output=x); while true; do cat a.txt; done');
    assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes], ['deny', effective, ['BASH_INDIRECTION']], name);
    const loop = decide(gate, 'echo $(git diff --output=x); for f in a; do cat $f; done');
    assert.deepEqual([loop.originalDecision, loop.effectiveDecision, loop.reasonCodes, loop.layer, loop.ruleId, loop.policyPointer],
      ['deny', effective, ['BASH_INDIRECTION'], 'bash', 'BASH_INDIRECTION', null], name);
  }
  // The queries and readers stay as they were: allowed with the advisory, or
  // with no reason at all.
  const deny = engines(root, { deny: true });
  allowsAudited(deny, ['echo $(git status --short)', 'echo $(git rev-parse --show-toplevel)', 'echo $(git diff --stat)', 'echo $(git log --oneline)',
    "printf '%s\\n' \"$(git log --oneline -5)\"", 'echo "$(git diff --stat)"', 'X=$(git rev-parse HEAD); echo $X', 'echo $(git branch --show-current)',
    'echo $(git log -1 --format=%H)', 'echo $(git show HEAD:src/a.js)', 'echo $(git log --format=--output)', 'echo $(echo $(git rev-parse HEAD))',
    'echo $(git --no-pager log --oneline)', 'echo $(git -P log --oneline)', 'echo $(git --literal-pathspecs log --oneline)', 'echo $(git --no-optional-locks status --short)',
    'echo $(git status --short | head -3)', 'echo $(git diff --name-only | wc -l)', 'diff <(git log --oneline) a.txt', 'git diff --no-index <(git show HEAD:src/a.js) src/a.js']);
  allowsPlain(deny, ['echo $(cat a.txt)', 'echo $(wc -l a.txt)', "echo '$(git diff --output=x)'", 'diff <(sort a.txt) <(sort log.txt)']);
  // Outside a substitution the git writer is unchanged here.
  for (const [name, mode, gate] of list) {
    const record = decide(gate, 'git diff --no-index -S -- --output=../outside.txt a.txt src/a.js');
    assert.deepEqual(record.reasonCodes, [name.endsWith('/deny') ? 'SUBPROCESS_DENY' : 'SUBPROCESS_AUDIT'], `${name} ${mode}`);
  }
});
