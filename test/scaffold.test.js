// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn, spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

function readJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function readText(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function runCheck(rel) {
  return execFileSync('node', [path.join(ROOT, rel)], { encoding: 'utf8', cwd: ROOT });
}

test('required scaffold files exist', () => {
  const required = [
    'LICENSE',
    'LICENSES/Apache-2.0.txt',
    'examples/LICENSE',
    'policies/LICENSE',
    'COMMERCIAL-LICENSE.md',
    'NOTICE',
    'CLA.md',
    'README.md',
    'CONTRIBUTING.md',
    'SECURITY.md',
    'CODE_OF_CONDUCT.md',
    'CHANGELOG.md',
    'PROVENANCE.md',
    'package.json',
    'package-lock.json',
    '.npmrc',
    '.gitignore',
    '.github/CODEOWNERS',
    '.github/dependabot.yml',
    '.github/PULL_REQUEST_TEMPLATE.md',
    '.github/workflows/ci.yml',
    '.github/workflows/scrub-check.yml',
    '.github/workflows/secret-scan.yml',
    '.github/workflows/license-header.yml',
    '.gitleaks.toml',
  ];
  for (const rel of required) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `missing ${rel}`);
  }
});

test('package.json carries approved branding and no fake product surface', () => {
  const pkg = readJson('package.json');
  assert.equal(pkg.name, '@yadriworks/secvelope-workspace');
  assert.equal(pkg.private, true);
  assert.equal(pkg.version, '0.0.0');
  assert.equal(pkg.license, 'SEE LICENSE IN LICENSE');
  assert.equal(pkg.engines.node, '>=22.14.0');
  assert.equal(pkg.bin, undefined);
  assert.equal(pkg.exports, undefined);
  assert.equal(pkg.dependencies && Object.keys(pkg.dependencies).length, 0);
  assert.ok(!Object.prototype.hasOwnProperty.call(pkg.scripts || {}, 'postinstall'));
});

test('README states actual kernel scope and qualification boundary', () => {
  const readme = readText('README.md');
  assert.match(readme, /kernel availability is checked at launch/i);
  assert.match(readme, /does not isolate native macOS/i);
  assert.doesNotMatch(readme, /release workflow/i);
});

// The first-screen Denied / Let through table for the default claude-code template, read row by row.
function readmeTableRow(label) {
  const row = readText('README.md').split('\n').find(line => line.startsWith(`| **${label}** |`));
  assert.ok(row, `README has a ${label} row`);
  return row;
}

test('README Let through row carries the whole-project search limit and the Denied row names .git internals', () => {
  const template = readJson('packages/cli/lib/templates/claude-code.json');
  const letThrough = readmeTableRow('Let through');
  const denied = readmeTableRow('Denied');
  // A whole-project Grep is refused while an unignored secret file is present, so an unqualified
  // "reading and writing inside the project" overstates what the gate lets through.
  assert.doesNotMatch(letThrough, /Reading and writing inside the project\./);
  assert.match(letThrough, /most files in the project/);
  assert.match(letThrough, /searches of folders that hold no secret files/);
  assert.match(letThrough, /whole-project search is refused while an unignored secret file such as `\.env` is present/);
  assert.match(letThrough, /Known limits/);
  // Writes under .git/ (for example .git/hooks/pre-commit) are denied by the template.
  assert.ok(template.dataAccess.writeDeny.includes('**/.git/**'));
  assert.match(denied, /`\.git` internals/);
});

test('README table: shell commands the template denies are in the Denied row, and Let through says only other commands run', () => {
  const deny = readJson('packages/cli/lib/templates/claude-code.json').toolActions.bash.deny;
  const letThrough = readmeTableRow('Let through');
  const denied = readmeTableRow('Denied');
  // subprocessPolicy: audit describes what an allowed command does once it runs, not every shell command.
  assert.doesNotMatch(letThrough, /Subprocess commands are recorded, not blocked/);
  assert.match(letThrough, /Other shell commands run and are recorded; what they do once running is not checked\./);
  for (const [pattern, shown] of [['sudo *', '`sudo`'], ['printenv*', '`printenv`'], ['env', '`env`'], ['curl* --upload-file*', '`curl --upload-file`'], ['scp *', '`scp`'], ['nc *', '`nc`'], ['git config * *', '`git config`'], ['secvelope *', '`secvelope` itself']]) {
    assert.ok(deny.includes(pattern), pattern);
    assert.ok(denied.includes(shown), `Denied row names ${shown}`);
  }
});

// The SIGUSR1 check reads a stated set of forms and denies numeric forms it
// cannot read with certainty. The README, the changelog and the SIG-1 title
// describe those forms rather than claiming every spelling.
test('README and CHANGELOG describe the SIGUSR1 forms the gate reads, without claiming every spelling', () => {
  const denied = readmeTableRow('Denied');
  const changelog = readText('CHANGELOG.md');
  const title = /test\('SIG-1: [^']*'/.exec(readText('test/gate/command-matching.test.js'));
  assert.ok(title, 'SIG-1 has a title');
  for (const [name, text] of [['README Denied row', denied], ['CHANGELOG', changelog], ['SIG-1 title', title.at(0)]])
    assert.doesNotMatch(text, /\b(?:any|every) spelling/i, name);
  // The Denied row names the padded, signed and wrapping numbers and the fail-closed rule.
  assert.match(denied, /`kill -00030`/);
  assert.match(denied, /`kill -\+30`/);
  assert.match(denied, /`kill -4294967326`/);
  assert.match(denied, /any other numeric signal that is not a plain number from 0 to 999/);
  // The changelog lists how a number is read and what fails closed, and that a
  // compound-command keyword does not hide the command after it (the compound
  // syntax is refused hard).
  assert.match(changelog, /modulo 2\^32/);
  assert.match(changelog, /0 or 1-999 without leading zeros/);
  assert.match(changelog, /`RTMIN\+-24`/);
  assert.match(changelog, /`if true; then kill -USR1 1; fi`/);
  // Only the signal operand is read: both say a process-group target is not a
  // signal and name the signal senders that are not parsed.
  for (const [name, text] of [['README Denied row', denied], ['CHANGELOG', changelog]]) {
    assert.match(text, /`kill -TERM -48213`/, name);
    for (const sender of ['`timeout -s', '`launchctl kill`', '`skill`', '`awk`']) assert.ok(text.includes(sender), `${name} names ${sender}`);
  }
  assert.match(denied, /read from the signal operand only/);
  assert.match(denied, /are not parsed by the SIGUSR1 check/);
  // kill's signal is given only by a word the tools accept as a signal, so a
  // -N after an attached option value (-q5) is still read; both say so, and
  // name the procps `kill -- -N` form that is not parsed.
  assert.doesNotMatch(changelog, /a `-N` after a flag that gives no signal/);
  assert.match(changelog, /a known signal name \(any case,\s+with or without\s+`SIG`\), a number from 0 to 64, or\s+`RTMIN`\/`RTMAX`\s+in\s+plain form/);
  for (const [name, text] of [['README Denied row', denied], ['CHANGELOG', changelog]]) {
    assert.match(text, /`kill -q5 -10 1234`/, name);
    assert.match(text, /`\/bin\/kill -- -10 PID`/, name);
  }
  for (const form of ['`kill --sig USR1 1`', '`killall -sig USR1 node`', '`kill --timeout MS SIGNAL`', '`pkill -- -USR1 node`'])
    assert.ok(changelog.includes(form), `CHANGELOG names ${form}`);
  // The layers: 3 and 4 apply only to the five commands, and sudo is not unwrapped.
  assert.doesNotMatch(changelog, /each of which applies\s+to every command/);
  assert.match(changelog, /Layers 1 and 2 apply\s+to every command; layers 3 and 4 apply only to `kill`, `pkill`, `killall`,\s+`ps` and `sysctl`/);
  assert.match(changelog, /`sudo` is not unwrapped/);
});

test('license content and all active CI contracts are checked', () => {
  runCheck('scripts/check-headers.js');
  runCheck('scripts/check-scaffold.js');
});

// License split: engine and CLI are LicenseRef-Secvelope-Personal-1.0; examples/ and policies/ are Apache-2.0.
const APACHE_TEXT_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30';
const sha256 = text => require('node:crypto').createHash('sha256').update(text).digest('hex');
function trackedFiles() {
  return execFileSync('git', ['-C', ROOT, 'ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean);
}
function spdxIds(rel) {
  const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  return [...text.matchAll(/^(?:#|\/\/|<!--) SPDX-License-Identifier: (\S+)/gm)].map(m => m[1]);
}

test('LICENSE-SPLIT-1: examples/ and policies/ carry the verbatim Apache License 2.0 text', () => {
  for (const rel of ['examples/LICENSE', 'policies/LICENSE', 'LICENSES/Apache-2.0.txt'])
    assert.equal(sha256(readText(rel)), APACHE_TEXT_SHA256, `${rel} is the verbatim Apache-2.0 text`);
});

test('LICENSE-SPLIT-2: SPDX identifiers are Apache-2.0 exactly under examples/ and policies/, LicenseRef-Secvelope-Personal-1.0 elsewhere', () => {
  let apache = 0;
  for (const rel of trackedFiles()) {
    if (/^test\/calibration\/fixtures\//.test(rel) || !fs.statSync(path.join(ROOT, rel)).isFile()) continue;
    const want = /^(?:examples|policies)\//.test(rel) ? 'Apache-2.0' : 'LicenseRef-Secvelope-Personal-1.0';
    for (const id of spdxIds(rel)) {
      assert.equal(id, want, `${rel} names ${want}`);
      if (want === 'Apache-2.0') apache += 1;
    }
  }
  assert.ok(apache >= 6, `the example adapters carry Apache-2.0 headers (found ${apache})`);
});

test('LICENSE-SPLIT-3: check-headers.js accepts Apache-2.0 only inside examples/ and policies/', t => {
  const { checkHeaders } = require('../scripts/check-headers.js');
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-license-split-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = (rel, text) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  };
  for (const rel of ['package.json', 'LICENSE', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'examples/LICENSE', 'policies/LICENSE', 'LICENSES/Apache-2.0.txt'])
    write(rel, readText(rel));
  const header = (prefix, id) => `${prefix} SPDX-License-Identifier: ${id}\n${prefix} SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.\n`;
  const files = {
    'packages/core/a.js': header('//', 'LicenseRef-Secvelope-Personal-1.0'),
    'examples/python/a.py': '#!/usr/bin/env python3\n' + header('#', 'Apache-2.0'),
    'examples/kubernetes/Dockerfile': header('#', 'Apache-2.0') + 'FROM scratch\n',
    'policies/templates/a.json': '{}\n',
  };
  for (const [rel, text] of Object.entries(files)) write(rel, text);
  execFileSync('git', ['init', '-q', dir]);
  const stage = () => execFileSync('git', ['-C', dir, 'add', '-A']);
  stage();
  assert.deepEqual(checkHeaders(dir), [], 'the split tree passes');

  const failsOn = (rel, text, rule) => {
    const before = fs.readFileSync(path.join(dir, rel), 'utf8');
    write(rel, text); stage();
    const found = checkHeaders(dir);
    write(rel, before); stage();
    assert.ok(found.some(v => v.rule === rule), `${rel}: ${rule} (got ${JSON.stringify(found)})`);
  };
  failsOn('packages/core/a.js', header('//', 'Apache-2.0'), 'missing-or-misplaced-spdx-header');
  failsOn('examples/python/a.py', '#!/usr/bin/env python3\n' + header('#', 'LicenseRef-Secvelope-Personal-1.0'), 'missing-or-misplaced-spdx-header');
  failsOn('examples/python/a.py', '#!/usr/bin/env python3\n' + header('#', 'Apache-2.0 OR MIT'), 'missing-or-misplaced-spdx-header');
  failsOn('examples/kubernetes/Dockerfile', header('#', 'LicenseRef-Secvelope-Personal-1.0') + 'FROM scratch\n', 'wrong-spdx-identifier');
  failsOn('policies/LICENSE', readText('policies/LICENSE').replace('Version 2.0', 'Version 2.1'), 'unexpected-license-text');
  fs.rmSync(path.join(dir, 'examples/LICENSE')); stage();
  assert.ok(checkHeaders(dir).some(v => v.rule === 'missing-required-file'), 'a missing examples/LICENSE fails');
});

test('check-scaffold.js passes', () => {
  runCheck('scripts/check-scaffold.js');
});

test('check-identity.js passes', () => {
  runCheck('scripts/check-identity.js');
});

test('check-headers.js passes', () => {
  runCheck('scripts/check-headers.js');
});

test('check-scrub.js passes', () => {
  runCheck('scripts/check-scrub.js');
});

test('check-require-graph.js passes', () => {
  runCheck('scripts/check-require-graph.js');
});

// Review r2, must-fix: the no-leak check is its own step, chained with && after
// the whole `node --test` run. As a file inside that run it ran concurrently
// with the suites it was meant to check, and passed while 11 services leaked.
test('the no-leak check runs as its own step after the whole node --test run, never as one of its files', () => {
  const script = readJson('package.json').scripts.test;
  const match = /^node scripts\/run-tests\.js ((?:test\/[\w/.-]+\.test\.js ?)+)$/.exec(script);
  assert.ok(match, script);
  assert.deepEqual(match[1].trim().split(' ').filter(file => /leak/.test(file)), []);
  assert.equal(fs.existsSync(path.join(ROOT, 'test/cli/no-leak.test.js')), false);
});

// The check runs after a failing node --test run as well (a leak in a failing
// run is still reported), and the script keeps the test run's exit code.
test('the no-leak check runs even when node --test fails, and the test exit code is kept', t => {
  const { runSuite } = require('../scripts/run-tests');
  const tmp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-noleak-chain-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const calls = [];
  const status = runSuite(['-e', 'process.exit(3)'], (exe, args) => {
    const result = spawnSync(exe, args, { cwd: ROOT, encoding: 'utf8', env: { ...process.env, TMPDIR: tmp, TEMP: tmp, TMP: tmp } });
    calls.push(result);
    return result;
  });
  assert.equal(calls.length, 2);
  assert.match(calls.at(1).stdout, /no-leak: ok/);
  assert.equal(status, 3);
  assert.equal(runSuite(['--test'], (_exe, args) => ({ status: args.includes('--test') ? 0 : 1 })), 1);
});

function fakeServe(t, project) {
  // Shaped like the real service in `ps`: <node> ... <bin>/secvelope.cjs serve --project <dir>.
  const child = spawn(process.execPath, ['-e', "process.stdout.write('ready'); setInterval(() => {}, 1000);", '--',
    path.join(path.dirname(project), 'bin', 'secvelope.cjs'), 'serve', '--project', project], { stdio: ['ignore', 'pipe', 'ignore'] });
  const exited = new Promise(resolve => child.once('exit', resolve));
  const ready = new Promise(resolve => child.stdout.once('data', resolve));
  t.after(async () => { child.kill('SIGKILL'); await exited; });
  return { child, exited, ready };
}
test('scripts/check-no-leak.js names a leaked serve under its temp root only, and passes once it is gone', async t => {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-noleak-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const leaked = fakeServe(t, path.join(root, 'fixture'));
  // A sibling directory sharing the temp root's name as a prefix is not under it.
  const sibling = fakeServe(t, path.join(`${root}-sibling`, 'fixture'));
  await Promise.all([leaked.ready, sibling.ready]);
  const check = () => spawnSync(process.execPath, [path.join(ROOT, 'scripts/check-no-leak.js'), '--settle-ms=0'],
    { encoding: 'utf8', env: { ...process.env, TMPDIR: root, TEMP: root, TMP: root } });
  const failing = check();
  assert.equal(failing.status, 1, failing.stdout + failing.stderr);
  assert.match(failing.stderr, new RegExp(`^ {2}${leaked.child.pid} `, 'm'));
  assert.doesNotMatch(failing.stderr, new RegExp(`^ {2}${sibling.child.pid} `, 'm'));
  assert.match(failing.stderr, new RegExp(`Next: stop them \\(kill ${leaked.child.pid}\\)`));
  leaked.child.kill('SIGTERM');
  await leaked.exited;
  const passing = check();
  assert.equal(passing.status, 0, passing.stdout + passing.stderr);
  assert.match(passing.stdout, /no-leak: ok/);
});
