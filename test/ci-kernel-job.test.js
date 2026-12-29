// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { posixBash } = require('./posix-shell');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// The kernel job is the only place the live kernel, CLI run and self-test
// canary tests run for real. These cases pin its test set and execute its own
// skip guard against real node:test TAP, so a skipped or failing live test can
// never leave the job green.
const ROOT = path.resolve(__dirname, '..');
const WORKFLOW = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
const REGISTER = 'Register the pinned procfs adapter with Docker';
const PREPARE = 'Prepare kernel compiler and workload images';
const RUN = 'Run real kernel syscall, CLI run and self-test tests';
const GUARD = 'Fail on any skipped, cancelled or failing test';
const SCORECARD = 'Print offline defensive scorecard';
const LIVE_FILES = 'test/kernel.test.js test/cli/events.test.js test/cli/selftest.test.js';

// From the exact two-space job key through the next two-space job key or EOF.
function jobLines(text, name) {
  const lines = text.split(/\r?\n/);
  const start = lines.indexOf(`  ${name}:`);
  if (start < 0) return [];
  const rest = lines.slice(start + 1);
  const end = rest.findIndex(line => /^ {2}[^\s#]/.test(line));
  return [lines.at(start), ...(end < 0 ? rest : rest.slice(0, end))];
}

// The named step's `run: |` script, without its ten-space indent, ending in one newline.
function stepScript(lines, stepName) {
  const start = lines.indexOf(`      - name: ${stepName}`);
  if (start < 0) return null;
  const script = [];
  let inRun = false;
  for (const line of lines.slice(start + 1)) {
    if (line.startsWith('      - ')) break;
    if (!inRun) { inRun = line === '        run: |'; continue; }
    if (line !== '' && !line.startsWith(' '.repeat(10))) break;
    script.push(line.slice(10));
  }
  if (!inRun) return null;
  while (script.length > 0 && script.at(-1) === '') script.pop();
  return script.join('\n') + '\n';
}

function runScript(script, runnerTemp) {
  return spawnSync(posixBash, ['--noprofile', '--norc', '-e', '-c', script],
    { env: { PATH: process.env.PATH, RUNNER_TEMP: runnerTemp }, encoding: 'utf8', timeout: 30000 });
}

// A real top-level node:test run writing TAP where the job writes it. An empty
// source list passes no file, so Node discovers zero tests.
function nodeTap(dir, sources) {
  const files = [];
  for (const [name, source] of Object.entries(sources)) {
    fs.writeFileSync(path.join(dir, name), source);
    files.push(name);
  }
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const destination = path.join(dir, 'kernel-live.tap');
  const result = spawnSync(process.execPath, ['--test', '--test-reporter=tap', `--test-reporter-destination=${destination}`, ...files],
    { cwd: dir, env, encoding: 'utf8', timeout: 60000 });
  return { tap: fs.existsSync(destination) ? fs.readFileSync(destination, 'utf8') : '', status: result.status };
}

function freshDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-ci-job-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function guardScript() {
  const guard = stepScript(jobLines(WORKFLOW, 'kernel'), GUARD);
  assert.ok(guard, `the kernel job has a "${GUARD}" step with a run script`);
  return guard;
}

// The TAP file the guard reads, taken from the guard's own first line.
function guardInput(guard, runnerTemp) {
  const match = /^tap="\$RUNNER_TEMP\/([^"/]+)"$/.exec(guard.split(/\r?\n/).at(0));
  assert.ok(match, 'the guard names its TAP file under RUNNER_TEMP');
  const [, name] = match;
  return path.join(runnerTemp, name);
}

// A fixture's real TAP, checked to be exactly the bytes the guard will read, so
// a verdict can never come from a missing or different file.
function generate(t, guard, sources) {
  const dir = freshDir(t);
  const { tap, status } = nodeTap(dir, sources);
  const input = guardInput(guard, dir);
  assert.ok(fs.existsSync(input), `the guard input ${path.basename(input)} was written`);
  assert.equal(fs.readFileSync(input, 'utf8'), tap, 'the guard reads exactly the generated TAP');
  assert.match(tap, /^# tests \d+$/m, 'the generated TAP has a summary');
  return { dir, tap, status };
}

const HEADER = "'use strict';\nconst test = require('node:test');\n";

test('CIK-1: the kernel job runs the library, CLI events and self-test live tests, then guards their TAP', () => {
  const lines = jobLines(WORKFLOW, 'kernel');
  assert.ok(lines.length > 0, 'the workflow has a kernel job');
  const steps = lines.filter(line => line.startsWith('      - name: ')).map(line => line.slice('      - name: '.length));
  assert.deepEqual(steps, ['Checkout', 'Setup Node', 'Verify native Linux runner and Docker backend', REGISTER, 'Install dependencies', PREPARE, RUN, GUARD, SCORECARD]);
  assert.ok(lines.includes('    timeout-minutes: 20'));
  const strategy = lines.slice(lines.indexOf('    strategy:'), lines.indexOf('    steps:'));
  assert.deepEqual(strategy, [
    '    strategy:',
    '      fail-fast: false',
    '      matrix:',
    '        include:',
    '          - os: ubuntu-24.04',
    '            arch: x64',
    '          - os: ubuntu-24.04-arm',
    '            arch: arm64',
  ]);
  assert.ok(lines.includes(`          node -e "if (process.platform !== 'linux' || process.arch !== process.env.EXPECTED_ARCH || process.getuid() === 0) process.exit(1)"`));
  assert.deepEqual(lines.filter(line => /^\s*(?:-\s+)?uses:/.test(line)), [
    '        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1',
    '        uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0',
  ]);
  for (const line of lines) {
    assert.doesNotMatch(line, /^\s+(?:-\s+)?if:/);
    assert.doesNotMatch(line, /continue-on-error/);
    assert.doesNotMatch(line, /--privileged/);
  }
  const registration = stepScript(lines, REGISTER);
  assert.ok(registration);
  const outside = lines.join('\n').replace(registration.trimEnd().split('\n').map(line => '          ' + line).join('\n'), '');
  assert.doesNotMatch(outside, /\bsudo\b/);
  assert.deepEqual(registration.split('\n').filter(line => /\bsudo\b/.test(line)), [
    'sudo install -D -o root -g root -m 0755 packages/cli/lib/secvelope-runc.py "$adapter"',
    'if sudo test -f "$config"; then sudo cat "$config"; else echo \'{}\'; fi |',
    'sudo dockerd --validate --config-file "$candidate"',
    'sudo install -D -o root -g root -m 0600 "$candidate" "$config"',
    'sudo systemctl reload docker',
  ]);
  const digest = require('node:crypto').createHash('sha256').update(fs.readFileSync(path.join(ROOT, 'packages/cli/lib/secvelope-runc.py'))).digest('hex');
  assert.ok(registration.includes('digest=' + digest + '\n'));
  assert.match(registration, /^adapter=\/usr\/libexec\/secvelope-runc$/m);
  assert.match(registration, /sha256sum --check -[\s\S]*dockerd --validate[\s\S]*systemctl reload docker[\s\S]*docker info/);
  assert.match(registration, /\.\["secvelope-runc"\]\.path == \$path/);
  assert.match(registration, /exit 1\n$/);

  const prepare = stepScript(lines, PREPARE);
  assert.ok(prepare, 'the prepare step has a run script');
  assert.equal(prepare.split(/\r?\n/).at(0), 'uname -r');
  assert.equal(prepare.split(/\r?\n/).at(1), 'bash scripts/stage-ci-native.sh');
  assert.ok(lines.includes('      SECVELOPE_BACKEND: container'));
  assert.ok(prepare.split(/\r?\n/).includes('node packages/cli/bin/secvelope.cjs setup --json > "$RUNNER_TEMP/kernel-setup.json"'));

  const run = stepScript(lines, RUN);
  assert.ok(run, 'the run step has a run script');
  const command = run.replace(/\\\n\s*/g, ' ');
  assert.equal(command.split(/\r?\n/).length, 2, 'the run script is one command');
  assert.ok(command.startsWith('SECVELOPE_KERNEL_TEST=1 node --test '), command);
  assert.ok(command.includes(' --test-reporter=spec --test-reporter-destination=stdout '), command);
  assert.ok(command.includes(' --test-reporter=tap --test-reporter-destination="$RUNNER_TEMP/kernel-live.tap" '), command);
  assert.ok(command.endsWith(` ${LIVE_FILES}\n`), command);
  assert.equal(command.split(' test/').length, 4, 'exactly three test files');

  assert.equal(guardScript().split(/\r?\n/).at(0), 'tap="$RUNNER_TEMP/kernel-live.tap"');
  assert.equal(WORKFLOW.split('SECVELOPE_KERNEL_TEST').length, 2, 'the live flag appears once in the workflow');
});

test('CIK-2: the guard passes a clean real TAP run with a todo, an escaped skip title and a misleading counter', t => {
  const guard = guardScript();
  const { dir, tap } = generate(t, guard, {
    'a.test.js': HEADER + [
      "test('passes', () => {});",
      "test.todo('placeholder');",
      "test('a title naming # SKIP still passes', () => {});",
      "test('prints a counter', () => { console.log('skipped 3'); });",
    ].join('\n') + '\n',
    'b.test.js': HEADER + "test('outer', async t => { await t.test('inner', () => {}); });\n",
  });
  assert.match(tap, /^ok \d+ - a title naming \\# SKIP still passes$/m);
  const result = runScript(guard, dir);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /^# skipped 0$/m);
  assert.match(result.stdout, /^# todo 1$/m);
});

test('CIK-3: the guard fails every skipped, cancelled, failing, empty or missing TAP run', async t => {
  const guard = guardScript();
  // The guard prints the summary counters it read, then any rejected record.
  const rejects = (dir, label) => {
    const result = runScript(guard, dir);
    assert.notEqual(result.status, 0, `${label}: ${result.stdout}${result.stderr}`);
    return result.stdout;
  };

  // Each skip leaves node at exit 0 with no failure, so only the skip rules can reject it.
  const skips = [
    ['skip: true', "test('skipped', { skip: true }, () => {});", [/^ok 1 - skipped # SKIP$/m]],
    ['prepared-runtime skip reason', "test('live', { skip: 'needs the prepared kernel runtime (SECVELOPE_KERNEL_TEST=1)' }, () => {});",
      [/^ok 1 - live # SKIP needs the prepared kernel runtime \(SECVELOPE_KERNEL_TEST=1\)$/m]],
    ['t.skip in the body', "test('skips itself', t => { t.skip('reason'); });", [/^ok 1 - skips itself # SKIP reason$/m]],
    ['skipped subtest in a passing test', "test('outer', async t => { await t.test('inner', { skip: true }, () => {}); });",
      [/^ {4}ok 1 - inner # SKIP$/m, /^ok 1 - outer$/m]],
  ];
  for (const [label, source, records] of skips) {
    await t.test(label, st => {
      const { dir, tap, status } = generate(st, guard, { 'a.test.js': HEADER + source + '\n' });
      assert.equal(status, 0, `node exits 0 for ${label}`);
      assert.match(tap, /^# fail 0$/m);
      assert.match(tap, /^# skipped 1$/m);
      assert.doesNotMatch(tap, /^ *not ok /m);
      for (const record of records) assert.match(tap, record);
      assert.match(rejects(dir, label), /^# skipped 1$/m);
    });
  }

  await t.test('failing test', st => {
    const { dir, tap, status } = generate(st, guard, { 'a.test.js': HEADER + "test('fails', () => { throw new Error('boom'); });\n" });
    assert.equal(status, 1);
    assert.match(tap, /^# fail 1$/m);
    assert.match(tap, /^not ok 1 - fails$/m);
    assert.match(rejects(dir, 'failing test'), /^# fail 1$/m);
  });

  await t.test('failing todo', st => {
    const { dir, tap, status } = generate(st, guard, { 'a.test.js': HEADER + "test('fails', { todo: true }, () => { throw new Error('boom'); });\n" });
    assert.equal(status, 0, 'node exits 0 for a failing todo');
    assert.match(tap, /^# fail 0$/m);
    assert.match(tap, /^not ok 1 - fails # TODO$/m);
    assert.match(rejects(dir, 'failing todo'), /^\d+:not ok 1 - fails # TODO$/m);
  });

  // Only the indented record shows this failure, so the not-ok rule must accept leading spaces.
  await t.test('failing todo inside a passing test', st => {
    const { dir, tap, status } = generate(st, guard, { 'a.test.js': HEADER + "test('outer', async t => { await t.test('inner', { todo: true }, () => { throw new Error('boom'); }); });\n" });
    assert.equal(status, 0, 'node exits 0 for a nested failing todo');
    assert.match(tap, /^# fail 0$/m);
    assert.match(tap, /^# skipped 0$/m);
    assert.match(tap, /^# todo 1$/m);
    assert.match(tap, /^ok 1 - outer$/m);
    assert.match(tap, /^ {4}not ok 1 - inner # TODO$/m);
    assert.doesNotMatch(tap, /^not ok /m);
    assert.match(rejects(dir, 'nested failing todo'), /^\d+: {4}not ok 1 - inner # TODO$/m);
  });

  await t.test('skipped test beside misleading counters', st => {
    const { dir, tap } = generate(st, guard, { 'a.test.js': HEADER + [
      "test('prints counters', () => { console.log('skipped 0'); console.log('fail 0'); });",
      "test('skipped', { skip: true }, () => {});",
    ].join('\n') + '\n' });
    const lines = tap.split(/\r?\n/);
    const real = lines.findLastIndex(line => /^# skipped \d+$/.test(line));
    assert.equal(lines.at(real), '# skipped 1');
    assert.ok(lines.indexOf('# skipped 0') >= 0 && lines.indexOf('# skipped 0') < real, tap);
    assert.match(tap, /^ok 2 - skipped # SKIP$/m);
    assert.match(rejects(dir, 'misleading counters'), /^# skipped 1$/m);
  });

  await t.test('no test files', st => {
    const { dir, tap } = generate(st, guard, {});
    assert.match(tap, /^# tests 0$/m);
    assert.match(rejects(dir, 'no test files'), /^# tests 0$/m);
  });

  await t.test('timed out test', st => {
    const { dir, tap } = generate(st, guard, { 'a.test.js': HEADER + "test('slow', { timeout: 50 }, async () => { await new Promise(resolve => setTimeout(resolve, 1000)); });\n" });
    assert.match(tap, /^# cancelled 1$/m);
    assert.match(rejects(dir, 'timed out test'), /^# cancelled 1$/m);
  });

  // The two cases below write no real TAP, so the guard has no counters to report.
  await t.test('missing TAP file', st => {
    const dir = freshDir(st);
    assert.equal(fs.existsSync(guardInput(guard, dir)), false);
    assert.doesNotMatch(rejects(dir, 'missing TAP file'), /^# /m);
  });

  await t.test('empty TAP file', st => {
    const dir = freshDir(st);
    fs.writeFileSync(guardInput(guard, dir), '');
    assert.doesNotMatch(rejects(dir, 'empty TAP file'), /^# /m);
  });
});

test('CIK-4: the prepare step prints the kernel and an integer Landlock ABI, and fails without one', t => {
  const prepare = stepScript(jobLines(WORKFLOW, 'kernel'), PREPARE);
  assert.ok(prepare, 'the prepare step has a run script');
  const line = prepare.split(/\r?\n/).find(text => text.startsWith('node -e '));
  assert.ok(line, 'the prepare script checks the setup JSON with node -e');
  const setup = { uid: 1001, gid: 1001, kernel: '6.8.0', architecture: 'x64', abi: 4, qualified: false, backend: 'linux-container-landlock' };
  const check = record => {
    const dir = freshDir(t);
    fs.writeFileSync(path.join(dir, 'kernel-setup.json'), JSON.stringify(record));
    return runScript(line, dir);
  };
  const ok = check(setup);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout, 'kernel 6.8.0 x64, Landlock ABI 4\n');
  const { abi, ...missing } = setup;
  assert.equal(abi, 4);
  assert.notEqual(check(missing).status, 0);
  assert.notEqual(check({ ...setup, abi: '4' }).status, 0);
});

test('CIK-6: the scorecard is offline, read-only, keeps qualified false and needs real TAP evidence', t => {
  const lines = jobLines(WORKFLOW, 'kernel');
  const scorecard = stepScript(lines, SCORECARD);
  assert.ok(scorecard, 'the scorecard step has a run script');
  assert.ok(lines.indexOf(`      - name: ${SCORECARD}`) > lines.indexOf(`      - name: ${GUARD}`), 'the scorecard follows the guard');
  assert.equal(scorecard.split(/\r?\n/).at(0), 'tap="$RUNNER_TEMP/kernel-live.tap"');
  assert.doesNotMatch(scorecard, />|curl|wget|\bgh\b|secrets|\btoken\b/i);
  assert.doesNotMatch(WORKFLOW, /qualified=true/);
  assert.match(WORKFLOW, /^on:\n {2}workflow_dispatch:\n\npermissions:\n {2}contents: read$/m);

  const { dir } = generate(t, guardScript(), { 'a.test.js': HEADER + "test('passes', () => {});\n" });
  const ok = runScript(scorecard, dir);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /^# skipped 0$/m);
  assert.match(ok.stdout, /^qualified=false$/m);

  const missing = runScript(scorecard, freshDir(t));
  assert.notEqual(missing.status, 0);
  assert.doesNotMatch(missing.stdout, /qualified=/);

  const empty = freshDir(t);
  fs.writeFileSync(path.join(empty, 'kernel-live.tap'), '');
  assert.notEqual(runScript(scorecard, empty).status, 0);

  const partial = freshDir(t);
  fs.writeFileSync(path.join(partial, 'kernel-live.tap'), '# tests 1\n# pass 1\n');
  const incomplete = runScript(scorecard, partial);
  assert.notEqual(incomplete.status, 0);
  assert.doesNotMatch(incomplete.stdout, /qualified=/);
});

test('CIK-5: the ordinary test job is unchanged and never sets the live flag', () => {
  const lines = jobLines(WORKFLOW, 'test');
  const configure = lines.indexOf('        run: git config --global core.autocrlf false');
  assert.ok(configure > 0 && configure < lines.indexOf('      - name: Checkout'));
  assert.equal(lines.at(configure - 1), "        if: runner.os == 'Windows'");
  assert.equal(fs.readFileSync(path.join(ROOT, '.gitattributes'), 'utf8').trim(), '* text=auto eol=lf');
  const quickstart = lines.indexOf('        run: node scripts/preview-check.js');
  assert.ok(quickstart > lines.indexOf('        run: npm ci --ignore-scripts'));
  assert.ok(lines.indexOf('        run: npm test') > quickstart);
  assert.ok(lines.includes('        os: [ubuntu-latest, macos-latest, windows-latest]'));
  assert.ok(lines.includes('        node: ["22", "24"]'));
  assert.ok(lines.every(line => !line.includes('SECVELOPE_KERNEL_TEST')));
});
