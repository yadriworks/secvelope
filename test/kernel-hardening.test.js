// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Deterministic, unprivileged checks of the hardened launch contract: the /proc and /etc grants, the private
// report channel, the launcher binary manifest, launch-state cleanup and the macOS mount scope. Everything here
// reads source text, argv arrays or local synthetic files; nothing starts a container or touches a live path.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const LIB = path.join(__dirname, '../packages/cli/lib');
const NATIVE = path.join(__dirname, '../packages/cli/native');
const read = file => fs.readFileSync(file, 'utf8');
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const launch = () => require('../packages/cli/lib/kernel-launch.cjs');
const planLines = () => launch().planText(['r\t/workspace/a']).split('\n').filter(Boolean);
const FIXED_INFO = { uid: 1000, gid: 1000 };
function sampleRunArgs() {
  const mounts = { writeDirectories: [], writeFiles: [], masks: [], privateMasks: [], droppedMasks: 0 };
  return launch().runArgs({ name: 'secvelope-run-0123456789abcdef', info: FIXED_INFO, root: '/srv/p', mounts, state: '/srv/state',
    runtimeImage: 'sha256:' + 'b'.repeat(64), selected: ['image', '/usr/local/bin/node'], args: ['-e', '0'] });
}
test('HARDEN-1: the plan grants no blanket /proc or /etc folder', () => {
  const lines = planLines();
  for (const blanket of ['d\t/proc', 'd\t/etc', 'b\t/proc', 'b\t/etc', 'r\t/proc', 'r\t/etc', 'x\t/proc', 'x\t/etc'])
    assert.ok(!lines.includes(blanket), `${blanket} is not granted`);
  assert.ok(lines.includes('r\t/workspace/a'), 'the compiled rules still follow');
});
test('HARDEN-2: the plan never grants the sensitive /proc entries', () => {
  for (const line of planLines()) {
    const target = line.split('\t').at(1) || '';
    for (const denied of ['/proc/self/mem', '/proc/self/environ', '/proc/sys', '/proc/kcore']) assert.ok(!(target === denied || target.startsWith(denied + '/')), `${line} reaches ${denied}`);
    assert.ok(!(target === '/proc' || target === '/proc/self'), `${line} is a blanket /proc grant`);
  }
});
test('HARDEN-3: the only /etc grants are single files from the explicit allowlist', () => {
  const allowed = new Set(['/etc/ld.so.cache', '/etc/ld.so.conf', '/etc/resolv.conf', '/etc/hosts', '/etc/nsswitch.conf', '/etc/ssl/certs', '/etc/passwd']);
  const granted = planLines().map(line => line.split('\t').at(1)).filter(target => target === '/etc' || target.startsWith('/etc/'));
  assert.ok(granted.length > 0, 'the runtimes still get their resolver and loader files');
  for (const target of granted) assert.ok(allowed.has(target), `${target} is on the /etc allowlist`);
  for (const secret of ['/etc/shadow', '/etc/sudoers', '/etc/ssh']) assert.ok(!granted.includes(secret), secret);
  assert.equal(new Set(granted).size, granted.length, 'no duplicate grants');
});
test('HARDEN-4: the plan keeps the fixed runtime grants and the order of the compiled rules', () => {
  const lines = planLines();
  for (const kept of ['x\t/usr', 'x\t/lib', 'x\t/bin', 'b\t/dev/null', 'r\t/dev/urandom']) assert.ok(lines.includes(kept), kept);
  assert.equal(lines.at(-1), 'r\t/workspace/a');
  assert.ok(launch().planText([]).endsWith('\n'));
});
test('HARDEN-5: the container /proc is hidden and masked, and the state mount is read-only', () => {
  const args = sampleRunArgs();
  const joined = args.join(' ');
  assert.match(joined, /masked-paths=\/proc\/kcore:\/proc\/sys:\/proc\/self\/mem/);
  assert.match(joined, /hidepid=2/);
  const stateMounts = args.filter(arg => arg.includes('dst=/run/secvelope') && !arg.includes('dst=/run/secvelope-home'));
  assert.ok(stateMounts.length >= 1);
  for (const mount of stateMounts) assert.match(mount, /(^|,)ro=true(,|$)/, `${mount} is read-only`);
  assert.ok(args.includes('--read-only') && args.includes('ALL') && args.includes('no-new-privileges') && args.includes('none'), 'the existing restrictions stay');
  assert.ok(args.some(arg => arg.startsWith('seccomp=')), 'the container seccomp profile stays');
});
test('HARDEN-6: the report leaves over descriptor 3, not through a file in the state mount', () => {
  const args = sampleRunArgs();
  const at = args.indexOf('--report-fd');
  assert.ok(at > 0, 'the launcher is told which descriptor carries the report');
  assert.equal(args.at(at + 1), '3');
  assert.ok(!args.includes('--report'), 'no report file path is passed');
  assert.ok(!args.some(arg => /report\.json/.test(arg)), 'no report file is named');
  assert.ok(at < args.indexOf('--'), 'the option belongs to the launcher, before the workload');
  assert.ok(!args.slice(args.indexOf('--') + 1).includes('--report-fd'), 'the workload cannot choose the descriptor');
});
test('HARDEN-7: the launcher validates, scopes and closes the report descriptor', () => {
  const source = read(path.join(NATIVE, 'landlock.c'));
  assert.match(source, /--report-fd/);
  assert.match(source, /S_ISFIFO/, 'the descriptor must be a pipe');
  assert.match(source, /SYS_close_range|close_range/, 'every other descriptor is closed');
  assert.match(source, /FD_CLOEXEC/);
  const restrict = source.indexOf('landlock_restrict_self'), seccomp = source.lastIndexOf('install_seccomp_filter'), exec = source.lastIndexOf('execv');
  assert.ok(restrict > 0 && seccomp > 0 && exec > 0);
  assert.ok(exec > restrict && exec > seccomp, 'the exec comes after confinement');
});
test('HARDEN-8: the source holds the native-launcher manifest checks and their messages', () => {
  const native = read(path.join(LIB, 'kernel-native.cjs'));
  assert.match(native, /KERNEL_BINARY_MANIFEST_MISMATCH/);
  assert.match(native, /manifest\.json/);
  assert.match(native, /SECVELOPE_BUILD_NATIVE/);
  const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
  for (const code of ['KERNEL_BINARY_MANIFEST_MISMATCH', 'KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN']) {
    const said = describeKernelError(code);
    assert.ok(said && said.message && said.next, `${code} has a message and a next step`);
  }
});
test('HARDEN-9: the committed manifest names both architectures and agrees with the files it covers', () => {
  const manifest = JSON.parse(read(path.join(NATIVE, 'manifest.json')));
  assert.equal(manifest.version, 1);
  assert.match(manifest.sourceSha256, /^[0-9a-f]{64}$/);
  const sources = new Map(['landlock.c', 'seccomp_filter.h'].map(name => [name, fs.readFileSync(path.join(NATIVE, name))]));
  assert.equal(manifest.sourceSha256, require('../packages/cli/lib/kernel-native.cjs').sourceIdentity(sources), 'the manifest names the shipped source');
  const entries = new Map(Object.entries(manifest.binaries));
  assert.deepEqual(Array.from(entries.keys()).sort(), ['linux-arm64', 'linux-x64']);
  for (const [arch, entry] of entries) {
    assert.equal(entry.path, `bin/landlock-${arch}`);
    assert.match(entry.sha256, /^[0-9a-f]{64}$/);
    assert.ok(Number.isSafeInteger(entry.size) && entry.size >= 0);
    const file = path.join(NATIVE, entry.path);
    if (!fs.existsSync(file)) continue; // not yet built for this checkout; a launch with no file fails closed
    const bytes = fs.readFileSync(file);
    assert.equal(sha(bytes), entry.sha256, `${arch} bytes match the manifest`);
    assert.equal(bytes.length, entry.size, `${arch} size matches the manifest`);
  }
});
test('HARDEN-10: a synthetic binary that differs from its manifest digest is refused', t => {
  const { assertBinaryUnchanged } = require('../packages/cli/lib/kernel-native.cjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hardening-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const binary = path.join(dir, 'landlock');
  fs.writeFileSync(binary, 'SYNTHETIC-A');
  const built = { binary, binarySha256: sha('SYNTHETIC-A') };
  assert.equal(assertBinaryUnchanged(built), undefined);
  fs.writeFileSync(binary, 'SYNTHETIC-B');
  assert.throws(() => assertBinaryUnchanged(built), { code: 'KERNEL_BINARY_CHANGED' });
  fs.rmSync(binary);
  assert.throws(() => assertBinaryUnchanged(built), error => error && typeof error === 'object', 'a missing binary is also refused');
});
test('HARDEN-11: launch-state folders are removed in a finally block', () => {
  const native = read(path.join(LIB, 'kernel-native.cjs'));
  assert.match(native, /finally\s*\{[^}]*(rmSync|rm\()/s, 'a finally block removes the launch-* state');
  assert.match(native, /launch-/);
});
test('HARDEN-12: the macOS backend mounts the project and run state, never the home folder, and uses rootless nerdctl', () => {
  const backend = read(path.join(LIB, 'kernel-backend.cjs'));
  assert.doesNotMatch(backend, /\$\{os\.homedir\(\)\}:w/, 'home is not a writable mount');
  assert.doesNotMatch(backend, /'sudo'/, 'nerdctl is not run through sudo');
  assert.match(backend, /KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN/);
  assert.match(backend, /'--mount'/);
});
test('HARDEN-13: the Colima mount refusal is a message-table code and the shared-home message stays', () => {
  const { describeKernelError, KERNEL_MESSAGE_CODES } = require('../packages/cli/lib/kernel-messages.cjs');
  assert.ok(KERNEL_MESSAGE_CODES.includes('KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN'));
  assert.ok(KERNEL_MESSAGE_CODES.includes('KERNEL_SHARED_HOME_PROJECT_REQUIRED'));
  assert.match(describeKernelError('KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN').message, /\bhome\b/i);
});
// Runs the real macOS guest supervisor script against stub executables in a synthetic folder; no container, runtime or
// live path is involved. The stubs record each call, and the stub nerdctl rejects `unshare` as the real one does.
function supervisorArgv(dir) {
  const { supervisedRunArgs } = require('../packages/cli/lib/kernel-guest.cjs');
  return supervisedRunArgs({ dir }, FIXED_INFO, ['run', 'sh', '-c', 'echo ok']);
}
function runSupervisor(t, { chownFails = false, report = '' } = {}) {
  const { spawnSync } = require('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-supervisor-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const bin = path.join(dir, 'bin'), work = path.join(dir, 'work'), calls = path.join(dir, 'calls');
  fs.mkdirSync(bin); fs.mkdirSync(work);
  const script = supervisorArgv('/var/tmp/secvelope-report.ABCDEF1234').at(2);
  // Stub bodies are fixed text; the call log path reaches them only through the CALLS environment variable.
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  stub('nerdctl', `echo "nerdctl $*" >> "$CALLS"\ncase "$3" in unshare) echo 'unknown subcommand' >&2; exit 125;; esac\nif [ -n "$REPORT" ]; then printf '%s' "$REPORT" > "$PIPE"; fi\nexit 0`);
  stub('containerd-rootless-setuptool.sh', `echo "setuptool $*" >> "$CALLS"\n${chownFails ? 'exit 1' : 'exit 0'}`);
  const result = spawnSync('/bin/sh', ['-c', script, 'sh', work, '1000', '1000', 'default', 'run', 'sh', '-c', 'echo ok'],
    { env: { PATH: `${bin}:/usr/bin:/bin`, CALLS: calls, REPORT: report, PIPE: path.join(work, 'report.fifo') }, encoding: 'utf8', timeout: 15000 });
  const log = fs.existsSync(calls) ? read(calls).split('\n').filter(Boolean) : [];
  return { result, log, work };
}
test('HARDEN-15: the macOS supervisor hands only the private pipe to the run user without nerdctl unshare, and aborts on failure', t => {
  // Portable argv contract: pure data, no shell, mkfifo or POSIX side effects.
  const { REPORT_FIFO } = require('../packages/cli/lib/kernel-launch.cjs');
  const guestDir = '/var/tmp/secvelope-report.ABCDEF1234';
  const argv = supervisorArgv(guestDir);
  assert.deepEqual([argv.at(0), argv.at(1), argv.at(3), argv.at(4), argv.at(5), argv.at(6)], ['sh', '-c', 'sh', guestDir, '1000', '1000'], 'the fixed script gets every value as a positional argument');
  assert.deepEqual(argv.slice(8), ['run', 'sh', '-c', 'echo ok'], 'the workload argv follows the namespace unchanged');
  assert.ok(!argv.at(2).includes(guestDir), 'no path is interpolated into the script source');
  assert.match(argv.at(2), new RegExp(`mkfifo -m 0600 "\\$dir/${REPORT_FIFO.replace(/\\./g, '\\\\.')}"`), 'the private pipe is created owner-only');
  assert.ok(!/\bunshare\b/.test(argv.at(2)), 'the script does not use nerdctl unshare');
  if (process.platform === 'win32') return; // the real script needs POSIX sh and mkfifo
  const ok = runSupervisor(t);
  assert.ok(!ok.log.some(line => /\bunshare\b/.test(line)), `no unshare subcommand is used: ${ok.log.join(' | ')}`);
  const chowns = ok.log.filter(line => line.startsWith('setuptool '));
  assert.equal(chowns.length, 1, 'exactly one ownership hand-over');
  assert.equal(chowns[0], `setuptool nsenter -- chown 1000:1000 ${path.join(ok.work, REPORT_FIFO)}`, 'only the private pipe is handed over');
  assert.ok(ok.log.some(line => line.startsWith('nerdctl ') && /run sh -c echo ok$/.test(line)), 'the benign workload runs');
  assert.ok(ok.log.indexOf(chowns[0]) < ok.log.findIndex(line => line.startsWith('nerdctl ')), 'ownership is handed over before the workload');
  assert.equal(ok.result.status, 0, ok.result.stderr);
  assert.equal(read(path.join(ok.work, 'report.out')), '');
  const report = '{"restricted":true}\n';
  const populated = runSupervisor(t, { report });
  assert.equal(populated.result.status, 0, populated.result.stderr);
  assert.equal(read(path.join(populated.work, 'report.out')), report);

  const failed = runSupervisor(t, { chownFails: true });
  assert.equal(failed.result.status, 125, 'a failed hand-over ends setup with the setup-failure status');
  assert.ok(!failed.log.some(line => line.startsWith('nerdctl ')), 'the workload never starts after a failed hand-over');
});
test('HARDEN-14: the build script and manifest stay free of secrets and absolute host paths', () => {
  for (const file of [path.join(NATIVE, 'manifest.json'), path.join(__dirname, '../scripts/build-native-launchers.sh')]) {
    if (!fs.existsSync(file)) continue;
    const text = read(file);
    assert.doesNotMatch(text, /\/Users\/|\/home\/[a-z]/, file);
  }
});
