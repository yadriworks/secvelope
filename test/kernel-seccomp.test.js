// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The strict seccomp allowlist (strict-allowlist-v1): the container profile, the launcher's own filter, the
// digest that binds them, and the argv that loads the profile. The live test runs only when SECVELOPE_KERNEL_TEST=1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { IMAGES } = require('../packages/cli/lib/kernel-backend.cjs');
const { probeArgs, runArgs, seccompOption } = require('../packages/cli/lib/kernel-launch.cjs');
const native = require('../packages/cli/lib/kernel-native.cjs');
const LIB = path.join(__dirname, '../packages/cli/lib');
const NATIVE = path.join(__dirname, '../packages/cli/native');
const PROFILE_FILE = path.join(LIB, 'seccomp-profile.json');
const HEADER = fs.readFileSync(path.join(NATIVE, 'seccomp_filter.h'), 'utf8');
const LAUNCHER = fs.readFileSync(path.join(NATIVE, 'landlock.c'), 'utf8');
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const image = 'sha256:' + 'a'.repeat(64);
// Written from the ticket, independently of the lists in the implementation.
const DENIED = ['io_uring_setup','io_uring_enter','io_uring_register','userfaultfd','bpf','perf_event_open','kexec_load','kexec_file_load',
  'init_module','finit_module','delete_module','ptrace','process_vm_readv','process_vm_writev','kcmp','unshare','setns','mount','umount2',
  'pivot_root','chroot','open_tree','move_mount','fsopen','fsconfig','fsmount','mount_setattr','keyctl','add_key','request_key',
  'open_by_handle_at','name_to_handle_at'];
const CONTAINER_ONLY = ['landlock_create_ruleset','landlock_add_rule','landlock_restrict_self','seccomp'];
const ARGUMENT_CHECKED = ['clone','socket','socketpair','prctl','memfd_create'];
const block = (text, opener) => { const at = text.indexOf(opener); assert.ok(at >= 0, opener); return text.slice(at + opener.length, text.indexOf('};', at)); };
const nrNames = text => new Set(Array.from(text.matchAll(/__NR_([a-z0-9_]+)/g), match => match.at(1)));
const profile = () => JSON.parse(fs.readFileSync(PROFILE_FILE, 'utf8'));
function tempProfile(t, mutate) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-seccomp-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'seccomp-profile.json');
  const value = profile();
  const changed = mutate(value);
  fs.writeFileSync(file, typeof changed === 'string' ? changed : JSON.stringify(changed === undefined ? value : changed));
  return file;
}

test('AC-101-1: the probe and run argv never run unconfined and always load the strict profile', () => {
  const info = { uid: 1000, gid: 1000 };
  const probe = probeArgs({ name: 'secvelope-probe-0123456789abcdef', info, state: '/srv/state', runtimeImage: image });
  const run = runArgs({ name: 'secvelope-run-0123456789abcdef', info, root: '/srv/p',
    mounts: { writeDirectories: [''], writeFiles: [], masks: [], privateMasks: [], droppedMasks: 0 },
    state: '/srv/state', runtimeImage: image, selected: [IMAGES.node, '/bin/sh'], args: ['-c', 'true'] });
  for (const argv of [probe, run]) {
    assert.equal(argv.some(word => /unconfined/.test(word)), false, argv.join(' '));
    const options = argv.flatMap((word, index) => word === '--security-opt' ? [argv.at(index + 1)] : []);
    assert.deepEqual(options, ['no-new-privileges', 'seccomp=/srv/state/seccomp-profile.json']);
    assert.ok(argv.indexOf('--security-opt') < argv.indexOf(image), 'the options come before the image');
  }
  assert.equal(seccompOption('/srv/project-state/.secvelope/native/launch-x'), 'seccomp=/srv/project-state/.secvelope/native/launch-x/seccomp-profile.json');
  for (const state of [undefined, '', 'relative/state', '/srv/\0state'])
    assert.throws(() => seccompOption(state), { code: 'KERNEL_SECCOMP_PROFILE_INVALID' }, String(state));
  const source = fs.readdirSync(LIB).filter(name => /^kernel(?:-[a-z]+)*\.cjs$/.test(name)).map(name => fs.readFileSync(path.join(LIB, name), 'utf8')).join('\n');
  assert.doesNotMatch(source, /seccomp=unconfined/);
});

test('SECCOMP-1: the container profile refuses by default with EPERM and never allows a denied call', () => {
  const value = profile();
  assert.equal(value.defaultAction, 'SCMP_ACT_ERRNO');
  assert.equal(value.defaultErrnoRet, 1);
  assert.deepEqual(value.architectures, ['SCMP_ARCH_X86_64', 'SCMP_ARCH_AARCH64'], 'x86 and x32 are outside the listed architectures');
  assert.equal('archMap' in value, false);
  const allowed = value.syscalls.filter(rule => rule.action === 'SCMP_ACT_ALLOW');
  for (const name of [...DENIED, 'clone3']) assert.equal(allowed.some(rule => rule.names.includes(name)), false, name);
  for (const name of ARGUMENT_CHECKED) {
    const rules = allowed.filter(rule => rule.names.includes(name));
    assert.ok(rules.length > 0 && rules.every(rule => Array.isArray(rule.args) && rule.args.length > 0), `${name} is allowed only with argument checks`);
  }
  for (const name of CONTAINER_ONLY) assert.ok(allowed.some(rule => rule.names.includes(name) && !rule.args), `${name} is allowed for the launcher setup`);
  const clone3 = value.syscalls.filter(rule => rule.names.includes('clone3'));
  assert.deepEqual(clone3, [{ names: ['clone3'], action: 'SCMP_ACT_ERRNO', errnoRet: 38 }], 'clone3 answers ENOSYS so the C library falls back to clone');
  const clone = allowed.find(rule => rule.names.includes('clone'));
  assert.deepEqual(clone.args, [{ index: 0, value: 0x7E020000, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' }], 'no namespace flag may be set');
  const sockets = allowed.filter(rule => rule.names.includes('socket')).map(rule => [rule.args.at(0).value, rule.args.at(1).valueTwo]);
  assert.deepEqual(sockets, [[1, 1], [1, 2], [2, 1], [2, 2], [10, 1], [10, 2]], 'AF_UNIX, AF_INET, AF_INET6 with SOCK_STREAM or SOCK_DGRAM only');
  for (const rule of allowed.filter(rule => rule.names.includes('socket'))) {
    assert.deepEqual(rule.args.at(0), { index: 0, value: rule.args.at(0).value, valueTwo: 0, op: 'SCMP_CMP_EQ' });
    assert.equal(rule.args.at(1).value, (0xFFFFFFFF & ~(0x800 | 0x80000)) >>> 0, 'only SOCK_NONBLOCK and SOCK_CLOEXEC are masked off');
  }
  const prctl = allowed.filter(rule => rule.names.includes('prctl')).map(rule => rule.args.map(arg => [arg.index, arg.value, arg.op]));
  assert.deepEqual(prctl, [[[0, 1, 'SCMP_CMP_EQ']], [[0, 3, 'SCMP_CMP_EQ']], [[0, 4, 'SCMP_CMP_EQ'], [1, 0, 'SCMP_CMP_EQ']], [[0, 15, 'SCMP_CMP_EQ']],
    [[0, 16, 'SCMP_CMP_EQ']], [[0, 38, 'SCMP_CMP_EQ'], [1, 1, 'SCMP_CMP_EQ']], [[0, 39, 'SCMP_CMP_EQ']], [[0, 41, 'SCMP_CMP_EQ']]],
  'PR_SET_DUMPABLE only with 0, PR_SET_NO_NEW_PRIVS only with 1, never PR_SET_PTRACER');
  assert.deepEqual(allowed.find(rule => rule.names.includes('memfd_create')).args, [{ index: 1, value: 0x10, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' }], 'never MFD_EXEC');
});

test('SECCOMP-2: the launcher filter allows what the container profile allows, minus the launcher setup calls', () => {
  const unconditional = new Set(profile().syscalls.filter(rule => rule.action === 'SCMP_ACT_ALLOW' && !rule.args).flatMap(rule => rule.names));
  const expected = [...unconditional].filter(name => !CONTAINER_ONLY.includes(name)).sort();
  const allowed = nrNames(block(HEADER, 'static const long seccomp_allowed[] = {'));
  assert.deepEqual([...allowed].sort(), expected);
  const forbidden = nrNames(block(HEADER, 'static const long seccomp_forbidden[] = {'));
  for (const name of [...DENIED, ...CONTAINER_ONLY, ...ARGUMENT_CHECKED, 'clone3']) assert.ok(forbidden.has(name), `${name} is in the launcher's forbidden table`);
  for (const name of forbidden) assert.equal(allowed.has(name), false, name);
});

test('SECCOMP-3: the launcher filter checks the architecture first, kills x32 and answers clone3 with ENOSYS', () => {
  assert.match(HEADER, /#define SECCOMP_AUDIT_ARCH 0xC000003Eu \/\* AUDIT_ARCH_X86_64 \*\//);
  assert.match(HEADER, /#define SECCOMP_AUDIT_ARCH 0xC00000B7u \/\* AUDIT_ARCH_AARCH64 \*\//);
  assert.match(HEADER, /#error "the launcher seccomp filter supports x86_64 and aarch64 only"/);
  const start = HEADER.indexOf('static int build_seccomp_filter(struct seccomp_builder *b) {');
  const body = HEADER.slice(start, HEADER.indexOf('static int install_seccomp_filter(void) {'));
  assert.ok(start >= 0 && body.length > 0);
  const order = ['sv_load(b, SV_OFF_ARCH);', 'sv_emit(b, SV_BPF_JEQ_K, 1, 0, SECCOMP_AUDIT_ARCH);', 'sv_ret(b, SV_SECCOMP_RET_KILL_PROCESS);', 'sv_load(b, SV_OFF_NR);',
    'sv_emit(b, SV_BPF_JSET_K, 0, 1, SECCOMP_X32_SYSCALL_BIT);', 'sv_ret(b, SV_SECCOMP_RET_KILL_PROCESS);', 'sv_allow_unless_bits(b, __NR_clone, 0, SV_CLONE_NAMESPACE_FLAGS);',
    'sv_nr_returns(b, __NR_clone3, SV_RET_ENOSYS);', 'sv_socket(b);', 'sv_prctl(b);', 'sv_ret(b, SV_RET_EPERM);'];
  let at = -1;
  for (const step of order) { const next = body.indexOf(step, at + 1); assert.ok(next > at, step); at = next; }
  assert.match(HEADER, /#define SV_CLONE_NAMESPACE_FLAGS 0x7E020000u/);
  assert.match(HEADER, /#define SV_SOCK_TYPE_MASK 0xFFF7F7FFu/);
  assert.match(HEADER, /syscall\(__NR_seccomp, SV_SECCOMP_SET_MODE_FILTER, SV_SECCOMP_FILTER_FLAG_TSYNC, &prog\)/);
  assert.match(HEADER, /prctl\(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0\) != 1/);
  assert.doesNotMatch(HEADER, /USER_NOTIF/);
  // No digest in the source: only the build supplies it, and a build without it does not compile.
  assert.match(HEADER, /#ifndef SECVELOPE_SECCOMP_PROFILE_SHA256\n#error /);
  assert.doesNotMatch(HEADER, /#define SECVELOPE_SECCOMP_PROFILE_SHA256/);
});

test('SECCOMP-4: the launcher installs the filter right after landlock_restrict_self, before the report and exec, and fails closed', () => {
  const main = LAUNCHER.slice(LAUNCHER.indexOf('int main('));
  assert.ok(LAUNCHER.indexOf('#include "seccomp_filter.h"') > LAUNCHER.indexOf('#define __NR_landlock_restrict_self'), 'the header sees the Landlock numbers');
  const order = ['prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)', 'syscall(__NR_landlock_restrict_self, ruleset, 0)', 'close(ruleset);',
    'if (install_seccomp_filter()) fail("SECCOMP_INSTALL_FAILED");', 'dprintf(report,', 'close(report);', 'execv(argv[command], &argv[command]);'];
  let at = -1;
  for (const step of order) { const next = main.indexOf(step, at + 1); assert.ok(next > at, step); at = next; }
  assert.equal(main.split('install_seccomp_filter(').length - 1, 1, 'one install, no alternative path');
  // The command index is 6, or 7 with --deny-net-tcp; both must keep the "--" separator and a bounds check.
  assert.match(main, /int command = 6;\s*if \(!strcmp\(argv\[5\], "--deny-net-tcp"\)\) command = 7;/);
  assert.match(main, /argc < command \+ 1 \|\| strcmp\(argv\[command - 1\], "--"\)\) fail\("ARGUMENTS_INVALID"\)/);
  assert.match(main, /argv\[command\]\[0\] != '\/'\) fail\("ABSOLUTE_COMMAND_REQUIRED"\)/);
  assert.doesNotMatch(main, /argv\[6\]/);
  assert.match(main, /\\"seccomp\\":\\"%s\\",\\"seccompArch\\":\\"%s\\",\\"seccompProfileSha256\\":\\"%s\\"/);
  assert.match(main, /SECCOMP_PROFILE_NAME,SECCOMP_ARCH_NAME,seccomp_profile_sha256\)/);
  assert.match(HEADER, /#define SECCOMP_PROFILE_NAME "strict-allowlist-v1"/);
  assert.equal(native.SECCOMP_PROFILE_NAME, 'strict-allowlist-v1');
});

test('SECCOMP-5: the profile digest is the SHA-256 of its exact bytes, and a tampered profile is refused', t => {
  const bytes = fs.readFileSync(PROFILE_FILE);
  const loaded = native.seccompProfile();
  assert.ok(loaded.bytes.equals(bytes));
  assert.equal(loaded.sha256, sha(bytes));
  assert.match(loaded.sha256, /^[0-9a-f]{64}$/);
  // A whitespace-only change is a different profile identity.
  const spaced = tempProfile(t, () => bytes.toString('utf8') + '\n');
  assert.notEqual(native.seccompProfile(spaced).sha256, loaded.sha256);
  const bad = {
    'not json': () => '{',
    'default allow': value => { value.defaultAction = 'SCMP_ACT_ALLOW'; },
    'default errno other than EPERM': value => { value.defaultErrnoRet = 38; },
    'extra architecture': value => { value.architectures.push('SCMP_ARCH_X86'); },
    'architecture map': value => { value.archMap = []; },
    'allowed ptrace': value => { value.syscalls.at(0).names.push('ptrace'); },
    'allowed io_uring_setup': value => { value.syscalls.push({ names: ['io_uring_setup'], action: 'SCMP_ACT_ALLOW' }); },
    'unchecked clone': value => { value.syscalls.at(0).names.push('clone'); },
    'unchecked socket': value => { value.syscalls.push({ names: ['socket'], action: 'SCMP_ACT_ALLOW', args: [] }); },
    'allowed clone3': value => { value.syscalls.push({ names: ['clone3'], action: 'SCMP_ACT_ALLOW' }); },
    'clone3 EPERM': value => { value.syscalls.find(rule => rule.names.includes('clone3')).errnoRet = 1; },
    'no clone3 rule': value => { value.syscalls = value.syscalls.filter(rule => !rule.names.includes('clone3')); },
    'other action': value => { value.syscalls.push({ names: ['getpid'], action: 'SCMP_ACT_LOG' }); },
    'no rules': value => { delete value.syscalls; },
  };
  for (const [label, mutate] of Object.entries(bad))
    assert.throws(() => native.seccompProfile(tempProfile(t, mutate)), { code: 'KERNEL_SECCOMP_PROFILE_INVALID' }, label);
  assert.throws(() => native.seccompProfile(path.join(os.tmpdir(), 'secvelope-no-such-profile.json')), { code: 'KERNEL_SECCOMP_PROFILE_INVALID' });
});

test('SECCOMP-6: the source identity covers the launcher and its seccomp header', () => {
  const sources = new Map([['landlock.c', Buffer.from('L')], ['seccomp_filter.h', Buffer.from('H')]]);
  const listing = `${sha('L')}  landlock.c\n${sha('H')}  seccomp_filter.h\n`;
  assert.equal(native.sourceIdentity(sources), sha(listing), 'the SHA-256 of a sha256sum listing of both files');
  assert.notEqual(native.sourceIdentity(new Map([...sources, ['seccomp_filter.h', Buffer.from('H2')]])), native.sourceIdentity(sources));
  assert.notEqual(native.sourceIdentity(new Map([...sources, ['landlock.c', Buffer.from('L2')]])), native.sourceIdentity(sources));
});

test('SECCOMP-7: a profile copy that changed after preparation is refused before launch', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-seccomp-copy-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const copy = path.join(dir, 'seccomp-profile.json');
  fs.writeFileSync(copy, fs.readFileSync(PROFILE_FILE), { mode: 0o444 });
  const built = { seccompProfilePath: copy, seccompProfileSha256: sha(fs.readFileSync(PROFILE_FILE)) };
  assert.equal(native.assertSeccompProfileUnchanged(built), undefined);
  fs.chmodSync(copy, 0o644); fs.appendFileSync(copy, ' ');
  assert.throws(() => native.assertSeccompProfileUnchanged(built), { code: 'KERNEL_SECCOMP_PROFILE_CHANGED' });
  fs.rmSync(copy);
  assert.throws(() => native.assertSeccompProfileUnchanged(built), { code: 'KERNEL_SECCOMP_PROFILE_CHANGED' });
  assert.throws(() => native.assertSeccompProfileUnchanged({ seccompProfilePath: PROFILE_FILE }), { code: 'KERNEL_SECCOMP_PROFILE_CHANGED' });
});

test('SECCOMP-8: every new seccomp refusal has a sentence and a next step', () => {
  const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
  for (const code of ['KERNEL_SECCOMP_REQUIRED', 'KERNEL_SECCOMP_PROFILE_INVALID', 'KERNEL_SECCOMP_PROFILE_CHANGED']) {
    const d = describeKernelError(code);
    assert.ok(d && /[.]$/.test(d.message) && d.next.length > 10, code);
  }
});

// Static decisions, independent of any other platform control: the profile's allow entries evaluated as the
// runtime would match them, and the launcher's sv_socket branches stepped through with the header's constants.
const DEFINES = new Map(Array.from(HEADER.matchAll(/^#define (SV_[A-Z0-9_]+) (0x[0-9A-Fa-f]+|\d+)u\b/gm), match => [match.at(1), Number(match.at(2))]));
function profileAllows(name, args) {
  const matches = arg => {
    if (arg.op === 'SCMP_CMP_EQ') return args.at(arg.index) === arg.value;
    assert.equal(arg.op, 'SCMP_CMP_MASKED_EQ');
    return ((args.at(arg.index) & arg.value) >>> 0) === arg.valueTwo;
  };
  return profile().syscalls.some(rule => rule.action === 'SCMP_ACT_ALLOW' && rule.names.includes(name) && (rule.args ?? []).every(matches));
}
function headerSocket(args) {
  const start = HEADER.indexOf('static void sv_socket(struct seccomp_builder *b) {');
  assert.ok(start >= 0);
  const body = HEADER.slice(start, HEADER.indexOf('\n}', start));
  const program = Array.from(body.matchAll(/sv_(emit|load|ret)\(b, ([^;]*)\);/g), match => ({ kind: match.at(1), parts: match.at(2).split(', ') }));
  const constant = token => {
    if (token === '(uint32_t)__NR_socket') return 'socket';
    assert.ok(DEFINES.has(token), token);
    return DEFINES.get(token);
  };
  let acc = 'socket';
  for (let pc = 0; pc < program.length;) {
    const { kind, parts } = program.at(pc);
    if (kind === 'ret') return parts.at(0);
    if (kind === 'load') {
      const arg = /^SV_OFF_ARG_LO\((\d)\)$/.exec(parts.at(0));
      assert.ok(arg, parts.at(0));
      acc = args.at(Number(arg.at(1))); pc += 1; continue;
    }
    const [op, jt, jf, k] = parts;
    if (op === 'SV_BPF_AND_K') { acc = (acc & constant(k)) >>> 0; pc += 1; continue; }
    assert.equal(op, 'SV_BPF_JEQ_K');
    pc += 1 + Number(acc === constant(k) ? jt : jf);
  }
  return assert.fail('sv_socket ended without a return');
}

test('SECCOMP-9: the socket and userfaultfd decisions agree between the profile and the launcher filter', () => {
  assert.equal(DEFINES.get('SV_AF_UNIX'), 1);
  assert.equal(DEFINES.get('SV_AF_INET'), 2);
  assert.equal(DEFINES.get('SV_SOCK_STREAM'), 1);
  assert.equal(DEFINES.get('SV_SOCK_DGRAM'), 2);
  assert.equal(DEFINES.has('SV_SOCK_RAW'), false, 'no raw socket constant is an allow target');
  const cases = [['AF_INET SOCK_RAW', [2, 3, 0], false], ['AF_INET SOCK_STREAM', [2, 1, 0], true], ['AF_UNIX SOCK_DGRAM', [1, 2, 0], true]];
  for (const [label, args, allowed] of cases) {
    assert.equal(profileAllows('socket', args), allowed, `profile: ${label}`);
    assert.equal(headerSocket(args), allowed ? 'SV_SECCOMP_RET_ALLOW' : 'SV_RET_EPERM', `launcher: ${label}`);
  }
  const value = profile();
  assert.equal(value.syscalls.some(rule => rule.names.includes('userfaultfd')), false, 'userfaultfd has no profile entry');
  assert.equal(profileAllows('userfaultfd', [0]), false);
  assert.equal(value.defaultAction, 'SCMP_ACT_ERRNO');
  assert.ok(nrNames(block(HEADER, 'static const long seccomp_forbidden[] = {')).has('userfaultfd'), 'userfaultfd is in the forbidden table');
  assert.equal(nrNames(block(HEADER, 'static const long seccomp_allowed[] = {')).has('userfaultfd'), false);
});

// AC-101-2: deterministic denial assertions only. Each call gets an inert or invalid argument (a zero size, a
// null pointer, an unknown command), so the kernel would reject it even unfiltered; what is checked is the observed
// refusal with EPERM (EACCES is accepted where the ticket allows it). Another control may produce the same errno, so
// attribution to the filter rests on the static checks above. clone3 is checked to answer ENOSYS. The probe exits
// non-zero if any call succeeds or answers differently.
const DENIAL_PROBE = String.raw`
import ctypes, errno, json, platform, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
NR = {'x86_64': {'io_uring_setup': 425, 'userfaultfd': 323, 'bpf': 321, 'ptrace': 101, 'unshare': 272, 'keyctl': 250, 'perf_event_open': 298, 'clone3': 435},
      'aarch64': {'io_uring_setup': 425, 'userfaultfd': 282, 'bpf': 280, 'ptrace': 117, 'unshare': 97, 'keyctl': 219, 'perf_event_open': 241, 'clone3': 435}}[platform.machine()]
L = ctypes.c_long
calls = [('io_uring_setup', (L(0), L(0))), ('userfaultfd', (L(0),)), ('bpf', (L(0xffff), L(0), L(0))), ('ptrace', (L(0), L(0), L(0), L(0))),
         ('unshare', (L(0x10000000),)), ('keyctl', (L(0xffff), L(0), L(0), L(0), L(0))), ('perf_event_open', (L(0), L(0), L(-1), L(-1), L(0)))]
results, failed = {}, False
for name, args in calls:
    ctypes.set_errno(0)
    value = libc.syscall(L(NR[name]), *args)
    code = ctypes.get_errno()
    results[name] = 'succeeded' if value >= 0 else errno.errorcode.get(code, str(code))
    failed = failed or value >= 0 or code not in (errno.EPERM, errno.EACCES)
ctypes.set_errno(0)
value = libc.syscall(L(NR['clone3']), L(0), L(0))
code = ctypes.get_errno()
results['clone3'] = 'succeeded' if value >= 0 else errno.errorcode.get(code, str(code))
failed = failed or value >= 0 or code != errno.ENOSYS
for name, family, kind, proto in [('socket_netlink_raw', 16, socket.SOCK_RAW, 0), ('socket_inet_raw_icmp', socket.AF_INET, socket.SOCK_RAW, 1)]:
    try:
        socket.socket(family, kind, proto).close()
        results[name] = 'succeeded'; failed = True
    except OSError as error:
        results[name] = errno.errorcode.get(error.errno, str(error.errno))
        failed = failed or error.errno not in (errno.EPERM, errno.EACCES)
print('SECCOMP_DENIALS ' + json.dumps(results, sort_keys=True))
sys.exit(1 if failed else 0)
`;
const live = process.env.SECVELOPE_KERNEL_TEST === '1';
test('AC-101-2: inside secvelope run the listed high-risk calls and raw sockets are refused with EPERM or EACCES and clone3 answers ENOSYS', { skip: !live, timeout: 180000 }, async () => {
  const { runKernel } = require('../packages/cli/lib/kernel.cjs');
  const { project, template } = require('./kernel-fixtures.js');
  const root = project({ 'README.md': 'seccomp denial check\n' });
  try {
    const result = await runKernel({ root, policy: template(), command: 'python3', args: ['-c', DENIAL_PROBE], timeoutMs: 120000 });
    assert.equal(result.exitCode, 0, `${result.stdout}\n${result.stderr}`);
    const line = result.stdout.split('\n').find(text => text.startsWith('SECCOMP_DENIALS '));
    assert.ok(line, result.stdout);
    const seen = new Map(Object.entries(JSON.parse(line.slice('SECCOMP_DENIALS '.length))));
    for (const name of ['io_uring_setup', 'userfaultfd', 'bpf', 'ptrace', 'unshare', 'keyctl', 'perf_event_open', 'socket_netlink_raw', 'socket_inet_raw_icmp'])
      assert.ok(['EPERM', 'EACCES'].includes(seen.get(name)), `${name}: ${seen.get(name)}`);
    assert.equal(seen.get('clone3'), 'ENOSYS');
    assert.equal(result.kernel.seccomp, 'strict-allowlist-v1');
    assert.ok(['x86_64', 'aarch64'].includes(result.kernel.seccompArch));
    assert.equal(result.kernel.seccompProfileSha256, sha(fs.readFileSync(PROFILE_FILE)));
    assert.equal(result.kernel.qualified, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
