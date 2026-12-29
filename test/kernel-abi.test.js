// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Landlock ABI 3..7 negotiation as the CLI reads it (mocked launcher output through the public readers),
// plus a live loopback TCP deny check that runs on Linux (or a macOS-delegated Linux guest) when SECVELOPE_KERNEL_TEST=1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { probeKernel, runKernel } = require('../packages/cli/lib/kernel.cjs');
const { readProbe, readReport, runResult } = require('../packages/cli/lib/kernel-report.cjs');
const { compileRules } = require('../packages/cli/lib/kernel.cjs');
const { fixture, policy } = require('./kernel-fixtures.js');
const info = { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' };
const PROFILE = 'f'.repeat(64);
const SECCOMP = { seccomp: 'strict-allowlist-v1', seccompArch: 'x86_64', seccompProfileSha256: PROFILE };
const FS_ABI3 = 32767, FS_ABI5 = 65535;
// What the launcher is specified to negotiate for each ABI (independent of the implementation).
function expected(abi) {
  return {
    abi,
    handledAccessFs: abi >= 5 ? FS_ABI5 : FS_ABI3,
    handledAccessNet: abi >= 4 ? 3 : 0,
    scoped: abi >= 6 ? 3 : 0,
    ioctlDevMediated: abi >= 5,
    netMediated: abi >= 4,
    scopeMediated: abi >= 6,
    enforcementTier: abi >= 6 ? 'primary-abi6' : abi >= 4 ? 'primary-abi4-5' : 'degraded-abi3',
  };
}
const ABIS = [3, 4, 5, 6, 7];
const probeInput = observed => ({ result: { exitCode: 0, stdout: JSON.stringify(observed) + '\n' }, info,
  built: { binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64) }, runtimeImage: 'sha256:' + 'a'.repeat(64) });
test('ABI-1: probe reports the negotiated masks and explicit mediation for ABI 3 to 7', () => {
  for (const abi of ABIS) {
    const want = expected(abi);
    const out = readProbe(probeInput({ ...want, qualified: false }));
    const seen = new Map(Object.entries(out));
    for (const [key, value] of Object.entries(want)) assert.strictEqual(seen.get(key), value, `abi ${abi} ${key}`);
    for (const key of ['handledAccessFs', 'handledAccessNet', 'scoped']) assert.ok(Number.isSafeInteger(seen.get(key)), key);
    for (const key of ['ioctlDevMediated', 'netMediated', 'scopeMediated']) assert.equal(typeof seen.get(key), 'boolean', key);
    assert.equal(out.qualified, false);
    assert.equal(Array.isArray(out.caveats) && out.caveats.includes('LANDLOCK_ABI_DEGRADED_BELOW_6'), abi < 6, `abi ${abi} caveat`);
  }
});
test('ABI-2: lower ABIs never claim scope, network or device-ioctl mediation they lack', () => {
  assert.equal(expected(3).netMediated, false);
  for (const abi of [3, 4, 5]) {
    const out = readProbe(probeInput(expected(abi)));
    assert.strictEqual(out.scopeMediated, false, `abi ${abi}`);
    assert.strictEqual(out.scoped, 0, `abi ${abi}`);
  }
  assert.strictEqual(readProbe(probeInput(expected(3))).netMediated, false);
  assert.strictEqual(readProbe(probeInput(expected(4))).ioctlDevMediated, false);
  assert.strictEqual(readProbe(probeInput(expected(5))).ioctlDevMediated, true);
  for (const abi of [6, 7]) assert.strictEqual(readProbe(probeInput(expected(abi))).scopeMediated, true, `abi ${abi}`);
});
test('ABI-3: invalid probe fields are refused and an old ABI keeps its own code', () => {
  const good = expected(6);
  const bad = [{ ...good, handledAccessFs: '65535' }, { ...good, handledAccessFs: 1.5 }, { ...good, handledAccessNet: null }, { ...good, scoped: -1 },
    { ...good, scoped: 1e300 }, { ...good, netMediated: 'true' }, { ...good, scopeMediated: 1 }, { ...good, enforcementTier: 'primary-abi5' },
    { ...good, enforcementTier: 'degraded-abi3' }, { ...good, enforcementTier: undefined }];
  for (const observed of bad) assert.throws(() => readProbe(probeInput(observed)), { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(observed));
  for (const abi of [2, '3', null]) assert.throws(() => readProbe(probeInput({ ...good, abi })), { code: 'KERNEL_ABI3_REQUIRED' }, String(abi));
});
test('ABI-4: the confinement report carries the negotiated masks and refuses tampered ones', t => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-abi-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  const file = path.join(state, 'report.json');
  const built = { seccompProfileSha256: PROFILE };
  const read = () => readReport({ state, result: { exitCode: 0 }, info, built });
  for (const abi of ABIS) {
    const R = { restricted: true, uid: 1000, gid: 1000, qualified: false, rules: 3, ...expected(abi), ...SECCOMP };
    fs.writeFileSync(file, JSON.stringify(R));
    assert.deepEqual(read(), R, `abi ${abi}`);
  }
  const R = { restricted: true, uid: 1000, gid: 1000, qualified: false, rules: 3, ...expected(6), ...SECCOMP };
  for (const bad of [{ ...R, handledAccessFs: 'x' }, { ...R, handledAccessNet: 3.5 }, { ...R, scoped: null }, { ...R, ioctlDevMediated: 'true' },
    { ...R, enforcementTier: 'primary-abi4-5' }, { ...R, enforcementTier: 'bogus' }, { ...R, qualified: true }]) {
    fs.writeFileSync(file, JSON.stringify(bad));
    assert.throws(read, { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(bad));
  }
});
test('ABI-5: the run result lists the degraded-ABI caveat only below ABI 6 and stays unqualified', t => {
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const compiled = { ...compileRules(root, policy()), mounts: { writeDirectories: ['src'], writeFiles: [], masks: [], privateMasks: [], droppedMasks: 0 },
    listingRoots: [''], symlinks: 0, withheld: [], entriesExamined: 1 };
  for (const abi of ABIS) {
    const report = { restricted: true, uid: 1000, gid: 1000, qualified: false, rules: 3, ...expected(abi), ...SECCOMP };
    const out = runResult({ result: { exitCode: 0, signal: null, stdout: '', stderr: '' }, report, info,
      built: { state: '/srv/state', binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64), compilerImage: 'sha256:' + 'd'.repeat(64), seccompProfileSha256: PROFILE },
      compiled, plan: 'x\t/usr\n', allowCreation: false });
    const kernelSeen = new Map(Object.entries(out.kernel));
    for (const [key, value] of Object.entries(expected(abi))) assert.strictEqual(kernelSeen.get(key), value, `abi ${abi} ${key}`);
    assert.equal(out.kernel.qualified, false);
    assert.equal(out.kernel.caveats.includes('LANDLOCK_ABI_DEGRADED_BELOW_6'), abi < 6, `abi ${abi}`);
    assert.ok(out.kernel.caveats.includes('PRIVATE_QUIESCENT_WORKSPACE_REQUIRED'));
  }
});
// Linux directly, or macOS when the existing kernel backend delegates to a Linux guest (opt-in via the env var).
const live = process.env.SECVELOPE_KERNEL_TEST === '1' && (process.platform === 'linux' || process.platform === 'darwin');
const loopback = `const net=require('net');
const out={};
let fin=false;const finish=()=>{if(fin)return;fin=true;console.log(JSON.stringify(out));process.exit(0);};
const bind=new Promise(done=>{const s=net.createServer();s.on('error',e=>done(e.code));s.listen(0,'127.0.0.1',()=>{s.close();done('BOUND')});});
bind.then(code=>{out.bind=code;const c=net.connect(9,'127.0.0.1');const t=setTimeout(()=>{out.connect='TIMEOUT';c.destroy();finish();},5000);c.on('error',e=>{clearTimeout(t);out.connect=e.code;finish();});c.on('connect',()=>{clearTimeout(t);out.connect='CONNECTED';c.destroy();finish();});});`;
test('ABI-6: on a Linux kernel with ABI 4 or newer, loopback TCP bind and connect are denied by default', { skip: !live && 'live kernel checks need Linux and SECVELOPE_KERNEL_TEST=1', timeout: 120000 }, async t => {
  const probe = await probeKernel({});
  if (!(probe.abi >= 4)) return t.skip(`SKIPPED: kernel Landlock ABI ${probe.abi} has no TCP mediation (needs 4)`);
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const result = await runKernel({ root, policy: policy(), command: 'node', args: ['-e', loopback] });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout.trim()), { bind: 'EACCES', connect: 'EACCES' });
  const kernelSeen = new Map(Object.entries(result.kernel));
  assert.equal(kernelSeen.get('netMediated'), true);
  assert.equal(kernelSeen.get('qualified'), false);
});
test('ABI-7: scope mediation and degradation match the actual ABI', { skip: !live, timeout: 120000 }, async () => {
  const probe = await probeKernel({});
  assert.strictEqual(probe.scopeMediated, probe.abi >= 6, `actual ABI ${probe.abi}`);
  assert.strictEqual(probe.caveats.includes('LANDLOCK_ABI_DEGRADED_BELOW_6'), probe.abi < 6);
});
test('ABI-8: live signal scope separates the workload from its same-user supervisor on ABI 6+', { skip: !live, timeout: 120000 }, async t => {
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  // Signal zero checks permission without delivering a signal. The wrapper
  // starts outside the domain, while a workload child inherits the domain.
  const script = `
    const check = () => {
      if (process.ppid < 1) throw new Error('missing supervisor');
      try { process.kill(process.ppid, 0); return 'allowed'; }
      catch (err) { return err.code; }
    };
    const child = require('node:child_process').execFileSync(process.execPath,
      ['-e', 'process.stdout.write((' + check.toString() + ')())'], { encoding: 'utf8' });
    console.log(JSON.stringify({ child, supervisor: check() }));`;
  const result = await runKernel({ root, policy: policy(), command: 'node', args: ['-e', script] });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { child: 'allowed', supervisor: result.kernel.abi >= 6 ? 'EPERM' : 'allowed' });
});

test('ABI-9: only opt-in runs can reach the authenticated loopback bridge, with other TCP still denied', {
  skip: !live && 'live kernel checks need Linux and SECVELOPE_KERNEL_TEST=1', timeout: 120000,
}, async t => {
  const probe = await probeKernel({});
  if (probe.abi < 4) return t.skip('The proxy requires TCP mediation');
  const root = fixture();
  t.after(() => fs.rmSync(root, {recursive:true, force:true}));
  const run = (script, egress) => runKernel({root, policy:policy(), command:'node', args:['-e', script], egress});
  const off = await run(loopback.replace('net.connect(9,', 'net.connect(3128,'));
  assert.equal(off.exitCode, 0, off.stderr);
  assert.deepEqual(JSON.parse(off.stdout), {bind:'EACCES', connect:'EACCES'});
  // This host is outside the allowlist, so the proxy answers locally without a DNS lookup.
  const connect = `const proxy = new URL(process.env.HTTPS_PROXY);
    const target = 'denied.example.test:443';
    const auth = Buffer.from(proxy.username + ':' + proxy.password).toString('base64');
    const req = require('node:http').request({host:proxy.hostname, port:proxy.port, method:'CONNECT',
      path:target, headers:{Host:target, 'Proxy-Authorization':'Basic ' + auth}});
    req.on('connect',(res,socket)=>{socket.destroy(); console.log(res.statusCode);});
    req.setTimeout(5000,()=>req.destroy(new Error('bridge timeout')));
    req.end();`;
  const on = await run(connect, {allow:['allowed.example.test']});
  assert.equal(on.exitCode, 0, on.stderr);
  assert.equal(on.stdout.trim(), '403');
  assert.equal(on.kernel.network, 'filtered-proxy');
  assert.equal(on.denialTelemetry.denialBreakdown.egress, 1);
  const other = await run(loopback, {allow:['allowed.example.test']});
  assert.equal(other.exitCode, 0, other.stderr);
  assert.deepEqual(JSON.parse(other.stdout), {bind:'EACCES', connect:'EACCES'});
});

test('ABI-10: closing the active proxy interrupts a live workload before it can finish', {
  skip: !live && 'live kernel checks need Linux and SECVELOPE_KERNEL_TEST=1', timeout:120000,
}, async t => {
  const probe = await probeKernel({});
  if (probe.abi < 4) return t.skip('The proxy requires TCP mediation');
  const root = fixture();
  t.after(() => fs.rmSync(root, {recursive:true, force:true}));
  const module_ = require('../packages/cli/lib/kernel-egress-proxy.cjs');
  const start = module_.startEgressProxy;
  let proxy, closing, output = '';
  t.mock.method(module_, 'startEgressProxy', async options => {
    proxy = await start(options);
    return proxy;
  });
  const script = "console.log('started'); setTimeout(()=>console.log('completed'),2000)";
  await assert.rejects(runKernel({
    root, policy:policy(), command:'node', args:['-e',script], egress:{allow:['allowed.example.test']},
    onStdout(data) {
      output += data;
      if (!closing && output.includes('started')) closing = proxy.close();
    },
  }), {code:'KERNEL_EGRESS_PROXY_DIED'});
  assert.ok(closing);
  await closing;
  assert.equal(output.trim(), 'started');
});
