// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Unit tests for the host-side egress proxy. Every check uses synthetic hosts, an injected fake resolver and an
// injected fake upstream connector, and talks only to the proxy's own per-run Unix socket. Nothing leaves the machine.
//
// The resolver records every request. The dial stub records and refuses all upstream connections.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {startEgressProxy} = require('../packages/cli/lib/kernel-egress-proxy.cjs');

const basic = secret => 'Basic ' + Buffer.from('secvelope:' + secret).toString('base64');

async function harness(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-test-'));
  const calls = {lookup: [], connect: []};
  const {resolve = async () => [{address: '93.184.216.34', family: 4}], ...policy} = overrides;
  const options = {
    allow: ['api.example.test'],
    ...policy,
    dir,
    resolve: async host => { calls.lookup.push(host); return resolve(host); },
    dial: (address, port, family) => {
      calls.connect.push({address, port, family});
      throw new Error('unexpected upstream connection');
    },
  };
  const proxy = await startEgressProxy(options);
  const denials = [];
  proxy.on('denial', event => denials.push(event));
  const cleanup = async () => { await proxy.close(); fs.rmSync(dir, {recursive: true, force: true}); };
  return {proxy, calls, denials, dir, cleanup};
}

// Sends one CONNECT request over the proxy socket and resolves with the numeric status of the first response line.
function connectStatus(socketPath, target, authorization) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(socketPath);
    let seen = '';
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('no response')); }, 3000);
    socket.on('data', chunk => {
      seen += chunk.toString('latin1');
      const match = /^HTTP\/1\.[01] (\d{3})/.exec(seen);
      if (match) { clearTimeout(timer); socket.destroy(); resolve(Number(match[1])); }
    });
    socket.on('close', () => { clearTimeout(timer); if (!/^HTTP\//.test(seen)) resolve(0); });
    socket.on('error', error => { clearTimeout(timer); reject(error); });
    const lines = ['CONNECT ' + target + ' HTTP/1.1', 'Host: ' + target];
    if (authorization !== undefined) lines.push('Proxy-Authorization: ' + authorization);
    socket.write(lines.join('\r\n') + '\r\n\r\n');
  });
}

test('EGRESS-1: the module exports startEgressProxy and spawns no shell', () => {
  assert.equal(typeof startEgressProxy, 'function');
  const source = fs.readFileSync(path.join(__dirname, '../packages/cli/lib/kernel-egress-proxy.cjs'), 'utf8');
  assert.doesNotMatch(source, /child_process/);
  assert.match(source, /timingSafeEqual/);
});

test('EGRESS-2: start returns socketPath, a random per-run token, close and on; the socket is owner-only', async () => {
  const a = await harness();
  const b = await harness();
  try {
    assert.equal(typeof a.proxy.close, 'function');
    assert.equal(typeof a.proxy.on, 'function');
    assert.equal(path.basename(a.proxy.socketPath), 'egress.sock');
    assert.equal(typeof a.proxy.token, 'string');
    assert.ok(a.proxy.token.length >= 32);
    assert.notEqual(a.proxy.token, b.proxy.token);
    if (process.platform !== 'win32') assert.equal(fs.statSync(a.proxy.socketPath).mode & 0o777, 0o600);
  } finally {
    await a.cleanup();
    await b.cleanup();
  }
});

test('EGRESS-3: missing or wrong credentials get 407, a denial event, and no resolution or upstream connection', async () => {
  const h = await harness();
  try {
    const target = 'api.example.test:443';
    assert.equal(await connectStatus(h.proxy.socketPath, target, undefined), 407);
    assert.equal(await connectStatus(h.proxy.socketPath, target, basic('not-the-token')), 407);
    assert.equal(await connectStatus(h.proxy.socketPath, target, 'Bearer ' + h.proxy.token), 407);
    assert.equal(await connectStatus(h.proxy.socketPath, target, 'Basic ' + Buffer.from('other:' + h.proxy.token).toString('base64')), 407);
    assert.equal(h.denials.length, 4);
    assert.deepEqual(h.calls.lookup, []);
    assert.deepEqual(h.calls.connect, []);
  } finally {
    await h.cleanup();
  }
});

test('EGRESS-4: destinations outside the policy are refused after authentication, without resolution', async () => {
  const h = await harness();
  try {
    const auth = basic(h.proxy.token);
    for (const target of ['other.example.test:443', 'api.example.test:80', 'api.example.test:8443', 'sub.api.example.test:443', '93.184.216.34:443', '[2001:db8::1]:443', '*.example.test:443', 'api.example.test']) {
      const status = await connectStatus(h.proxy.socketPath, target, auth);
      assert.ok(status === 403 || status === 400, `${target} refused with ${status}`);
    }
    assert.equal(h.denials.length, 8);
    assert.deepEqual(h.calls.lookup, []);
    assert.deepEqual(h.calls.connect, []);
  } finally {
    await h.cleanup();
  }
});

test('EGRESS-5: an empty allow list refuses everything', async () => {
  const h = await harness({allow: []});
  try {
    assert.equal(await connectStatus(h.proxy.socketPath, 'api.example.test:443', basic(h.proxy.token)), 403);
    assert.deepEqual(h.calls.lookup, []);
    assert.deepEqual(h.calls.connect, []);
  } finally {
    await h.cleanup();
  }
});

test('EGRESS-6: an allowed host that resolves to any non-public address is refused and never connected', async () => {
  const blocked = ['0.0.0.1', '10.0.0.5', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.168.1.1', '224.0.0.1', '240.0.0.1', '255.255.255.255'];
  const blocked6 = ['::1', '::', 'fc00::1', 'fd12::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:10.0.0.1'];
  const cases = [...blocked.map(address => ({address, family: 4})), ...blocked6.map(address => ({address, family: 6}))];
  for (const bad of cases) {
    // One bad record among otherwise public ones must still refuse the whole request.
    const h = await harness({resolve: async () => [{address: '93.184.216.34', family: 4}, bad]});
    try {
      const status = await connectStatus(h.proxy.socketPath, 'api.example.test:443', basic(h.proxy.token));
      assert.equal(status, 403, `${bad.address} refused with ${status}`);
      assert.deepEqual(h.calls.lookup, ['api.example.test'], bad.address);
      assert.equal(h.denials[0]?.reason, 'resolution_refused', bad.address);
      assert.deepEqual(h.calls.connect, [], bad.address);
      assert.equal(h.denials.length, 1, bad.address);
    } finally {
      await h.cleanup();
    }
  }
});

test('EGRESS-7: a failed resolution fails closed', async () => {
  const h = await harness({resolve: async () => { throw new Error('synthetic resolver failure'); }});
  try {
    const status = await connectStatus(h.proxy.socketPath, 'api.example.test:443', basic(h.proxy.token));
    assert.equal(status, 403);
    assert.deepEqual(h.calls.lookup, ['api.example.test']);
    assert.equal(h.denials[0]?.reason, 'resolution_refused');
    assert.deepEqual(h.calls.connect, []);
  } finally {
    await h.cleanup();
  }
});

test('EGRESS-8: close removes the socket, is idempotent, and later connections fail', async () => {
  const h = await harness();
  const {socketPath} = h.proxy;
  assert.ok(fs.existsSync(socketPath));
  await h.proxy.close();
  await h.proxy.close();
  assert.equal(fs.existsSync(socketPath), false);
  await assert.rejects(connectStatus(socketPath, 'api.example.test:443', basic(h.proxy.token)));
  fs.rmSync(h.dir, {recursive: true, force: true});
});

test('EGRESS-9: a bad option set fails closed instead of starting an open proxy', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-test-'));
  try {
    await assert.rejects(startEgressProxy({dir, allow: ['*'], resolve: async () => [], dial: assert.fail}));
    await assert.rejects(startEgressProxy({dir, allow: ['93.184.216.34'], resolve: async () => [], dial: assert.fail}));
    assert.equal(fs.existsSync(path.join(dir, 'egress.sock')), false);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('EGRESS-10: an allowed public answer reaches the handshake without dialing upstream', async () => {
  const h = await harness();
  try {
    assert.equal(await connectStatus(h.proxy.socketPath, 'api.example.test:443', basic(h.proxy.token)), 200);
    assert.deepEqual(h.calls.lookup, ['api.example.test']);
    assert.deepEqual(h.calls.connect, []);
  } finally {
    await h.cleanup();
  }
});

test('EGRESS-11: default confinement is unchanged and opt-in exposes only the proxy mount', () => {
  const {runArgs, egressRules, egressOption} = require('../packages/cli/lib/kernel-launch.cjs');
  const sample = {
    name: 'secvelope-run-0123456789abcdef', info: {uid: 1000, gid: 1000}, root: '/srv/p', state: '/srv/state',
    runtimeImage: 'sha256:' + 'b'.repeat(64), selected: ['image', '/bin/sh'], args: ['-c', 'true'],
    mounts: {writeDirectories: [], writeFiles: [], masks: [], privateMasks: [], droppedMasks: 0},
  };
  const off = runArgs(sample);
  assert.deepEqual(runArgs({...sample, egress: false}), off);
  assert.deepEqual(egressRules(), []);
  assert.doesNotMatch(off.join(' '), /egress|_proxy=|loopback-bridge/i);
  const egress = {socketPath: '/srv/one/egress.sock', token: 'a'.repeat(43)};
  const on = runArgs({...sample, egress});
  for (const args of [off, on]) {
    assert.equal(args.filter(arg => arg === '--network').length, 1);
    assert.equal(args.at(args.indexOf('--network') + 1), 'none');
    assert.ok(args.includes('no-new-privileges'));
  }
  assert.deepEqual(egressRules(egress), ['w\t/run/secvelope-egress/egress.sock']);
  assert.deepEqual(on.filter(arg => arg.includes('dst=/run/secvelope-egress')), ['type=bind,src=/srv/one,dst=/run/secvelope-egress,ro=true']);
  assert.ok(on.includes('HTTPS_PROXY=http://secvelope:' + egress.token + '@127.0.0.1:3128'));
  assert.doesNotMatch(on.at(on.indexOf('-c') + 1), new RegExp(egress.token));
  for (const socketPath of ['/egress.sock', '/srv/unexpected.sock', 'one/egress.sock', '/srv/../egress.sock', '/srv/./egress.sock']) {
    assert.throws(() => egressOption({...egress, socketPath}), {code: 'KERNEL_EGRESS_POLICY_INVALID'});
  }
  assert.throws(() => egressOption({...egress, token: ''}), {code: 'KERNEL_EGRESS_POLICY_INVALID'});
});

test('EGRESS-12: special-use destinations stay blocked in both address families', () => {
  const {isBlockedAddress} = require('../packages/cli/lib/kernel-egress-proxy.cjs');
  for (const ip of ['192.0.0.1', '192.0.2.1', '192.88.99.1', '198.18.0.1', '198.19.255.254',
    '198.51.100.42', '203.0.113.1', '::ffff:192.0.2.1', '2001:db8::1', '2001:2::1', '2001::1',
    '3fff:fff::1', '64:ff9b:1::1', '100::1', '2002:c000:201::1'])
    assert.equal(isBlockedAddress(ip), true, ip);
  for (const ip of ['93.184.216.34', '2606:4700:4700::1111', '::ffff:93.184.216.34'])
    assert.equal(isBlockedAddress(ip), false, ip);
});

test('Desktop bridge routes approved CONNECT through the authenticated proxy, never resolves other names', {skip:process.platform==='win32'}, async () => {
  const {bridge,sites} = require('../packages/cli/lib/mac-desktop.cjs');
  const h = await harness({allow:[...sites]});
  let adapter;
  try {
    adapter = await bridge(h.dir,h.proxy,assert.fail);
    for(const target of ['example.test:443','claude.ai:8443','127.0.0.1:443','claude.ai.example.test:443'])
      assert.equal(await connectStatus(adapter.socket,target),403);
    assert.deepEqual(h.calls.lookup,[]);
    assert.equal(await connectStatus(adapter.socket,'claude.ai:443','Basic ignored'),200);
    assert.deepEqual(h.calls.lookup,['claude.ai']);
    assert.deepEqual(h.calls.connect,[]);
  } finally {
    adapter?.close();
    await h.cleanup();
  }
});
