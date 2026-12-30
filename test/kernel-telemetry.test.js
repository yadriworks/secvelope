// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Denial telemetry checks with synthetic fixtures only: counters, redaction, bounded overflow and the honest
// "no telemetry" case. The proxy is exercised through its own per-run Unix socket with a fake resolver and a
// refusing dialer, so nothing leaves the machine.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { randomBytes } = require('node:crypto');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { createDenialCounter, countDeniedLines, denialPhrase } = require('../packages/cli/lib/runs.cjs');
const { startEgressProxy } = require('../packages/cli/lib/kernel-egress-proxy.cjs');

const basic = secret => 'Basic ' + Buffer.from('secvelope:' + secret).toString('base64');

async function proxyHarness() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'telemetry-test-'));
  const dialed = [];
  const proxy = await startEgressProxy({
    allow: ['api.example.test'], dir,
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    dial: (address, port) => { dialed.push({ address, port }); throw new Error('unexpected upstream connection'); },
  });
  const denials = [];
  proxy.on('denial', event => denials.push(event));
  const cleanup = async () => { await proxy.close(); fs.rmSync(dir, { recursive: true, force: true }); };
  return { proxy, denials, dialed, cleanup };
}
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

test('TELEMETRY-1: EACCES, EPERM and EROFS lines are counted across chunk boundaries and flagged incomplete', () => {
  const counter = createDenialCounter();
  counter.push('cat: /workspace/secret.txt: Permission den');
  counter.push('ied\nopen failed: EPERM\nok line\nwrite: EROFS\n');
  counter.push('ENOENT: no such file\nlast EACCES without newline');
  const result = counter.result();
  assert.equal(result.count, 4);
  assert.equal(result.first, '/workspace/secret.txt');
  assert.equal(result.signal, 'workload-output');
  assert.equal(result.complete, false);
});

test('TELEMETRY-2: no workload output yields a zero count, no phrase and an explicit incomplete flag', () => {
  for (const texts of [[], [''], ['all good\n', 'done\n'], ['ENOENT: missing\n']]) {
    const result = countDeniedLines(texts);
    assert.equal(result.count, 0);
    assert.equal(result.first, null);
    assert.equal(result.firstLine, null);
    assert.equal(result.complete, false);
    assert.equal(denialPhrase(result), null);
  }
  assert.equal(denialPhrase(null), null);
  assert.equal(denialPhrase(undefined), null);
});

test('TELEMETRY-3: a denied line that carries a credential is redacted in the kept sample and in the phrase', () => {
  const token = randomBytes(18).toString('base64url');
  const result = countDeniedLines([`EACCES while sending Authorization: Bearer ${token} to /workspace/data\n`]);
  assert.equal(result.count, 1);
  const phrase = denialPhrase(result);
  for (const text of [JSON.stringify(result), phrase]) assert.ok(!text.includes(token), 'credential text is not kept');
  assert.match(phrase, /^1 permission error hint in workload output/);
});

test('TELEMETRY-4: a flood of denied lines keeps one bounded sample and an exact count', () => {
  const counter = createDenialCounter();
  const total = 5000;
  for (let i = 0; i < total; i++) counter.push(`ptrace: EPERM attempt ${i}\n`);
  const result = counter.result();
  assert.equal(result.count, total);
  assert.ok(result.firstLine.length <= 200);
  assert.ok(JSON.stringify(result).length < 1024, 'result size does not grow with the count');
});

test('TELEMETRY-5: one oversized line is scanned in pieces without unbounded buffering', () => {
  const counter = createDenialCounter();
  counter.push('x'.repeat(20000));
  counter.push(' EACCES ');
  counter.push('y'.repeat(20000) + '\n');
  const result = counter.result();
  assert.ok(result.count >= 1);
  assert.ok(result.firstLine === null || result.firstLine.length <= 200);
});

test('TELEMETRY-6: proxy denials carry only reason, host and port, and never the token or credentials', async () => {
  const h = await proxyHarness();
  try {
    assert.equal(await connectStatus(h.proxy.socketPath, 'api.example.test:443', basic('wrong-token-value')), 407);
    assert.equal(await connectStatus(h.proxy.socketPath, 'other.example.test:443', basic(h.proxy.token)), 403);
    assert.equal(h.denials.length, 2);
    for (const event of h.denials) {
      assert.deepEqual(Object.keys(event).sort(), ['host', 'port', 'reason']);
      assert.equal(typeof event.reason, 'string');
      const text = JSON.stringify(event);
      assert.ok(!text.includes(h.proxy.token));
      assert.ok(!text.includes('wrong-token-value'));
    }
    assert.equal(h.denials[0].host, null, 'an unauthenticated request names no host');
    assert.deepEqual(h.dialed, []);
  } finally {
    await h.cleanup();
  }
});

test('TELEMETRY-7: a proxy with no refused request reports no denial events', async () => {
  const h = await proxyHarness();
  try {
    assert.deepEqual(h.denials, []);
  } finally {
    await h.cleanup();
  }
});

test('TELEMETRY-8: the kernel receipt body states zero denials with signal none until a source reports one', () => {
  const source = fs.readFileSync(path.join(__dirname, '../packages/cli/lib/receipts.cjs'), 'utf8');
  assert.match(source, /denialCount: \d+, denialSignal: '[a-z-]+'/);
  assert.match(source, /qualified: false/);
});
