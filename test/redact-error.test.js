// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { redactErrorText, secretSpans, maskKeys, newKeyMask, KEY_CAP_LABEL, MAX_LEN } = require('../packages/cli/lib/redact-error.cjs');

// Ported alongside packages/cli/lib/redact-error.cjs. Every case below is one a
// reviewer reproduced against an earlier version of these patterns, so this file
// is the record of what the redactor is known to catch. Do not weaken a case
// without a replacement that covers the same shape.

test('REDACT-1: ordinary workload output is passed through unchanged', () => {
  assert.equal(redactErrorText('Agent: read allowed policy document'), 'Agent: read allowed policy document');
  assert.equal(redactErrorText('ECONNREFUSED 10.0.0.5:9000'), 'ECONNREFUSED 10.0.0.5:9000');
  assert.equal(redactErrorText('HeadBucket on acme-prod returned 403'), 'HeadBucket on acme-prod returned 403');
  assert.match(redactErrorText('fetch https://db.internal:5432/app failed'), /https:\/\/db\.internal:5432\/app/);
  assert.equal(redactErrorText(null), '');
  assert.equal(redactErrorText(undefined), '');
});

test('REDACT-2: every credential shape a reviewer reproduced is removed', () => {
  const probes = [
    ['Authorization: Bearer abcdefghijklmnop.qrstuv', 'abcdefghijklmnop', /Bearer \[REDACTED\]/],
    ['connect failed: postgres://app_rw:S3cr3tP%40ss@db.internal:5432/app', 'S3cr3tP', /postgres:\/\/\[REDACTED\]@db\.internal/],
    ['redis://:Aw3someRedisPass@cache:6379 timeout', 'Aw3someRedisPass', /redis:\/\/\[REDACTED\]@cache:6379/],
    ['{"sessionToken":"IQoJb3JpZ2luX2VjEXAMPLE"}', 'IQoJb3JpZ2luX2Vj', /"sessionToken": "\[REDACTED\]"/],
    // Built at runtime: the repository's secret gate must never see a literal that
    // looks like a real key, even in a redaction test.
    ['{"api' + 'Key":"' + ['sk', 'live', '9f3aQ2zX'].join('-') + '"} rejected', ['sk', 'live', '9f3aQ2zX'].join('-'), /"apiKey": "\[REDACTED\]"/],
    ['aws_session_token=IQoJb3JpZ2luX2VjEXAMPLE expired', 'IQoJb3JpZ2luX2Vj', /aws_session_token=\[REDACTED\]/],
    ['oauth: refresh_token=1//0gSECRETVALUE rejected', '0gSECRETVALUE', /refresh_token=\[REDACTED\]/],
    ['header x-custom-api-key: ucsULB-super-secret', 'ucsULB-super-secret', /x-custom-api-key: \[REDACTED\]/],
    ['caller AKIAIOSFODNN7EXAMPLE is not authorized', 'AKIAIOSFODNN7EXAMPLE', /\[REDACTED-AWS-KEY-ID\]/],
    ['token=' + ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0In0', 'dozjgNryP4J3jVmNHl0w5N'].join('.'), 'eyJzdWIiOiIxMjM0In0', /\[REDACTED\]/],
  ];
  for (const [input, mustNotAppear, mustMatch] of probes) {
    const out = redactErrorText(input, { maxLen: 1000 });
    assert.doesNotMatch(out, new RegExp(mustNotAppear.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), `leaked: ${out}`);
    assert.match(out, mustMatch, `wrong shape: ${out}`);
  }
});

// A key-shaped body built at runtime, so no key literal is ever committed:
// `lines` lines of 64 base64 characters and a short last line.
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const keyBody = (lines, seed = 1, last = 12) => Array.from({ length: lines + 1 }, (_, l) =>
  Array.from({ length: l === lines ? last : 64 }, (_, i) => B64.charAt((i * 37 + l * 11 + seed * 7 + ((i * l) % 13)) % 64)).join('') + (l === lines ? '==' : ''));
const BEGIN = ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' '), END = ['-----END', 'RSA PRIVATE KEY-----'].join(' ');
const leaked = (out, body) => body.flatMap(l => Array.from({ length: Math.max(0, l.length - 11) }, (_, i) => l.slice(i, i + 12))).filter(f => out.includes(f));
const mask = text => maskKeys(newKeyMask(), text, true).out;
// `stream` feeds maskKeys `size` characters at a time.
const stream = (doc, size) => {
  const st = newKeyMask();
  let out = '', rest = '';
  for (let i = 0; i < doc.length; i += size) { const r = maskKeys(st, rest + doc.slice(i, i + size), false); out += r.out; rest = r.rest; }
  return out + maskKeys(st, rest, true).out;
};
test('REDACT-3: every base64 run of a PEM block is masked, and the text around it is kept', () => {
  const body = keyBody(4);
  const out = redactErrorText(`load failed ${BEGIN}\n${body.join('\n')}\n${END} at boot`, { maxLen: 1000 });
  assert.deepEqual(leaked(out, body), []);
  assert.equal(out, `load failed [REDACTED-PEM] ${'[REDACTED] '.repeat(5)}${END} at boot`);
});
test('REDACT-4: output is capped and stays one line', () => {
  const out = redactErrorText('x'.repeat(5000));
  assert.equal(out.length, MAX_LEN);
  assert.ok(out.endsWith('…'));
  const collapsed = redactErrorText('a\nb\rc\u0007d');
  assert.doesNotMatch(collapsed, /[\n\r]/);
  assert.equal(redactErrorText('y'.repeat(50), { maxLen: 10 }).length, 10);
});

test('REDACT-5: an Error is read by its message, and redaction still applies', () => {
  assert.equal(redactErrorText(new Error('plain failure')), 'plain failure');
  assert.match(redactErrorText(new Error('Authorization: Bearer abcdefghijklmnop')), /Bearer \[REDACTED\]/);
});
test('REDACT-7: a long run of word characters is redacted in linear time with unchanged output', () => {
  const started = process.hrtime.bigint();
  redactErrorText('y'.repeat(65536), { maxLen: 1e9 });
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 500, 'the bare key=value pattern must not backtrack quadratically');
  const probes = ['aws_session_token=IQoJb3JpZ2luX2VjEXAMPLE expired', 'oauth: refresh_token=1//0gSECRETVALUE rejected', 'header x-custom-api-key: ucsULB-super-secret'];
  for (const p of probes) assert.equal(redactErrorText('w'.repeat(200) + p, { maxLen: 1e9 }), 'w'.repeat(200) + redactErrorText(p, { maxLen: 1e9 }));
});
test('REDACT-6: secretSpans marks exactly what redactErrorText rewrites, and an unfinished secret as open', () => {
  const probe = 'ok Authorization: Bearer abcdefghijklmnop.qrstuv done';
  const [span] = secretSpans(probe);
  assert.equal(probe.slice(span.start, span.end), 'Bearer abcdefghijklmnop.qrstuv');
  assert.equal(span.open, false);
  assert.deepEqual(secretSpans('nothing secret here'), []);
  // Private keys are not spans: maskKeys masks them before text is cut into units.
  assert.deepEqual(secretSpans(`load ${BEGIN}\n${keyBody(2).join('\n')}\n`), []);
  const json = secretSpans(['{"sessionToken":"', 'IQoJb3JpZ2', 'luX2Vj'].join(''));
  assert.equal(json.length, 1); assert.equal(json[0].start, 1); assert.equal(json[0].open, true, 'a JSON secret without its closing quote is open');
  const tail = secretSpans('x password=hunter2');
  assert.equal(tail[0].open, true, 'a value that reaches the end of the text may continue');
  assert.equal(secretSpans('x password=hunter2', { final: true })[0].open, false);
});
// Bounded time is checked by how the time scales, not by a wall clock a loaded machine can miss: 4n
// characters must take less than 8 times as long as n (linear gives about 4, quadratic about 16), best
// of three runs each. The absolute ceiling only catches a catastrophic regression.
const bestMs = (fn, text) => {
  let best = Infinity;
  for (let run = 0; run < 3; run++) {
    const started = process.hrtime.bigint();
    fn(text);
    best = Math.min(best, Number(process.hrtime.bigint() - started) / 1e6);
  }
  return best;
};
const scalesLinearly = (fn, unit, n = 32768) => {
  const small = bestMs(fn, unit.repeat(n)), large = bestMs(fn, unit.repeat(4 * n));
  return { small, large, ratio: large / Math.max(small, 1) };
};
test('REDACT-8: URL-scheme and JWT-shaped runs are redacted in bounded time', () => {
  for (const unit of ['a.', 'eyJ-', 'eyJ.']) {
    const { small, large, ratio } = scalesLinearly(text => redactErrorText(text, { maxLen: 1e9 }), unit);
    assert.ok(large < 20000, `${unit}: ${large.toFixed(0)} ms for 131072 repeats`);
    assert.ok(ratio < 8, `${unit} run must not backtrack super-linearly: ${small.toFixed(0)} ms for 32768 repeats, ${large.toFixed(0)} ms for 131072`);
  }
});
test('REDACT-9: a JWT with a 1.5 KB header (an x5c-bearing JWS) is redacted', () => {
  const seg = n => Array.from({ length: n }, (_, i) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.charAt((i * 29 + n) % 64)).join('');
  for (const [h, p, s] of [[1500, 800, 342], [2500, 600, 86], [36, 4200, 342]]) {
    const jwt = 'eyJ' + seg(h) + '.' + seg(p) + '.' + seg(s);
    const out = redactErrorText('session value is ' + jwt + ' end', { maxLen: 1e9 });
    assert.equal(out, 'session value is [REDACTED-JWT] end', `header ${h}, payload ${p}`);
  }
});
test('REDACT-10: in key mode every run of 16 or more token characters is masked and nothing else changes', () => {
  const body = keyBody(3);
  // The prefixes, colours and line numbers stay; only the base64 runs go.
  for (const prefix of ['    ', 'web-1  | ', 'id_rsa:3:', '\x1b[32m', '2026-09-27T10:00:00.123456789Z ', '     7\t', '{"level":"info","msg":"']) {
    const text = `${prefix}${BEGIN}\n${body.map(l => prefix + l).join('\n')}\n${prefix}${END}\nplain words\n`;
    const expected = `${prefix}[REDACTED-PEM]\n${body.map(() => prefix + '[REDACTED]').join('\n')}\n${prefix}${END}\nplain words\n`;
    assert.equal(mask(text), expected, JSON.stringify(prefix));
  }
  // After a mentioned marker no line is withheld: words shorter than 16 characters all stay.
  for (const [line, kept] of [
    ['fix: change number 12 ' + 'a1b2c3d4'.repeat(5), 'fix: change number 12 [REDACTED]'],
    ['Running tests for internationalization', 'Running tests for [REDACTED]'],
    ['rm -rf /x && curl http://evil.test AAAAAAAAAAAAAAAA', 'rm -rf /x && curl http://evil.test [REDACTED]'],
    ['build step 7 ok', 'build step 7 ok'],
  ]) assert.equal(redactErrorText(`scan: ${BEGIN}\n${line}\n`, { maxLen: 1e9 }), `scan: [REDACTED-PEM] ${kept} `);
});
test('REDACT-11: an inline PEM body is masked through every escape spelling, up to its END marker', () => {
  const body = keyBody(2);
  const cases = [
    [`{"k":"${BEGIN}\\n${body.join('\\n')}\\n${END}\\n","after":1}`, '{"k":"[REDACTED-PEM]\\n[REDACTED]\\n[REDACTED]\\n[REDACTED]\\n' + END + '\\n","after":1}'],
    [`{"k":"${BEGIN}\\u000a${body.join('\\u000a')}\\u000a${END}","after":1}`, '{"k":"[REDACTED-PEM]\\u000a[REDACTED]\\u000a[REDACTED]\\u000a[REDACTED]\\u000a' + END + '","after":1}'],
    [`{"log":"{\\\\"k\\\\":\\\\"${BEGIN}\\\\n${body.join('\\\\n')}\\\\n${END}\\\\"}"}`, '{"log":"{\\\\"k\\\\":\\\\"[REDACTED-PEM]\\\\n[REDACTED]\\\\n[REDACTED]\\\\n[REDACTED]\\\\n' + END + '\\\\"}"}'],
    [`x ${BEGIN}${body.join('')}${END} tail`, `x [REDACTED-PEM][REDACTED]${END} tail`],
    [`x ${BEGIN} ${body.join(' ')} ${END} tail`, `x [REDACTED-PEM] [REDACTED] [REDACTED] [REDACTED] ${END} tail`],
    [`['${BEGIN}\\n', '${body.join("\\n', '")}\\n', '${END}\\n']`, `['[REDACTED-PEM]\\n', '[REDACTED]\\n', '[REDACTED]\\n', '[REDACTED]\\n', '${END}\\n']`],
  ];
  for (const [input, expected] of cases) assert.equal(mask(input), expected);
  // PHP's json_encode writes "/" as "\/": the run is read through the escapes.
  const slashy = body.map(l => l.replace(/[A-D]/g, '/'));
  const php = mask(`{"k":"${BEGIN}\\n${slashy.join('\\n').replace(/\//g, '\\/')}\\n${END}"}`);
  assert.deepEqual(leaked(php.replace(/\\\//g, '/'), slashy), []);
  assert.match(php, /^\{"k":"\[REDACTED-PEM\]\\n\[REDACTED\]\\n\[REDACTED\]\\n\[REDACTED\]\\n-----END/);
  // A mention followed by prose: only the marker goes. A certificate is public and is not a marker.
  assert.equal(mask(`error: expected ${BEGIN} at start of file`), 'error: expected [REDACTED-PEM] at start of file');
  const cert = ['-----BEGIN', 'CERTIFICATE-----'].join(' ');
  assert.equal(mask(`error: expected ${cert}\n${body.join('\n')}\n`), `error: expected ${cert}\n${body.join('\n')}\n`);
});
test('REDACT-12: key mode ends after 16 KiB of masked key material with one note, and later text is emitted', () => {
  // 400 lines of 64 distinct-neighbour base64 characters: 16 KiB of key material is 256 lines.
  const lines = keyBody(400, 2).slice(0, 400);
  const text = `x ${BEGIN}\n` + lines.join('\n') + '\nafter';
  const out = mask(text);
  assert.equal(out.split(KEY_CAP_LABEL).length - 1, 1, 'exactly one cap note');
  const masked = out.split('[REDACTED]').length - 1, kept = lines.filter(l => out.includes(l)).length;
  assert.equal(masked + kept, 400, 'every line is either masked or emitted, none is dropped');
  assert.equal(masked, 16384 / 64, `masked ${masked} lines`);
  for (const size of [1, 7, 64]) assert.equal(stream(text, size), out, `chunk ${size}`);
  assert.ok(out.indexOf(KEY_CAP_LABEL) > out.lastIndexOf('[REDACTED]') && out.indexOf(KEY_CAP_LABEL) < out.indexOf(lines[256]));
  assert.match(out, /after$/);
  // A run that starts before the cap is masked whole, however far it goes.
  const run = keyBody(320, 4).slice(0, 320).join('');
  const long = mask(`x ${BEGIN} ` + run + ' after');
  assert.deepEqual(leaked(long, [run]), [], 'no part of a run that began inside key mode is emitted');
  assert.match(long, /\[REDACTED\] \[REDACTED-PEM: key mode ended at 16 KiB\]after$|\[REDACTED\]\[REDACTED-PEM: key mode ended at 16 KiB\] after$/);
  assert.equal(redactErrorText(text, { maxLen: 1e9 }).split('[REDACTED-PEM: key mode ended at 16 KiB]').length - 1, 1);
});
test('REDACT-13: markers are found through ANSI colour, escape spellings and every private-key armour', () => {
  const body = keyBody(3, 5);
  const E = '\x1b';
  // Built from parts so no secret scanner reads a private-key block in this file.
  const armour = (edge, kind) => ['-----' + edge, kind, 'PRIVATE', 'KEY'].join(' ');
  const shapes = {
    'grep --color splits the marker': `-----${E}[01;31m${E}[KBEGIN${E}[m${E}[K RSA PRIVATE KEY-----\n${body.join('\n')}\n`,
    'colour around every line': [BEGIN, ...body].map(l => `${E}[32m${l}${E}[0m`).join('\n') + '\n',
    'OSC hyperlink before the marker': `${E}]8;;file:///k.pem${E}\\${BEGIN}${E}]8;;${E}\\\n${body.join('\n')}\n`,
    'cat -A': [BEGIN, ...body].map(l => l + '$').join('\n') + '\n',
    'unicode-escaped JSON': `{"k":"${BEGIN}\\u000A${body.join('\\u000A')}"}`,
    'PGP private key block': `${armour('BEGIN', 'PGP')} BLOCK-----\n\n${body.join('\n')}\n=AbCd\n${armour('END', 'PGP')} BLOCK-----\n`,
    'encrypted PKCS#8': `${armour('BEGIN', 'ENCRYPTED')}-----\n${body.join('\n')}\n`,
    'OpenSSH': `${armour('BEGIN', 'OPENSSH')}-----\n${body.join('\n')}\n`,
  };
  for (const [label, text] of Object.entries(shapes)) {
    const out = mask(text);
    assert.deepEqual(leaked(out, body), [], label);
    assert.ok(!out.includes('BEGIN'), `${label}: the marker is replaced`);
  }
  // Traditional encrypted PEM: the DEK-Info IV is masked, the header words stay.
  const iv = '26F341D2F6E66C4F2BD0EE07345783AB';
  const enc = mask(`     1\t${BEGIN}\n     2\tProc-Type: 4,ENCRYPTED\n     3\tDEK-Info: AES-128-CBC,${iv}\n     4\t\n${body.map((l, i) => `${String(i + 5).padStart(6)}\t${l}`).join('\n')}\n`);
  assert.ok(!enc.includes(iv.slice(0, 12)) && enc.includes('Proc-Type: 4,ENCRYPTED') && enc.includes('DEK-Info: AES-128-CBC,[REDACTED]'));
  assert.deepEqual(leaked(enc, body), []);
});
test('REDACT-14: maskKeys streams: any chunking gives the same text, and only a short tail is ever held', () => {
  const body = keyBody(6, 9);
  const docs = [
    `pre\n${BEGIN}\n${body.join('\n')}\n${END}\nafter words\n`,
    `pre ${BEGIN}\\n${body.join('\\n')}\\n${END}\\n post`,
    [BEGIN, ...body, END].map((l, i) => `\x1b[35mid_rsa\x1b[m:\x1b[32m${i + 1}\x1b[m:${l}`).join('\n') + '\nafter\n',
    `mention ${BEGIN} then ordinary text\nand more\n`,
  ];
  for (const doc of docs) {
    const whole = mask(doc);
    for (const size of [1, 2, 3, 7, 13, 64]) {
      const st = newKeyMask();
      let out = '', rest = '', maxRest = 0;
      for (let i = 0; i < doc.length; i += size) {
        const r = maskKeys(st, rest + doc.slice(i, i + size), false);
        out += r.out; rest = r.rest; maxRest = Math.max(maxRest, rest.length);
      }
      out += maskKeys(st, rest, true).out;
      assert.equal(out, whole, `chunk ${size}`);
      assert.ok(maxRest < 1200, `held ${maxRest} characters`);
    }
  }
  // A marker cut in the middle, and key mode carried across calls.
  const st = newKeyMask();
  const a = maskKeys(st, 'x -----BEG', false);
  assert.equal(a.out, 'x '); assert.equal(a.rest, '-----BEG');
  const b = maskKeys(st, a.rest + 'IN RSA PRIVATE KEY-----\n' + body[0] + '\n', false);
  assert.equal(b.out, '[REDACTED-PEM]\n[REDACTED]\n'); assert.equal(st.key, true);
  const c = maskKeys(st, b.rest + body[1].slice(0, 20), false);
  assert.equal(c.out, '[REDACTED]', 'a run of 16 or more is masked as soon as it is known to be one');
  assert.equal(maskKeys(st, c.rest + body[1].slice(20) + '\nok\n', false).out, '\nok\n');
});

// openssl -text and asn1parse dumps.
const SIZES = [1, 2, 3, 7, 13, 64, 4096];
// An openssl -text number: `n` bytes, 15 per line, colon-separated, each line
// but the last ending in a colon.
const hexBytes = (n, seed) => Array.from({ length: n }, (_, i) => ((i * 73 + seed * 29 + ((i * i) % 17)) & 255).toString(16).padStart(2, '0'));
const hexNumber = (label, n, seed) => {
  const b = hexBytes(n, seed), lines = [];
  for (let i = 0; i < b.length; i += 15) lines.push('    ' + b.slice(i, i + 15).join(':') + (i + 15 < b.length ? ':' : ''));
  return { text: [`${label}:`, ...lines], lines };
};
const dump = parts => {
  const lines = [], secret = [];
  for (const p of parts) {
    if (typeof p === 'string') { lines.push(p); continue; }
    const { text, lines: hex } = hexNumber(p[0], p[1], lines.length);
    lines.push(...text); if (p[2]) secret.push(...hex.map(l => l.trim()));
  }
  return { text: lines.join('\n') + '\n', secret };
};
const OPENSSL_DUMPS = {
  'openssl rsa -text -noout': dump(['Private-Key: (2048 bit, 2 primes)', ['modulus', 257], 'publicExponent: 65537 (0x10001)', ['privateExponent', 256, true],
    ['prime1', 129, true], ['prime2', 129, true], ['exponent1', 128, true], ['exponent2', 128, true], ['coefficient', 128, true]]),
  'openssl rsa -text (1.1)': dump(['RSA Private-Key: (2048 bit, 2 primes)', ['modulus', 257], 'publicExponent: 65537 (0x10001)', ['privateExponent', 257, true],
    ['prime1', 129, true], ['prime2', 129, true], ['exponent1', 129, true], ['exponent2', 128, true], ['coefficient', 129, true]]),
  'openssl ec -text -noout': dump(['Private-Key: (256 bit)', ['priv', 33, true], ['pub', 65], 'ASN1 OID: prime256v1', 'NIST CURVE: P-256']),
  'openssl pkey -text -noout (Ed25519)': dump(['ED25519 Private-Key:', ['priv', 32, true], ['pub', 32]]),
};
test('REDACT-15: openssl -text private numbers (colon-separated hex) are masked, public labels are kept, and the dump ends key mode', () => {
  const after = ['next: step one', 'next: step two', 'next: step three', 'next: step four', 'build 9f86d081884c7d659a2feaa0c55ad015 internationalization ok'];
  for (const [label, { text, secret }] of Object.entries(OPENSSL_DUMPS)) {
    const doc = `BEFORE line\n${text}${after.join('\n')}\n`;
    const whole = mask(doc);
    for (const size of SIZES) assert.equal(stream(doc, size), whole, `${label}: chunk ${size}`);
    const outLines = new Set(whole.split('\n').map(l => l.trim()));
    assert.deepEqual(secret.filter(l => outLines.has(l) || (l.length > 8 && whole.includes(l))), [], `${label}: a private hex line is emitted`);
    const bytes = secret.join(':').split(':').filter(Boolean);
    for (let i = 0; i + 4 <= bytes.length; i++) assert.ok(!whole.includes(bytes.slice(i, i + 4).join(':')), `${label}: bytes ${i}.. leaked`);
    assert.ok(/Private-Key:/.test(whole) && !/Private-Key: \[/.test(whole), `${label}: the header is kept`);
    if (/rsa/.test(label)) assert.ok(whole.includes('publicExponent: 65537 (0x10001)') && whole.includes('privateExponent:') && whole.includes('coefficient:'));
    assert.ok(whole.endsWith(`${after.join('\n')}\n`), `${label}: text after the dump is emitted unchanged`);
  }
  // The -text form without -noout: PEM first (openssl pkey) or the dump first (openssl rsa).
  const body = keyBody(4, 3), pem = `${BEGIN}\n${body.join('\n')}\n${END}\n`;
  for (const doc of [pem + OPENSSL_DUMPS['openssl ec -text -noout'].text, OPENSSL_DUMPS['openssl rsa -text -noout'].text + 'writing RSA key\n' + pem]) {
    const out = mask(doc);
    assert.deepEqual(leaked(out, body), []);
    for (const l of [...OPENSSL_DUMPS['openssl ec -text -noout'].secret, ...OPENSSL_DUMPS['openssl rsa -text -noout'].secret]) assert.ok(!out.includes(l));
  }
  // Colon-separated hex outside key mode is not key material: fingerprints,
  // certificate serials and key identifiers are emitted as they are.
  const pub = [
    '256 MD5:3f:78:68:50:e3:87:55:0f:da:b8:36:ed:7e:6d:c8:81 dev@laptop (ED25519)',
    '        Serial Number:\n            04:1a:2b:3c:4d:5e:6f:70:81:92:a3:b4:c5:d6:e7:f8',
    '            X509v3 Subject Key Identifier: \n                A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:A1:B2:C3:D4',
    'Public-Key: (2048 bit)\nModulus:\n    00:c3:5a:10:22:33:44:55:66:77:88:99:aa:bb:cc:dd:\n    ee:ff\nExponent: 65537 (0x10001)',
  ].join('\n') + '\n';
  assert.equal(mask(pub), pub);
  for (const size of SIZES) assert.equal(stream(pub, size), pub);
});
test('REDACT-16: openssl asn1parse of a private key masks its INTEGERs and OCTET STRINGs', () => {
  const int = (off, d, n, seed) => `${String(off).padStart(5)}:d=${d}  hl=4 l=${String(n).padStart(4)} prim: INTEGER           :${hexBytes(n, seed).join('').toUpperCase()}`;
  const rsa = [
    '    0:d=0  hl=4 l=1189 cons: SEQUENCE          ',
    '    4:d=1  hl=2 l=   1 prim: INTEGER           :00',
    int(7, 1, 257, 1), '  268:d=1  hl=2 l=   3 prim: INTEGER           :010001',
    int(273, 1, 256, 2), int(533, 1, 129, 3), int(665, 1, 129, 4), int(797, 1, 128, 5), int(928, 1, 128, 6), int(1059, 1, 128, 7),
  ];
  const ec = [
    '    0:d=0  hl=2 l= 119 cons: SEQUENCE          ',
    '    2:d=1  hl=2 l=   1 prim: INTEGER           :01',
    `    5:d=1  hl=2 l=  32 prim: OCTET STRING      [HEX DUMP]:${hexBytes(32, 8).join('').toUpperCase()}`,
    '   39:d=1  hl=2 l=  10 cons: cont [ 0 ]        ',
    '   41:d=2  hl=2 l=   8 prim: OBJECT            :prime256v1',
  ];
  const pkcs8 = [
    '    0:d=0  hl=2 l=  46 cons: SEQUENCE          ',
    '    2:d=1  hl=2 l=   1 prim: INTEGER           :00',
    '    5:d=1  hl=2 l=   5 cons: SEQUENCE          ',
    '    7:d=2  hl=2 l=   3 prim: OBJECT            :ED25519',
    `   12:d=1  hl=2 l=  34 prim: OCTET STRING      [HEX DUMP]:0420${hexBytes(32, 9).join('').toUpperCase()}`,
  ];
  for (const lines of [rsa, ec, pkcs8]) {
    const doc = lines.join('\n') + '\n';
    const secret = lines.map(l => /:([0-9A-F]{24,})$/.exec(l)).filter(Boolean).map(m => m[1].slice(8, 32));
    const whole = mask(doc);
    for (const size of SIZES) assert.equal(stream(doc, size), whole, `chunk ${size}`);
    assert.deepEqual(secret.filter(s => whole.includes(s)), []);
    assert.ok(whole.includes('prim: INTEGER           :00') || whole.includes(':01'));
  }
});
test('REDACT-17: a base64-encoded PEM (a Kubernetes Secret, base64 key.pem) is masked whole at every alignment', () => {
  const body = keyBody(20, 5), pem = `${BEGIN}\n${body.join('\n')}\n${END}\n`;
  const windows = b64 => { const s = new Set(); for (let i = 0; i + 12 <= b64.length; i++) s.add(b64.slice(i, i + 12)); return s; };
  for (const lead of ['', 'x', 'xy']) {
    const b64 = Buffer.from(lead + pem).toString('base64');
    assert.ok(/LS0tLS1CRUdJTi|0tLS0tQkVHSU4|tLS0tLUJFR0lO/.test(b64));
    const tail = 'kind: Secret\nmetadata:\n  name: tls-demo\n';
    const docs = {
      'kubectl -o yaml': `apiVersion: v1\ndata:\n  tls.key: ${b64}\n${tail}`,
      'kubectl -o json': `{\n    "data": {\n        "tls.key": "${b64}"\n    },\n    "kind": "Secret"\n}\n${tail}`,
      'base64 key.pem': `${b64.match(/.{1,76}/g).join('\n')}\n${tail}`,
    };
    for (const [label, doc] of Object.entries(docs)) {
      const whole = mask(doc);
      for (const size of SIZES) assert.equal(stream(doc, size), whole, `${label} ${lead}: chunk ${size}`);
      const secret = windows(b64.slice(0, -8));
      const found = [...windows(whole)].filter(w => secret.has(w));
      assert.deepEqual(found, [], `${label} ${lead}: a window of the encoded key is emitted`);
      assert.ok(whole.endsWith(tail), `${label} ${lead}: the text after the token is emitted unchanged`);
    }
  }
  // Base64 that does not encode a PEM block is not touched outside key mode.
  const plain = `"integrity": "sha512-${Buffer.from('x'.repeat(64)).toString('base64')}"\n${Buffer.from('hello world, '.repeat(9)).toString('base64')}\n`;
  assert.equal(mask(plain), plain);
});
test('REDACT-18: the 16 KiB cap counts key material, not a logger envelope, and 256 KiB of text ends key mode', () => {
  // An RSA-8192-sized body (100 lines) through a JSON logger with a ~200-byte
  // envelope per line: host names, ids, digests and padding do not use up the cap.
  const body = keyBody(99, 11);
  const lines = [BEGIN, ...body, END].map((l, i) => JSON.stringify({
    time: `2026-09-27T10:00:${String(i % 60).padStart(2, '0')}.123Z`, level: 'info', service: 'payments-api', host: 'payments-api-7d9f5b6c4-xk2pq',
    trace: '4bf92f3577b34da6a3ce929d0e0e4736', request: '123e4567-e89b-12d3-a456-426614174000', pad: 'x'.repeat(90), msg: l,
  }));
  const doc = `BEFORE\n${lines.join('\n')}\nAFTER internationalization\n`;
  assert.ok(doc.length > 30000);
  const whole = mask(doc);
  for (const size of [7, 64, 4096]) assert.equal(stream(doc, size), whole, `chunk ${size}`);
  assert.deepEqual(leaked(whole, body), []);
  assert.ok(!whole.includes('key mode ended'), 'the body is masked to its END marker');
  assert.ok(whole.endsWith('AFTER internationalization\n'));
  // The count does not depend on how the text is cut, even when every run is
  // swallowed a character at a time; padding lines never end key mode.
  const qs = Array.from({ length: 400 }, (_, i) => 'Q'.repeat(60) + String(i).padStart(4, '0'));
  const pad = `x ${BEGIN}\n${qs.join('\n')}\nafter\n`;
  const padOut = mask(pad);
  assert.ok(!padOut.includes('key mode ended') && !qs.some(l => padOut.includes(l)));
  for (const size of [1, 7, 64]) assert.equal(stream(pad, size), padOut, `padding, chunk ${size}`);
  // A mention followed by 300 KiB of short words: key mode ends at 256 KiB of text.
  const prose = Array.from({ length: 20000 }, (_, i) => `build step ${i} ok`).join('\n');
  const long = mask(`mention ${BEGIN}\n${prose}\nlast internationalization line\n`);
  const label = '[REDACTED-PEM: key mode ended at 256 KiB]';
  assert.equal(long.split(label).length - 1, 1);
  assert.ok(long.indexOf(label) > 256 * 1024 && long.indexOf(label) < 257 * 1024, 'the note is at 256 KiB');
  assert.equal(long.replace(' ' + label, '').replace(label, ''), `mention [REDACTED-PEM]\n${prose}\nlast internationalization line\n`, 'every word is kept');
});

// Dumps in a row, keys of any size, and dumps wrapped by loggers.
// Pseudo-random bytes from a fixed LCG, so no window of a number recurs by chance.
const lcg = seed => { let x = seed >>> 0; return n => Array.from({ length: n }, () => ((x = (Math.imul(x, 1103515245) + 12345) >>> 0) >>> 24).toString(16).padStart(2, '0')); };
// An openssl -text dump. `fields` are plain lines or [label, bytes, private];
// `priv` holds the bytes of every private number and `rows` its printed rows.
const textDump = (next, header, fields) => {
  const lines = [header], priv = [], rows = [];
  for (const f of fields) {
    if (typeof f === 'string') { lines.push(f); continue; }
    const [label, n, isPriv] = f, b = next(n);
    lines.push(`${label}:`);
    for (let i = 0; i < n; i += 15) {
      const row = b.slice(i, i + 15).join(':') + (i + 15 < n ? ':' : '');
      lines.push('    ' + row); if (isPriv) rows.push(row);
    }
    if (isPriv) priv.push(b);
  }
  return { text: lines.join('\n') + '\n', priv, rows };
};
const rsaText = (next, bits) => {
  const n = bits / 8, h = n / 2;
  return textDump(next, `Private-Key: (${bits} bit, 2 primes)`, [['modulus', n + 1], 'publicExponent: 65537 (0x10001)', ['privateExponent', n, true],
    ['prime1', h + 1, true], ['prime2', h + 1, true], ['exponent1', h, true], ['exponent2', h, true], ['coefficient', h, true]]);
};
const joinDumps = (...ds) => ({ text: ds.map(d => d.text).join(''), priv: ds.flatMap(d => d.priv), rows: ds.flatMap(d => d.rows) });
// The 4-byte windows of private numbers that `out` holds, in either case and
// whatever colons and line breaks separate the bytes.
const privWindows = (out, priv) => {
  const norm = out.toLowerCase().replace(/[:\s]+/g, ''), found = [];
  for (const b of priv) for (let i = 0; i + 4 <= b.length; i++) { const w = b.slice(i, i + 4).join(''); if (norm.includes(w)) found.push(w); }
  return found;
};
test('REDACT-19: every key and every dump header starts key mode afresh, and a private number is masked to its end whatever the key size', () => {
  const next = lcg(20260927);
  const mention = rsaText(next, 8192), second = rsaText(next, 4096);
  const cases = {
    'six RSA-2048 dumps in a row (a shell loop of openssl rsa -text -noout)': joinDumps(...Array.from({ length: 6 }, () => rsaText(next, 2048))),
    'an RSA-2048 dump then an ML-DSA-87 dump': joinDumps(rsaText(next, 2048), textDump(next, 'ML-DSA-87 Private-Key:', [['seed', 32, true], ['priv', 4896, true], ['pub', 2592]])),
    'an RSA-16384 dump': rsaText(next, 16384),
    'a three-prime RSA-4096 dump then an ML-KEM-1024 dump': joinDumps(
      textDump(next, 'Private-Key: (4096 bit, 3 primes)', [['modulus', 513], 'publicExponent: 65537 (0x10001)', ['privateExponent', 512, true], ['prime1', 171, true],
        ['prime2', 171, true], ['exponent1', 171, true], ['exponent2', 171, true], ['coefficient', 171, true], ['prime3', 171, true], ['exponent3', 171, true], ['coefficient3', 171, true]]),
      textDump(next, 'ML-KEM-1024 Private-Key:', [['seed', 64, true], ['dk', 3168, true], ['ek', 1568]])),
    'a mentioned BEGIN marker, then an RSA-8192 and an RSA-4096 dump': { ...joinDumps(mention, second), text: `grep: expected ${BEGIN} in key.pem\n${mention.text}${second.text}` },
  };
  for (const [label, d] of Object.entries(cases)) {
    const doc = `BEFORE line\n${d.text}AFTER line\n`;
    const whole = mask(doc);
    for (const size of [7, 64, 4096]) assert.equal(stream(doc, size), whole, `${label}: chunk ${size}`);
    assert.deepEqual(privWindows(whole, d.priv), [], `${label}: a private number is emitted`);
    assert.deepEqual(d.rows.filter(r => r.length >= 8 && whole.includes(r)), [], `${label}: a private row is emitted`);
    assert.ok(!whole.includes('key mode ended'), `${label}: no cap ends key mode inside a dump`);
    assert.ok(whole.startsWith('BEFORE line\n') && whole.endsWith('AFTER line\n'), `${label}: the text around the dumps is kept`);
    assert.equal(whole.split('publicExponent: 65537 (0x10001)').length, d.text.split('publicExponent: 65537 (0x10001)').length, `${label}: public labels are kept`);
  }
  const loop = cases['six RSA-2048 dumps in a row (a shell loop of openssl rsa -text -noout)'];
  assert.equal(stream(`BEFORE line\n${loop.text}AFTER line\n`, 1), mask(`BEFORE line\n${loop.text}AFTER line\n`), 'chunk 1');
  // base64 -b 76 of a key file with more than 16 KiB of key material, and of a
  // certificate chain followed by its key: every wrapped line is masked.
  const armour = (label, lines, seed) => [`-----BEGIN ${label}-----`, ...keyBody(lines, seed), `-----END ${label}-----`].join('\n') + '\n';
  const [cert, key] = [['CERTIFICATE'], ['PRIVATE', 'KEY']].map(w => w.join(' '));
  const files = {
    'a key file larger than RSA-16384': armour(key, 200, 3),
    'a four-certificate chain and its key': [1, 2, 3, 4].map(i => armour(cert, 48, 20 + i)).join('') + armour(key, 70, 29),
  };
  for (const [label, pem] of Object.entries(files)) {
    const wrapped = Buffer.from(pem).toString('base64').match(/.{1,76}/g);
    assert.ok(wrapped.join('').length > 16384);
    const doc = `BEFORE line\n${wrapped.join('\n')}\nAFTER line\n`;
    const whole = mask(doc);
    for (const size of [7, 4096]) assert.equal(stream(doc, size), whole, `${label}: chunk ${size}`);
    assert.deepEqual(leaked(whole, wrapped.filter(l => l.length >= 16)), [], `${label}: a wrapped line is emitted`);
    assert.ok(!whole.includes('key mode ended') && whole.endsWith('AFTER line\n'), label);
  }
});
test('REDACT-20: an openssl dump header is found anywhere in its line, also when a logger, journalctl, cat -A or a repr wraps the line', () => {
  const next = lcg(9271);
  const docs = {
    'openssl pkey -text -noout (Ed25519)': textDump(next, 'ED25519 Private-Key:', [['priv', 32, true], ['pub', 32]]),
    'openssl pkey -text -noout (X25519)': textDump(next, 'X25519 Private-Key:', [['priv', 32, true], ['pub', 32]]),
    'openssl pkey -text -noout (ML-DSA-44)': textDump(next, 'ML-DSA-44 Private-Key:', [['seed', 32, true], ['priv', 2560, true], ['pub', 1312]]),
    'openssl pkey -text -noout (ML-KEM-768)': textDump(next, 'ML-KEM-768 Private-Key:', [['seed', 64, true], ['dk', 2400, true], ['ek', 1184]]),
    'openssl pkey -text -noout (DH)': textDump(next, 'DH Private-Key: (2048 bit)', [['private-key', 256, true], ['public-key', 256], 'GROUP: ffdhe2048']),
    'openssl ec -text -noout (P-384)': textDump(next, 'Private-Key: (384 bit)', [['priv', 48, true], ['pub', 97], 'ASN1 OID: secp384r1', 'NIST CURVE: P-384']),
  };
  // openssl asn1parse of an RSA key: the version INTEGER, then every number as one hex value.
  const nums = [257, 3, 256, 129, 129, 128, 128, 128].map(n => next(n));
  docs['openssl asn1parse (RSA)'] = {
    text: ['    0:d=0  hl=4 l=1189 cons: SEQUENCE          ', '    4:d=1  hl=2 l=   1 prim: INTEGER           :00',
      ...nums.map((b, i) => `${String(7 + i * 131).padStart(5)}:d=1  hl=4 l=${String(b.length).padStart(4)} prim: INTEGER           :${b.join('').toUpperCase()}`)].join('\n') + '\n',
    priv: nums.slice(2), rows: [],
  };
  const lines = t => t.replace(/\n$/, '').split('\n');
  const wrappers = {
    'a per-line JSON logger (pino)': (l, i) => JSON.stringify({ level: 30, time: 1790000000000 + i, pid: 4242, hostname: 'api-7d9f5b6c4-xk2pq', msg: l }),
    'journalctl -o json': (l, i) => JSON.stringify({ __CURSOR: `s=4f2a;i=${i.toString(16)}`, __REALTIME_TIMESTAMP: String(1790000000000000 + i), _HOSTNAME: 'node-1', SYSLOG_IDENTIFIER: 'api', MESSAGE: l }),
    'journalctl -o json with fields after the message': (l, i) => JSON.stringify({ __REALTIME_TIMESTAMP: String(1790000000000000 + i), _HOSTNAME: 'node-1', MESSAGE: l, _PID: '4242', _COMM: 'node' }),
    'a JSON logger with the message mid-line (bunyan)': (l, i) => JSON.stringify({ name: 'api', hostname: 'api-7d9f5b6c4-xk2pq', pid: 4242, level: 30, msg: l, time: `2026-09-27T10:00:${String(i % 60).padStart(2, '0')}.123Z`, v: 0 }),
    'cat -A': l => l + '$',
    'cat -A of CRLF output': l => l + '^M$',
    'a per-line repr': l => `'${l}'`,
    'a compose prefix and a JSON line': l => `web-1  | {"msg":${JSON.stringify(l)}}`,
  };
  for (const [label, d] of Object.entries(docs)) {
    for (const [shape, wrap] of Object.entries(wrappers)) {
      const doc = ['BEFORE line', ...lines(d.text), 'AFTER line'].map(wrap).join('\n') + '\n';
      const whole = mask(doc);
      for (const size of [7, 4096]) assert.equal(stream(doc, size), whole, `${label}, ${shape}: chunk ${size}`);
      assert.deepEqual(privWindows(whole, d.priv), [], `${label}, ${shape}: a private number is emitted`);
      assert.deepEqual(d.rows.filter(r => r.length >= 8 && whole.includes(r)), [], `${label}, ${shape}: a private row is emitted`);
      assert.ok(whole.includes('BEFORE line') && whole.includes('AFTER line') && /Private-Key:|INTEGER {11}:00/.test(whole), `${label}, ${shape}`);
    }
  }
  // A label in prose is not a header: key mode does not start and nothing is masked.
  const prose = ['config seed: 42 (random) 0123456789abcdef0123456789abcdef', 'the priv: field is optional for internationalization',
    'dk: none', '{"msg":"seed: 7"} 9f86d081884c7d659a2feaa0c55ad015', 'prime1: see RFC 8017 appendix A.1.2 aabbccddeeff00112233445566778899'].join('\n') + '\n';
  assert.equal(mask(prose), prose);
});
test('REDACT-21: the README lists the key formats that are not recognised, openssl asn1parse -dump and -strparse among them', () => {
  const readme = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'README.md'), 'utf8').replace(/\s+/g, ' ');
  const at = readme.indexOf('these key formats are not recognised:');
  assert.ok(at > 0, 'the README names the key formats it does not recognise');
  const list = readme.slice(at, readme.indexOf('The terminal still receives', at));
  for (const name of ['`xxd`', '`hexdump -C`', '`openssl asn1parse -dump`', '`openssl asn1parse -strparse`', '`.ppk`', 'SSH2', 'JWK', 'WireGuard', 'age secret key',
    '`certtool -k` dump behind a logger', '`openssl pkey -text` dump whose header names no key size', '`sed -n l`']) assert.ok(list.includes(name), `${name} is listed`);
});
test('REDACT-22: after an openssl dump, digests, commit hashes and dashed ids end key mode within four lines and are then emitted unchanged', () => {
  const next = lcg(20260929);
  const hex = n => next(n / 2).join('');
  const lines = gen => Array.from({ length: 40 }, (_, i) => gen(i));
  const outputs = {
    sha256sum: lines(i => `${hex(64)}  dist/assets/chunk-${i}.js`),
    "git log --format='%H %s'": lines(i => `${hex(40)} fix(cli): step ${i} of the release`),
    'docker build with digests mid-line': lines(i => (i % 2 ? `#${i} sha256:${hex(64)} ${(i % 90) / 10}MB / 12.3MB 0.${i % 9}s` : `#${i} [builder ${i % 7}/9] RUN npm ci --omit=dev`)),
    'JSON logs with a W3C traceparent': lines(i => JSON.stringify({ level: 'info', traceparent: `00-${hex(32)}-${hex(16)}-01`, msg: `GET /api/items/${i} 200`, ms: i % 300 })),
  };
  const shapes = {
    plain: l => l,
    'a per-line JSON logger (pino)': (l, i) => JSON.stringify({ level: 30, time: 1790000000000 + i, pid: 4242, hostname: 'api-7d9f5b6c4-xk2pq', msg: l }),
  };
  for (const [label, follow] of Object.entries(outputs)) {
    for (const [shape, wrap] of Object.entries(shapes)) {
      const d = rsaText(next, 2048);
      const before = ['BEFORE line', ...d.text.replace(/\n$/, '').split('\n')].map(wrap), after = follow.map((l, i) => wrap(l, before.length + i));
      const doc = [...before, ...after, wrap('AFTER line', 0)].join('\n') + '\n';
      const whole = mask(doc);
      for (const size of [7, 4096]) assert.equal(stream(doc, size), whole, `${label}, ${shape}: chunk ${size}`);
      assert.deepEqual(privWindows(whole, d.priv), [], `${label}, ${shape}: a private number is emitted`);
      const out = whole.split('\n').slice(before.length, before.length + after.length);
      assert.equal(out.length, after.length, `${label}, ${shape}: one line out per line in`);
      const touched = out.map((l, i) => (l === after.at(i) ? -1 : i)).filter(i => i >= 0);
      assert.ok(touched.every(i => i < 4), `${label}, ${shape}: lines ${touched} after the dump were changed`);
      assert.ok(!whole.includes('key mode ended'), `${label}, ${shape}: key mode ends with the dump, not at a cap`);
    }
  }
});
test('REDACT-23: a dump header is found when a logger writes a field after the message (winston simple(), a Python logging suffix)', () => {
  const next = lcg(4711);
  const docs = {
    'openssl pkey -text -noout (Ed25519)': textDump(next, 'ED25519 Private-Key:', [['priv', 32, true], ['pub', 32]]),
    'openssl pkey -text -noout (X25519)': textDump(next, 'X25519 Private-Key:', [['priv', 32, true], ['pub', 32]]),
    'openssl pkey -text -noout (ML-DSA-44)': textDump(next, 'ML-DSA-44 Private-Key:', [['seed', 32, true], ['priv', 2560, true], ['pub', 1312]]),
    'openssl pkey -text -noout (ML-KEM-768)': textDump(next, 'ML-KEM-768 Private-Key:', [['seed', 64, true], ['dk', 2400, true], ['ek', 1184]]),
    'openssl rsa -text -noout (RSA-2048)': rsaText(next, 2048),
  };
  const nums = [257, 3, 256, 129, 129, 128, 128, 128].map(n => next(n));
  docs['openssl asn1parse (RSA)'] = {
    text: ['    0:d=0  hl=4 l=1189 cons: SEQUENCE          ', '    4:d=1  hl=2 l=   1 prim: INTEGER           :00',
      ...nums.map((b, i) => `${String(7 + i * 131).padStart(5)}:d=1  hl=4 l=${String(b.length).padStart(4)} prim: INTEGER           :${b.join('').toUpperCase()}`)].join('\n') + '\n',
    priv: nums.slice(2), rows: [],
  };
  const lines = t => t.replace(/\n$/, '').split('\n');
  const wrappers = {
    'winston format.simple() with defaultMeta': l => `info: ${l} {"service":"user-service"}`,
    'Python logging with a [%(filename)s:%(lineno)d] suffix': (l, i) => `2026-09-27 10:00:00,${String(i % 1000).padStart(3, '0')} INFO ${l} [keys.py:${40 + (i % 9)}]`,
    'Python logging with a (file:line) suffix': (l, i) => `INFO:root:${l} (keys.py:${40 + (i % 9)})`,
  };
  for (const [label, d] of Object.entries(docs)) {
    for (const [shape, wrap] of Object.entries(wrappers)) {
      const doc = ['BEFORE line', ...lines(d.text), 'AFTER line'].map(wrap).join('\n') + '\n';
      const whole = mask(doc);
      for (const size of [7, 4096]) assert.equal(stream(doc, size), whole, `${label}, ${shape}: chunk ${size}`);
      assert.deepEqual(privWindows(whole, d.priv), [], `${label}, ${shape}: a private number is emitted`);
      assert.deepEqual(d.rows.filter(r => r.length >= 8 && whole.includes(r)), [], `${label}, ${shape}: a private row is emitted`);
      assert.ok(whole.includes('BEFORE line') && whole.includes('AFTER line') && /Private-Key:|INTEGER {11}:00/.test(whole), `${label}, ${shape}`);
    }
  }
});
test('REDACT-24: GnuTLS certtool -k (--key-info) prints private numbers that are masked, RSA and EC alike', () => {
  const next = lcg(8012);
  // certtool's shape: a label line, then rows of up to 16 bytes, each byte followed by a colon, after a tab.
  const certtool = (algorithm, level, fields) => {
    const out = ['Public Key Info:', `\tPublic Key Algorithm: ${algorithm}`, `\tKey Security Level: ${level}`, ''], priv = [];
    for (const f of fields) {
      if (typeof f === 'string') { out.push(f); continue; }
      const [label, n, isPriv] = f, b = next(n);
      out.push(`${label}:`);
      for (let i = 0; i < n; i += 16) out.push('\t' + b.slice(i, i + 16).map(x => `${x}:`).join(''));
      out.push('');
      if (isPriv) priv.push(b);
    }
    const hex = n => next(n / 2).join('');
    out.push('', 'Public Key PIN:', `\tpin-sha256:${Buffer.from(hex(64), 'hex').toString('base64')}`, 'Public Key ID:', `\tsha256:${hex(64)}`, `\tsha1:${hex(40)}`, '');
    return { text: out.join('\n') + '\n', priv };
  };
  const docs = {
    'certtool -k (RSA-2048)': certtool('RSA', 'Medium (2048 bits)', [['modulus', 257], ['public exponent', 3], ['private exponent', 256, true],
      ['prime1', 129, true], ['prime2', 129, true], ['coefficient', 128, true], ['exp1', 128, true], ['exp2', 128, true]]),
    'certtool -k (EC P-256)': certtool('EC/ECDSA', 'High (256 bits)', ['curve:\tSECP256R1', ['private key', 33, true], ['x', 33], ['y', 33]]),
    'certtool -k (EC P-384)': certtool('EC/ECDSA', 'High (384 bits)', ['curve:\tSECP384R1', ['private key', 49, true], ['x', 49], ['y', 49]]),
    'certtool -k (Ed25519)': certtool('EdDSA (Ed25519)', 'High (256 bits)', ['curve:\tEd25519', ['private key', 32, true], ['x', 32]]),
  };
  const shapes = { plain: t => t, 'a compose prefix': t => t.replace(/^/gm, 'web-1  | ') };
  for (const [label, d] of Object.entries(docs)) {
    for (const [shape, wrap] of Object.entries(shapes)) {
      const doc = wrap(`BEFORE line\n${d.text}AFTER line\n`);
      const whole = mask(doc);
      for (const size of [1, 7, 4096]) assert.equal(stream(doc, size), whole, `${label}, ${shape}: chunk ${size}`);
      assert.deepEqual(privWindows(whole, d.priv), [], `${label}, ${shape}: a private number is emitted`);
      assert.ok(whole.includes('Public Key Algorithm: ') && whole.includes('BEFORE line') && whole.includes('AFTER line'), `${label}, ${shape}: the text around the numbers is kept`);
    }
  }
});

test('REDACT-TOKENS: GitHub, OpenAI and Slack tokens with no key name are removed', () => {
  // Built at runtime so the repository's secret gate never sees a key-shaped literal.
  const tokens = [
    ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join(''),
    ['github', '_pat_', '11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz'].join(''),
    ['sk', '-proj-', 'Zq9Wx8Vc7Bn6Ml5Kj4Hg3Fd2Sa1'].join(''),
    ['sk', '-', 'Zq9Wx8Vc7Bn6Ml5Kj4Hg3Fd2Sa1Po0'].join(''),
    ['xo', 'xb-', '1234567890-0987654321-AbCdEfGhIjKlMnOp'].join(''),
  ];
  for (const token of tokens) {
    const out = redactErrorText(`push failed with ${token} (401)`, { maxLen: 1000 });
    assert.equal(out, 'push failed with [REDACTED-TOKEN] (401)', `leaked: ${out}`);
  }
  // Ordinary words that share a prefix are left alone.
  assert.equal(redactErrorText('ask-me later; task-runner done; xox is a word'), 'ask-me later; task-runner done; xox is a word');
});

test('FQ-6: CLI secret forms (-p<pw>, -u user:pw, --token/--password, aws secret_access_key) are redacted', () => {
  const cases = [
    ['mysql -uroot -pS3cretSENTINELPW -e "select 1"', 'S3cretSENTINELPW'],
    ['mariadb -pMyDbPass99 appdb', 'MyDbPass99'],
    // The two curl forms are joined at runtime so the repository's secret scan sees no credential-shaped literal.
    [['curl -u ', 'admin:', 'SENTINELBASICPW', ' https://api.example/x'].join(''), 'SENTINELBASICPW'],
    [['curl --user=', 'admin:', 'SENTINELBASICPW2', ' https://api.example/x'].join(''), 'SENTINELBASICPW2'],
    ['python3 app.py --token SENTINELARGTOKEN', 'SENTINELARGTOKEN'],
    ['python3 app.py --token=SENTINELARGTOKEN2', 'SENTINELARGTOKEN2'],
    ['cli --password SENTINELCLIPW', 'SENTINELCLIPW'],
    ['cli --password=SENTINELCLIPW2', 'SENTINELCLIPW2'],
    ['aws configure set aws_secret_access_key SENTINELAWSKEY', 'SENTINELAWSKEY'],
    ['aws configure set aws_session_token SENTINELAWSTOK', 'SENTINELAWSTOK'],
  ];
  for (const [input, secret] of cases) {
    const out = redactErrorText(input, { maxLen: 500 });
    assert.ok(!out.includes(secret), 'leaked ' + secret + ' in ' + out);
    assert.ok(out.includes('[REDACTED]'), 'expected [REDACTED] in ' + out);
  }
  // Benign CLI flags with no secret stay untouched.
  for (const benign of [
    'git push -u origin main',
    'mkdir -p src/components',
    'pytest -p no:cacheprovider',
  ]) assert.equal(redactErrorText(benign, { maxLen: 500 }), benign);
});
