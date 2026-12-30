// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
/**
 * Ported from an internal monorepo's engine/lib/redact-error.js. Its
 * patterns were hardened against a reviewer's probe set (bearer/basic
 * tokens, URL userinfo, JSON-quoted and bare key=value secrets, AWS access
 * key ids, PEM blocks, JWTs) and its tests are ported alongside it in
 * test/redact-error.test.js. Do not re-derive these patterns independently;
 * fix them here and keep the ported tests in sync.
 *
 * Secvelope streams the workload's own stdout/stderr as observability
 * events (see lib/events.cjs). That text may contain secrets the workload
 * legitimately read, so it is capped and passed through this redactor
 * before being written to any events sink.
 */
const MAX_LEN = 300;
// Every C0 control character plus DEL, built from character codes rather
// than escape literals so the source file carries no raw control bytes.
const CONTROL_CHARS = new RegExp('[' + String.fromCharCode(0) + '-' + String.fromCharCode(31) + String.fromCharCode(127) + ']+', 'g');
// A secret-bearing key name, allowing any prefix: sessionToken, aws_session_token,
// refresh_token, x-amz-credential, x-custom-api-key. A leading \b would fail on all
// of those, because `_` and letters are word characters.
const KEY = '[A-Za-z0-9_.\\-]*(?:api[_-]?key|token|secret|password|passwd|pwd|signature|credential)';
// The bare key=value pattern can start anywhere, so an unbounded prefix makes it
// quadratic on a long run of word characters. Bounding the prefix finds the same
// value: the match simply starts later, and the characters before it are left as
// they were. The JSON pattern is anchored on a quote and keeps the unbounded form.
const BARE_KEY = '[A-Za-z0-9_.\\-]{0,64}(?:api[_-]?key|token|secret|password|passwd|pwd|signature|credential)';
const PATTERNS = [
  // Authorization-style bearer/basic tokens
  [/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{8,}/gi, '$1 [REDACTED]'],
  // URL userinfo — postgres://user:pass@host, redis://:pass@host, https://u:p@host.
  // Several backing stores and HTTP clients interpolate such a URL into their
  // own error messages.
  [/\b([a-z][a-z0-9+.\-]{0,31}:\/\/)([^\s:@/]*)(:[^\s@/]*)?@/gi, '$1[REDACTED]@'],
  // JSON-serialised secrets: {"sessionToken":"…"} — a quote sits between the key
  // and the colon, so the bare key=value pattern below cannot see them.
  [new RegExp(`"(${KEY})"\\s*:\\s*"[^"]*"`, 'gi'), '"$1": "[REDACTED]"'],
  // key=value / key: value in query strings, headers and messages
  [new RegExp(`(${BARE_KEY})(\\s*[=:]\\s*)[^\\s&,;"'}]+`, 'gi'), '$1$2[REDACTED]'],
  // AWS access key ids
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED-AWS-KEY-ID]'],
  // Provider tokens that carry no key name: GitHub (ghp_/gho_/ghu_/ghs_/ghr_,
  // github_pat_), OpenAI (sk-, sk-proj-, sk-svcacct-, sk-admin-) and Slack
  // (xoxa-/xoxb-/xoxp-/xoxr-/xoxs-, xapp-). Bounded, so a long run stays linear.
  [/\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g, '[REDACTED-TOKEN]'],
  [/\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}/g, '[REDACTED-TOKEN]'],
  [/\b(?:xox[abprs]|xapp)-[A-Za-z0-9-]{10,255}/g, '[REDACTED-TOKEN]'],
  // JWTs. Each segment is bounded so a long run of JWT-shaped text stays linear.
  // A 4096-character header still covers an x5c-bearing one (an attestation
  // token), and 4608-character payload and signature cover any JWT that fits
  // the events window (WINDOW_BYTES in events.cjs).
  [/\beyJ[A-Za-z0-9\-_]{8,4096}\.[A-Za-z0-9\-_]{8,4608}\.[A-Za-z0-9\-_]{8,4608}\b/g, '[REDACTED-JWT]'],
  // CLI secret forms: mysql/mariadb -p<pw>, curl/CLI -u/--user user:pw,
  // space-separated secret flags (--token VAL, --password VAL), and aws configure set secret keys.
  [/(\b(?:mysql|mariadb|mysqldump|mysqladmin|mysqlsh)\b[^\n;|&]{0,200}?\s-p)(['"]?)([^\s"'`;|&]+)\2/gi, '$1[REDACTED]'],
  [/((?:^|\s)(?:-u\s*|--user(?:\s+|=)))([^\s:/"'`;|&]{1,64}):([^\s"'`;|&]+)/g, '$1$2:[REDACTED]'],
  [/((?:^|\s)--[A-Za-z0-9._-]{0,48}(?:api[_-]?key|token|secret|password|passwd|pwd|credential)\s+)(?!--)(['"]?)([^\s"'`;|&]+)\2/gi, '$1[REDACTED]'],
  [/\b((?:aws_)?(?:secret_access_key|session_token|access_key_secret)\s+)(['"]?)([^\s"'`;|&]+)\2/gi, '$1[REDACTED]'],
];

function redactErrorText(input, opts = {}) {
  const maxLen = Number.isInteger(opts.maxLen) && opts.maxLen > 0 ? opts.maxLen : MAX_LEN;
  let text = input == null ? '' : String(typeof input === 'object' && input.message != null ? input.message : input);
  // Key material first, so no other pattern can rewrite part of a key body.
  // The events emitter masks keys as the text streams (the same maskKeys, with
  // state carried across chunks) and passes keys: false for its units.
  if (opts.keys !== false) text = maskKeys(newKeyMask(), text, true).out;
  for (const [re, rep] of PATTERNS) text = text.replace(re, rep);
  // Collapse control characters so one message stays one log line.
  text = text.replace(CONTROL_CHARS, ' ');
  if (text.length > maxLen) text = text.slice(0, maxLen - 1) + '…';
  return text;
}

// Private keys are masked token by token, not line by line. Deciding whether a
// whole line "is key body" depends on the shape of the output (prefixes,
// colours, quotes, escapes, loggers), and every shape it did not foresee leaked
// the key. Masking does not depend on line shape:
//
//  1. Markers are found in normalised text: ANSI/VT CSI and OSC sequences are
//     removed, and literal escape spellings are read as what they stand for
//     (\n, \\n and \u000a as a line break, \r, \t and the ^M and ^I of cat -A
//     as a space, \/ and / as "/"). A marker counts wherever it appears in a
//     line: quoted, prefixed, coloured or escaped. BEGIN markers of any private
//     key (PKCS#1, SEC1, PKCS#8, encrypted PKCS#8, OpenSSH, PGP PRIVATE KEY
//     BLOCK) start key mode. Certificates are public and are not markers.
//  2. In key mode every maximal run of at least KEY_MIN_RUN characters from
//     [A-Za-z0-9+/=_-] (base64, base64url, hex, a DEK-Info IV) is replaced by
//     [REDACTED], and so is every run of HEX_RUN_MIN or more colon-separated
//     hex bytes (openssl -text). Everything else (prefixes, colours, quotes,
//     line numbers, punctuation, words) is emitted unchanged; no line is ever
//     withheld. The last line of a key body can be shorter than KEY_MIN_RUN: a
//     base64 run of KEY_TAIL_MIN..15 characters that is not a plain word (after
//     colon-separated hex: a shorter group of hex bytes) is masked too when it
//     is the last run on its line or comes right before a closing quote (a
//     logged message with more fields after it), and the previous non-blank
//     line ended in a masked run or masked key material, or a run before it on
//     its line was masked. PEM key mode ends at the next END marker, once
//     KEY_CAP characters of key material have been masked (charge: a logger's
//     host names, ids, digests and padding are not key material), or after
//     KEY_TEXT_CAP normalised characters, whichever comes first; at a cap one
//     note is emitted and later text is only subject to the ordinary secret
//     patterns. A run that starts before a cap is masked whole. The BEGIN
//     marker itself becomes [REDACTED-PEM]; the END marker is kept.
//  3. Two more starts of key mode have no END marker. An openssl -text header
//     (Private-Key: (, privateExponent:, prime1:, ..., priv:, seed:, dk:,
//     private-key:), a GnuTLS certtool -k header (private exponent:, private
//     key:, exp1:, exp2:) or an openssl asn1parse version INTEGER of 0 or 1
//     starts it with a gap of DUMP_GAP. A header is found like a marker, in
//     normalised text anywhere in a line, and ends its line or its logged
//     message (a closing quote, cat -A's $ or a bracket may follow: a JSON
//     logger, journalctl -o json, cat -A, a repr). Private-Key: and the
//     asn1parse INTEGER are unambiguous, so any character that is not a letter
//     or digit (not hex, for the INTEGER) may follow them, such as a field a
//     logger writes after the message. The dump ends, with no note, after
//     DUMP_GAP lines in a row that hold a run but no header, no masked key
//     material (colon-separated hex, an encoded BEGIN, or a run of
//     KEY_LINE_RUN or more that is charged as key material or follows an
//     asn1parse INTEGER or [HEX DUMP] label on its line; a digest, commit hash
//     or dashed id is not) and no masked last run. A base64 token that holds
//     base64 of "-----BEGIN" at any alignment (a Kubernetes Secret, `base64
//     key.pem`) is masked whole and starts it with a gap of B64_GAP, so the
//     wrapped lines that follow it are masked too. These two modes have no
//     KEY_CAP: a private number of any size, and a wrapped key file or bundle
//     of any size, is masked to its end (KEY_TEXT_CAP still bounds them).
//     Every BEGIN marker, dump header and base64 BEGIN token seen in key mode
//     starts key mode afresh, with fresh caps, so consecutive keys (a shell
//     loop of openssl -text, a certificate chain then a key) never share one.
//  4. maskKeys(state, text, final) streams: it returns the masked text it could
//     decide and the tail it could not (a run of token characters that may
//     still grow, a possible marker or openssl header cut by the chunk end, an unfinished escape
//     or ANSI sequence). The caller passes that tail back in front of the next
//     chunk; it is bounded (under KEY_TAIL_WAIT + 600 characters). Key-mode state
//     lives in `state` and persists across chunks and records.
//  5. redactErrorText and the events emitter both use maskKeys.
const PEM_LABEL = '[REDACTED-PEM]';
const KEY_CAP = 16384;
const KEY_CAP_LABEL = '[REDACTED-PEM: key mode ended at 16 KiB]';
const KEY_TEXT_CAP = 262144;
const KEY_TEXT_CAP_LABEL = '[REDACTED-PEM: key mode ended at 256 KiB]';
const KEY_MIN_RUN = 16;
const KEY_TAIL_MIN = 8;
const KEY_TAIL_WAIT = 1024;
// Lines without a masked run that end key mode started by an openssl text dump
// (DUMP_GAP) or by a base64-encoded PEM token (B64_GAP). PEM key mode has no gap.
const DUMP_GAP = 4;
const B64_GAP = 1;
const KEY_LINE_RUN = 40;
const QUOTE_GAP = /^[ \t\\]*$/;
const KEY_MARKER = /-----(BEGIN|END) (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----/g;
// A suffix that may become a marker once more text arrives.
const KEY_MARKER_PARTIAL = /^(?:-{1,5}|-----(?:B(?:E(?:G(?:I(?:N)?)?)?)?|E(?:N(?:D)?)?)|-----(?:BEGIN|END) [A-Z0-9 ]{0,60}-{0,4})$/;
const KEY_MARKER_MAX = 80;
// openssl rsa|pkey|ec -text (with or without -noout) prints the private numbers
// as colon-separated hex under these headers, and openssl asn1parse prints a
// private key as a structure whose version INTEGER is 0 or 1.
// The private numbers: RSA (with extra primes), EC/DSA/EdDSA/X25519/ML-DSA/
// SLH-DSA priv:, ML-DSA/ML-KEM seed:, ML-KEM dk:, DH private-key:, and GnuTLS
// certtool -k's private exponent:, private key:, exp1: and exp2:.
// A header is found anywhere in its (normalised) line, and ends it: after it
// come only spaces and then a line break, or the punctuation a wrapper puts
// after the text (the closing quote of a JSON logger, journalctl -o json or a
// repr, the $ or ^M$ of cat -A, a bracket, brace or comma). The two unambiguous
// headers need only a following character: Private-Key: one that is not a
// letter or digit, the asn1parse INTEGER one that is not hex (a logger field
// after the message), so a chunk end still holds a header cut short.
const DUMP_END = '(?=[ \\t\\r]*(?:\\n|["\'`$^\\\\}\\]),;<|]))';
const DUMP_TRIGGER = new RegExp('(?<![A-Za-z0-9_])(?:Private-Key: ?(?:\\(|' + DUMP_END + '|(?=[ \\t]*[^A-Za-z0-9 \\t\\r\\n]))|(?:privateExponent|prime[1-9]|exponent[1-9]|coefficient[1-9]?|priv|seed|dk|private-key|private exponent|private key|exp[12]):' + DUMP_END + '|prim: +INTEGER +:0[01](?=[^0-9A-Fa-f]))', 'g');
const DUMP_TRIGGER_WORDS = ['Private-Key:', 'privateExponent:', 'prime1:', 'prime2:', 'prime3:', 'exponent1:', 'exponent2:', 'exponent3:', 'coefficient:', 'coefficient2:', 'coefficient3:', 'priv:', 'seed:', 'dk:', 'private-key:', 'prim: INTEGER :00', 'prim: INTEGER :01', 'private exponent:', 'private key:', 'exp1:', 'exp2:'];
// base64 of "-----BEGIN" at each of the three alignments: a base64-encoded PEM
// block (a Kubernetes Secret's data, `base64 key.pem`).
const B64_PEM = /LS0tLS1CRUdJTi|0tLS0tQkVHSU4|tLS0tLUJFR0lO/g;
const B64_PEM_MIN = 14;
// Colon-separated hex bytes, as openssl -text prints key numbers.
const HEX_RUN = /(?:[0-9A-Fa-f]{2}:)+[0-9A-Fa-f]{0,2}/y;
const HEX_RUN_MIN = 4;
const CSI = /\x1b\[[0-9;?]*[ -/]*[@-~]/y;
const CSI_OPEN = /\x1b\[[0-9;?]*[ -/]*$/y;
const OSC = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/y;
const PLAIN_WORD = /^(?:[A-Z]?[a-z]+|[A-Z]+|[0-9]+)$/;
function isKeyToken(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 43 || code === 47 || code === 61 || code === 95 || code === 45;
}
function isBase64Code(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 43 || code === 47 || code === 61;
}
function isHexCode(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}
// Length of the ANSI sequence at `i`: > 0 to skip, 0 when ESC starts none (it
// is then an ordinary character), -1 when it may be cut by the chunk end.
function ansiLength(text, i, final) {
  if (i + 1 >= text.length) return final ? 0 : -1;
  const next = text.charCodeAt(i + 1);
  if (next === 91) { // [
    CSI.lastIndex = i;
    if (CSI.test(text)) return CSI.lastIndex - i;
    CSI_OPEN.lastIndex = i;
    return !final && text.length - i < 64 && CSI_OPEN.test(text) ? -1 : 0;
  }
  if (next === 93) { // ]
    OSC.lastIndex = i;
    if (OSC.test(text)) return OSC.lastIndex - i;
    const bell = text.indexOf('\x07', i + 2), esc = text.indexOf('\x1b', i + 2);
    return !final && text.length - i < 512 && bell === -1 && (esc === -1 || esc === text.length - 1) ? -1 : 0;
  }
  return 0;
}
// The literal escape at `i` (one or more backslashes): [length, code] when it
// stands for a line break, a space or a base64 character, null when it is
// ordinary text, -1 when it may be cut by the chunk end.
const ESCAPED_U = new Map([['000a', 10], ['000d', 32], ['0009', 32], ['002f', 47], ['002b', 43], ['003d', 61]]);
function escapeAt(text, i, final) {
  let j = i; while (j < text.length && text.charCodeAt(j) === 92) j++;
  if (j === text.length) return !final && j - i < 16 ? -1 : null;
  const c = text.charAt(j);
  if (c === 'n') return [j + 1 - i, 10];
  if (c === 'r' || c === 't') return [j + 1 - i, 32];
  if (c === '/') return [j + 1 - i, 47];
  if (c === 'u') {
    if (j + 5 > text.length) return final ? null : -1;
    const code = ESCAPED_U.get(text.slice(j + 1, j + 5).toLowerCase());
    return code === undefined ? null : [j + 5 - i, code];
  }
  return null;
}
// normalizeForKeys(text, final) -> {norm, start, end, stop}. norm[k] came from
// text[start[k] .. end[k]); `stop` is where an unfinished sequence begins (or
// text.length). Text with no ESC, no backslash and no caret is its own
// normalisation. cat -A (cat -v) spells a carriage return ^M and a tab ^I:
// both are read as a space, like \r and \t.
function normalizeForKeys(text, final) {
  if (text.indexOf('\x1b') === -1 && text.indexOf('\\') === -1 && text.indexOf('^') === -1) return { norm: text, start: null, end: null, stop: text.length };
  const codes = [], start = [], end = [];
  let i = 0, stop = text.length;
  const put = (code, from, to) => { codes.push(code); start.push(from); end.push(to); };
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (c === 27) {
      const len = ansiLength(text, i, final);
      if (len === -1) { stop = i; break; }
      if (len > 0) { i += len; continue; }
      put(32, i, i + 1); i++; continue;
    }
    if (c === 92) {
      const esc = escapeAt(text, i, final);
      if (esc === -1) { stop = i; break; }
      if (esc) { put(esc[1], i, i + esc[0]); i += esc[0]; continue; }
      while (i < text.length && text.charCodeAt(i) === 92) { put(92, i, i + 1); i++; }
      continue;
    }
    if (c === 94) { // ^
      if (i + 1 === text.length && !final) { stop = i; break; }
      const d = text.charCodeAt(i + 1);
      if (d === 77 || d === 73) { put(32, i, i + 2); i += 2; continue; } // ^M, ^I
    }
    put(c, i, i + 1); i++;
  }
  let norm = '';
  for (let k = 0; k < codes.length; k += 8192) norm += String.fromCharCode(...codes.slice(k, k + 8192));
  return { norm, start, end, stop };
}
// Where a possible marker cut by the chunk end begins, or norm.length.
function partialMarkerStart(norm) {
  for (let p = Math.max(0, norm.length - KEY_MARKER_MAX); p < norm.length; p++)
    if (norm.charCodeAt(p) === 45 && KEY_MARKER_PARTIAL.test(norm.slice(p))) return p;
  return norm.length;
}
// Where a possible openssl dump header cut by the chunk end begins, or norm.length.
function partialTriggerStart(norm) {
  for (let p = Math.max(0, norm.length - 40); p < norm.length; p++) {
    if (p > 0 && /[A-Za-z0-9_]/.test(norm.charAt(p - 1))) continue;
    const s = norm.slice(p).replace(/[ \t]+/g, ' ');
    for (const w of DUMP_TRIGGER_WORDS) if (w.startsWith(s) || (s.startsWith(w) && /^[ \t\r]*$/.test(s.slice(w.length)))) return p;
  }
  return norm.length;
}
// Where the run of token characters that ends `norm` begins (at most 64 back),
// or norm.length: the run may still grow into a base64-encoded PEM token.
function openRunStart(norm, from) {
  let p = norm.length;
  while (p > from && p > norm.length - 64 && isKeyToken(norm.charCodeAt(p - 1))) p--;
  return p;
}
function newKeyMask() {
  // key: in key mode; budget: masked characters left before KEY_CAP; text:
  // normalised characters left before KEY_TEXT_CAP; swallow: inside a masked
  // run whose [REDACTED] is already out ('hex' for colon-separated hex);
  // prevMasked: the last non-blank line ended in a masked run; lineLast: the
  // last run on the current line (0 none, 1 kept, 2 masked); hexLast: the last
  // masked run was colon-separated hex (hexKeep: its value before the masked
  // run being read); gapMax: lines without a masked run that
  // end key mode (0: only an END marker or the caps end it); gap: such lines so
  // far; lineTrig: the current line holds an openssl dump header; lineKey: it
  // masked key material (colon-separated hex, an encoded BEGIN, a run of
  // KEY_LINE_RUN or more that is charged as key material or follows an
  // asn1parse label on its line; runLen: the length of the masked run being
  // read), which keeps a dump going even when the line's last run is a
  // logger's field; lineAsn: the current line holds an asn1parse INTEGER or
  // [HEX DUMP] label.
  // run*: the masked run being counted toward KEY_CAP (see charge); lastOut:
  // the last character emitted by an earlier call.
  return { key: false, budget: 0, text: 0, swallow: false, prevMasked: false, prevKey: false, lineLast: 0, hexLast: false, hexKeep: false, gapMax: 0, gap: 0, lineTrig: false, lineKey: false, lineAsn: false, runLen: 0, runN: 0, runPrev: -1, runBad: false, runHex: true, runCharged: 0, lastOut: 32 };
}
function maskKeys(st, text, final) {
  const nm = normalizeForKeys(text, final);
  const N = nm.norm, L = N.length;
  const S = k => (k < L ? (nm.start ? nm.start.at(k) : k) : nm.stop);
  const E = k => (nm.end ? nm.end.at(k) : k + 1);
  const partial = final ? L : partialMarkerStart(N);
  const partialTrig = final ? L : Math.min(partial, partialTriggerStart(N));
  let out = '', o = 0, k = 0;
  const copyTo = at => { if (at > o) { out += text.slice(o, at); o = at; } };
  const replace = (from, to, label) => { copyTo(S(from)); out += label; o = to > from ? E(to - 1) : S(from); };
  const last = () => { if (out.length) st.lastOut = out.charCodeAt(out.length - 1); };
  const hold = at => { copyTo(S(at)); last(); return { out, rest: text.slice(o) }; };
  const flush = () => { copyTo(text.length); last(); return { out, rest: '' }; };
  // The next match of `re` at or after `at`; a miss stays a miss for this text.
  const found = new Map();
  const next = (re, at) => {
    const f = found.get(re);
    if (f === null || (f && f.index >= at)) return f;
    re.lastIndex = at; const m = re.exec(N); found.set(re, m); return m;
  };
  // Key material in a masked run, as counted toward KEY_CAP: base64 characters
  // that differ from the one before. A run holding - or _ (a host name, a UUID,
  // base64url) or only hex digits (a trace id, a digest) is a logger's envelope,
  // not a PEM body, and neither is a run of one repeated character (padding).
  // A run swallowed across writes is counted as one run, so the count does not
  // depend on how the text was cut.
  const charge = (from, to, cont) => {
    if (!cont) Object.assign(st, { runN: 0, runPrev: -1, runBad: false, runHex: true, runCharged: 0 });
    for (let q = from; q < to; q++) {
      const c = N.charCodeAt(q);
      if (c === 45 || c === 95) st.runBad = true;
      if (st.runHex && !isHexCode(c)) st.runHex = false;
      if (c !== st.runPrev) st.runN++;
      st.runPrev = c;
    }
    const now = st.runBad || st.runHex ? 0 : st.runN;
    st.budget -= now - st.runCharged; st.runCharged = now;
  };
  const hasB64Pem = (from, to) => { const m = next(B64_PEM, from); return m !== null && m.index + m[0].length <= to; };
  const enter = gapMax => Object.assign(st, { key: true, budget: KEY_CAP, text: KEY_TEXT_CAP, swallow: false, prevMasked: false, prevKey: false, lineLast: 0, lineKey: false, lineAsn: false, hexLast: false, gapMax, gap: 0, lineTrig: gapMax === DUMP_GAP });
  const enterKey = m => {
    replace(m.index, m.index + m[0].length, PEM_LABEL);
    enter(0);
    return m.index + m[0].length;
  };
  for (;;) {
    if (!st.key) {
      KEY_MARKER.lastIndex = k;
      let m; while ((m = KEY_MARKER.exec(N)) && m[1] !== 'BEGIN');
      const t = next(DUMP_TRIGGER, k), b = next(B64_PEM, k);
      if (t && (!m || t.index < m.index) && (!b || t.index < b.index)) { enter(DUMP_GAP); k = t.index + t[0].length; continue; }
      if (b && (!m || b.index < m.index)) {
        let ts = b.index; while (ts > k && isKeyToken(N.charCodeAt(ts - 1))) ts--;
        enter(B64_GAP); k = ts; continue;
      }
      if (!m) return final ? flush() : hold(Math.max(k, Math.min(partialTrig, openRunStart(N, k))));
      k = enterKey(m);
      continue;
    }
    KEY_MARKER.lastIndex = k;
    const m = KEY_MARKER.exec(N);
    const limit = m ? m.index : final ? L : Math.max(k, partialTrig);
    // pend..pendEnd: a short run that is masked if it proves to be the last run
    // on its line (a key's last body line); pendInline: the run before it on
    // the same line was masked, so an END marker right after it ends the body.
    let j = k, pend = -1, pendEnd = -1, pendInline = false, snap = null, capped = false;
    const maskPending = () => { if (st.hexLast) st.budget -= pendEnd - pend; else charge(pend, pendEnd, false); replace(pend, pendEnd, '[REDACTED]'); pend = -1; st.lineLast = 2; };
    while (j < limit) {
      const c = N.charCodeAt(j);
      if (st.swallow === 'hex') {
        let b = j; while (b < limit && (isHexCode(N.charCodeAt(b)) || N.charCodeAt(b) === 58)) b++;
        if (b > j) {
          copyTo(S(j)); o = E(b - 1);
          st.swallow = b === limit && !m && !final ? 'hex' : false; st.lineKey = true; st.budget -= b - j; st.text -= b - j; j = b; continue;
        }
        st.swallow = false;
      }
      if (isKeyToken(c)) {
        if (pend !== -1) { pend = -1; st.lineLast = 1; } // another run follows on the same line
        // A dump header (a new key's Private-Key:, a new number's label, an
        // asn1parse private-key structure) restarts key mode as a dump with
        // fresh caps, whatever key mode it arrives in.
        { const t = next(DUMP_TRIGGER, j); if (t && t.index === j) Object.assign(st, { gapMax: DUMP_GAP, gap: 0, lineTrig: true, budget: KEY_CAP, text: KEY_TEXT_CAP }); }
        let b = j; while (b < limit && isKeyToken(N.charCodeAt(b))) b++;
        // Colon-separated hex bytes (openssl -text): HEX_RUN_MIN or more are
        // masked (aa:bb:cc:dd is four); a shorter group ending its line after
        // such a run is a tail.
        if (!st.swallow && isHexCode(c)) {
          HEX_RUN.lastIndex = j;
          if (HEX_RUN.test(N)) {
            // A run that reaches the limit (a possible marker or header cut by
            // the chunk end) may still grow.
            const h = Math.min(HEX_RUN.lastIndex, limit), bytes = (h - j + 2) / 3 | 0, open = h === limit && !m && !final;
            if (bytes >= HEX_RUN_MIN) {
              replace(j, h, '[REDACTED]');
              st.swallow = open ? 'hex' : false; st.lineLast = 2; st.lineKey = true; st.hexLast = true; st.budget -= h - j; st.text -= h - j; j = h; continue;
            }
            if (open) return hold(j);
            if (h >= limit || !isKeyToken(N.charCodeAt(h))) {
              if (st.hexLast && (st.prevMasked || st.prevKey || st.lineLast === 2)) { snap = { ...st }; pend = j; pendEnd = h; pendInline = st.lineLast === 2; } else st.lineLast = 1;
              st.text -= h - j; j = h; continue;
            }
          }
        }
        const len = b - j, open = b === limit && !m && !final;
        const b64Pem = !st.swallow && len >= B64_PEM_MIN && hasB64Pem(j, b);
        // A new base64-encoded PEM token restarts the caps; in PEM key mode it
        // also turns key mode into base64 mode, which has no key-material cap.
        if (b64Pem) Object.assign(st, { gapMax: st.gapMax || B64_GAP, gap: 0, budget: KEY_CAP, text: KEY_TEXT_CAP });
        if (st.swallow || len >= KEY_MIN_RUN || b64Pem) {
          if (st.swallow) { copyTo(S(j)); o = E(b - 1); st.runLen += len; } else { replace(j, b, '[REDACTED]'); st.hexKeep = st.hexLast; st.runLen = len; }
          charge(j, b, st.swallow === true);
          if (b64Pem || (st.runLen >= KEY_LINE_RUN && (st.runCharged > 0 || st.lineAsn))) st.lineKey = true;
          // A logger's host name, id or timestamp (a run not charged as key
          // material) does not change what the short last line of a key or
          // of an openssl number looks like.
          st.hexLast = st.runCharged > 0 ? false : st.hexKeep;
          st.swallow = open; st.lineLast = 2; st.text -= len; j = b; continue;
        }
        if (open) return hold(j); // a short run that may still grow
        if (len === 7 || len === 4) { const w = N.slice(j, b); if (w === 'INTEGER' || w === 'DUMP') st.lineAsn = true; }
        let b64 = true; for (let q = j; q < b && b64; q++) b64 = isBase64Code(N.charCodeAt(q));
        const tail = st.hexLast ? len === 2 && isHexCode(c) && isHexCode(N.charCodeAt(j + 1)) : len >= KEY_TAIL_MIN && b64 && !PLAIN_WORD.test(N.slice(j, b));
        if (tail && (st.prevMasked || st.prevKey || st.lineLast === 2)) {
          snap = { ...st }; pend = j; pendEnd = b; pendInline = st.lineLast === 2;
        } else st.lineLast = 1;
        st.text -= len; j = b; continue;
      }
      if (pend !== -1 && (c === 10 || j - pendEnd > KEY_TAIL_WAIT)) { if (c === 10) maskPending(); else { pend = -1; st.lineLast = 1; } }
      // A tail right before a closing quote ends a logged message (a JSON
      // logger or journalctl with more fields after the message, a repr).
      else if (pend !== -1 && (c === 34 || c === 39) && QUOTE_GAP.test(N.slice(pendEnd, j))) maskPending();
      let gapEnd = false;
      if (c === 10) {
        if (st.lineLast) { st.prevMasked = st.lineLast === 2; st.prevKey = st.lineKey; }
        if (st.gapMax) {
          if (st.lineLast === 2 || st.lineKey || st.lineTrig) st.gap = 0; else if (st.lineLast === 1) st.gap++;
          st.lineTrig = false; gapEnd = st.gap >= st.gapMax;
        }
        st.lineLast = 0; st.lineKey = false; st.lineAsn = false;
      }
      st.swallow = false;
      st.text--;
      if (gapEnd && pend === -1) { st.key = false; k = j + 1; capped = true; break; } // the dump is over: no note
      // KEY_CAP bounds only PEM key mode (a mentioned BEGIN may have no END).
      // A dump or a base64-encoded PEM ends at its gap, so a private number or
      // a wrapped key file is masked to its end whatever its size.
      const keyCap = st.budget <= 0 && !st.gapMax;
      if ((keyCap || st.text <= 0) && pend === -1) {
        copyTo(S(j));
        const prev = out.length ? out.charCodeAt(out.length - 1) : st.lastOut; // the last character already emitted
        out += (isKeyToken(prev) ? ' ' : '') + (keyCap ? KEY_CAP_LABEL : KEY_TEXT_CAP_LABEL);
        st.key = false; st.swallow = false; k = j; capped = true;
        break;
      }
      j++;
    }
    if (capped) continue;
    if (m) {
      if (pend !== -1) { if (pendInline) maskPending(); else st.lineLast = 1; }
      st.swallow = false;
      if (m[1] === 'BEGIN') { k = enterKey(m); continue; }
      st.key = false; k = m.index; // the END marker is ordinary text again
      continue;
    }
    if (final) { if (pend !== -1) maskPending(); return flush(); }
    if (pend !== -1) { Object.assign(st, snap); return hold(pend); }
    return hold(limit);
  }
}

// A JSON-quoted secret whose closing quote has not arrived yet.
const JSON_OPEN = new RegExp(`"(${KEY})"\\s*:\\s*"[^"\\n]*$`, 'i');
// secretSpans(text) -> [{start, end, open}] — every place in `text` that the
// patterns of redactErrorText would rewrite, merged where they overlap and
// sorted. `open` marks a span that could continue in text that has not arrived
// yet. It uses the same PATTERNS as redactErrorText, so the two can never
// disagree about what a secret is. Private keys are not spans: maskKeys has
// already masked them, token by token, before text is cut into units.
function secretSpans(text, { final = false } = {}) {
  const raw = [];
  for (const [re] of PATTERNS)
    for (const m of text.matchAll(re)) if (m[0].length) raw.push({ start: m.index, end: m.index + m[0].length });
  const json = JSON_OPEN.exec(text);
  if (json) raw.push({ start: json.index, end: text.length, open: true });
  raw.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged = [];
  for (const r of raw) {
    const open = r.open === true || (!final && r.end === text.length);
    const last = merged.at(-1);
    if (last && r.start < last.end) { last.end = Math.max(last.end, r.end); last.open = last.open || open; }
    else merged.push({ start: r.start, end: r.end, open });
  }
  for (const m of merged) if (!final && m.end === text.length) m.open = true;
  return merged;
}
module.exports = { redactErrorText, secretSpans, maskKeys, newKeyMask, KEY_CAP, KEY_CAP_LABEL, KEY_TEXT_CAP, KEY_TEXT_CAP_LABEL, PEM_LABEL, MAX_LEN };
