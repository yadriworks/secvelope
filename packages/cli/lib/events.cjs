// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Landlock does not report what it denied: no audit stream, no callback,
// nothing. This module streams the three things that are genuinely
// observable (the ruleset Secvelope requested, the run lifecycle, and the
// workload's own output) and states that limitation in the stream itself
// rather than in a footnote. The ruleset event is written before launch, so
// it is never a confirmation (confirmed: false); run.finished carries
// kernel.restricted: true once the launcher's report confirmed it, or
// refused.code when the launch was refused. It never adds a field for denied
// paths, because the kernel launcher (lib/kernel.cjs) has no way to know them.
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const { redactErrorText, secretSpans, maskKeys, newKeyMask } = require('./redact-error.cjs');
const MAX_TEXT_BYTES = 4096;
// A record boundary is never placed inside a secret. Before cutting a line that
// has no newline yet, the emitter waits for OVERLAP_BYTES past the cut so a
// secret that starts before the cut is seen whole. 512 bytes covers every
// credential shape the redactor knows. Private keys are not held at all: before
// any of this, maskKeys (redact-error.cjs) masks their base64 runs as the text
// streams, with its key-mode state carried across chunks, so no line is ever
// withheld because of a key.
const OVERLAP_BYTES = 512;
const WINDOW_BYTES = MAX_TEXT_BYTES + OVERLAP_BYTES;
// Largest index i such that text.slice(0, i) is at most `limit` UTF-8 bytes and
// does not split a surrogate pair.
function charIndexAtBytes(text, limit) {
  let bytes = 0, i = 0;
  while (i < text.length) {
    const code = text.codePointAt(i), width = code > 0xffff ? 2 : 1;
    const size = code < 0x80 ? 1 : code < 0x800 ? 2 : code > 0xffff ? 4 : 3;
    if (bytes + size > limit) break;
    bytes += size; i += width;
  }
  return i;
}
function splitUtf8(text, limit) {
  const pieces = [];
  while (text.length) { const i = charIndexAtBytes(text, limit) || 1; pieces.push(text.slice(0, i)); text = text.slice(i); }
  return pieces;
}
const LIMITATION_NOTE = 'Landlock does not report denied access. Denials appear to the workload as EACCES or EROFS and are not enumerated here. This event is the ruleset Secvelope requested before launch, not a confirmation: run.finished carries kernel.restricted: true when the kernel confirmed it, or refused.code when the launch was refused.';
function classify(target) {
  if (target === '-') return { kind: 'stderr' };
  if (typeof target === 'string' && target.startsWith('otlp:')) {
    const url = target.slice('otlp:'.length);
    let parsed;
    try { parsed = new URL(url); } catch (_) { return { kind: 'invalid' }; }
    if (!['http:', 'https:'].includes(parsed.protocol)) return { kind: 'invalid' };
    return { kind: 'otlp', url };
  }
  if (typeof target !== 'string' || !target.length || target.includes('\0')) return { kind: 'invalid' };
  return { kind: 'file', path: target };
}
// Reject anything that is not one of the three accepted forms with a named
// error, before the run starts. This is a usage error, not a runtime one.
function validateEventsTarget(value) {
  if (classify(value).kind === 'invalid') {
    const error = new Error('--events must be a filesystem path, - for stderr, or otlp:URL.');
    error.code = 'E_EVENTS_TARGET_INVALID';
    error.publicMessage = error.message;
    throw error;
  }
  return value;
}
function fileSink(filePath, report) {
  let fd = null, disabled = false;
  return {
    write(line) {
      if (disabled) return;
      try {
        if (fd === null) fd = fs.openSync(filePath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND, 0o600);
        fs.writeSync(fd, line);
      } catch (error) { disabled = true; report(error); }
    },
  };
}
function stderrSink(report) {
  let disabled = false;
  return {
    write(line) {
      if (disabled) return;
      try { process.stderr.write(line); } catch (error) { disabled = true; report(error); }
    },
  };
}
function otlpSink(url, report) {
  let disabled = false;
  return {
    write(line) {
      if (disabled) return;
      let record, parsed;
      try { record = JSON.parse(line); parsed = new URL(url); } catch (error) { disabled = true; report(error); return; }
      const transport = parsed.protocol === 'https:' ? https : http;
      const body = Buffer.from(JSON.stringify([record]));
      let request;
      try {
        request = transport.request({
          hostname: parsed.hostname, port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: `${parsed.pathname}${parsed.search || ''}`, method: 'POST', timeout: 5000,
          headers: { 'content-type': 'application/json', 'content-length': body.length },
        });
      } catch (error) { disabled = true; report(error); return; }
      // The endpoint being unreachable must never affect the run: swallow the
      // error (after a single stderr report) and never retry a dead sink.
      request.on('error', error => { disabled = true; report(error); });
      request.on('timeout', () => request.destroy());
      request.end(body);
    },
  };
}
function buildRecord(type, fields, context) {
  const base = { at: new Date().toISOString(), runId: context.runId, type, policySha256: context.policySha256, policySource: context.policySource };
  if (type === 'workload.stdout' || type === 'workload.stderr') {
    // Text arrives here already redacted and split by the emitter; the cap is a
    // last guard and cuts on a character boundary.
    const text = fields && fields.text != null ? String(fields.text) : '';
    return { ...base, text: text.slice(0, charIndexAtBytes(text, MAX_TEXT_BYTES)) };
  }
  if (type === 'kernel.ruleset') {
    // confirmed comes after the caller's fields, so no caller can set it.
    return { ...base, ...fields, confirmed: false, deniedPathsObservable: false, note: LIMITATION_NOTE };
  }
  return { ...base, ...fields };
}
// makeEmitter(target, context) -> (type, fields) => void
//
// Writes one newline-delimited JSON object per event. Every event carries
// `at`, `runId`, `type` and the context's `policySha256`/`policySource`.
// It never throws into the run: a failed write is reported once on stderr
// and the sink is then silently dropped for the rest of the run. It never
// blocks the workload — file writes are local and small, and the otlp sink
// never awaits its request.
function makeEmitter(target, context) {
  if (target == null) return () => {};
  const info = classify(target);
  if (info.kind === 'invalid') return () => {};
  let reported = false;
  const report = error => {
    if (reported) return;
    reported = true;
    try { process.stderr.write(`secvelope: events sink unavailable (${(error && error.code) || 'error'}); dropping further events\n`); } catch (_) { /* stderr itself is gone; nothing left to do */ }
  };
  const sink = info.kind === 'stderr' ? stderrSink(report) : info.kind === 'otlp' ? otlpSink(info.url, report) : fileSink(info.path, report);
  const write = (type, fields) => {
    try { sink.write(`${JSON.stringify(buildRecord(type, fields, context))}\n`); }
    catch (error) { report(error); }
  };
  // Workload output arrives in arbitrary chunks. Redaction runs on whole units:
  // a line, or a piece of an over-long line cut where no secret straddles the
  // cut. The redacted unit is then split into records of at most MAX_TEXT_BYTES,
  // so no record boundary can split a secret. Buffering per stream is bounded
  // by WINDOW_BYTES plus the chunk being processed.
  // `keys` is the maskKeys state of the stream and `keyTail` the text maskKeys
  // could not decide yet (a token run that may still grow, a marker cut by the
  // chunk end); it is passed back in front of the next chunk.
  const newStream = () => ({ pending: '', bytes: 0, discard: null, carry: '', keys: newKeyMask(), keyTail: '' });
  const streams = new Map([['workload.stdout', newStream()], ['workload.stderr', newStream()]]);
  const emitUnit = (type, unit) => { for (const piece of splitUtf8(redactErrorText(unit, { maxLen: Number.MAX_SAFE_INTEGER, keys: false }), MAX_TEXT_BYTES)) write(type, { text: piece }); };
  const isTokenChar = ch => /[A-Za-z0-9._~+\/=-]/.test(ch);
  // The next unit of state.pending: its length, 0 to wait for more text, or -1
  // when a secret longer than the window starts the buffer (withheld, fail closed).
  // `analysis` caches secretSpans for this drain pass: the spans are never
  // rewritten, `offset` is how much of the analysed text has been consumed and
  // `first` the first span that may still matter.
  const nextUnit = (state, final, analysis) => {
    const text = state.pending;
    if (!text.length) return 0;
    const newline = text.indexOf('\n');
    let cut, byteCap = false;
    if (newline !== -1 && Buffer.byteLength(text.slice(0, newline + 1), 'utf8') <= WINDOW_BYTES) cut = newline + 1;
    else if (state.bytes >= WINDOW_BYTES) { cut = charIndexAtBytes(text, MAX_TEXT_BYTES); byteCap = true; }
    else if (final) cut = text.length;
    else return 0;
    if (!analysis.spans) { analysis.spans = secretSpans(text, { final }); analysis.offset = 0; analysis.first = 0; }
    const { spans, offset } = analysis;
    while (analysis.first < spans.length && spans.at(analysis.first).end <= offset) analysis.first++;
    const full = state.bytes >= WINDOW_BYTES;
    for (;;) {
      // An open span may continue past what has arrived: it straddles any cut after its start.
      let hit = null;
      for (let i = analysis.first; i < spans.length; i++) {
        if (spans.at(i).start - offset >= cut) break;
        if (cut < spans.at(i).end - offset || spans.at(i).open) { hit = spans.at(i); break; }
      }
      if (!hit) break;
      const start = hit.start - offset, end = hit.end - offset;
      if (!hit.open) {
        // Extend through the secret, then to the end of its line when that line is already here.
        const after = text.indexOf('\n', end);
        cut = after !== -1 && Buffer.byteLength(text.slice(0, after + 1), 'utf8') <= WINDOW_BYTES ? after + 1 : end;
        byteCap = false;
        continue;
      }
      if (start > 0) return start;                  // emit what precedes it; the secret starts the next unit
      if (!full && !final) return 0;                // it may still end within the window
      state.discard = 'line';                       // longer than the window: withhold it
      return -1;
    }
    if (byteCap && cut > 0 && isTokenChar(text.charAt(cut - 1)) && isTokenChar(text.charAt(cut))) {
      // Do not cut inside a token: one recognisable only when whole (a JWT, a key
      // id) would otherwise reach two records as two harmless halves. Any
      // character a token cannot contain (space, quote, comma, colon, bracket)
      // is a boundary.
      let ws = cut - 1; while (ws > 0 && isTokenChar(text.charAt(ws))) ws--;
      const at = ws + 1;
      let straddled = false;
      for (let i = analysis.first; i < spans.length && !straddled; i++) straddled = spans.at(i).start - offset < at && at < spans.at(i).end - offset;
      if (ws > 0 && !straddled) cut = at;
    }
    return cut;
  };
  const drain = (type, final) => {
    const state = streams.get(type);
    const analysis = { spans: null, offset: 0, first: 0 };
    const consume = length => {
      const gone = state.pending.slice(0, length), bytes = Buffer.byteLength(gone, 'utf8');
      state.bytes -= bytes;
      state.pending = state.pending.slice(length);
      analysis.offset += length;
      return bytes;
    };
    const reset = () => { analysis.spans = null; };
    for (;;) {
      if (state.discard === 'line') {
        const match = /\n/.exec(state.pending);
        if (!match) { state.pending = ''; state.bytes = 0; if (final) state.discard = null; return; }
        consume(match.index + 1); state.discard = null; reset();
        continue;
      }
      const length = nextUnit(state, final, analysis);
      if (length === 0) return;
      if (length === -1) {
        reset();
        if (state.discard === 'line') { write(type, { text: '[REDACTED]' }); state.pending = ''; state.bytes = 0; }
        continue;
      }
      emitUnit(type, state.pending.slice(0, length));
      consume(length);
    }
  };
  return function emit(type, fields) {
    if (streams.has(type)) {
      const state = streams.get(type);
      let text = state.carry + (fields && fields.text != null ? String(fields.text) : '');
      // A high surrogate at the end of a chunk is the first half of a pair: hold
      // it so the pair is measured once, as 4 bytes, not as 3 + 3.
      state.carry = '';
      if (text.length && (text.charCodeAt(text.length - 1) & 0xfc00) === 0xd800) { state.carry = text.slice(-1); text = text.slice(0, -1); }
      const masked = maskKeys(state.keys, state.keyTail + text, false);
      state.keyTail = masked.rest; text = masked.out;
      state.pending += text; state.bytes += Buffer.byteLength(text, 'utf8');
      // Nothing can be decided until a newline arrives or the window fills: keep
      // the waiting path O(chunk) for agents that stream a token at a time.
      if (text.includes('\n') || state.bytes >= WINDOW_BYTES || state.discard) drain(type, false);
      return;
    }
    if (type === 'run.finished') {
      for (const state of streams.values()) {
        const { out } = maskKeys(state.keys, state.keyTail + state.carry, true);
        state.pending += out; state.bytes += Buffer.byteLength(out, 'utf8'); state.carry = ''; state.keyTail = '';
      }
      drain('workload.stdout', true); drain('workload.stderr', true);
    }
    write(type, fields);
  };
}
module.exports = { makeEmitter, validateEventsTarget };
