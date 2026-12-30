// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The stdio MCP gateway core: Secvelope sits between an MCP client and one upstream MCP server it
// starts. MCP over stdio is one JSON-RPC message per line, UTF-8. Every line is passed on byte for
// byte; a line is parsed only to tell what it is. Exactly two messages are acted on:
//   - a client tools/call request is checked by this project's gate service (POST /evaluate, the same
//     route, policy and signed receipts as the Claude Code hook) before it reaches the server; a deny
//     never reaches the server and is answered with a tool result marked isError;
//   - the server's answer to a client tools/list request is cut down to the tools the gate would
//     allow (an in-process check, no receipt), one page at a time.
// Whatever cannot be checked is denied. Only protocol frames are written to the client's stdout.
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { createGate } = require('@yadriworks/secvelope-core');
const service = require('./service.cjs');
const state = require('./state.cjs');
const claudeHook = require('./claude-hook.cjs');
const standard = require('./standard.cjs');
const profiles = require('./mcp-profiles.cjs');
const pinning = require('./mcp-pin.cjs');
const decisionClass = require('./decision-class.cjs');

const LINE_LIMIT = 4194304;
const CALL_DEADLINE_MS = 10000;
const PENDING_LIST_LIMIT = 4096;
const TERMINATE_GRACE_MS = 2000;
const SERVER_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const RULE_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const NOT_CHECKED = 'Secvelope could not check this call';
const IDENTITY_REFUSED = 'it is not the server that was protected';
// The service is down or of another build: one ensureService (when the caller gives one) and one retry.
const SERVICE_DOWN = new Set(['SECVELOPE_SERVICE_NOT_RUNNING', 'SECVELOPE_SERVICE_UNAVAILABLE', 'SECVELOPE_SERVICE_STOPPING', 'SECVELOPE_SERVICE_BUILD_MISMATCH']);
const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'];
const SIGNAL_NUMBERS = new Map([['SIGHUP', 1], ['SIGINT', 2], ['SIGKILL', 9], ['SIGTERM', 15]]);

function failure(code) { const error = new Error(code); error.code = code; return error; }
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

// ------------------------------------------------------------------ names

function checkServerName(serverName) {
  if (typeof serverName !== 'string' || !SERVER_NAME.test(serverName) || serverName.includes('__')) throw failure('SECVELOPE_MCP_SERVER_NAME_INVALID');
  return serverName;
}
function gateToolName(serverName, name) { return `mcp__${serverName}__${name}`; }
// One stable session per server and project, as `secvelope check` keeps one per agent and project, so
// observe and the session tally attribute every proxied call to one session. A session id may hold
// only letters, digits and . : - so any other character of the server name is written as '-'.
function proxySession(serverName, projectRoot) {
  const label = checkServerName(serverName).replace(/[^A-Za-z0-9.-]/g, '-');
  return `mcp-${label}-${crypto.createHash('sha256').update(projectRoot).digest('hex').slice(0, 12)}`;
}
function usableToolName(name) {
  return typeof name === 'string' && name.length >= 1 && name.length <= 128 && name.isWellFormed() && !/[\x00-\x1f\x7f-\x9f]/.test(name);
}
function isObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function own(value, key) { return isObject(value) && Object.hasOwn(value, key) ? new Map(Object.entries(value)).get(key) : undefined; }

// ------------------------------------------------------------- the gate

// Asks the project's gate service for one decision. Throws when there is no valid, committed answer.
async function serviceDecision({ projectRoot, call, ensureService, deadlineMs = CALL_DEADLINE_MS, request = service.requestService }) {
  const started = Date.now(), remaining = () => deadlineMs - (Date.now() - started);
  const once = () => request(projectRoot, '/evaluate', { method: 'POST', body: call, timeoutMs: Math.floor(Math.max(100, Math.min(5000, remaining() - 500))) });
  try { return await once(); }
  catch (error) {
    if (SERVICE_DOWN.has(error.code) && typeof ensureService === 'function') {
      await ensureService(projectRoot, { deadlineMs: Math.max(1000, remaining() - 1000), probeTimeoutMs: 2000 });
      return once();
    }
    if (error.code === 'SECVELOPE_STATE_UNKNOWN') { await sleep(150); return once(); }
    throw error;
  }
}
// The answer must be the committed decision for exactly this call, as `secvelope check` requires.
function validAnswer(answer, call) {
  const record = own(answer, 'record'), receipt = own(answer, 'receipt');
  return isObject(record) && isObject(receipt) && record.decisionId === call.decisionId && record.sessionId === call.sessionId &&
    record.toolName === call.toolName && receipt.committed === true && receipt.eventId === call.decisionId &&
    ['allow', 'deny'].includes(record.effectiveDecision);
}
function newCall(sessionId, toolName, toolInput) {
  return { decisionId: `rw-${crypto.randomUUID()}`, sessionId, toolName, toolInput, occurredAt: new Date().toISOString() };
}

// ------------------------------------------------------------- sentences

const FINAL = 'This is final; do not retry or work around it; tell the user.';
function receiptId(receipt) { return isObject(receipt) && typeof receipt.hash === 'string' ? receipt.hash.slice(0, 8) : null; }
// The plain reason for a policy deny, as the Claude Code hook gives it. Never a command to run.
function denyReason(record, policy) {
  const code = String(Array.isArray(record.reasonCodes) && record.reasonCodes[0] || 'POLICY_DENY');
  let mapped = null;
  try { mapped = standard.ruleInfo(policy, record.policyPointer, code); } catch { mapped = null; }
  if (mapped && mapped.reason) return mapped.reason;
  return claudeHook.policyReason(code, claudeHook.resolvePattern(policy, record.policyPointer));
}
function deniedText(toolName, reason, rule, id) {
  return `secvelope denied ${toolName}: ${reason} (${rule}${id ? ` · receipt ${id}` : ''}). ${FINAL}`;
}
function notCheckedText(toolName, code) { return deniedText(toolName, NOT_CHECKED, code || 'SECVELOPE_GATE_UNAVAILABLE', null); }
function decisionText(toolName, record, receipt, policy) {
  const rule = String(record.ruleId || (Array.isArray(record.reasonCodes) && record.reasonCodes[0]) || 'POLICY_DENY');
  return deniedText(toolName, denyReason(record, policy), rule, receiptId(receipt));
}
function errorCode(error) {
  return error && typeof error.code === 'string' && /^(SECVELOPE_|RECEIPT_|GATE_|POLICY_)[A-Z0-9_]+$/.test(error.code) ? error.code : 'SECVELOPE_GATE_UNAVAILABLE';
}
async function policyOf(projectRoot) { try { return (await state.loadState(projectRoot)).policy; } catch { return null; } }

// Checks one gate call and says what to do with it: { allow, text, record, receipt, wouldDeny, ranUnchecked }.
// In a recording mode (audit, shadow, dry-run) an allowed call the policy denied is a would-deny, and one
// the gate could not check (a refusal) ran unchecked (decision-class.cjs); an advisory is neither.
// Every failure to get a valid answer is a deny whose reason is that the call could not be checked.
async function judge({ projectRoot, call, evaluateCall, policyFor = policyOf }) {
  let answer;
  try { answer = await evaluateCall(call); }
  catch (error) { return { allow: false, text: notCheckedText(call.toolName, errorCode(error)), code: errorCode(error), record: null, receipt: null }; }
  if (!validAnswer(answer, call)) return { allow: false, text: notCheckedText(call.toolName, 'SECVELOPE_GATE_RESPONSE_INVALID'), code: 'SECVELOPE_GATE_RESPONSE_INVALID', record: null, receipt: null };
  const { record, receipt } = answer;
  const cls = decisionClass.classify(record);
  const wouldDeny = cls === 'would-deny', ranUnchecked = cls === 'ran-unchecked';
  if (record.effectiveDecision === 'allow') return { allow: true, text: null, code: null, record, receipt, wouldDeny, ranUnchecked };
  return { allow: false, text: decisionText(call.toolName, record, receipt, await policyFor(projectRoot)), code: String(record.ruleId || ''), record, receipt };
}

// The tools of one tools/list page the gate would allow, each checked with empty arguments in
// process (no receipt is written). A policy changed outside Secvelope, or a project whose state cannot
// be read, lists no tools: the service would deny every call anyway.
async function gateListFilter({ serverName, projectRoot, tools }) {
  let loaded;
  try { loaded = await state.loadState(projectRoot); } catch { return []; }
  if (state.policyChanged(loaded)) return [];
  let gate;
  try { gate = createGate({ policy: loaded.policy, root: loaded.project }); } catch { return []; }
  const sessionId = proxySession(serverName, loaded.project);
  return tools.filter(tool => {
    const name = own(tool, 'name');
    if (!usableToolName(name)) return false;
    try { return gate.evaluate(newCall(sessionId, gateToolName(serverName, name), {})).record.effectiveDecision === 'allow'; } catch { return false; }
  });
}

// --------------------------------------------------------------- framing

// Splits a byte stream into lines without decoding it. A line longer than the cap is dropped up to its
// newline and reported once through onOversize. The bytes handed on include the line's own newline.
function lineSplitter({ limit = LINE_LIMIT, onLine, onOversize }) {
  let parts = [], length = 0, skipping = false;
  return {
    push(chunk) {
      let start = 0;
      while (start < chunk.length) {
        const newline = chunk.indexOf(0x0a, start);
        const end = newline === -1 ? chunk.length : newline + 1;
        const piece = chunk.subarray(start, end);
        start = end;
        if (skipping) { if (newline !== -1) skipping = false; continue; }
        if (length + piece.length - (newline === -1 ? 0 : 1) > limit) {
          parts = []; length = 0; onOversize();
          if (newline === -1) skipping = true;
          continue;
        }
        parts.push(piece); length += piece.length;
        if (newline !== -1) { const line = Buffer.concat(parts, length); parts = []; length = 0; onLine(line); }
      }
    },
    end() { if (length && !skipping) { const line = Buffer.concat(parts, length); parts = []; length = 0; onLine(line); } },
  };
}
const DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
// The JSON value of one line, or undefined when the line is not strict UTF-8 JSON.
function parseLine(line) {
  try { return JSON.parse(DECODER.decode(line)); } catch { return undefined; }
}
// True when any object in the (already valid) JSON text names one key twice, after unescaping. Parsers
// disagree on which duplicate wins, so a message that holds one could be read as something else by
// the server than by Secvelope: such a client message is refused, never forwarded.
function hasDuplicateKeys(text) {
  const stack = [];
  for (let index = 0; index < text.length; index += 1) {
    const char = text.charAt(index);
    if (char === '"') {
      let end = index + 1;
      while (text.charAt(end) !== '"') end += text.charAt(end) === '\\' ? 2 : 1;
      const top = stack.at(-1);
      if (top && top.expectKey) {
        const key = JSON.parse(text.slice(index, end + 1));
        if (top.keys.has(key)) return true;
        top.keys.add(key); top.expectKey = false;
      }
      index = end;
    } else if (char === '{') stack.push({ keys: new Set(), expectKey: true });
    else if (char === '[') stack.push(null);
    else if (char === '}' || char === ']') stack.pop();
    else if (char === ',') { const top = stack.at(-1); if (top) top.expectKey = true; }
  }
  return false;
}
function frame(value) { return Buffer.from(`${JSON.stringify(value)}\n`, 'utf8'); }
function rpcError(id, code, message) { return frame({ jsonrpc: '2.0', id: id === undefined ? null : id, error: { code, message } }); }
function toolErrorResult(id, text) { return frame({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], isError: true } }); }
function idKey(id) { return typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id)) ? `${typeof id}:${id}` : null; }

// ------------------------------------------------------------------- proxy

async function runProxy({ serverName, projectRoot, upstream, input = process.stdin, output = process.stdout, errorOutput = process.stderr,
  evaluateCall, listFilter, ensureService, handleSignals = true, deadlineMs = CALL_DEADLINE_MS, pin } = {}) {
  const say = text => { try { errorOutput.write(`${text}\n`); } catch { /* the log is best effort */ } };
  let sessionId;
  try {
    sessionId = proxySession(serverName, projectRoot);
    if (!isObject(upstream) || typeof upstream.command !== 'string' || !upstream.command) throw failure('SECVELOPE_MCP_UPSTREAM_INVALID');
    if (upstream.args !== undefined && (!Array.isArray(upstream.args) || upstream.args.some(arg => typeof arg !== 'string'))) throw failure('SECVELOPE_MCP_UPSTREAM_INVALID');
  } catch (error) {
    say(`x secvelope mcp proxy: ${error.code === 'SECVELOPE_MCP_SERVER_NAME_INVALID' ? 'the server name must be letters, digits, - and _ (no __), up to 64 characters' : 'the upstream server command is missing or not a list of strings'} (${error.code})`);
    say('next: check the server entry this proxy was started with');
    return 2;
  }
  const evaluate = typeof evaluateCall === 'function' ? evaluateCall
    : call => serviceDecision({ projectRoot, call, ensureService, deadlineMs });
  const filterTools = typeof listFilter === 'function' ? listFilter
    : tools => gateListFilter({ serverName, projectRoot, tools });
  // pin = { record, saveIdentity(identity) }: the protected server record. It is checked before the
  // server starts (mcp-pin.cjs verifyPin) and its initialize identity is trusted on first use.
  if (pin !== undefined) {
    const verified = isObject(pin) ? pinning.verifyPin(pin.record, { serverName, upstream, cwd: upstream.cwd || projectRoot }) : { ok: false, lines: [`x ${serverName}: the pin record is missing`, 'next: check the server entry this proxy was started with'] };
    if (!verified.ok) { for (const text of verified.lines) say(text); return 1; }
  }

  let child;
  try {
    child = spawn(upstream.command, upstream.args || [], { cwd: upstream.cwd || projectRoot, env: profiles.upstreamEnv(upstream, upstream.env || process.env), stdio: ['pipe', 'pipe', 'pipe'], shell: false, windowsHide: true });
  } catch (error) {
    say(`x secvelope mcp proxy: the MCP server ${serverName} could not be started (${error.code || 'spawn failed'})`);
    say('next: check the server command and that it is installed');
    return 1;
  }

  let clientGone = false, upstreamGone = false, terminating = false, settled = false, signalled = false;
  const pendingLists = new Map();
  // With a pin: initialize requests awaiting their answer, whether the identity has been checked, and
  // whether it was refused (then nothing more reaches the server).
  const pendingInit = new Set();
  let identityChecked = pin === undefined, identityRefused = false, stopUpstream = () => {};
  let toClient = Promise.resolve(), toServer = Promise.resolve();

  async function write(stream, bytes) {
    if (stream.destroyed || stream.writableEnded) return false;
    let ok;
    try { ok = stream.write(bytes); } catch { return false; }
    if (!ok && !stream.destroyed) await new Promise(resolve => { const done = () => { stream.off('drain', done); stream.off('close', done); stream.off('error', done); resolve(); }; stream.on('drain', done); stream.on('close', done); stream.on('error', done); });
    return true;
  }
  const sendClient = bytes => write(output, bytes);
  const sendServer = bytes => (upstreamGone ? Promise.resolve(false) : write(child.stdin, bytes));

  // ---- client -> server
  async function fromClient(line) {
    const message = parseLine(line);
    const body = line.subarray(0, line.length - (line.at(-1) === 0x0a ? 1 : 0));
    if (message === undefined) {
      // An empty line carries no message; anything else that is not JSON is refused, never guessed at.
      if (body.toString('latin1').trim() === '') return sendServer(line);
      return sendClient(rpcError(null, -32700, 'secvelope refused a message that is not UTF-8 JSON'));
    }
    if (Array.isArray(message)) return sendClient(rpcError(null, -32600, 'secvelope refused a JSON-RPC batch; MCP sends one message per line'));
    if (!isObject(message)) return sendClient(rpcError(null, -32600, 'secvelope refused a message that is not a JSON-RPC object'));
    if (hasDuplicateKeys(DECODER.decode(body))) return sendClient(rpcError(Object.hasOwn(message, 'id') ? message.id : null, -32600, 'secvelope refused a message that names one key twice'));
    const method = own(message, 'method'), id = own(message, 'id');
    const isRequest = typeof method === 'string' && id !== undefined;
    if (identityRefused) return isRequest ? sendClient(rpcError(id, -32002, `secvelope refused the MCP server ${serverName}: ${IDENTITY_REFUSED}. ${FINAL}`)) : undefined;
    if (method === 'initialize' && isRequest && !identityChecked) { const key = idKey(id); if (key) pendingInit.add(key); }
    if (method === 'tools/list' && isRequest) {
      const key = idKey(id);
      if (key) { if (pendingLists.size >= PENDING_LIST_LIMIT) pendingLists.delete(pendingLists.keys().next().value); pendingLists.set(key, true); }
      return sendServer(line);
    }
    if (method !== 'tools/call') return sendServer(line);
    const reply = text => (id === undefined ? Promise.resolve() : sendClient(toolErrorResult(id, text)));
    const params = own(message, 'params'), name = own(params, 'name'), args = own(params, 'arguments');
    const shownName = usableToolName(name) ? gateToolName(serverName, name) : `mcp__${serverName}`;
    if (!usableToolName(name) || (args !== undefined && !isObject(args))) return reply(notCheckedText(shownName, 'SECVELOPE_MCP_CALL_INVALID'));
    if (!identityChecked) return reply(notCheckedText(shownName, 'SECVELOPE_MCP_IDENTITY_UNCHECKED'));
    // A server profile (postgres: one read-only statement per query) refuses before the policy gate,
    // in every mode: the user chose read-only for this server at protect time, so audit mode does not
    // forward it. The refusal is recorded with a receipt through profileDeny (a would-deny in audit).
    const profiled = profiles.checkCall(name, args);
    if (profiled) {
      const recorded = await profileDeny({ serverName, profile: profiled.profile, rule: profiled.rule, projectRoot, evaluateCall: evaluate, ensureService, deadlineMs });
      const denyReceipt = !recorded.allow || recorded.wouldDeny || recorded.ranUnchecked ? receiptId(recorded.receipt) : null;
      if (!recorded.allow && !recorded.receipt) say(`! secvelope mcp proxy: refused a ${profiled.profile} query on ${serverName}; its receipt could not be written (${recorded.code || 'SECVELOPE_GATE_UNAVAILABLE'})`);
      else if (recorded.wouldDeny || recorded.ranUnchecked) say(`! secvelope mcp proxy: ${serverName} is protected read-only; refused ${shownName} (${profiled.rule}: ${profiled.detail}) in ${recorded.record.mode} mode too; recorded and blocked`);
      else if (recorded.allow) say(`! secvelope mcp proxy: the policy allows secvelope-profile__${serverName}__${profiled.rule}; the ${profiled.profile} query was refused anyway`);
      return reply(deniedText(shownName, profiled.reason, profiled.rule, denyReceipt));
    }
    const call = newCall(sessionId, shownName, args === undefined ? {} : args);
    const verdict = await judge({ projectRoot, call, evaluateCall: evaluate });
    if (!verdict.allow) return reply(verdict.text);
    if (verdict.wouldDeny) say(`secvelope ${verdict.record.mode}: would deny ${shownName} (${verdict.record.ruleId || 'POLICY_DENY'}); recorded, not blocked.`);
    else if (verdict.ranUnchecked) say(`secvelope ${verdict.record.mode}: ran unchecked ${shownName} (${(Array.isArray(verdict.record.reasonCodes) && verdict.record.reasonCodes.at(0)) || 'GATE_TARGET_UNRESOLVED'}: the gate could not check it); recorded, not blocked.`);
    return sendServer(line);
  }

  // ---- server -> client
  async function fromServer(line) {
    const message = parseLine(line);
    const key = isObject(message) && own(message, 'method') === undefined ? idKey(own(message, 'id')) : null;
    if (key && pendingInit.has(key)) { pendingInit.delete(key); return identityAnswer(message, line); }
    if (identityRefused) return undefined;
    if (!key || !pendingLists.has(key)) return sendClient(line);
    pendingLists.delete(key);
    const result = own(message, 'result'), tools = own(result, 'tools');
    if (!Array.isArray(tools)) return sendClient(line);
    let kept;
    try { kept = await filterTools(tools); } catch { kept = []; }
    if (!Array.isArray(kept)) kept = [];
    if (kept.length === tools.length && kept.every((tool, index) => tool === tools.at(index))) return sendClient(line);
    return sendClient(frame({ ...message, result: { ...result, tools: kept } }));
  }

  // The answer to initialize, with a pin: the serverInfo is recorded on first start and must match after.
  async function identityAnswer(message, line) {
    const result = own(message, 'result');
    if (!isObject(result)) return sendClient(line);
    let check = pinning.checkIdentity(pin.record, own(result, 'serverInfo'), { serverName });
    if (check.ok && check.first) {
      try {
        if (typeof pin.saveIdentity !== 'function') throw failure('SECVELOPE_MCP_IDENTITY_UNSAVED');
        await pin.saveIdentity(check.identity);
      } catch (error) {
        check = { ok: false, lines: [`x ${serverName}: its identity could not be recorded (${errorCode(error)})`, `next: check that the Secvelope config of ${serverName} can be written, then start it again`] };
      }
    }
    for (const text of check.lines) say(text);
    if (check.ok) { identityChecked = true; return sendClient(line); }
    identityRefused = true;
    pendingInit.clear();
    await sendClient(rpcError(own(message, 'id'), -32002, `secvelope refused the MCP server ${serverName}: ${IDENTITY_REFUSED}. ${FINAL}`));
    stopUpstream();
    return undefined;
  }

  const clientLines = lineSplitter({
    onLine: line => { toServer = toServer.then(() => fromClient(line)).catch(() => {}); },
    // The message is too large to read, so neither its id nor what it asks is known: refused.
    onOversize: () => { toServer = toServer.then(() => sendClient(rpcError(null, -32600, 'secvelope refused a message over 4 MiB'))).catch(() => {}); },
  });
  const serverLines = lineSplitter({
    onLine: line => { toClient = toClient.then(() => fromServer(line)).catch(() => {}); },
    onOversize: () => { say(`! secvelope mcp proxy: dropped a message over 4 MiB from the MCP server ${serverName}`); },
  });

  return new Promise(resolve => {
    const handlers = new Map();
    let exitCode = null;
    function finish(code) {
      if (settled) return; settled = true;
      for (const [signal, handler] of handlers) process.off(signal, handler);
      input.off('data', onInput); input.off('end', onInputEnd); input.off('error', onInputEnd); input.off('close', onInputEnd);
      if (typeof input.pause === 'function') input.pause();
      resolve(code);
    }
    function terminate() {
      if (terminating || upstreamGone) return; terminating = true;
      try { child.stdin.end(); } catch { /* already closed */ }
      const term = setTimeout(() => { if (!upstreamGone) child.kill('SIGTERM'); }, TERMINATE_GRACE_MS);
      const kill = setTimeout(() => { if (!upstreamGone) child.kill('SIGKILL'); }, TERMINATE_GRACE_MS * 2);
      term.unref(); kill.unref();
    }
    stopUpstream = terminate;
    function onInput(chunk) { clientLines.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)); }
    function onInputEnd() {
      if (clientGone) return; clientGone = true;
      clientLines.end();
      // Messages still being checked are settled first, then the server is told the client has gone.
      toServer.then(terminate, terminate);
    }
    child.once('error', error => {
      if (upstreamGone) return; upstreamGone = true;
      say(`x secvelope mcp proxy: the MCP server ${serverName} could not be started (${error.code || 'spawn failed'})`);
      say('next: check the server command and that it is installed');
      finish(1);
    });
    child.stdin.on('error', () => { /* the server closed its input; its exit settles the proxy */ });
    child.stdout.on('data', chunk => serverLines.push(chunk));
    child.stdout.on('end', () => serverLines.end());
    child.stderr.on('data', chunk => { try { errorOutput.write(chunk); } catch { /* the log is best effort */ } });
    child.once('exit', (code, signal) => {
      // A server stopped because its client left ended normally; any other signal is reported as the shell would.
      exitCode = code !== null ? code : terminating ? 0 : 128 + (SIGNAL_NUMBERS.get(signal) || 1);
    });
    child.once('close', () => {
      upstreamGone = true;
      if (exitCode === null) exitCode = 1;
      // Everything the server wrote before it exited reaches the client first.
      // A server refused for its identity ends the proxy with 1, whatever the server's own exit code.
      const done = () => finish(identityRefused ? 1 : exitCode);
      toClient.then(done, done);
    });
    output.on('error', () => { if (!clientGone) { clientGone = true; terminate(); } });
    input.on('data', onInput); input.on('end', onInputEnd); input.on('error', onInputEnd); input.on('close', onInputEnd);
    if (handleSignals) {
      for (const signal of SIGNALS) {
        // The signal is passed on to the server; a second one, from a server that ignored the first, kills it.
        const handler = () => { if (!upstreamGone) child.kill(signalled ? 'SIGKILL' : signal); signalled = true; };
        handlers.set(signal, handler); process.on(signal, handler);
      }
    }
  });
}

// ------------------------------------------------------------ profile deny

// A server profile (the postgres profile reads statements) decides a call must not run. That decision
// is recorded through the same /evaluate route as a synthetic tool, secvelope-profile__<server>__<rule>,
// which the shipped policy denies, so it gets a signed receipt and appears in observe and the tally.
// Returns { allow, text, record, receipt, wouldDeny }; a gate that cannot be reached denies.
async function profileDeny({ serverName, profile, rule, projectRoot, evaluateCall, ensureService, deadlineMs = CALL_DEADLINE_MS }) {
  let sessionId;
  try {
    sessionId = proxySession(serverName, projectRoot);
    if (typeof rule !== 'string' || !RULE_NAME.test(rule) || rule.includes('__')) throw failure('SECVELOPE_MCP_PROFILE_RULE_INVALID');
    if (typeof profile !== 'string' || !RULE_NAME.test(profile)) throw failure('SECVELOPE_MCP_PROFILE_RULE_INVALID');
  } catch (error) {
    return { allow: false, text: notCheckedText(`secvelope-profile__${typeof serverName === 'string' ? serverName : ''}`, error.code), code: error.code, record: null, receipt: null };
  }
  const call = newCall(sessionId, `secvelope-profile__${serverName}__${rule}`, { profile, rule });
  const evaluate = typeof evaluateCall === 'function' ? evaluateCall : value => serviceDecision({ projectRoot, call: value, ensureService, deadlineMs });
  return judge({ projectRoot, call, evaluateCall: evaluate });
}

module.exports = {
  LINE_LIMIT, NOT_CHECKED, runProxy, profileDeny, proxySession, gateToolName, gateListFilter, serviceDecision,
  lineSplitter, hasDuplicateKeys, deniedText, notCheckedText,
};
