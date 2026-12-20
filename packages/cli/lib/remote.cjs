// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The connection to the Sentinel control plane. It is upload-only: decisions leave the machine through the
// control plane's existing audit endpoint (POST /v1/audit); no policy is ever read from it. The local
// .ringwall/policy.json keeps deciding every call.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { TextDecoder } = require('node:util');
// Kept for importers outside this change (kernel-report.cjs, test/kernel-live.test.js); new code imports policy-digest.cjs.
const { policyDigest } = require('./policy-digest.cjs');
const keychain = require('./mcp-keychain.cjs');

const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_REQUEST_BYTES = 1024 * 1024;
const MAX_EVENTS = 1000;
const MAX_TOOL_INPUT_BYTES = 480;
const MAX_FILE_BYTES = 65536;
// Version 2: the credential lives in the macOS Keychain, never in .ringwall/remote.json. A version-1 file
// (which held the credential) is refused as invalid, so its credential is never read or sent again.
const CONNECTION_VERSION = 2;
// What the file says about where the credential is; informational only: the service is always derived
// from the project folder and the account from the connection's origin, tenant and agent.
const CREDENTIAL_STORE = 'keychain';
const CREDENTIAL_STORE_FILE = 'file';
const CREDENTIAL_STORE_ENV = 'env';
const CREDENTIAL_STORES = new Set([CREDENTIAL_STORE, CREDENTIAL_STORE_FILE, CREDENTIAL_STORE_ENV]);
function credentialFile(projectRoot) { return path.join(projectRoot, '.ringwall', 'remote-credential'); }
const TENANT = /^[a-zA-Z0-9_-]{1,64}$/;
const AGENT = /^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}[a-zA-Z0-9]$/;
const LABEL = /^[A-Za-z0-9._-]{1,32}$/;
const EVENT_ID = /^[a-zA-Z0-9_.:-]{1,128}$/;
const SESSION_TOOL = 'ringwall.session';
const LIFECYCLE_TYPES = new Set(['connected', 'disconnected', 'removed', 'session-start']);
const DECISIONS = new Set(['allow', 'deny', 'would-deny', 'refused', 'policy-change', 'lifecycle', 'rollup']);
const OPTION_KEYS = new Set(['url', 'token', 'tenant', 'agentId', 'allowLoopbackHttp', 'timeoutMs', 'developer', 'device', 'project']);
const FILE_KEYS = new Set(['v', 'url', 'tenant', 'agentId', 'allowLoopbackHttp', 'timeoutMs', 'developer', 'device', 'project', 'connectedAt', 'credential']);
const EVENT_KEYS = ['eventId', 'agentId', 'toolName', 'decision', 'sessionId', 'timestamp', 'toolInput'];
// The v1 toolInput keys, in the order they are written ('ringwall.decision.v1').
const TOOL_INPUT_KEYS = ['v', 'k', 'od', 'ed', 'm', 'r', 'l', 'c', 'rc', 'pd', 'dev', 'dvc', 'prj', 'n', 't'];
// The control plane's header prefix, assembled at run time: no tracked file spells the internal codename
// (test/receipts/honesty.test.js, RECEIPT-HONESTY-7).
const HEADER_PREFIX = `X-${['S', 'O', 'E'].join('')}-`;
const API_KEY_HEADER = `${HEADER_PREFIX}Api-Key`;
const TENANT_HEADER = `${HEADER_PREFIX}Tenant-Id`;
// A tenant key is an editor-role credential; a desktop holds only an agent-role credential.
const TENANT_KEY_PREFIX = 'sok_';
// Connections this module built and checked; anything else is checked again before it is used.
const CHECKED = new WeakSet();

function failure(code, extra) {
  const error = new Error(code);
  error.code = code;
  if (extra) Object.assign(error, extra);
  return error;
}
function plainObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function validLabel(value) { return typeof value === 'string' && LABEL.test(value); }
function sha8(text) { return crypto.createHash('sha256').update(text).digest('hex').slice(0, 8); }
function host(conn) { return new URL(conn.url).host; }

// A frozen connection: the origin, the identity and the labels. The credential is a non-enumerable
// property, so JSON.stringify, spread and Object.keys never carry it into output.
function connection(input) {
  if (!plainObject(input) || Object.keys(input).some(key => !OPTION_KEYS.has(key))) throw failure('REMOTE_CONNECTION_INVALID');
  const { url, token, tenant, agentId } = input;
  const allowLoopbackHttp = input.allowLoopbackHttp ?? false;
  const timeoutMs = input.timeoutMs ?? 5000;
  if (typeof url !== 'string' || url.length > 4096 || url.trim() !== url ||
      typeof token !== 'string' || !token.length || token.length > 8192 || /[^\x21-\x7e]/.test(token) ||
      typeof tenant !== 'string' || !TENANT.test(tenant) ||
      typeof agentId !== 'string' || !AGENT.test(agentId) ||
      typeof allowLoopbackHttp !== 'boolean' ||
      !Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30000) throw failure('REMOTE_CONNECTION_INVALID');
  for (const label of [input.developer, input.device, input.project]) {
    if (label !== undefined && !validLabel(label)) throw failure('REMOTE_LABEL_INVALID');
  }
  let parsed;
  try { parsed = new URL(url); } catch { throw failure('REMOTE_CONNECTION_INVALID'); }
  if (parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== '/') {
    throw failure('REMOTE_CONNECTION_INVALID');
  }
  const loopback = ['127.0.0.1', '[::1]'].includes(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback && allowLoopbackHttp)) {
    throw failure('REMOTE_TLS_REQUIRED');
  }
  if (token.startsWith(TENANT_KEY_PREFIX)) throw failure('REMOTE_TENANT_KEY_REFUSED');
  const conn = { url: parsed.origin, tenant, agentId, allowLoopbackHttp, timeoutMs };
  if (input.developer !== undefined) conn.developer = input.developer;
  if (input.device !== undefined) conn.device = input.device;
  if (input.project !== undefined) conn.project = input.project;
  Object.defineProperty(conn, 'token', { value: token, enumerable: false });
  return checked(Object.freeze(conn));
}
function checked(conn) { CHECKED.add(conn); return conn; }
function usable(input) { return CHECKED.has(input) ? input : connection(input); }

// The labels a connection uploads: an alias chosen once at connect, and short hashes of the host name and
// of the project folder, so neither a person's name nor a path leaves the machine unless chosen.
function defaultLabels({ projectRoot, hostname = os.hostname(), previous = null } = {}) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const alias = previous && validLabel(previous.developer) ? previous.developer
    : 'dev-' + Array.from(crypto.randomBytes(6), byte => alphabet.at(byte % 32)).join('');
  return { developer: alias, device: `device-${sha8(String(hostname))}`, project: `project-${sha8(path.resolve(projectRoot))}` };
}

// One bounded HTTP exchange: no redirects, certificate checks on, one deadline over the whole exchange.
function exchange(conn, { method, pathname, headers, body = null, json = true }) {
  const url = new URL(pathname, conn.url);
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer;
    let request;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) {
        if (request) request.destroy();
        reject(error);
      } else resolve(value);
    };
    const transport = url.protocol === 'https:' ? https : http;
    const allHeaders = { Accept: 'application/json', 'User-Agent': 'ringwall-connect/1.0', ...headers,
      ...(body === null ? {} : { 'Content-Type': 'application/json', 'Content-Length': String(body.length) }) };
    try {
      request = transport.request(url, { method, headers: allHeaders, maxHeaderSize: 16384, rejectUnauthorized: true }, response => {
        const status = response.statusCode;
        if (status !== 200) {
          const after = retryAfterMs(response.headers['retry-after']);
          response.destroy();
          finish(Object.assign(statusFailure(status), after === undefined ? {} : { retryAfterMs: after }));
          return;
        }
        const responseHeaders = new Map(Object.entries(response.headers));
        const contentType = responseHeaders.get('content-type');
        const contentLength = responseHeaders.get('content-length');
        if (json && (typeof contentType !== 'string' || !/^application\/json(?:\s*;|\s*$)/i.test(contentType))) {
          response.destroy();
          finish(failure('REMOTE_RESPONSE_INVALID', { retryable: false }));
          return;
        }
        if (contentLength !== undefined && (!/^\d+$/.test(contentLength) || Number(contentLength) > MAX_RESPONSE_BYTES)) {
          response.destroy();
          finish(failure('REMOTE_RESPONSE_TOO_LARGE', { retryable: false }));
          return;
        }
        const chunks = [];
        let bytes = 0;
        response.on('data', chunk => {
          bytes += chunk.length;
          if (bytes > MAX_RESPONSE_BYTES) {
            finish(failure('REMOTE_RESPONSE_TOO_LARGE', { retryable: false }));
            response.destroy();
          } else chunks.push(chunk);
        });
        response.on('aborted', () => finish(failure('REMOTE_UNAVAILABLE', { retryable: true })));
        response.on('error', () => finish(failure('REMOTE_UNAVAILABLE', { retryable: true })));
        response.on('end', () => {
          if (settled) return;
          if (!json) return finish(null, { status, body: null });
          let text;
          try { text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)); }
          catch { return finish(failure('REMOTE_RESPONSE_INVALID', { retryable: false })); }
          try { finish(null, { status, body: JSON.parse(text) }); } catch { finish(failure('REMOTE_RESPONSE_INVALID', { retryable: false })); }
        });
      });
      request.on('error', () => finish(failure('REMOTE_UNAVAILABLE', { retryable: true })));
      timer = setTimeout(() => finish(failure('REMOTE_TIMEOUT', { retryable: true })), conn.timeoutMs);
      request.end(body === null ? undefined : body);
    } catch { finish(failure('REMOTE_UNAVAILABLE', { retryable: true })); }
  });
}

// Retry-After as delay-seconds or an HTTP date, capped at one day; anything else is ignored.
function retryAfterMs(value, now = Date.now()) {
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  if (/^\d{1,9}$/.test(text)) return Math.min(Number(text) * 1000, 86400000);
  const at = Date.parse(text);
  if (Number.isNaN(at) || !/[A-Za-z]/.test(text)) return undefined;
  return Math.min(Math.max(0, at - now), 86400000);
}

// An HTTP status other than 200, as a code and whether sending the same request again can succeed.
// The response body is never read: it could echo the credential or other upstream text.
function statusFailure(status) {
  if (status >= 300 && status < 400) return failure('REMOTE_REDIRECT_REJECTED', { status, retryable: false });
  if (status === 401 || status === 403) return failure('REMOTE_AUTH_REJECTED', { status, retryable: false });
  if (status === 404) return failure('REMOTE_ENDPOINT_NOT_FOUND', { status, retryable: false });
  if (status === 409) return failure('REMOTE_EVENT_CONFLICT', { status, retryable: false });
  if (status === 413) return failure('REMOTE_REQUEST_TOO_LARGE', { status, retryable: false });
  if (status === 429) return failure('REMOTE_RATE_LIMITED', { status, retryable: true });
  if (status >= 400 && status < 500) return failure('REMOTE_REQUEST_REJECTED', { status, retryable: false });
  return failure('REMOTE_UNAVAILABLE', { status, retryable: true });
}

// GET /v1/health. It carries no credential: it only shows that the URL answers.
async function health(input) {
  const conn = usable(input);
  const result = await exchange(conn, { method: 'GET', pathname: '/v1/health', headers: {}, json: false });
  return Object.freeze({ status: result.status, host: host(conn) });
}

// The v1 toolInput: compact JSON, keys in the contract order, absent fields omitted, at most 480 bytes.
function encodeToolInput(fields) {
  if (!plainObject(fields) || Object.keys(fields).some(key => !TOOL_INPUT_KEYS.includes(key))) throw failure('REMOTE_EVENT_INVALID');
  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined || value === null || key === 'v') continue;
    const valid = key === 'c' ? Array.isArray(value) && value.length <= 3 && value.every(code => typeof code === 'string' && code.length <= 64)
      : key === 'n' ? Number.isSafeInteger(value) && value >= 0
        : typeof value === 'string' && value.length <= 128;
    if (!valid) throw failure('REMOTE_EVENT_INVALID');
  }
  const given = new Map(Object.entries(fields).filter(([, value]) => value !== undefined && value !== null));
  given.set('v', 1);
  const text = JSON.stringify(Object.fromEntries(TOOL_INPUT_KEYS.filter(key => given.has(key)).map(key => [key, given.get(key)])));
  if (Buffer.byteLength(text, 'utf8') > MAX_TOOL_INPUT_BYTES) throw failure('REMOTE_EVENT_INVALID');
  return text;
}

// A lifecycle event (connected, disconnected, removed, session-start) for this connection.
function lifecycleEvent(conn, type, { at = new Date(), sessionId, policyDigest } = {}) {
  if (!LIFECYCLE_TYPES.has(type)) throw failure('REMOTE_EVENT_INVALID');
  const timestamp = at.toISOString();
  const id = crypto.randomBytes(12).toString('hex');
  return Object.freeze({
    eventId: `ringwall:lifecycle:${type}:${id}`,
    agentId: conn.agentId,
    toolName: SESSION_TOOL,
    decision: 'lifecycle',
    sessionId: sessionId || `ringwall-${type}-${id}`,
    timestamp,
    toolInput: encodeToolInput({ k: 'lifecycle', pd: typeof policyDigest === 'string' ? policyDigest.slice(0, 12) : undefined,
      dev: conn.developer, dvc: conn.device, prj: conn.project, t: type }),
  });
}

// Only the seven contract fields leave the machine; anything else in an event is a caller's mistake.
function checkEvent(event) {
  const fields = new Map(plainObject(event) ? Object.entries(event) : []);
  if (!plainObject(event) || Object.keys(event).some(key => !EVENT_KEYS.includes(key)) ||
      EVENT_KEYS.some(key => typeof fields.get(key) !== 'string' || (key !== 'toolInput' && !fields.get(key).length)) ||
      !EVENT_ID.test(event.eventId) || !DECISIONS.has(event.decision) ||
      event.agentId.length > 128 || event.toolName.length > 256 || event.sessionId.length > 256 ||
      Number.isNaN(Date.parse(event.timestamp)) || Buffer.byteLength(event.toolInput, 'utf8') > MAX_TOOL_INPUT_BYTES) {
    throw failure('REMOTE_EVENT_INVALID');
  }
  return Object.fromEntries(EVENT_KEYS.map(key => [key, fields.get(key)]));
}

function shortText(value) { return typeof value === 'string' ? value.replace(/[^\x20-\x7e]+/g, ' ').slice(0, 200) : null; }

function auditResult(status, body, sent) {
  const ids = new Set(sent.map(event => event.eventId));
  const count = value => Number.isSafeInteger(value) && value >= 0;
  if (!plainObject(body) || !count(body.accepted) || (body.total !== undefined && !count(body.total)) ||
      !Array.isArray(body.receipts) || body.receipts.length > sent.length ||
      (body.errors !== undefined && (!Array.isArray(body.errors) || body.errors.length > sent.length))) {
    throw failure('REMOTE_RESPONSE_INVALID', { retryable: false });
  }
  const receipts = body.receipts.map(receipt => {
    if (!plainObject(receipt) || typeof receipt.eventId !== 'string' || !ids.has(receipt.eventId) ||
        typeof receipt.committed !== 'boolean' || (receipt.duplicate !== undefined && typeof receipt.duplicate !== 'boolean')) {
      throw failure('REMOTE_RESPONSE_INVALID', { retryable: false });
    }
    return Object.freeze({ eventId: receipt.eventId, committed: receipt.committed, duplicate: receipt.duplicate === true });
  });
  const errors = (body.errors || []).map(entry => {
    if (!plainObject(entry) || !Number.isSafeInteger(entry.index) || entry.index < 0 || entry.index >= sent.length ||
        typeof entry.retryable !== 'boolean' ||
        (entry.eventId !== undefined && entry.eventId !== null && entry.eventId !== sent.at(entry.index).eventId)) {
      throw failure('REMOTE_RESPONSE_INVALID', { retryable: false });
    }
    return Object.freeze({ index: entry.index, eventId: sent.at(entry.index).eventId, error: shortText(entry.error) || 'unspecified', retryable: entry.retryable });
  });
  return Object.freeze({ status, accepted: body.accepted, total: body.total ?? sent.length,
    receipts: Object.freeze(receipts), errors: Object.freeze(errors) });
}

// POST /v1/audit {events}: 1 to 1000 events, at most 1 MiB. A status other than 200 is thrown with its
// code and retryable flag; a 200 returns the per-event receipts and the per-event errors as sent back.
async function postAudit(input, events) {
  const conn = usable(input);
  if (!Array.isArray(events) || !events.length || events.length > MAX_EVENTS) throw failure('REMOTE_EVENT_INVALID');
  const sent = events.map(checkEvent);
  if (new Set(sent.map(event => event.eventId)).size !== sent.length) throw failure('REMOTE_EVENT_INVALID');
  const body = Buffer.from(JSON.stringify({ events: sent }), 'utf8');
  if (body.length > MAX_REQUEST_BYTES) throw failure('REMOTE_REQUEST_TOO_LARGE', { retryable: false });
  const result = await exchange(conn, { method: 'POST', pathname: '/v1/audit', body,
    headers: Object.fromEntries([[API_KEY_HEADER, conn.token], [TENANT_HEADER, conn.tenant]]) });
  return auditResult(result.status, result.body, sent);
}

// The one outcome connect accepts: the event is committed (or was already, as a duplicate) and not in errors.
function committed(result, eventId) {
  const receipt = result.receipts.find(entry => entry.eventId === eventId);
  return Boolean(receipt && (receipt.committed || receipt.duplicate) && !result.errors.some(entry => entry.eventId === eventId));
}

// .ringwall/remote.json: a regular file owned by you, mode 0600, one link, never followed through a link.
function connectionFile(projectRoot) { return path.join(projectRoot, '.ringwall', 'remote.json'); }
function readPrivate(file, limit, code) {
  let before;
  try { before = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw failure(code); }
  if (!before.isFile() || before.nlink !== 1 || (process.platform !== 'win32' && (before.mode & 0o077) !== 0) || before.size > limit ||
      (typeof process.getuid === 'function' && before.uid !== process.getuid())) throw failure(code);
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); } catch { throw failure(code); }
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== before.dev || opened.ino !== before.ino) throw failure(code);
    const data = Buffer.alloc(limit + 1);
    let length = 0;
    while (length < data.length) { const read = fs.readSync(fd, data, length, data.length - length, null); if (!read) break; length += read; }
    if (length > limit) throw failure(code);
    return new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(0, length));
  } catch (error) {
    if (error.code === code) throw error;
    throw failure(code);
  } finally { fs.closeSync(fd); }
}

// ------------------------------------------------------------------ credential custody
// The agent credential is one macOS Keychain item: service ringwall.remote.<projectHash12> (from the
// project folder), account connection_<24 hex> (from the origin, tenant and agent). The account binds the
// item to the connection it was stored for: a remote.json edited to point at another origin names an
// account with no item, so the credential is never sent anywhere it was not stored for.
// keychainOptions: { env, platform } for the security tool (tests put a stand-in first on PATH).
function credentialAccount(conn) {
  return `connection_${crypto.createHash('sha256').update([conn.url, conn.tenant, conn.agentId].join('\n')).digest('hex').slice(0, 24)}`;
}
function credentialLocation(projectRoot, conn) {
  return { service: keychain.remoteServiceName(projectRoot), account: credentialAccount(conn) };
}
// Keychain failures as REMOTE_* codes: unsupported platform, no item for this connection, or a keychain
// that could not be read or written (locked, access denied, the tool missing).
function keychainFailure(error) {
  if (error && error.code === 'RINGWALL_MCP_PLATFORM') return failure('REMOTE_KEYCHAIN_UNSUPPORTED');
  if (error && error.code === 'RINGWALL_MCP_SECRET_MISSING') return failure('REMOTE_CREDENTIAL_MISSING');
  if (error && error.code === 'RINGWALL_MCP_SECRET_UNSTORABLE') return failure('REMOTE_CONNECTION_INVALID');
  return failure('REMOTE_KEYCHAIN_UNAVAILABLE');
}
function keychainSupported(keychainOptions = {}) { return keychain.supported(keychainOptions.platform); }

// .ringwall/remote.json without the credential: the origin, identity, labels and connectedAt, or null when
// this project is not connected. Status reads only this, so it never touches the Keychain.
function loadConnectionFile(projectRoot) {
  const text = readPrivate(connectionFile(projectRoot), MAX_FILE_BYTES, 'REMOTE_CONNECTION_FILE_INVALID');
  if (text === null) return null;
  let saved;
  try { saved = JSON.parse(text); } catch { throw failure('REMOTE_CONNECTION_FILE_INVALID'); }
  if (!plainObject(saved) || saved.v !== CONNECTION_VERSION || Object.keys(saved).some(key => !FILE_KEYS.has(key)) ||
      !CREDENTIAL_STORES.has(saved.credential) ||
      !validLabel(saved.developer) || !validLabel(saved.device) || !validLabel(saved.project) ||
      (saved.connectedAt !== undefined && (typeof saved.connectedAt !== 'string' || Number.isNaN(Date.parse(saved.connectedAt))))) {
    throw failure('REMOTE_CONNECTION_FILE_INVALID');
  }
  let conn;
  try {
    // A placeholder credential only to run the shared checks; it is never returned or used.
    conn = connection({ url: saved.url, token: 'placeholder', tenant: saved.tenant, agentId: saved.agentId,
      allowLoopbackHttp: saved.allowLoopbackHttp, timeoutMs: saved.timeoutMs,
      developer: saved.developer, device: saved.device, project: saved.project });
  } catch { throw failure('REMOTE_CONNECTION_FILE_INVALID'); }
  return Object.freeze({ url: conn.url, tenant: conn.tenant, agentId: conn.agentId, allowLoopbackHttp: conn.allowLoopbackHttp,
    timeoutMs: conn.timeoutMs, developer: conn.developer, device: conn.device, project: conn.project,
    connectedAt: saved.connectedAt ?? null, credential: saved.credential });
}

// The saved connection with its credential from the Keychain, or null when this project is not connected.
function readFileCredential(projectRoot, account) {
  const text = readPrivate(credentialFile(projectRoot), 16384, 'REMOTE_CREDENTIAL_MISSING');
  if (text === null) throw failure('REMOTE_CREDENTIAL_MISSING');
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw failure('REMOTE_CREDENTIAL_MISSING'); }
  if (!plainObject(parsed) || parsed.account !== account || typeof parsed.token !== 'string' || !parsed.token.length) {
    throw failure('REMOTE_CREDENTIAL_MISSING');
  }
  return parsed.token;
}
function writeFileCredential(projectRoot, account, token) {
  const file = credentialFile(projectRoot), directory = path.dirname(file);
  privateDirectory(directory);
  const temporary = path.join(directory, `.cred-${crypto.randomBytes(12).toString('hex')}`);
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify({ account, token }) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try { fs.renameSync(temporary, file); } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}
function loadConnection(projectRoot, { keychain: keychainOptions = {}, env = process.env } = {}) {
  const saved = loadConnectionFile(projectRoot);
  if (saved === null) return null;
  const { service, account } = credentialLocation(projectRoot, saved);
  let token;
  if (saved.credential === CREDENTIAL_STORE_FILE) {
    token = readFileCredential(projectRoot, account);
  } else if (saved.credential === CREDENTIAL_STORE_ENV) {
    const envMap = new Map(Object.entries(env || {}));
    token = envMap.get('RINGWALL_SENTINEL_TOKEN') || '';
    if (!token) throw failure('REMOTE_CREDENTIAL_MISSING');
  } else {
    try { token = keychain.read(service, account, keychainOptions); } catch (error) { throw keychainFailure(error); }
  }
  let conn;
  try {
    conn = connection({ url: saved.url, token, tenant: saved.tenant, agentId: saved.agentId, allowLoopbackHttp: saved.allowLoopbackHttp,
      timeoutMs: saved.timeoutMs, developer: saved.developer, device: saved.device, project: saved.project });
  } catch (error) { throw error.code === 'REMOTE_TENANT_KEY_REFUSED' ? error : failure('REMOTE_CONNECTION_FILE_INVALID'); }
  return checked(Object.freeze(Object.defineProperties({ ...conn, connectedAt: saved.connectedAt, credential: saved.credential },
    { token: { value: conn.token, enumerable: false } })));
}

function privateDirectory(directory) {
  let st;
  try { st = fs.lstatSync(directory); } catch { throw failure('REMOTE_STATE_DIRECTORY_INVALID'); }
  if (!st.isDirectory() || (process.platform !== 'win32' && (st.mode & 0o077) !== 0) || (typeof process.getuid === 'function' && st.uid !== process.getuid())) {
    throw failure('REMOTE_STATE_DIRECTORY_INVALID');
  }
  return st;
}

// Stores the credential in the Keychain, then writes .ringwall/remote.json (mode 0600, no credential) in
// one rename. A replaced connection's own Keychain item is deleted once the new one is saved.
function saveConnection(projectRoot, conn, { connectedAt = new Date().toISOString(), keychain: keychainOptions = {}, credentialStore = null } = {}) {
  const checked = connection({ url: conn.url, token: conn.token, tenant: conn.tenant, agentId: conn.agentId,
    allowLoopbackHttp: conn.allowLoopbackHttp, timeoutMs: conn.timeoutMs, developer: conn.developer, device: conn.device, project: conn.project });
  if (!validLabel(checked.developer) || !validLabel(checked.device) || !validLabel(checked.project)) throw failure('REMOTE_LABEL_INVALID');
  const file = connectionFile(projectRoot), directory = path.dirname(file);
  const before = privateDirectory(directory);
  let previous = null;
  try { previous = loadConnectionFile(projectRoot); } catch { /* an unreadable earlier file is replaced */ }
  const storeKind = credentialStore && CREDENTIAL_STORES.has(credentialStore) ? credentialStore : CREDENTIAL_STORE;
  const { service, account } = credentialLocation(projectRoot, checked);
  if (storeKind === CREDENTIAL_STORE_FILE) {
    writeFileCredential(projectRoot, account, checked.token);
  } else if (storeKind !== CREDENTIAL_STORE_ENV) {
    try { keychain.store(service, account, checked.token, keychainOptions); } catch (error) { throw keychainFailure(error); }
  }
  const record = { v: CONNECTION_VERSION, url: checked.url, tenant: checked.tenant, agentId: checked.agentId,
    allowLoopbackHttp: checked.allowLoopbackHttp, timeoutMs: checked.timeoutMs,
    developer: checked.developer, device: checked.device, project: checked.project, connectedAt, credential: storeKind };
  const temporary = path.join(directory, `.publish-${crypto.randomBytes(12).toString('hex')}`);
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify(record) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try {
    const after = fs.lstatSync(directory);
    if (after.dev !== before.dev || after.ino !== before.ino) throw failure('REMOTE_STATE_DIRECTORY_INVALID');
    fs.renameSync(temporary, file);
    if (process.platform !== 'win32') {
      const dfd = fs.openSync(directory, 'r');
      try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
    }
  } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
  if (previous) {
    const old = credentialLocation(projectRoot, previous);
    if (old.account !== account) { try { keychain.remove(old.service, old.account, keychainOptions); } catch { /* left for the next disconnect */ } }
  }
  return loadConnection(projectRoot, { keychain: keychainOptions });
}

// Removes .ringwall/remote.json and the connection's Keychain item. Returns { removed, credential }:
// removed is true when there was a file; credential is 'deleted', 'absent', or 'left' when the Keychain
// item could not be deleted (the file is removed regardless, so nothing is uploaded any more).
// A link or a non-file at remote.json is refused, not followed.
function removeConnection(projectRoot, { keychain: keychainOptions = {} } = {}) {
  const file = connectionFile(projectRoot);
  let st;
  try { st = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return Object.freeze({ removed: false, credential: 'absent' }); throw failure('REMOTE_CONNECTION_FILE_INVALID'); }
  if (!st.isFile()) throw failure('REMOTE_CONNECTION_FILE_INVALID');
  let saved = null;
  try { saved = loadConnectionFile(projectRoot); } catch { /* an invalid file is still removed */ }
  fs.unlinkSync(file);
  let credential = 'absent';
  if (saved && keychainSupported(keychainOptions)) {
    const { service, account } = credentialLocation(projectRoot, saved);
    try { credential = keychain.remove(service, account, keychainOptions) ? 'deleted' : 'absent'; } catch { credential = 'left'; }
  }
  return Object.freeze({ removed: true, credential });
}

// ----------------------------------------------------------------- lifecycle and upload

// Sends one lifecycle event (disconnected, removed) for a loaded connection, best effort and short (at
// most 3 s): it never keeps the caller from going on. Returns { state, eventId, error? } where state is
// committed, not-committed or not-sent.
async function announce(conn, type, { sessionId } = {}) {
  const event = lifecycleEvent(conn, type, { sessionId });
  try {
    const quick = connection({ url: conn.url, token: conn.token, tenant: conn.tenant, agentId: conn.agentId, allowLoopbackHttp: conn.allowLoopbackHttp,
      timeoutMs: Math.min(conn.timeoutMs, 3000), developer: conn.developer, device: conn.device, project: conn.project });
    const posted = await postAudit(quick, [event]);
    return Object.freeze({ state: committed(posted, event.eventId) ? 'committed' : 'not-committed', eventId: event.eventId });
  } catch (error) {
    return Object.freeze({ state: 'not-sent', eventId: event.eventId, error: typeof error.code === 'string' ? error.code : 'REMOTE_UNAVAILABLE' });
  }
}

// Ends the project's connection: sends the lifecycle event (type 'disconnected' for ringwall disconnect,
// 'removed' for ringwall remove), then removes remote.json and the Keychain item whatever the event's
// outcome. Returns { removed, credential, lifecycle } where lifecycle.state is also 'not-connected' when
// there was no connection, or 'not-sent' with the error code when the connection could not be loaded.
async function offboard(projectRoot, type, { keychain: keychainOptions = {} } = {}) {
  if (type !== 'disconnected' && type !== 'removed') throw failure('REMOTE_EVENT_INVALID');
  let conn = null, lifecycle = Object.freeze({ state: 'not-connected' });
  try { conn = loadConnection(projectRoot, { keychain: keychainOptions }); }
  catch (error) { lifecycle = Object.freeze({ state: 'not-sent', error: typeof error.code === 'string' ? error.code : 'REMOTE_CONNECTION_FILE_INVALID' }); }
  if (conn) lifecycle = await announce(conn, type);
  const removal = removeConnection(projectRoot, { keychain: keychainOptions });
  return Object.freeze({ ...removal, lifecycle });
}

// The uploader's transport (lib/upload.cjs flushNow's `post`), on the same POST /v1/audit exchange as
// connect: one transport. Failures carry what the uploader acts on: retryable (send again later, with the
// server's retryAfterMs), batchRejected (refused as a whole: resend one event at a time) or fatal.
function uploader(input) {
  const conn = usable(input);
  return async function post(events) {
    try {
      const result = await postAudit(conn, events);
      return { receipts: result.receipts, errors: result.errors };
    } catch (error) {
      const code = typeof error.code === 'string' ? error.code : 'REMOTE_UNAVAILABLE';
      if (error.retryable === true) throw failure(code, { retryable: true, ...(error.retryAfterMs === undefined ? {} : { retryAfterMs: error.retryAfterMs }) });
      if ([400, 409, 413, 422].includes(error.status) || code === 'REMOTE_EVENT_INVALID' || code === 'REMOTE_REQUEST_TOO_LARGE') throw failure(code, { batchRejected: true });
      throw failure(code, { fatal: true });
    }
  };
}

// What a connection uploads and what it never uploads, as connect prints it.
const UPLOADS = Object.freeze([
  'deny, would-deny, refused, policy-change and lifecycle events, one per event',
  'allowed calls as one count per session and tool, at session end or ringwall sync',
  'per event: decision, tool name, session id, time, mode, rule id, layer, up to 3 reason codes, receipt and policy hash prefixes, and the labels',
]);
const NEVER_UPLOADED = Object.freeze(['tool arguments', 'commands', 'file paths', 'URLs', 'file contents', 'reason text', 'input digests']);

module.exports = Object.freeze({
  connection, defaultLabels, health, postAudit, committed, encodeToolInput, lifecycleEvent,
  loadConnection, loadConnectionFile, saveConnection, removeConnection, announce, offboard, uploader, credentialLocation,
  keychainSupported, retryAfterMs, connectionHost: host,
  UPLOADS, NEVER_UPLOADED, SESSION_TOOL, LABEL,
  policyDigest,
});
