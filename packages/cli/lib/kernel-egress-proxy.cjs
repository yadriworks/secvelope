// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Host-side, fail-closed, allowlist-scoped HTTPS CONNECT proxy. Node builtins only.
//
// Shared interface
//   startEgressProxy(options) -> Promise<{ socketPath, token, close, on }>
//   options.allow          required array (empty denies all) of exact lowercase DNS names (no wildcards, no IP literals).
//   options.ports          optional array of allowed destination ports; default [443].
//   options.dir            optional existing directory owned by the caller with mode 0700 that will hold
//                          egress.sock. When absent, a private 0700 directory is created and removed on close.
//   options.username       optional basic-auth user name; default 'secvelope'. The password is the returned token.
//   options.maxConnections optional cap on concurrent client sockets (default 64).
//   options.handshakeTimeoutMs / options.idleTimeoutMs optional bounds (defaults 5000 / 600000).
//   options.resolve        test seam: async (host) -> [{address, family}]; default dns.lookup with all:true.
//   options.dial           test seam: (address, port, family) -> net.Socket; default net.connect. It only ever
//                          receives an address that passed the private-range check.
//   options.allowPlainHttp is unsupported; passing a truthy value refuses to start (plain HTTP is never proxied).
// Returned object
//   socketPath  absolute path of the 0600 Unix socket the workload bridge connects to.
//   token       per-run random secret; clients send Proxy-Authorization: Basic base64(username + ':' + token).
//   close()     idempotent; resolves after the listener and all tunnels are gone and the socket file is removed.
//   on(name, fn) events (returns this object):
//     'denial'  {reason, host, port}  host is non-null only when it passed canonical validation. No payload data.
//                                     Also summarised, bounded, by denialSummary() as {source:'egress-proxy', reason,
//                                     host, port, timestamp} records.
//     'tunnel'  {host, port}          a verified tunnel was opened.
//     'error'   Error                 listener failure; the proxy must be treated as dead.
//     'close'   {unexpected}          the listener stopped; unexpected is true unless close() was called.
// Policy: auth (constant-time) -> exact host + port allowlist -> host-side DNS, every answer must be public ->
// 200 -> the first TLS ClientHello record must carry exactly one SNI equal to the CONNECT host -> connect to
// the pinned, already-validated IP literal -> transparent byte pipe. Anything else is refused and the socket closed.
// TLS is not terminated here, so the client validates the upstream certificate against the allowlisted host itself.
// CONNECT tunnels are opaque and never receive a credential.
//
// Optional credentialed reverse-proxy mode (plain HTTP on the same socket, path /upstream/<id>/<path>)
//   options.credentials  { bindings, env } passed to resolveCredentials(bindings, env) in kernel-credentials.cjs.
//                        Each resolved entry needs { id, host, header, value }; any resolver failure or malformed
//                        entry refuses to start. Without this option every /upstream/ request is refused (404).
//   options.upstreamRequest / options.maxBodyBytes  test seam (default https.request) and request body cap.
// Per request: proxy token (Proxy-Authorization) -> known id -> loopback Host header -> clean path (no dot segments,
// no absolute URI) -> sandbox auth/placeholder headers stripped -> real header attached -> host-side DNS must be public
// -> HTTPS on port 443 to the bound host only (TLS 1.2+, certificate verified against that host). Redirects are never
// followed and their Location is dropped, so the credential cannot reach another host. The value is never logged,
// emitted in events or returned in errors.
const crypto = require('node:crypto');
const dns = require('node:dns');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const { EventEmitter } = require('node:events');
const { refuse } = require('./kernel-common.cjs');

const UPSTREAM_URL = /^\/upstream\/([a-z0-9][a-z0-9-]{0,62})((?:\/[\x21\x24-\x3e\x40-\x7e]*?)?)(\?[\x21\x24-\x7e]*)?$/;
const UPSTREAM_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const LOOPBACK_HOST = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?$/i;
// Dropped from sandbox requests: hop-by-hop fields, routing fields and every placeholder-bearing auth field.
const STRIPPED_REQUEST_HEADERS = new Set([
  'host', 'connection', 'keep-alive', 'te', 'trailer', 'upgrade', 'expect', 'transfer-encoding',
  'authorization', 'x-api-key', 'api-key', 'cookie', 'forwarded', 'via',
]);
const STRIPPED_RESPONSE_HEADERS = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authenticate', 'trailer', 'location']);

const MAX_TLS_RECORD = 16384;
const MAX_ANSWERS = 16;
const MAX_DENIAL_RECORDS = 256;
const MAX_SOCKET_PATH_BYTES = 100;
const DEFAULT_USER = 'secvelope';
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// Canonical form: lowercase ASCII LDH labels, at least two labels, no trailing dot, not an IP literal.
function canonicalHost(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) return null;
  const host = value.toLowerCase();
  if (net.isIP(host) !== 0) return null;
  const labels = host.split('.');
  if (labels.length < 2 || !labels.every(label => LABEL.test(label))) return null;
  if (/^[0-9.]+$/.test(host)) return null;
  return host;
}

function v4Blocked(a, b, c) {
  return a === 0 || a === 10 || a === 127 || a >= 224
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99)))
    || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100)))
    || (a === 203 && b === 0 && c === 113);
}
function parseV6(text) {
  if (text.includes('%')) return null;
  let head = text;
  let tail4 = null;
  const dot = text.lastIndexOf('.');
  if (dot !== -1) {
    const colon = text.lastIndexOf(':');
    const parts = text.slice(colon + 1).split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    tail4 = [(parts[0] << 8) | parts[1], (parts[2] << 8) | parts[3]];
    head = text.slice(0, colon + 1) + '0:0';
  }
  const halves = head.split('::');
  if (halves.length > 2) return null;
  const toGroups = part => part === '' ? [] : part.split(':').map(g => /^[0-9a-f]{1,4}$/i.test(g) ? parseInt(g, 16) : NaN);
  const left = toGroups(halves[0]);
  const right = halves.length === 2 ? toGroups(halves[1]) : [];
  let groups;
  if (halves.length === 2) {
    const fill = 8 - left.length - right.length;
    if (fill < 1) return null;
    groups = [...left, ...new Array(fill).fill(0), ...right];
  } else groups = left;
  if (groups.length !== 8 || groups.some(Number.isNaN)) return null;
  if (tail4) { groups[6] = tail4[0]; groups[7] = tail4[1]; }
  return groups;
}
// True when the address must never be dialled; unparseable input is blocked.
function isBlockedAddress(address) {
  if (typeof address !== 'string') return true;
  const family = net.isIP(address);
  if (family === 4) {
    const o = address.split('.').map(Number);
    return v4Blocked(o[0], o[1], o[2]);
  }
  if (family !== 6) return true;
  const g = parseV6(address);
  if (!g) return true;
  // Preserve the IPv4 checks for mapped addresses. Accept only ordinary global IPv6 unicast,
  // excluding transition, protocol-assignment and documentation ranges.
  if (g.slice(0, 5).every(x => x === 0) && g[5] === 0xffff)
    return v4Blocked(g[6] >> 8, g[6] & 255, g[7] >> 8);
  return (g[0] & 0xe000) !== 0x2000 || g[0] === 0x2002 ||
    (g[0] === 0x2001 && (g[1] < 0x200 || g[1] === 0xdb8)) ||
    (g[0] === 0x3fff && g[1] < 0x1000);
}

// Reads the first TLS record. Returns {need:true}, {sni} or {reason}. Never throws.
function inspectClientHello(buf) {
  if (buf.length < 5) return { need: true };
  if (buf[0] !== 0x16 || buf[1] !== 3) return { reason: 'not_tls' };
  const recLen = buf.readUInt16BE(3);
  if (recLen < 4 || recLen > MAX_TLS_RECORD) return { reason: 'bad_record' };
  if (buf.length < 5 + recLen) return { need: true };
  const rec = buf.subarray(5, 5 + recLen);
  try {
    if (rec[0] !== 1) return { reason: 'not_client_hello' };
    const end = 4 + rec.readUIntBE(1, 3);
    if (end > rec.length) return { reason: 'fragmented_hello' };
    let p = 4 + 2 + 32;
    p += 1 + rec.readUInt8(p);
    p += 2 + rec.readUInt16BE(p);
    p += 1 + rec.readUInt8(p);
    if (p === end) return { reason: 'missing_sni' };
    const extEnd = p + 2 + rec.readUInt16BE(p);
    p += 2;
    if (extEnd > end) return { reason: 'malformed_hello' };
    let sni = null;
    while (p < extEnd) {
      const type = rec.readUInt16BE(p);
      const len = rec.readUInt16BE(p + 2);
      const bodyStart = p + 4;
      if (bodyStart + len > extEnd) return { reason: 'malformed_hello' };
      if (type === 0) {
        if (sni !== null) return { reason: 'duplicate_sni' };
        const listLen = rec.readUInt16BE(bodyStart);
        if (listLen + 2 !== len || listLen < 3) return { reason: 'malformed_sni' };
        const nameLen = rec.readUInt16BE(bodyStart + 3);
        if (rec.readUInt8(bodyStart + 2) !== 0 || nameLen + 3 !== listLen) return { reason: 'malformed_sni' };
        const name = rec.toString('latin1', bodyStart + 5, bodyStart + 5 + nameLen);
        if (!/^[A-Za-z0-9.-]{1,253}$/.test(name)) return { reason: 'malformed_sni' };
        sni = name.toLowerCase();
      }
      p = bodyStart + len;
    }
    return sni === null ? { reason: 'missing_sni' } : { sni };
  } catch {
    return { reason: 'malformed_hello' };
  }
}

// Both sides are hashed first so the constant-time comparison always sees equal-length inputs.
function checkAuth(header, expectedDigest) {
  if (typeof header !== 'string') return false;
  const m = /^Basic ([A-Za-z0-9+/]{1,512}={0,2})$/i.exec(header.trim());
  if (!m) return false;
  const given = crypto.createHash('sha256').update(Buffer.from(m[1], 'base64')).digest();
  return crypto.timingSafeEqual(given, expectedDigest);
}

// Host-side credential bindings. Input: { bindings, env } handed to resolveCredentials(bindings, env) from
// kernel-credentials.cjs. Every resolved entry must carry a canonical id, an exact canonical host, a header name and
// a single-line string value (field `value`); anything else, or any resolver failure, refuses to start (fail closed).
function loadCredentials(input) {
  const map = new Map();
  if (input === undefined) return map;
  if (!input || typeof input !== 'object' || !Array.isArray(input.bindings)) refuse('KERNEL_EGRESS_CREDENTIAL_UNAVAILABLE');
  let resolved;
  try {
    resolved = require('./kernel-credentials.cjs').resolveCredentials(input.bindings, input.env);
  } catch { refuse('KERNEL_EGRESS_CREDENTIAL_UNAVAILABLE'); }
  const list = Array.isArray(resolved) ? resolved : (resolved && Array.isArray(resolved.bindings) ? resolved.bindings : null);
  if (list === null || list.length > 16) refuse('KERNEL_EGRESS_CREDENTIAL_UNAVAILABLE');
  for (const entry of list) {
    const host = entry ? canonicalHost(entry.host) : null;
    const header = entry && typeof entry.header === 'string' ? entry.header.toLowerCase() : '';
    const ok = host !== null && host === entry.host
      && typeof entry.id === 'string' && /^[a-z0-9][a-z0-9-]{0,62}$/.test(entry.id) && !map.has(entry.id)
      && /^[a-z0-9-]{1,64}$/.test(header)
      && typeof entry.value === 'string' && entry.value.length > 0 && entry.value.length <= 8192 && /^[\x20-\x7e]+$/.test(entry.value);
    if (!ok || header.startsWith('proxy-') || header === 'host' || header === 'content-length') refuse('KERNEL_EGRESS_CREDENTIAL_UNAVAILABLE');
    map.set(entry.id, { host, header, value: entry.value });
  }
  return map;
}

function normalisePolicy(options) {
  if (!options || typeof options !== 'object') refuse('KERNEL_EGRESS_POLICY_INVALID');
  if (options.allowPlainHttp) refuse('KERNEL_EGRESS_UNSUPPORTED');
  if (process.platform === 'win32') refuse('KERNEL_EGRESS_UNSUPPORTED');
  if (!Array.isArray(options.allow) || options.allow.length > 32) refuse('KERNEL_EGRESS_POLICY_INVALID');
  const hosts = new Set();
  for (const entry of options.allow) {
    const host = canonicalHost(entry);
    if (host === null || host !== entry) refuse('KERNEL_EGRESS_POLICY_INVALID');
    hosts.add(host);
  }
  const rawPorts = options.ports === undefined ? [443] : options.ports;
  if (!Array.isArray(rawPorts) || rawPorts.length === 0) refuse('KERNEL_EGRESS_POLICY_INVALID');
  const ports = new Set();
  for (const port of rawPorts) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) refuse('KERNEL_EGRESS_POLICY_INVALID');
    ports.add(port);
  }
  const bound = (value, fallback, max) => {
    if (value === undefined) return fallback;
    if (!Number.isInteger(value) || value < 1 || value > max) refuse('KERNEL_EGRESS_POLICY_INVALID');
    return value;
  };
  const user = options.username === undefined ? DEFAULT_USER : options.username;
  if (typeof user !== 'string' || !/^[A-Za-z0-9_-]{1,32}$/.test(user)) refuse('KERNEL_EGRESS_POLICY_INVALID');
  if (options.resolve !== undefined && typeof options.resolve !== 'function') refuse('KERNEL_EGRESS_POLICY_INVALID');
  if (options.dial !== undefined && typeof options.dial !== 'function') refuse('KERNEL_EGRESS_POLICY_INVALID');
  if (options.upstreamRequest !== undefined && typeof options.upstreamRequest !== 'function') refuse('KERNEL_EGRESS_POLICY_INVALID');
  return {
    hosts, ports, user,
    credentials: loadCredentials(options.credentials),
    upstreamRequest: options.upstreamRequest || (opts => https.request(opts)),
    maxBodyBytes: bound(options.maxBodyBytes, 33554432, 1073741824),
    maxConnections: bound(options.maxConnections, 64, 1024),
    handshakeTimeoutMs: bound(options.handshakeTimeoutMs, 5000, 60000),
    idleTimeoutMs: bound(options.idleTimeoutMs, 600000, 86400000),
    resolve: options.resolve || (async host => dns.promises.lookup(host, { all: true, verbatim: true })),
    dial: options.dial || ((address, port, family) => net.connect({ host: address, port, family })),
  };
}

// The directory must be a real directory (not a link) that only its owner can use.
function prepareDir(dir) {
  if (dir === undefined) {
    const made = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-'));
    fs.chmodSync(made, 0o700);
    return { dir: made, owned: true };
  }
  if (typeof dir !== 'string' || !path.isAbsolute(dir)) refuse('KERNEL_EGRESS_POLICY_INVALID');
  let st;
  try { st = fs.lstatSync(dir); } catch { refuse('KERNEL_EGRESS_DIR_UNSAFE'); }
  const uid = typeof process.getuid === 'function' ? process.getuid() : st.uid;
  if (!st.isDirectory() || st.uid !== uid || (st.mode & 0o077) !== 0) refuse('KERNEL_EGRESS_DIR_UNSAFE');
  return { dir, owned: false };
}

function startEgressProxy(options) {
  return new Promise((resolveStart, rejectStart) => {
    let policy;
    let place;
    try {
      policy = normalisePolicy(options);
      place = prepareDir(options.dir);
    } catch (err) { rejectStart(err); return; }
    const socketPath = path.join(place.dir, 'egress.sock');
    const cleanupDir = () => {
      try { fs.unlinkSync(socketPath); } catch { /* already gone */ }
      if (place.owned) { try { fs.rmdirSync(place.dir); } catch { /* best effort */ } }
    };
    const unsafe = () => Object.assign(new Error('KERNEL_EGRESS_DIR_UNSAFE'), { code: 'KERNEL_EGRESS_DIR_UNSAFE' });
    if (Buffer.byteLength(socketPath) > MAX_SOCKET_PATH_BYTES) { cleanupDir(); rejectStart(unsafe()); return; }
    let prior = null;
    try { prior = fs.lstatSync(socketPath); } catch { /* nothing there yet */ }
    if (prior) {
      // Only a stale socket may be replaced; any other file is left untouched.
      if (!prior.isSocket()) { if (place.owned) cleanupDir(); rejectStart(unsafe()); return; }
      try { fs.unlinkSync(socketPath); } catch { if (place.owned) cleanupDir(); rejectStart(unsafe()); return; }
    }

    const token = crypto.randomBytes(32).toString('base64url');
    const expectedDigest = crypto.createHash('sha256').update(`${policy.user}:${token}`).digest();
    const events = new EventEmitter();
    const sockets = new Set();
    const timers = new Set();
    let closing = false;
    let closed = null;
    // Bounded denial telemetry: the first MAX_DENIAL_RECORDS detailed records plus an exact overflow counter.
    // Records carry only a fixed reason code, a validated host (or null), a port and a timestamp; never payload data.
    const denialRecords = [];
    let denialTotal = 0;
    const emit = (name, payload) => {
      if (name === 'error' && events.listenerCount('error') === 0) return;
      if (name === 'denial') {
        // Listeners get exactly {reason, host, port}; the bounded record also names its source and time.
        payload = { reason: String(payload.reason), host: payload.host === undefined ? null : payload.host,
          port: payload.port === undefined ? null : payload.port };
        denialTotal += 1;
        if (denialRecords.length < MAX_DENIAL_RECORDS) denialRecords.push({ source: 'egress-proxy', ...payload, timestamp: new Date().toISOString() });
      }
      try { events.emit(name, payload); } catch { /* a listener failure never reopens the policy */ }
    };
    const deny = (sock, status, text, reason, host, port) => {
      emit('denial', { reason, host: host || null, port: Number.isInteger(port) ? port : null });
      if (!sock.destroyed) sock.end(`HTTP/1.1 ${status} ${text}\r\nContent-Length: 0\r\nConnection: close\r\n${status === 407 ? 'Proxy-Authenticate: Basic realm="egress"\r\n' : ''}\r\n`, () => sock.destroy());
      setTimeout(() => sock.destroy(), 1000).unref();
    };

    const upstreams = new Set();
    const refusePlain = (req, res, status, reason, host) => {
      emit('denial', { reason, host: host || null, port: null });
      if (res.headersSent) { req.socket.destroy(); return; }
      res.writeHead(status, { 'Content-Length': '0', Connection: 'close' });
      res.end(() => req.socket.destroy());
    };

    // Reverse-proxy mode: /upstream/<id>/<path> is forwarded over verified HTTPS to the one host bound to <id>.
    // The real credential is attached here, on the host side only; it is never logged, emitted or echoed.
    async function handleUpstream(req, res) {
      let binding = null;
      try {
        if (!checkAuth(req.headers['proxy-authorization'], expectedDigest)) {
          emit('denial', { reason: 'auth', host: null, port: null });
          res.writeHead(407, { 'Content-Length': '0', Connection: 'close', 'Proxy-Authenticate': 'Basic realm="egress"' });
          res.end(() => req.socket.destroy());
          return;
        }
        const m = UPSTREAM_URL.exec(req.url);
        if (!m) return refusePlain(req, res, 400, 'upstream_syntax');
        binding = policy.credentials.get(m[1]);
        if (binding === undefined) return refusePlain(req, res, 404, 'upstream_unknown');
        if (!UPSTREAM_METHODS.has(req.method)) return refusePlain(req, res, 405, 'method_not_allowed', binding.host);
        const hostHeader = req.headers.host;
        if (typeof hostHeader !== 'string' || !LOOPBACK_HOST.test(hostHeader)) return refusePlain(req, res, 400, 'host_header', binding.host);
        const rest = m[2] || '';
        for (const segment of rest.split('/')) {
          let decoded;
          try { decoded = decodeURIComponent(segment); } catch { return refusePlain(req, res, 400, 'upstream_path', binding.host); }
          if (decoded === '.' || decoded === '..' || decoded.includes('/') || decoded.includes('\\')) return refusePlain(req, res, 400, 'upstream_path', binding.host);
        }
        const upstreamPath = (rest === '' ? '/' : rest) + (m[3] || '');

        const out = new Map();
        for (const [name, value] of Object.entries(req.headers)) {
          if (STRIPPED_REQUEST_HEADERS.has(name) || name.startsWith('proxy-') || name.startsWith('x-forwarded-')) continue;
          if (name === binding.header) continue;
          out.set(name, value);
        }
        out.set('host', binding.host);
        out.set(binding.header, binding.value);

        const pin = await pinnedAddress(binding.host);
        if (closing || req.socket.destroyed) return req.socket.destroy();
        if (pin === null) return refusePlain(req, res, 502, 'resolution_refused', binding.host);

        let received = 0;
        const ureq = policy.upstreamRequest({
          host: pin.address, family: pin.family, port: 443, method: req.method, path: upstreamPath,
          headers: Object.fromEntries(out), servername: binding.host, agent: false,
          minVersion: 'TLSv1.2', rejectUnauthorized: true,
        });
        upstreams.add(ureq);
        const abort = reason => {
          ureq.destroy();
          refusePlain(req, res, 502, reason, binding.host);
        };
        ureq.on('close', () => upstreams.delete(ureq));
        ureq.on('error', () => abort('upstream_error'));
        ureq.setTimeout(policy.idleTimeoutMs, () => abort('upstream_timeout'));
        ureq.on('response', upRes => {
          if (upRes.statusCode >= 300 && upRes.statusCode < 400) {
            upRes.resume();
            abort('redirect_refused');
            return;
          }
          const headers = new Map();
          for (const [name, value] of Object.entries(upRes.headers)) {
            if (!STRIPPED_RESPONSE_HEADERS.has(name) && name !== binding.header) headers.set(name, value);
          }
          res.writeHead(upRes.statusCode, Object.fromEntries(headers));
          upRes.on('error', () => req.socket.destroy());
          upRes.pipe(res);
        });
        req.on('data', chunk => {
          received += chunk.length;
          if (received > policy.maxBodyBytes) { req.unpipe(ureq); abort('body_too_large'); }
        });
        req.on('error', () => ureq.destroy());
        req.socket.on('close', () => ureq.destroy());
        req.pipe(ureq);
      } catch {
        refusePlain(req, res, 502, 'internal', binding ? binding.host : null);
      }
    }

    const server = http.createServer((req, res) => {
      if (typeof req.url === 'string' && req.url.startsWith('/upstream/')) {
        if (policy.credentials.size === 0) return refusePlain(req, res, 404, 'upstream_unavailable');
        handleUpstream(req, res);
        return;
      }
      refusePlain(req, res, 405, 'plain_http_unsupported');
    });
    server.maxConnections = policy.maxConnections;
    server.on('clientError', (_err, sock) => sock.destroy());
    server.on('connection', sock => {
      sockets.add(sock);
      sock.on('close', () => sockets.delete(sock));
      sock.on('error', () => sock.destroy());
    });

    async function pinnedAddress(host) {
      let timer;
      const timeout = new Promise((_ok, bad) => { timer = setTimeout(() => bad(new Error('timeout')), policy.handshakeTimeoutMs); });
      try {
        const answers = await Promise.race([Promise.resolve(policy.resolve(host)), timeout]);
        if (!Array.isArray(answers) || answers.length === 0 || answers.length > MAX_ANSWERS) return null;
        const list = answers.map(a => (a && typeof a.address === 'string') ? a.address : '');
        if (list.some(isBlockedAddress)) return null;
        return { address: list[0], family: net.isIP(list[0]) };
      } catch { return null; } finally { clearTimeout(timer); }
    }

    server.on('connect', async (req, client, head) => {
      let host = null;
      let port = null;
      try {
        if (!checkAuth(req.headers['proxy-authorization'], expectedDigest)) return deny(client, 407, 'Proxy Authentication Required', 'auth', null, null);
        const m = /^([A-Za-z0-9.-]{1,253}):([0-9]{1,5})$/.exec(String(req.url));
        const parsedHost = m ? canonicalHost(m[1]) : null;
        const parsedPort = m ? Number(m[2]) : NaN;
        if (parsedHost === null) return deny(client, 403, 'Forbidden', 'host_syntax', null, null);
        host = parsedHost; port = parsedPort;
        if (!policy.hosts.has(host)) return deny(client, 403, 'Forbidden', 'host_not_allowed', host, port);
        if (!policy.ports.has(port)) return deny(client, 403, 'Forbidden', 'port_not_allowed', host, port);
        if (head.length > 0) return deny(client, 400, 'Bad Request', 'early_data', host, port);
        client.pause();
        const pin = await pinnedAddress(host);
        if (closing || client.destroyed) return client.destroy();
        if (pin === null) return deny(client, 403, 'Forbidden', 'resolution_refused', host, port);

        const chunks = [];
        let total = 0;
        const verdict = await new Promise(done => {
          const timer = setTimeout(() => finish({ reason: 'handshake_timeout' }), policy.handshakeTimeoutMs);
          timers.add(timer);
          const finish = result => { clearTimeout(timer); timers.delete(timer); client.removeListener('data', onData); client.removeListener('close', onGone); done(result); };
          const onGone = () => finish({ reason: 'client_gone' });
          const onData = chunk => {
            chunks.push(chunk); total += chunk.length;
            if (total > 5 + MAX_TLS_RECORD) return finish({ reason: 'hello_too_large' });
            const seen = inspectClientHello(Buffer.concat(chunks));
            if (!seen.need) finish(seen);
          };
          client.on('data', onData);
          client.on('close', onGone);
          client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          client.resume();
        });
        client.pause();
        // The 200 is already sent, so a refusal here is a silent close, never HTTP text inside the tunnel.
        if (verdict.reason || verdict.sni !== host) {
          emit('denial', { reason: verdict.reason || 'sni_mismatch', host, port });
          return client.destroy();
        }

        const upstream = policy.dial(pin.address, port, pin.family);
        sockets.add(upstream);
        const drop = () => { client.destroy(); upstream.destroy(); };
        upstream.on('error', drop);
        upstream.on('close', () => { sockets.delete(upstream); client.destroy(); });
        client.on('close', () => upstream.destroy());
        client.on('error', drop);
        client.setTimeout(policy.idleTimeoutMs, drop);
        upstream.setTimeout(policy.idleTimeoutMs, drop);
        const connectTimer = setTimeout(() => {
          timers.delete(connectTimer);
          emit('denial', { reason: 'connect_timeout', host, port });
          drop();
        }, policy.handshakeTimeoutMs);
        timers.add(connectTimer);
        const connectedOrClosed = () => { clearTimeout(connectTimer); timers.delete(connectTimer); };
        upstream.once('close', connectedOrClosed);
        upstream.once('connect', () => {
          connectedOrClosed();
          if (closing || client.destroyed || upstream.destroyed) return drop();
          emit('tunnel', { host, port });
          upstream.write(Buffer.concat(chunks));
          client.pipe(upstream);
          upstream.pipe(client);
          client.resume();
        });
      } catch {
        if (!client.destroyed) client.destroy();
        emit('denial', { reason: 'internal', host, port });
      }
    });

    server.once('error', err => {
      if (!closing) { emit('error', err); }
    });
    server.on('close', () => { emit('close', { unexpected: !closing }); });
    server.listen(socketPath, () => {
      try {
        fs.chmodSync(socketPath, 0o600);
      } catch (err) { server.close(); cleanupDir(); rejectStart(err); return; }
      const api = {
        socketPath, token,
        close() {
          if (closed) return closed;
          closing = true;
          closed = new Promise(done => {
            for (const t of timers) clearTimeout(t);
            server.close(() => { cleanupDir(); done(); });
            for (const s of sockets) s.destroy();
            for (const u of upstreams) u.destroy();
          });
          return closed;
        },
        on(name, fn) { events.on(name, fn); return api; },
        // Snapshot of the bounded denial record: total is exact, events holds at most MAX_DENIAL_RECORDS copies.
        denialSummary() {
          return { total: denialTotal, overflow: denialTotal - denialRecords.length, events: denialRecords.map(entry => ({ ...entry })) };
        },
      };
      resolveStart(api);
    });
    server.once('error', err => { if (!server.listening) { cleanupDir(); rejectStart(err); } });
  });
}

module.exports = { startEgressProxy, isBlockedAddress, canonicalHost, inspectClientHello };
