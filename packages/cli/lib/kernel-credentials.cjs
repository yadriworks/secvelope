// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Credential bindings for the kernel tier. A binding names one host environment variable, resolved only when a run
// starts, and one exact destination host. The real value stays on the host: the sandbox only ever receives an opaque
// placeholder and a loopback base URL, and the host-side proxy injects the real header for the pinned host.
// This file requires Node builtins and the shared refusal helper only. It never reads files and never logs values.
const net = require('node:net');
const { refuse } = require('./kernel-common.cjs');

const ID = /^[a-z0-9][a-z0-9-]{0,31}$/;
const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
const ENV_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
const HEADERS = new Set(['authorization', 'x-api-key']);
const {isDeepStrictEqual} = require('node:util');
const KEYS = new Set(['id', 'host', 'header', 'sourceEnv', 'sandboxEnv', 'sandboxBaseUrlEnv']);
const MAX_BINDINGS = 16, MAX_SECRET = 8192, MIN_SECRET_FOR_REDACTION = 1;
const PLACEHOLDER_PREFIX = 'secvelope-managed-';
// Names the sandbox environment already owns, or that change how a process loads code or reaches the network.
const RESERVED = /^(HOME|TMPDIR|PATH|SHELL|USER|PWD|OPENSSL_CONF|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|(HTTPS?|ALL|NO)_PROXY|LD_[A-Z_]+|DYLD_[A-Z_]+)$/i;
const REDACTED = '[redacted]';

function plainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && isDeepStrictEqual(value, {...value});
}
function checkBinding(raw) {
  if (!plainObject(raw) || !['id','host','header','sourceEnv','sandboxEnv'].every(name => Object.hasOwn(raw,name))) return refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  for (const key of Object.keys(raw)) if (!KEYS.has(key)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  const { id, host, header, sourceEnv, sandboxEnv, sandboxBaseUrlEnv } = raw;
  if (typeof id !== 'string' || !ID.test(id)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  if (typeof host !== 'string' || !HOST.test(host) || net.isIP(host)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  if (typeof header !== 'string' || !HEADERS.has(header)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  for (const name of [sourceEnv, sandboxEnv]) if (typeof name !== 'string' || !ENV_NAME.test(name)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  if (RESERVED.test(sandboxEnv)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  if (sandboxBaseUrlEnv !== undefined && (typeof sandboxBaseUrlEnv !== 'string' || !ENV_NAME.test(sandboxBaseUrlEnv) || RESERVED.test(sandboxBaseUrlEnv))) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  return { id, host, header, sourceEnv, sandboxEnv, sandboxBaseUrlEnv };
}
// Validates the bindings only; nothing is read from the environment. Returns a normalized list.
function validateBindings(bindings) {
  if (!Array.isArray(bindings) || bindings.length < 1 || bindings.length > MAX_BINDINGS) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  const list = bindings.map(checkBinding);
  const ids = new Set(), names = new Set();
  for (const item of list) {
    if (ids.has(item.id)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
    ids.add(item.id);
    for (const name of [item.sandboxEnv, item.sandboxBaseUrlEnv]) {
      if (name === undefined) continue;
      if (names.has(name)) refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
      names.add(name);
    }
  }
  return list;
}
function headerValue(header, secret) { return header === 'authorization' ? 'Bearer ' + secret : secret; }

// Resolves every binding against the supplied environment map. A missing, empty, oversized or control-character value
// refuses the whole run (fail closed); the refusal names the binding id, never the value or the variable's content.
// Result: { routes, sandboxEnv(bridgePort), redact(text), redactChunk(chunk), leaks(argv) }.
//   routes     host-side only: [{id, host, header, value}] for the proxy. Never forward these to the sandbox.
//   sandboxEnv placeholders and base URLs, as ['NAME=value'] entries.
function resolveCredentials(bindings, env) {
  const list = Array.isArray(bindings) && bindings.length === 0 ? [] : validateBindings(bindings);
  if (env === null || typeof env !== 'object') refuse('KERNEL_CREDENTIALS_POLICY_INVALID');
  const source = new Map(Object.entries(env));
  const routes = [], values = [];
  for (const item of list) {
    const raw = source.get(item.sourceEnv);
    if (typeof raw !== 'string' || raw.length < 1) refuse('KERNEL_CREDENTIALS_UNAVAILABLE', item.id);
    if (raw.length > MAX_SECRET || /[\x00-\x1f\x7f]/.test(raw) || raw !== raw.trim()) refuse('KERNEL_CREDENTIALS_VALUE_INVALID', item.id);
    routes.push(Object.freeze({ id: item.id, host: item.host, header: item.header, value: headerValue(item.header, raw) }));
    values.push(raw);
  }
  // Longest first, so a secret that contains another is replaced whole.
  const needles = [...new Set([...values, ...routes.map(route => route.value)])].filter(value => value.length >= MIN_SECRET_FOR_REDACTION).sort((a, b) => b.length - a.length);
  const redact = text => {
    if (typeof text !== 'string') return text;
    let out = text;
    for (const needle of needles) out = out.split(needle).join(REDACTED);
    return out;
  };
  const redactChunk = chunk => {
    if (typeof chunk === 'string') return redact(chunk);
    if (!Buffer.isBuffer(chunk)) return chunk;
    return needles.some(needle => chunk.includes(needle)) ? Buffer.from(redact(chunk.toString('utf8')), 'utf8') : chunk;
  };
  const sandboxEnv = bridgePort => {
    if (!Number.isInteger(bridgePort) || bridgePort < 1 || bridgePort > 65535) refuse('KERNEL_CREDENTIALS_UNSUPPORTED');
    return list.flatMap(item => [`${item.sandboxEnv}=${PLACEHOLDER_PREFIX}${item.id}`,
      ...(item.sandboxBaseUrlEnv ? [`${item.sandboxBaseUrlEnv}=http://127.0.0.1:${bridgePort}/upstream/${item.id}`] : [])]);
  };
  // Host-side check used before launch: true when any secret appears in any argument.
  const leaks = argv => Array.isArray(argv) && argv.some(arg => typeof arg === 'string' && needles.some(needle => arg.includes(needle)));
  const result = { routes: Object.freeze(routes), sandboxEnv, redact, redactChunk, leaks };
  // Keep accidental serialization and logging free of values.
  Object.defineProperty(result, 'toJSON', { value: () => ({ bindings: list.map(item => item.id), placeholders: list.map(item => PLACEHOLDER_PREFIX + item.id) }), enumerable: false });
  return Object.freeze(result);
}
module.exports = { resolveCredentials, validateBindings, PLACEHOLDER_PREFIX, REDACTED };
