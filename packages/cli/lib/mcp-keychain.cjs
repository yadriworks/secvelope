// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Keychain custody of the secrets `secvelope mcp protect` takes out of an MCP client entry, and of the
// agent credential `secvelope connect` stores for the control-plane connection. macOS only:
// every call goes through the system `security` tool. A secret is written with `security -i`, which
// reads its command from stdin, as hex data (-X), so it never appears on any command line; reading
// (`find-generic-password -w`) and deleting name only the service and the account. Items are created
// without -A (any application) and without -T '' (which would prompt on every read): the creating tool
// stays the trusted reader, so the proxy reads back without a dialog while other applications are asked.
// Every failure is closed: a missing item, a locked keychain or a tool error is thrown, never defaulted.
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const SERVICE_PREFIX = 'secvelope.mcp.';
const SERVER_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const ACCOUNT = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
// The services Secvelope writes: secvelope.mcp.<projectHash12>.<server> for an MCP server's secrets, and
// secvelope.remote.<projectHash12> for the agent credential of the project's control-plane connection.
const REMOTE_SERVICE_PREFIX = 'secvelope.remote.';
const SERVICE = /^secvelope\.(?:mcp\.[0-9a-f]{12}\.[A-Za-z0-9][A-Za-z0-9_-]{0,63}|remote\.[0-9a-f]{12})$/;
// What `security find-generic-password -w` prints back unchanged: it prints other bytes as hex, which
// would come back as a different secret, so such a value is refused instead of stored.
const STORABLE = /^[\x20-\x7e]{1,8192}$/;
const NOT_FOUND = 44; // errSecItemNotFound (-25300), as security's exit status
const TIMEOUT_MS = 15000;

function failure(code, detail) { const error = new Error(code); error.code = code; if (detail !== undefined) error.detail = detail; return error; }
function supported(platform = process.platform) { return platform === 'darwin'; }
function assertSupported(platform = process.platform) { if (!supported(platform)) throw failure('SECVELOPE_MCP_PLATFORM', { platform: String(platform).slice(0, 32) }); }
function projectHash(projectRoot) { return crypto.createHash('sha256').update(String(projectRoot)).digest('hex').slice(0, 12); }
function serviceName(projectRoot, server) {
  if (typeof server !== 'string' || !SERVER_NAME.test(server)) throw failure('SECVELOPE_MCP_NAME_INVALID');
  return `${SERVICE_PREFIX}${projectHash(projectRoot)}.${server}`;
}
// The one Keychain service that holds the project's control-plane credential (lib/remote.cjs).
function remoteServiceName(projectRoot) { return `${REMOTE_SERVICE_PREFIX}${projectHash(projectRoot)}`; }
function checkNames(service, account) {
  // Both are written into security's stdin command stream: a closed charset keeps them one word each.
  if (typeof service !== 'string' || !SERVICE.test(service)) throw failure('SECVELOPE_MCP_NAME_INVALID');
  if (typeof account !== 'string' || !ACCOUNT.test(account)) throw failure('SECVELOPE_MCP_SECRET_NAME_INVALID');
}
function storable(value) { return typeof value === 'string' && STORABLE.test(value); }
function run(args, { input, env = process.env } = {}) {
  const result = spawnSync('security', args, { input: input === undefined ? '' : input, env, encoding: 'utf8', timeout: TIMEOUT_MS, maxBuffer: 65536, stdio: ['pipe', 'pipe', 'pipe'] });
  if (result.error) throw failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE');
  return result;
}
// The raw value, or a thrown SECVELOPE_MCP_SECRET_MISSING / SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE.
function read(service, account, { env, platform } = {}) {
  assertSupported(platform);
  checkNames(service, account);
  const result = run(['find-generic-password', '-a', account, '-s', service, '-w'], { env });
  if (result.status === NOT_FOUND) throw failure('SECVELOPE_MCP_SECRET_MISSING', { account });
  // A locked keychain, a denied access or any other tool error: nothing is returned.
  if (result.status !== 0 || typeof result.stdout !== 'string') throw failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE');
  const value = result.stdout.endsWith('\n') ? result.stdout.slice(0, -1) : result.stdout;
  if (!storable(value)) throw failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE');
  return value;
}
// Adds or replaces one item, then reads it back: `security -i` does not always turn a failed command
// into its exit status, so the read is what proves the item holds exactly this value.
function store(service, account, value, { env, platform } = {}) {
  assertSupported(platform);
  checkNames(service, account);
  if (!storable(value)) throw failure('SECVELOPE_MCP_SECRET_UNSTORABLE', { account });
  const hex = Buffer.from(value, 'utf8').toString('hex');
  const result = run(['-i'], { input: `add-generic-password -U -a ${account} -s ${service} -X ${hex}\n`, env });
  if (result.status !== 0) throw failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE');
  let back;
  try { back = read(service, account, { env, platform }); }
  catch (error) { throw error.code === 'SECVELOPE_MCP_SECRET_MISSING' ? failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE') : error; }
  if (back !== value) throw failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE');
}
// true when an item was deleted, false when there was none.
function remove(service, account, { env, platform } = {}) {
  assertSupported(platform);
  checkNames(service, account);
  const result = run(['delete-generic-password', '-a', account, '-s', service], { env });
  if (result.status === NOT_FOUND) return false;
  if (result.status !== 0) throw failure('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE');
  return true;
}
module.exports = { supported, assertSupported, projectHash, serviceName, remoteServiceName, storable, read, store, remove, NOT_FOUND, SERVER_NAME };
