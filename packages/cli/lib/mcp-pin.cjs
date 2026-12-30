// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Upstream pinning for the stdio MCP gateway. A protected server record says exactly what may start:
//   - an npx-launched package (`npx -y pkg`, `pkg@latest`, `pkg@^1`) is resolved once, at protect time,
//     with `npm view <spec> version dist.integrity --json`; its argument is rewritten to pkg@x.y.z and
//     record.pin = { kind: 'npm', package, version, integrity, resolvedAt };
//   - a node entry file (`node server.js`) is hashed: record.pin = { kind: 'file', entry, sha256, resolvedAt };
//   - anything else is recorded as not pinned (kind 'none') and protect says so with a ! line.
// At proxy start verifyPin checks the record again (the exact version still in the arguments, the
// entry file's hash unchanged) and the proxy refuses to start on any drift. The server's initialize
// serverInfo {name, version} is trusted on first use (checkIdentity) and a later change is refused.
// This is a version pin (trust on first use), not a check of who published the server: pinWarnings
// says at protect time when a pinned npm version is under 7 days old or has no attestations.
// Not done in MVP-1: tool-description hashing, and an installed copy of the package; npx fetches the
// pinned version from the registry cache, and the recorded integrity is not re-checked at start.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { npmInvocation } = require('./npm-invocation.cjs');

const NPM_VIEW_TIMEOUT_MS = 60000;
const ENTRY_LIMIT = 67108864;
const PACKAGE_NAME = /^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*\/)?[A-Za-z0-9][A-Za-z0-9._~-]*$/;
const EXACT_VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const RANGE = /^[A-Za-z0-9.^~<>=|*+ x-]{1,128}$/;
const INTEGRITY = /^sha(?:1|256|384|512)-[A-Za-z0-9+/]+={0,2}$/;
const NPX_FLAGS = new Set(['-y', '--yes', '-q', '--quiet', '--no-install', '--prefer-offline', '--prefer-online', '--offline']);
// node options that name code to run besides the entry file (or instead of it): not pinnable.
const NODE_CODE_OPTIONS = /^(?:-e|--eval|-p|--print|-r|--require|--import|--loader|--experimental-loader|--env-file|-i|--interactive|-)(?:=|$)/;

function isObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function commandBase(command) { return typeof command === 'string' ? path.basename(command).replace(/\.(?:cmd|exe)$/i, '').toLowerCase() : ''; }
function argsOf(record) { return Array.isArray(record.args) ? record.args : []; }
function label(record, options) { return String(options.serverName || record.name || 'the server'); }
function failed(code, lines) { return { ok: false, code, lines }; }

// ------------------------------------------------------------------ reading a launch

// Splits `pkg`, `pkg@range`, `@scope/pkg@range` into { name, range } (range null when absent).
function splitSpec(spec) {
  if (typeof spec !== 'string') return null;
  const at = spec.indexOf('@', spec.startsWith('@') ? 1 : 0);
  const name = at === -1 ? spec : spec.slice(0, at), range = at === -1 ? null : spec.slice(at + 1);
  if (!PACKAGE_NAME.test(name) || name.length > 214) return null;
  if (range !== null && !RANGE.test(range)) return null;
  return { name, range };
}

// What a server record launches: { kind: 'npm', index, name, range } | { kind: 'file', index, entry }
// | { kind: 'none' } | { kind: 'unsupported', reason }.
function classify(record) {
  const base = commandBase(record.command), args = argsOf(record);
  if (base === 'npx') {
    let index = 0;
    while (index < args.length && NPX_FLAGS.has(args.at(index))) index += 1;
    if (args.at(index) === '--') index += 1;
    const spec = args.at(index);
    if (typeof spec !== 'string' || spec.startsWith('-')) return { kind: 'unsupported', reason: 'npx options other than -y are not supported (such as -p or --package)' };
    const parsed = splitSpec(spec);
    if (!parsed) return { kind: 'unsupported', reason: 'the package is not a registry name with an optional version (aliases, git, file and URL specs are not supported)' };
    return { kind: 'npm', index, name: parsed.name, range: parsed.range };
  }
  if (base === 'node' || base === 'nodejs') {
    let index = 0;
    while (index < args.length && typeof args.at(index) === 'string' && args.at(index).startsWith('-')) {
      if (NODE_CODE_OPTIONS.test(args.at(index))) return { kind: 'unsupported', reason: `the node option ${args.at(index).split('=')[0]} runs code besides the entry file` };
      if (args.at(index) === '--') { index += 1; break; }
      index += 1;
    }
    if (typeof args.at(index) !== 'string' || !args.at(index)) return { kind: 'unsupported', reason: 'node is started without an entry file' };
    return { kind: 'file', index, entry: args.at(index) };
  }
  return { kind: 'none' };
}

// The entry file's real path and sha256. Throws (with a code) when it cannot be read as a regular file.
function hashEntry(entry, cwd) {
  const resolved = fs.realpathSync(path.resolve(cwd, entry));
  // O_NONBLOCK: a FIFO in the entry's place must not hang the open; it is then refused as not a file.
  const fd = fs.openSync(resolved, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > ENTRY_LIMIT) { const error = new Error('entry'); error.code = 'SECVELOPE_MCP_PIN_ENTRY_INVALID'; throw error; }
    return { entry: resolved, sha256: crypto.createHash('sha256').update(fs.readFileSync(fd)).digest('hex') };
  } finally { fs.closeSync(fd); }
}

// ------------------------------------------------------------------ npm view

// The default runner: `npm view <spec> version dist.integrity --json`, no shell. Tests inject their own.
function runNpmView(args, env) {
  return new Promise((resolve, reject) => {
    const npm = npmInvocation(['view', ...args, '--json']);
    execFile(npm.file, npm.args, { timeout: NPM_VIEW_TIMEOUT_MS, maxBuffer: 8388608, shell: false, windowsHide: true, ...(env ? { env } : {}) },
      (error, stdout) => (error ? reject(error) : resolve(String(stdout))));
  });
}
function npmView(spec, { env } = {}) { return runNpmView([spec, 'version', 'dist.integrity'], env); }
// `npm view <pkg>@<version> version time dist.attestations --json`: when the version was published and
// whether the registry holds attestations (provenance) for it. Read by pinWarnings.
function npmMeta(spec, { env } = {}) { return runNpmView([spec, 'version', 'time', 'dist.attestations'], env); }
function compareVersions(left, right) {
  const a = EXACT_VERSION.exec(left), b = EXACT_VERSION.exec(right);
  for (let part = 1; part <= 3; part += 1) { const diff = Number(a.at(part)) - Number(b.at(part)); if (diff) return diff; }
  if (a[4] === b[4]) return 0;
  if (a[4] === undefined) return 1;
  if (b[4] === undefined) return -1;
  return a[4] < b[4] ? -1 : 1;
}
// Reads npm view's JSON: one { version, dist.integrity } object, or (for a range that matches more
// than one version) a list of them, of which the highest version is taken.
function readNpmView(text) {
  let parsed;
  try { parsed = JSON.parse(text); } catch { return null; }
  const entries = (Array.isArray(parsed) ? parsed : [parsed]).filter(isObject).map(entry => ({ version: entry.version, integrity: entry['dist.integrity'] }))
    .filter(entry => typeof entry.version === 'string' && EXACT_VERSION.test(entry.version) && typeof entry.integrity === 'string' && INTEGRITY.test(entry.integrity));
  if (!entries.length) return null;
  return entries.reduce((best, entry) => (compareVersions(entry.version, best.version) > 0 ? entry : best));
}

// ------------------------------------------------------------------ pinning

// Called by `secvelope mcp protect` for one server record ({ command, args, env?, cwd? }). Resolves and
// records the pin; returns { ok, record, pin, lines } (the record is a new object; the input is not
// changed) or { ok: false, code, lines }. Lines follow the output contract.
async function pinUpstream(record, options = {}) {
  const view = typeof options.npmView === 'function' ? options.npmView : npmView;
  const now = typeof options.now === 'function' ? options.now : () => new Date();
  const name = label(record, options);
  if (!isObject(record) || typeof record.command !== 'string' || !record.command || (record.args !== undefined && (!Array.isArray(record.args) || record.args.some(arg => typeof arg !== 'string')))) {
    return failed('SECVELOPE_MCP_UPSTREAM_INVALID', [`x ${name}: the server command is missing or its arguments are not a list of strings`, 'next: fix the server entry, then protect it again']);
  }
  const launch = classify(record);
  const resolvedAt = now().toISOString();
  if (launch.kind === 'unsupported') {
    return failed('SECVELOPE_MCP_PIN_UNSUPPORTED', [`x ${name}: Secvelope cannot pin this server: ${launch.reason}`, `next: start ${name} as npx -y <package>@<version> or node <file>, then protect it again`]);
  }
  if (launch.kind === 'none') {
    const pin = { kind: 'none', resolvedAt };
    return { ok: true, pin, record: withPin(record, pin, record.args), lines: [`! ${name}: not pinned; Secvelope pins npx packages and node entry files only, so a change to ${commandBase(record.command) || 'this command'} is not detected`, `next: if you can, start ${name} with npx -y <package>@<version> or node <file>`] };
  }
  if (launch.kind === 'file') {
    let hashed;
    try { hashed = hashEntry(launch.entry, record.cwd || options.cwd || process.cwd()); }
    catch (error) { return failed('SECVELOPE_MCP_PIN_ENTRY_UNREADABLE', [`x ${name}: the entry file ${launch.entry} cannot be read (${error.code || 'unreadable'})`, `next: check that ${launch.entry} exists, then protect ${name} again`]); }
    const pin = { kind: 'file', entry: hashed.entry, sha256: hashed.sha256, resolvedAt };
    return { ok: true, pin, record: withPin(record, pin, record.args), lines: [`ok ${name}: pinned the entry file ${path.basename(hashed.entry)} (sha256 ${hashed.sha256.slice(0, 12)})`] };
  }
  const spec = launch.range === null ? launch.name : `${launch.name}@${launch.range}`;
  let resolved;
  try { resolved = readNpmView(await view(spec)); } catch { resolved = undefined; }
  if (!resolved) {
    return failed('SECVELOPE_MCP_PIN_UNRESOLVED', [`x ${name}: npm could not resolve ${spec} to one version with an integrity hash`, `next: check the package name and your network, then protect ${name} again`]);
  }
  const args = argsOf(record).slice();
  args.splice(launch.index, 1, `${launch.name}@${resolved.version}`);
  const pin = { kind: 'npm', package: launch.name, version: resolved.version, integrity: resolved.integrity, resolvedAt };
  return { ok: true, pin, record: withPin(record, pin, args), lines: [`ok ${name}: pinned ${launch.name}@${resolved.version} (${resolved.integrity.slice(0, 19)})`] };
}
// A new pin drops the recorded identity: it is taken again on the next first start. Only a first protect
// and secvelope mcp trust (a person at a terminal) record a new pin (mcp-config.cjs).
function withPin(record, pin, args) {
  const next = { ...record, args: args === undefined ? undefined : args.slice(), pin };
  if (args === undefined) delete next.args;
  delete next.identity;
  return next;
}

// ------------------------------------------------------------------ pin warnings

const NEW_VERSION_DAYS = 7;
const DAY_MS = 86400000;
// What protect says about a freshly pinned npm version: a ! line (each with its next: line) when the
// version was published less than 7 days ago, when the registry has no attestations for it, or when
// neither could be checked. A version pin says only that the same version starts every time; these
// lines say how much that version has been looked at. Returns [] for file and none pins.
async function pinWarnings(pin, options = {}) {
  if (!isObject(pin) || pin.kind !== 'npm') return [];
  const name = String(options.serverName || 'the server');
  const meta = typeof options.npmMeta === 'function' ? options.npmMeta : npmMeta;
  const now = typeof options.now === 'function' ? options.now : () => new Date();
  const spec = `${pin.package}@${pin.version}`;
  const again = `next: if you want an older, reviewed version, put ${pin.package}@<version> in ${name}'s entry, then protect ${name} again`;
  let parsed;
  try { parsed = JSON.parse(await meta(spec)); } catch { parsed = null; }
  const field = (value, key) => (isObject(value) ? new Map(Object.entries(value)).get(key) : undefined);
  const when = field(field(parsed, 'time'), pin.version);
  const published = typeof when === 'string' ? Date.parse(when) : NaN;
  if (!isObject(parsed) || parsed.version !== pin.version || !Number.isFinite(published)) {
    return [`! ${name}: the age and attestations of ${spec} could not be checked`, `next: check your network, then protect ${name} again to check them`];
  }
  const lines = [];
  const days = Math.max(0, Math.floor((now().getTime() - published) / DAY_MS));
  if (now().getTime() - published < NEW_VERSION_DAYS * DAY_MS) {
    lines.push(`! ${name}: ${spec} was published ${days === 0 ? 'less than a day' : `${days} day${days === 1 ? '' : 's'}`} ago; a version under ${NEW_VERSION_DAYS} days old has had little time to be reviewed`, again);
  }
  const attestations = field(parsed, 'dist.attestations');
  if (!isObject(attestations) || typeof attestations.url !== 'string') {
    lines.push(`! ${name}: ${spec} has no npm attestations, so the registry cannot show which source and build produced it`, again);
  }
  return lines;
}

// The launch with the pinned version in place of the package argument the record names (an npx
// launch only; any other launch is returned unchanged). The record itself keeps the entry exactly as
// the person wrote it, so unprotect can put it back byte for byte; the pin is applied at each start.
function applyPin(launch, pin) {
  if (!isObject(launch) || !isObject(pin) || pin.kind !== 'npm') return launch;
  const found = classify(launch);
  if (found.kind !== 'npm' || found.name !== pin.package) return launch;
  return { ...launch, args: argsOf(launch).with(found.index, `${pin.package}@${pin.version}`) };
}

// ------------------------------------------------------------------ verifying

// Called at proxy start. Returns { ok: true, pin, lines: [] } or { ok: false, code, lines } with an x
// line and a next: line. When options.upstream is given, it must start exactly what the record says.
function verifyPin(record, options = {}) {
  const name = label(record || {}, options);
  const again = `next: secvelope mcp trust ${name}, in a terminal, if you expected this change`;
  if (!isObject(record) || !isObject(record.pin)) return failed('SECVELOPE_MCP_PIN_MISSING', [`x ${name}: this server has no pin record`, `next: protect ${name} with secvelope mcp protect`]);
  const { pin } = record;
  if (options.upstream !== undefined) {
    const upstream = options.upstream;
    if (!isObject(upstream) || upstream.command !== record.command || JSON.stringify(upstream.args || []) !== JSON.stringify(argsOf(record))) {
      return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: the command it was started with is not the pinned one`, again]);
    }
  }
  const launch = classify(record);
  if (launch.kind !== pin.kind) return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: its command changed since it was pinned`, again]);
  if (pin.kind === 'npm') {
    const spec = argsOf(record).at(launch.index);
    if (pin.package !== launch.name || typeof pin.version !== 'string' || !EXACT_VERSION.test(pin.version) || spec !== `${pin.package}@${pin.version}`) {
      return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: it starts ${spec} but ${pin.package}@${pin.version} was pinned`, again]);
    }
    return { ok: true, pin, lines: [] };
  }
  if (pin.kind === 'file') {
    let hashed;
    try { hashed = hashEntry(launch.entry, record.cwd || options.cwd || process.cwd()); }
    catch { return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: its pinned entry file cannot be read`, again]); }
    if (hashed.entry !== pin.entry) return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: its entry file is not the pinned one`, again]);
    if (hashed.sha256 !== pin.sha256) return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: its entry file changed since it was pinned (sha256 ${hashed.sha256.slice(0, 12)}, pinned ${String(pin.sha256).slice(0, 12)})`, again]);
    return { ok: true, pin, lines: [] };
  }
  if (pin.kind === 'none') return { ok: true, pin, lines: [] };
  return failed('SECVELOPE_MCP_PIN_DRIFT', [`x ${name}: its pin record cannot be read`, again]);
}

// ------------------------------------------------------------------ identity

const IDENTITY_FIELD = /^[\x20-\x7e -￿]{1,256}$/u;
// Trust on first use of the initialize result's serverInfo. Returns { ok, first, identity, code, lines }:
// first when the record has no identity yet (the caller saves identity); refused when it differs.
function checkIdentity(record, serverInfo, options = {}) {
  const name = label(record || {}, options);
  const info = isObject(serverInfo) ? serverInfo : {};
  const identity = { name: info.name, version: info.version };
  if (typeof identity.name !== 'string' || typeof identity.version !== 'string' || !IDENTITY_FIELD.test(identity.name) || !IDENTITY_FIELD.test(identity.version)) {
    return { ok: false, first: false, identity: null, code: 'SECVELOPE_MCP_IDENTITY_INVALID', lines: [`x ${name}: the server did not say who it is (serverInfo name and version)`, `next: check that ${name} is an MCP server, then start it again`] };
  }
  const known = isObject(record) && isObject(record.identity) ? record.identity : null;
  if (!known) return { ok: true, first: true, identity, lines: [`ok ${name}: first start; recorded the server as ${identity.name} ${identity.version}`] };
  if (known.name === identity.name && known.version === identity.version) return { ok: true, first: false, identity, lines: [] };
  return {
    ok: false, first: false, identity, code: 'SECVELOPE_MCP_IDENTITY_CHANGED',
    lines: [`x ${name}: the server now says it is ${identity.name} ${identity.version}, not ${known.name} ${known.version} as on its first start`,
      `next: secvelope mcp trust ${name}, in a terminal, if you expected this update`],
  };
}

module.exports = { pinUpstream, verifyPin, checkIdentity, classify, readNpmView, splitSpec, npmView, npmMeta, pinWarnings, applyPin, NEW_VERSION_DAYS };
