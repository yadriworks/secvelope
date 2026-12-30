// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const MAX_SCAN_BYTES = 512 * 1024;
const MAX_FILES = 4096;
const POLICY_SHA256 = '23ebcaaa47bb3bd68a62d8a5f1d90aa6de56e1e94aa7281317249fc38bbc5ba4';
function fail(code) { throw Object.assign(new Error(code), { code }); }
function opaqueId(value) { return sha256Hex(value).slice(0, 16); }
function repoRoot() { return path.resolve(__dirname, '../..'); }
function git(root, args) {
  try {
    return execFileSync('git', ['--no-replace-objects', '-c', 'core.fsmonitor=false',
      '-c', 'protocol.allow=never', '-C', root, ...args], {
      encoding: 'buffer', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0' },
    });
  } catch (_) { fail('git-read-failed'); }
}
function plainPath(root, rel) {
  if (typeof rel !== 'string' || !rel || rel.includes('\\') || rel.startsWith('/') ||
      rel.split('/').some(p => !p || p === '.' || p === '..' || ['.git', 'node_modules'].includes(p.toLowerCase()))) fail('invalid-path');
  let current = root;
  const parts = rel.split('/');
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts.at(i));
    const st = fs.lstatSync(current);
    if (st.isSymbolicLink() || (i < parts.length - 1 ? !st.isDirectory() : !st.isFile())) fail('non-regular-artifact');
  }
  return current;
}
function listTrackedFiles(root) {
  const rows = git(root, ['ls-files', '-s', '-z']).toString('utf8').split('\0').filter(Boolean);
  if (!rows.length || rows.length > MAX_FILES) fail('inventory-bounds');
  const files = [], seen = new Set();
  for (const row of rows) {
    const match = /^(100644|100755) [0-9a-f]{40} 0\t(.+)$/s.exec(row);
    if (!match || seen.has(match[2])) fail('non-regular-index');
    plainPath(root, match[2]); files.push(match[2]); seen.add(match[2]);
  }
  return files.sort();
}
function listTreeFiles(root) {
  const files = [];
  function walk(rel) {
    for (const name of fs.readdirSync(path.join(root, rel)).sort()) {
      const next = rel ? `${rel}/${name}` : name;
      if (name.toLowerCase() === '.git' || name.toLowerCase() === 'node_modules') fail('unexpected-precommit-directory');
      const st = fs.lstatSync(path.join(root, next));
      if (st.isSymbolicLink()) fail('non-regular-artifact');
      if (st.isDirectory()) walk(next);
      else if (st.isFile()) files.push(next);
      else fail('non-regular-artifact');
      if (files.length > MAX_FILES) fail('inventory-bounds');
    }
  }
  walk('');
  if (!files.length) fail('inventory-bounds');
  return files.sort();
}
function gateFiles(root) { return process.argv.includes('--precommit') ? listTreeFiles(root) : listTrackedFiles(root); }
function decodeText(buf) {
  if (buf.length > MAX_SCAN_BYTES || buf.includes(0)) fail('unsupported-artifact');
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); }
  catch (_) { fail('unsupported-artifact'); }
  if (text.includes('\r')) fail('noncanonical-newline');
  return text;
}
function readTextOrFail(root, rel) {
  const abs = plainPath(root, rel);
  if (fs.lstatSync(abs).size > MAX_SCAN_BYTES) fail('unsupported-artifact');
  const fd = fs.openSync(abs, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try { return decodeText(fs.readFileSync(fd)); } finally { fs.closeSync(fd); }
}
function normalizeNFKCLower(text) { return text.normalize('NFKC').toLowerCase(); }
function sha256Hex(input) { return crypto.createHash('sha256').update(input).digest('hex'); }
function readPolicy(root) {
  const raw = readTextOrFail(root, 'scripts/scrub-policy.json');
  if (sha256Hex(raw) !== POLICY_SHA256) fail('scrub-policy-integrity');
  const policy = JSON.parse(raw);
  if (policy.version !== 1 || !Array.isArray(policy.entries) || !policy.entries.length) fail('scrub-policy-schema');
  return policy;
}
function findScrubMatches(rawText, policy) {
  if (!policy || !Array.isArray(policy.entries) || !policy.entries.length) fail('scrub-policy-schema');
  const codepoints = [...normalizeNFKCLower(rawText)], byLength = new Map(), findings = [];
  for (const entry of policy.entries) {
    if (!Number.isSafeInteger(entry.length) || entry.length < 1 || entry.length > 256 ||
        !/^[0-9a-f]{64}$/.test(entry.sha256)) fail('scrub-policy-schema');
    if (!byLength.has(entry.length)) byLength.set(entry.length, new Set());
    byLength.get(entry.length).add(entry.sha256);
  }
  for (const [length, hashes] of byLength) {
    for (let i = 0; i + length <= codepoints.length; i++) {
      if (hashes.has(sha256Hex(codepoints.slice(i, i + length).join('')))) findings.push({ rule: 'known-literal' });
    }
  }
  return findings;
}
const MACHINE_PATH_PREFIXES = ['users', 'volumes', 'home'];
const MACHINE_PATH_RE = new RegExp(`/(?:${MACHINE_PATH_PREFIXES.join('|')})/[^\\s'"` + '`' + `]+`, 'i');
function findStructuralMatches(rawText) {
  const text = normalizeNFKCLower(rawText), out = [];
  if (MACHINE_PATH_RE.test(text)) out.push({ rule: 'machine-path' });
  const ticketPrefix = ['s', 'o', 'e'].join('');
  if (new RegExp(`\\b${ticketPrefix}-[0-9]+`, 'i').test(text)) out.push({ rule: 'internal-ticket' });
  return out;
}
function commits(root) {
  const objects = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'objects']).toString('utf8').trim();
  for (const name of ['alternates', 'http-alternates']) {
    try { fs.lstatSync(path.join(objects, 'info', name)); }
    catch (e) { if (e.code === 'ENOENT') continue; throw e; }
    fail('alternate-object-store');
  }
  // The history of the commit under test: HEAD and every ancestor, through every parent.
  // Other refs (remote branches a full fetch brings in) are not part of it.
  const ids = git(root, ['rev-list', 'HEAD', '--']).toString('utf8').trim().split('\n');
  if (!ids.length || ids.length > 10000 || ids.some(s => !/^[0-9a-f]{40}$/.test(s))) fail('history-bounds');
  return ids;
}
function objectBytes(root, type, id) {
  const bytes = git(root, ['cat-file', type, id]);
  const actual = crypto.createHash('sha1').update(`${type} ${bytes.length}\0`).update(bytes).digest('hex');
  if (actual !== id) fail('object-integrity');
  return bytes;
}
function readCommit(root, id) {
  const text = decodeText(objectBytes(root, 'commit', id));
  const split = text.indexOf('\n\n');
  if (split < 0) fail('commit-schema');
  const lines = text.slice(0, split).split('\n');
  const author = lines.filter(l => l.startsWith('author ')), committer = lines.filter(l => l.startsWith('committer '));
  if (author.length !== 1 || committer.length !== 1) fail('commit-schema');
  return { author: author[0], committer: committer[0], text };
}
function runCli(name, check) {
  try {
    const findings = check(repoRoot());
    if (findings.length) {
      for (const f of findings.slice(0, 32)) process.stderr.write(JSON.stringify({ gate: name,
        rule: f.rule || 'rejected', fileId: f.fileId || 'metadata' }) + '\n');
      process.exitCode = 1;
    } else process.stdout.write(`${name}: OK\n`);
  } catch (_) { process.stderr.write(`${name}: input-or-gate-error\n`); process.exitCode = 1; }
}
module.exports = { MAX_SCAN_BYTES, repoRoot, listTrackedFiles, listTreeFiles, gateFiles,
  plainPath, readTextOrFail, decodeText, normalizeNFKCLower, sha256Hex, opaqueId, readPolicy,
  findScrubMatches, findStructuralMatches, commits, readCommit, objectBytes, git, runCli, fail };
