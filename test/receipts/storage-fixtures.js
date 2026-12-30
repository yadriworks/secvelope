// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
function ownedRoot(t, prefix = 'receipt-storage-') {
  const raw = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const root = fs.realpathSync.native(raw);
  fs.chmodSync(root, 0o700);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  return `{${Object.entries(value).sort((a, b) => a.at(0) < b.at(0) ? -1 : a.at(0) > b.at(0) ? 1 : 0).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}`;
}
function writeJSON(file, value) { fs.writeFileSync(file, `${canonical(value)}\n`, { mode: 0o600 }); }
function sha(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function updateManifest(root, edit) {
  const stateFile = path.join(root, 'stream-state.json');
  const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  const manifestFile = path.join(root, 'keys', `generation-${state.activeGeneration}`, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  edit(manifest);
  writeJSON(manifestFile, manifest);
  state.generationManifestSha256 = sha(fs.readFileSync(manifestFile));
  writeJSON(stateFile, state);
}
function inventory(root) {
  const out = [];
  function walk(dir, relative) {
    for (const name of fs.readdirSync(dir).sort()) {
      const rel = relative ? `${relative}/${name}` : name;
      const file = path.join(dir, name), stat = fs.lstatSync(file);
      if (stat.isDirectory()) { out.push([rel, 'directory', stat.mode & 0o777]); walk(file, rel); }
      else if (stat.isFile()) out.push([rel, sha(fs.readFileSync(file)), stat.mode & 0o777]);
      else out.push([rel, 'other', stat.mode & 0o777]);
    }
  }
  walk(root, ''); return out;
}
function decision(id = 'decision-one') {
  return { version: 1, decisionId: id, sessionId: 'session-one', agentId: 'agent-one', toolName: 'Read',
    originalDecision: 'allow', effectiveDecision: 'allow', mode: 'enforce', layer: 'policy', ruleId: null,
    policyPointer: null, policyRevision: 'revision-one', policyDigest: '1'.repeat(64), inputDigest: '2'.repeat(64),
    occurredAt: '2026-01-02T03:04:05.000Z', reasonCodes: [] };
}
module.exports = { ownedRoot, canonical, writeJSON, sha, updateManifest, inventory, decision };

// Independent native-crypto fixture for a freshly enrolled synthetic store.
// This does not call an internal writer/wire function or claim its setup writes
// were acknowledged. Public keys.open must authenticate the complete fixture.
function ownedSigner(root, streamId) {
  const state = JSON.parse(fs.readFileSync(path.join(root, 'stream-state.json'), 'utf8'));
  const dir = path.join(root, 'keys', `generation-${state.activeGeneration}`);
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  return { streamId, generation: state.activeGeneration, keyId: manifest.signer.keyId, hmacKeyId: manifest.chain.keyId,
    secret: fs.readFileSync(path.join(dir, 'hmac.bin')),
    privateKey: crypto.createPrivateKey(fs.readFileSync(path.join(dir, 'ed25519-private.pem'))) };
}
function ownedLine(signer, record, timestamp, previousHash, previousFile = null) {
  const event = { type: 'ringwall-decision', version: 1, streamId: signer.streamId, id: record.decisionId,
    eventId: record.decisionId, decisionId: record.decisionId, sessionId: record.sessionId,
    agentId: record.agentId, toolName: record.toolName, originalDecision: record.originalDecision,
    effectiveDecision: record.effectiveDecision, mode: record.mode, layer: record.layer, ruleId: record.ruleId,
    policyPointer: record.policyPointer, policyRevision: record.policyRevision, policyDigest: record.policyDigest,
    inputDigest: record.inputDigest, occurredAt: record.occurredAt };
  if (Object.hasOwn(record, 'reasonCodes')) event.reasonCodes = record.reasonCodes;
  event.timestamp = timestamp; event.keyGeneration = signer.generation; event.previousHash = previousHash;
  if (previousFile !== null) event.chainCarry = { previousKey: previousFile };
  event.keyId = signer.hmacKeyId;
  event.hash = crypto.createHmac('sha256', signer.secret).update(JSON.stringify(event)).digest('hex');
  const inner = Buffer.from(`${JSON.stringify(event)}\n`);
  const envelope = { type: 'ringwall-receipt', version: 1, key_id: signer.keyId, eventBytes: inner.toString('base64') };
  const signature = `ed25519:${crypto.sign(null, Buffer.from(canonical(envelope)), signer.privateKey).toString('base64')}`;
  return { event, raw: Buffer.from(`${canonical({ ...envelope, signature })}\n`) };
}
function receiptBytes(root) {
  return fs.readdirSync(path.join(root, 'receipts')).reduce((sum, key) => sum + fs.statSync(path.join(root, 'receipts', key)).size, 0);
}
function nearCapacityHistory(root, streamId, capacity = 8388608) {
  const signer = ownedSigner(root, streamId), groups = new Map();
  const now = new Date(); now.setUTCHours(0, 0, 0, 0);
  const earlier = new Date(now.getTime() - 2 * 86400000).toISOString();
  const later = new Date(now.getTime() - 86400000).toISOString();
  let total = 0, count = 0, previous = null, firstRecord = null, firstLine = null;
  for (;;) {
    const timestamp = total < capacity / 2 ? earlier : later;
    const key = `events-${timestamp.slice(0, 10)}.jsonl`;
    const record = { ...decision(`capacity-${String(count).padStart(5, '0')}`), reasonCodes: Array(10).fill('r'.repeat(100)) };
    const line = ownedLine(signer, record, timestamp, previous ? previous.event.hash : '0', previous && previous.key !== key ? previous.key : null);
    if (total + line.raw.length > capacity - 2048) break;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(line.raw);
    if (!firstRecord) { firstRecord = record; firstLine = line; }
    total += line.raw.length; count += 1; previous = { ...line, key };
  }
  for (const [key, chunks] of groups) fs.writeFileSync(path.join(root, 'receipts', key), Buffer.concat(chunks), { mode: 0o600 });
  const stateFile = path.join(root, 'stream-state.json'), state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  state.started = true; writeJSON(stateFile, state);
  return { total, count, files: groups.size, firstRecord, firstLine, firstKey: groups.keys().next().value, remaining: capacity - total };
}
module.exports.ownedSigner = ownedSigner;
module.exports.ownedLine = ownedLine;
module.exports.receiptBytes = receiptBytes;
module.exports.nearCapacityHistory = nearCapacityHistory;

function copyOwnedTree(source, destination) {
  fs.cpSync(source, destination, { recursive: true });
  function preserveModes(from, to) {
    const stat = fs.lstatSync(from);
    if (!stat.isDirectory() && !stat.isFile()) throw Error('unexpected-synthetic-fixture-type');
    fs.chmodSync(to, stat.mode & 0o777);
    if (stat.isDirectory()) for (const name of fs.readdirSync(from)) preserveModes(path.join(from, name), path.join(to, name));
  }
  preserveModes(source, destination);
}
module.exports.copyOwnedTree = copyOwnedTree;
