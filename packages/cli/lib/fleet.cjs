// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Enterprise Fleet Management (ENT-3):
// - Signed team policy baselines (Ed25519 sign & verify)
// - Headless policy acceptance (secvelope init --accept-policy <bundle>)
// - Local file or HTTP enrollment registry (enroll, status, repin, uninstall)
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { validatePolicy } = require('@yadriworks/secvelope-core');
const { policyDigest } = require('./policy-digest.cjs');

const BUNDLE_SCHEMA = 'secvelope.policy-bundle.v1';
const BASELINE_FILE = 'fleet-baseline.json';

function failure(code, message) {
  const err = new Error(message || code);
  err.code = code;
  if (message) err.publicMessage = message;
  return err;
}

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalStringify).join(',') + ']';
  const keys = Object.keys(value).sort();
  const entries = new Map(Object.entries(value));
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalStringify(entries.get(k))).join(',') + '}';
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function generateSigningKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString('utf8');
  const keyId = sha256Hex(publicKeyPem).slice(0, 16);
  return { keyId, publicKeyPem, privateKeyPem };
}

function writeSigningKeyPair(outDir) {
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const pair = generateSigningKeyPair();
  const privPath = path.join(outDir, 'fleet-signing-private.pem');
  const pubPath = path.join(outDir, 'fleet-signing-public.pem');
  fs.writeFileSync(privPath, pair.privateKeyPem, { mode: 0o600 });
  fs.writeFileSync(pubPath, pair.publicKeyPem, { mode: 0o644 });
  return { keyId: pair.keyId, privateKeyPath: privPath, publicKeyPath: pubPath, publicKeyPem: pair.publicKeyPem };
}

function bundleSigningPayload(bundle) {
  return Buffer.from(canonicalStringify({
    schema: bundle.schema,
    version: bundle.version,
    baselineId: bundle.baselineId,
    issuer: bundle.issuer,
    issuedAt: bundle.issuedAt,
    keyId: bundle.keyId,
    policySha256: bundle.policySha256,
    policy: bundle.policy,
  }), 'utf8');
}

function signPolicyBundle({ policy, privateKeyPem, issuer = 'fleet-admin', baselineId = null, issuedAt = new Date().toISOString() }) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw failure('FLEET_POLICY_INVALID', 'Policy must be a valid JSON object.');
  }
  const checked = validatePolicy(policy);
  if (!checked.valid) {
    throw failure('POLICY_INVALID', `Policy validation failed: ${checked.errors.map(e => e.message).join('; ')}`);
  }
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  const keyId = sha256Hex(publicKeyPem).slice(0, 16);
  const policyText = JSON.stringify(policy, null, 2) + '\n';
  const policySha256 = sha256Hex(canonicalStringify(policy));
  const bundle = {
    schema: BUNDLE_SCHEMA,
    version: 1,
    baselineId: baselineId || `baseline-${policySha256.slice(0, 12)}`,
    issuer: String(issuer || 'fleet-admin'),
    issuedAt,
    keyId,
    policySha256,
    policyDigest: policySha256,
    policy,
    publicKeyPem,
  };
  const sig = crypto.sign(null, bundleSigningPayload(bundle), privateKey).toString('base64');
  return { ...bundle, signature: sig };
}

function verifyPolicyBundle(bundle, { trustedPublicKeyPem = null } = {}) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return { valid: false, error: 'FLEET_BUNDLE_INVALID', reason: 'Bundle is not a JSON object.' };
  }
  if (bundle.schema !== BUNDLE_SCHEMA || bundle.version !== 1) {
    return { valid: false, error: 'FLEET_BUNDLE_SCHEMA', reason: 'Unsupported policy bundle schema.' };
  }
  if (!bundle.policy || typeof bundle.policy !== 'object' || typeof bundle.signature !== 'string' || typeof bundle.publicKeyPem !== 'string') {
    return { valid: false, error: 'FLEET_BUNDLE_INCOMPLETE', reason: 'Missing policy, publicKeyPem, or signature.' };
  }
  const expectedPolicySha = sha256Hex(canonicalStringify(bundle.policy));
  if (bundle.policySha256 !== expectedPolicySha) {
    return { valid: false, error: 'FLEET_POLICY_HASH_MISMATCH', reason: 'Policy content does not match bundle policySha256.' };
  }
  const verifyPem = trustedPublicKeyPem || bundle.publicKeyPem;
  if (trustedPublicKeyPem && bundle.publicKeyPem.trim() !== trustedPublicKeyPem.trim()) {
    return { valid: false, error: 'FLEET_KEY_UNTRUSTED', reason: 'Bundle signing key does not match trusted public key.' };
  }
  const computedKeyId = sha256Hex(verifyPem).slice(0, 16);
  if (bundle.keyId !== computedKeyId) {
    return { valid: false, error: 'FLEET_KEY_ID_MISMATCH', reason: 'Bundle keyId does not match public key fingerprint.' };
  }
  let ok = false;
  try {
    const pubKey = crypto.createPublicKey(verifyPem);
    ok = crypto.verify(null, bundleSigningPayload(bundle), pubKey, Buffer.from(bundle.signature, 'base64'));
  } catch {
    return { valid: false, error: 'FLEET_SIGNATURE_INVALID', reason: 'Malformed signature or public key.' };
  }
  if (!ok) {
    return { valid: false, error: 'FLEET_SIGNATURE_INVALID', reason: 'Ed25519 signature verification failed.' };
  }
  const policyCheck = validatePolicy(bundle.policy);
  if (!policyCheck.valid) {
    return { valid: false, error: 'POLICY_INVALID', reason: 'Signed policy failed schema validation.' };
  }
  return {
    valid: true,
    baselineId: bundle.baselineId,
    keyId: bundle.keyId,
    issuer: bundle.issuer,
    issuedAt: bundle.issuedAt,
    policySha256: bundle.policySha256,
  };
}

function writeBaselinePin(projectRoot, bundle, verified) {
  const stateDir = path.join(projectRoot, '.secvelope');
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const policyPath = path.join(stateDir, 'policy.json');
  const policyText = JSON.stringify(bundle.policy, null, 2) + '\n';
  fs.writeFileSync(policyPath, policyText, { mode: 0o600 });
  const digest = policyDigest(bundle.policy);
  const pin = {
    schema: 'secvelope.fleet-baseline-pin.v1',
    baselineId: verified.baselineId,
    keyId: verified.keyId,
    issuer: verified.issuer,
    issuedAt: verified.issuedAt,
    policySha256: verified.policySha256,
    policyDigest: digest,
    publicKeyPem: bundle.publicKeyPem,
    pinnedAt: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(stateDir, BASELINE_FILE), JSON.stringify(pin, null, 2) + '\n', { mode: 0o600 });
  return { policyPath, policyText, policyDigest: digest, pin };
}

function readBaselinePin(projectRoot) {
  const file = path.join(projectRoot, '.secvelope', BASELINE_FILE);
  if (!fs.existsSync(file)) return null;
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}

function httpRequestJson(urlStr, { method = 'GET', body = null, token = null, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === 'https:' ? https : http;
    const payload = body !== null ? Buffer.from(JSON.stringify(body), 'utf8') : null;
    const headers = {};
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(payload.length);
    }
    if (token) headers.Authorization = `Bearer ${token}`;
    const req = transport.request({
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method,
      headers,
      timeout: timeoutMs,
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch { json = null; }
        resolve({ status: res.statusCode || 0, body: json, raw: text });
      });
    });
    req.on('timeout', () => req.destroy(new Error('Registry HTTP timeout')));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function isHttpRegistry(target) {
  return typeof target === 'string' && (target.startsWith('http://') || target.startsWith('https://'));
}

function readFileRegistry(registryPath) {
  if (!fs.existsSync(registryPath)) return { schema: 'secvelope.fleet-registry.v1', agents: {} };
  const parsed = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
  return { schema: 'secvelope.fleet-registry.v1', agents: parsed && parsed.agents && typeof parsed.agents === 'object' ? parsed.agents : {} };
}

function writeFileRegistry(registryPath, data) {
  fs.mkdirSync(path.dirname(path.resolve(registryPath)), { recursive: true });
  const tmp = `${registryPath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, registryPath);
}

async function enrollAgent({ projectRoot, registry, agentId = null, token = null, now = new Date().toISOString() }) {
  const pin = readBaselinePin(projectRoot);
  const policyPath = path.join(projectRoot, '.secvelope', 'policy.json');
  let policySha256 = pin ? pin.policySha256 : null;
  if (!policySha256 && fs.existsSync(policyPath)) {
    policySha256 = sha256Hex(canonicalStringify(JSON.parse(fs.readFileSync(policyPath, 'utf8'))));
  }
  const id = agentId || `agent-${sha256Hex(`${os.hostname()}:${path.resolve(projectRoot)}`).slice(0, 12)}`;
  const entry = {
    agentId: id,
    project: path.resolve(projectRoot),
    hostname: os.hostname(),
    platform: process.platform,
    nodeVersion: process.versions.node,
    baselineId: pin ? pin.baselineId : null,
    policySha256,
    status: 'enrolled',
    enrolledAt: now,
    updatedAt: now,
  };
  if (isHttpRegistry(registry)) {
    const res = await httpRequestJson(registry, { method: 'POST', body: { action: 'enroll', entry }, token });
    if (res.status < 200 || res.status >= 300) throw failure('FLEET_REGISTRY_ERROR', `HTTP registry returned ${res.status}`);
    return { enrolled: true, transport: 'http', entry };
  }
  const reg = readFileRegistry(registry);
  const agents = new Map(Object.entries(reg.agents));
  agents.set(id, entry);
  writeFileRegistry(registry, { schema: reg.schema, agents: Object.fromEntries(agents.entries()) });
  return { enrolled: true, transport: 'file', entry };
}

async function fleetStatus({ projectRoot, registry = null, agentId = null, token = null }) {
  const pin = readBaselinePin(projectRoot);
  const policyPath = path.join(projectRoot, '.secvelope', 'policy.json');
  let currentPolicySha256 = null;
  if (fs.existsSync(policyPath)) {
    currentPolicySha256 = sha256Hex(canonicalStringify(JSON.parse(fs.readFileSync(policyPath, 'utf8'))));
  }
  const drifted = Boolean(pin && currentPolicySha256 && pin.policySha256 !== currentPolicySha256);
  let registryEntry = null;
  const id = agentId || `agent-${sha256Hex(`${os.hostname()}:${path.resolve(projectRoot)}`).slice(0, 12)}`;
  if (registry) {
    if (isHttpRegistry(registry)) {
      const res = await httpRequestJson(`${registry.replace(/\/$/, '')}/${encodeURIComponent(id)}`, { method: 'GET', token });
      if (res.status >= 200 && res.status < 300) registryEntry = res.body;
    } else if (fs.existsSync(registry)) {
      const reg = readFileRegistry(registry);
      registryEntry = new Map(Object.entries(reg.agents)).get(id) || null;
    }
  }
  return {
    agentId: id,
    project: path.resolve(projectRoot),
    baselinePinned: Boolean(pin),
    baselineId: pin ? pin.baselineId : null,
    pinnedPolicySha256: pin ? pin.policySha256 : null,
    currentPolicySha256,
    drifted,
    registryEntry,
  };
}

async function repinPolicy({ projectRoot, bundle, trustedPublicKeyPem = null, registry = null, agentId = null, token = null, onAcceptDigest = null }) {
  const verified = verifyPolicyBundle(bundle, { trustedPublicKeyPem });
  if (!verified.valid) throw failure(verified.error, verified.reason);
  const pinned = writeBaselinePin(projectRoot, bundle, verified);
  if (typeof onAcceptDigest === 'function') await onAcceptDigest(pinned.policyDigest);
  const id = agentId || `agent-${sha256Hex(`${os.hostname()}:${path.resolve(projectRoot)}`).slice(0, 12)}`;
  const now = new Date().toISOString();
  if (registry) {
    if (isHttpRegistry(registry)) {
      const res = await httpRequestJson(registry, {
        method: 'POST',
        body: { action: 'repin', agentId: id, baselineId: verified.baselineId, policySha256: verified.policySha256, updatedAt: now },
        token,
      });
      if (res.status < 200 || res.status >= 300) throw failure('FLEET_REGISTRY_ERROR', `HTTP registry returned ${res.status}`);
    } else {
      const reg = readFileRegistry(registry);
      const agents = new Map(Object.entries(reg.agents));
      const prev = agents.get(id) || { agentId: id, project: path.resolve(projectRoot), hostname: os.hostname(), enrolledAt: now };
      agents.set(id, { ...prev, baselineId: verified.baselineId, policySha256: verified.policySha256, status: 'repinned', updatedAt: now });
      writeFileRegistry(registry, { schema: reg.schema, agents: Object.fromEntries(agents.entries()) });
    }
  }
  return { repinned: true, agentId: id, baselineId: verified.baselineId, policySha256: verified.policySha256, policyDigest: pinned.policyDigest };
}

async function fleetUninstall({ projectRoot, registry = null, agentId = null, token = null, purgeReceipts = false }) {
  const stateDir = path.join(projectRoot, '.secvelope');
  const removedFiles = [];
  for (const name of [BASELINE_FILE, 'policy.json', 'config.json']) {
    const file = path.join(stateDir, name);
    if (fs.existsSync(file)) { fs.rmSync(file, { force: true }); removedFiles.push(name); }
  }
  if (purgeReceipts && fs.existsSync(path.join(stateDir, 'store'))) {
    fs.rmSync(path.join(stateDir, 'store'), { recursive: true, force: true });
    removedFiles.push('store');
  }
  const id = agentId || `agent-${sha256Hex(`${os.hostname()}:${path.resolve(projectRoot)}`).slice(0, 12)}`;
  const now = new Date().toISOString();
  if (registry) {
    if (isHttpRegistry(registry)) {
      const res = await httpRequestJson(registry, {
        method: 'POST',
        body: { action: 'uninstall', agentId: id, updatedAt: now },
        token,
      });
      if (res.status < 200 || res.status >= 300) throw failure('FLEET_REGISTRY_ERROR', `HTTP registry returned ${res.status}`);
    } else if (fs.existsSync(registry)) {
      const reg = readFileRegistry(registry);
      const agents = new Map(Object.entries(reg.agents));
      const prev = agents.get(id) || { agentId: id, project: path.resolve(projectRoot) };
      agents.set(id, { ...prev, status: 'uninstalled', updatedAt: now });
      writeFileRegistry(registry, { schema: reg.schema, agents: Object.fromEntries(agents.entries()) });
    }
  }
  return { uninstalled: true, agentId: id, removedFiles, receiptsPreserved: !purgeReceipts };
}

module.exports = {
  BUNDLE_SCHEMA,
  generateSigningKeyPair,
  writeSigningKeyPair,
  signPolicyBundle,
  verifyPolicyBundle,
  writeBaselinePin,
  readBaselinePin,
  enrollAgent,
  fleetStatus,
  repinPolicy,
  fleetUninstall,
};
