// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Programmatic Server-Side SDK for Secvelope (Item 10):
// - Zero per-call process spawn (in-process compiled policy gate)
// - Strict per-tenant policy isolation
// - Pluggable shared-state store interface (memory / file / HTTP / Redis-compatible adapter)
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { createGate, validatePolicy, glob } = require('@yadriworks/secvelope-core');
const envelope = require('./envelope/index.js');
const otlpExporter = require('./otlp-exporter.cjs');

const TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function failure(code, message) {
  const err = new Error(message || code);
  err.code = code;
  if (message) err.publicMessage = message;
  return err;
}

// Pluggable shared-state store: Memory adapter (default for single-process / tests)
function createMemoryStore() {
  const kv = new Map();
  const decisions = new Map();
  return {
    type: 'memory',
    async get(key) { return kv.has(key) ? kv.get(key) : null; },
    async set(key, value) { kv.set(key, value); return true; },
    async incr(key, delta = 1) {
      const next = (Number(kv.get(key)) || 0) + delta;
      kv.set(key, next);
      return next;
    },
    async appendDecision(tenantId, entry) {
      const list = decisions.get(tenantId) || [];
      list.push(entry);
      if (list.length > 5000) list.shift();
      decisions.set(tenantId, list);
      await this.incr(`tenant:${tenantId}:total`, 1);
      await this.incr(`tenant:${tenantId}:${entry.decision}`, 1);
      return entry;
    },
    async stats(tenantId) {
      return {
        tenantId,
        total: Number(kv.get(`tenant:${tenantId}:total`)) || 0,
        allow: Number(kv.get(`tenant:${tenantId}:allow`)) || 0,
        deny: Number(kv.get(`tenant:${tenantId}:deny`)) || 0,
        recentCount: (decisions.get(tenantId) || []).length,
      };
    },
    async listDecisions(tenantId, { limit = 50 } = {}) {
      const list = decisions.get(tenantId) || [];
      return list.slice(-limit);
    },
  };
}

// Pluggable shared-state store: File adapter (shared across local worker processes)
function createFileStore(filePath) {
  const resolved = path.resolve(filePath);
  function readAll() {
    if (!fs.existsSync(resolved)) return { kv: {}, decisions: {} };
    try { return JSON.parse(fs.readFileSync(resolved, 'utf8')); } catch { return { kv: {}, decisions: {} }; }
  }
  function writeAll(data) {
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const tmp = `${resolved}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
    fs.renameSync(tmp, resolved);
  }
  return {
    type: 'file',
    path: resolved,
    async get(key) {
      const data = readAll();
      const map = new Map(Object.entries(data.kv || {}));
      return map.has(key) ? map.get(key) : null;
    },
    async set(key, value) {
      const data = readAll();
      const map = new Map(Object.entries(data.kv || {}));
      map.set(key, value);
      data.kv = Object.fromEntries(map.entries());
      writeAll(data);
      return true;
    },
    async incr(key, delta = 1) {
      const data = readAll();
      const map = new Map(Object.entries(data.kv || {}));
      const next = (Number(map.get(key)) || 0) + delta;
      map.set(key, next);
      data.kv = Object.fromEntries(map.entries());
      writeAll(data);
      return next;
    },
    async appendDecision(tenantId, entry) {
      const data = readAll();
      const kvMap = new Map(Object.entries(data.kv || {}));
      const decMap = new Map(Object.entries(data.decisions || {}));
      const list = Array.isArray(decMap.get(tenantId)) ? decMap.get(tenantId) : [];
      list.push(entry);
      if (list.length > 2000) list.shift();
      decMap.set(tenantId, list);
      kvMap.set(`tenant:${tenantId}:total`, (Number(kvMap.get(`tenant:${tenantId}:total`)) || 0) + 1);
      kvMap.set(`tenant:${tenantId}:${entry.decision}`, (Number(kvMap.get(`tenant:${tenantId}:${entry.decision}`)) || 0) + 1);
      writeAll({ kv: Object.fromEntries(kvMap.entries()), decisions: Object.fromEntries(decMap.entries()) });
      return entry;
    },
    async stats(tenantId) {
      const data = readAll();
      const kvMap = new Map(Object.entries(data.kv || {}));
      const decMap = new Map(Object.entries(data.decisions || {}));
      const list = Array.isArray(decMap.get(tenantId)) ? decMap.get(tenantId) : [];
      return {
        tenantId,
        total: Number(kvMap.get(`tenant:${tenantId}:total`)) || 0,
        allow: Number(kvMap.get(`tenant:${tenantId}:allow`)) || 0,
        deny: Number(kvMap.get(`tenant:${tenantId}:deny`)) || 0,
        recentCount: list.length,
      };
    },
    async listDecisions(tenantId, { limit = 50 } = {}) {
      const data = readAll();
      const decMap = new Map(Object.entries(data.decisions || {}));
      const list = Array.isArray(decMap.get(tenantId)) ? decMap.get(tenantId) : [];
      return list.slice(-limit);
    },
  };
}

// Pluggable shared-state store: HTTP/Redis-gateway adapter (shared across distributed replicas)
function createHttpStore({ url, token = null, timeoutMs = 3000 }) {
  const base = String(url).replace(/\/$/, '');
  function call(method, route, body = null) {
    return new Promise((resolve, reject) => {
      const parsed = new URL(`${base}${route}`);
      const transport = parsed.protocol === 'https:' ? https : http;
      const bytes = body !== null ? Buffer.from(JSON.stringify(body), 'utf8') : null;
      const headers = {};
      if (bytes) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = String(bytes.length); }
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
          try { resolve(text ? JSON.parse(text) : null); } catch { resolve(null); }
        });
      });
      req.on('timeout', () => req.destroy(new Error('Store HTTP timeout')));
      req.on('error', reject);
      if (bytes) req.write(bytes);
      req.end();
    });
  }
  return {
    type: 'http',
    url: base,
    get(key) { return call('GET', `/kv/${encodeURIComponent(key)}`); },
    set(key, value) { return call('PUT', `/kv/${encodeURIComponent(key)}`, { value }); },
    incr(key, delta = 1) { return call('POST', `/kv/${encodeURIComponent(key)}/incr`, { delta }); },
    appendDecision(tenantId, entry) { return call('POST', `/tenants/${encodeURIComponent(tenantId)}/decisions`, entry); },
    stats(tenantId) { return call('GET', `/tenants/${encodeURIComponent(tenantId)}/stats`); },
    listDecisions(tenantId, { limit = 50 } = {}) { return call('GET', `/tenants/${encodeURIComponent(tenantId)}/decisions?limit=${limit}`); },
  };
}

// Programmatic per-tenant gate: zero process spawn, compiled once, isolated per tenant.
function createServerGate({ policy, root = process.cwd(), tenantId = 'default', store = null, otlp = null } = {}) {
  if (!TENANT_ID_RE.test(String(tenantId))) throw failure('TENANT_ID_INVALID', `Invalid tenantId: ${tenantId}`);
  const checked = validatePolicy(policy);
  if (!checked.valid) {
    throw failure('POLICY_INVALID', `Invalid policy for tenant ${tenantId}: ${checked.errors.map(e => e.message).join('; ')}`);
  }
  const compiled = createGate({ policy, root });
  const backingStore = store || createMemoryStore();
  const exporter = otlp || otlpExporter.createOtlpExporter({ env: {} });

  async function evaluate(call) {
    const started = performance.now();
    const normalizedCall = {
      decisionId: call.decisionId || `srv-${crypto.randomUUID()}`,
      sessionId: call.sessionId || `tenant-${tenantId}`,
      toolName: call.toolName || call.tool,
      toolInput: call.toolInput || call.input || {},
      occurredAt: call.occurredAt || new Date().toISOString(),
    };
    const res = compiled.evaluate(normalizedCall);
    const latencyMs = Math.round((performance.now() - started) * 1000) / 1000;
    const entry = {
      tenantId,
      decisionId: res.record.decisionId,
      decision: res.record.effectiveDecision,
      code: (Array.isArray(res.record.reasonCodes) && res.record.reasonCodes[0]) || null,
      ruleId: res.record.ruleId || null,
      tool: res.record.toolName || null,
      layer: res.record.layer || null,
      mode: res.record.mode || null,
      session: res.record.sessionId || null,
      timestamp: res.record.occurredAt || new Date().toISOString(),
      latencyMs,
    };
    await backingStore.appendDecision(tenantId, entry);
    if (exporter && exporter.enabled) {
      exporter.enqueue({
        ...entry,
        owasp: Array.isArray(res.record.owasp) ? res.record.owasp : [],
        agent: 'tenant:' + tenantId,
      });
    }
    // The tenant policy is usually a template whose agentId is "claude-code"; a server-side decision
    // record names the tenant instead, so records are attributed to the tenant that was evaluated.
    const record = Object.freeze({ ...res.record, agentId: 'tenant:' + tenantId });
    return {
      tenantId,
      decision: res.record.effectiveDecision,
      code: (Array.isArray(res.record.reasonCodes) && res.record.reasonCodes[0]) || null,
      ruleId: res.record.ruleId || null,
      reason: res.reason || null,
      record,
      latencyMs,
    };
  }

  return {
    tenantId,
    evaluate,
    stats: () => backingStore.stats(tenantId),
    listDecisions: opts => backingStore.listDecisions(tenantId, opts),
    store: backingStore,
  };
}

function createTenantManager({ tenantsDir, root = process.cwd(), store = null, otlp = null }) {
  const dir = path.resolve(tenantsDir);
  const backingStore = store || createMemoryStore();
  const exporter = otlp || otlpExporter.createOtlpExporter({ env: process.env });
  const gates = new Map();

  function policyPathFor(tenantId) {
    if (!TENANT_ID_RE.test(String(tenantId))) throw failure('TENANT_ID_INVALID', `Invalid tenantId: ${tenantId}`);
    const nested = path.join(dir, tenantId, 'policy.json');
    if (fs.existsSync(nested)) return nested;
    const flat = path.join(dir, `${tenantId}.json`);
    if (fs.existsSync(flat)) return flat;
    return null;
  }

  function loadTenant(tenantId) {
    const file = policyPathFor(tenantId);
    if (!file) throw failure('TENANT_NOT_FOUND', `No policy found for tenant: ${tenantId}`);
    const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
    const tenantRoot = fs.existsSync(path.join(dir, tenantId, 'workspace')) ? path.join(dir, tenantId, 'workspace') : root;
    const gate = createServerGate({ policy, root: tenantRoot, tenantId, store: backingStore, otlp: exporter });
    gates.set(tenantId, gate);
    return gate;
  }

  function listTenants() {
    if (!fs.existsSync(dir)) return [];
    const found = new Set();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory() && TENANT_ID_RE.test(entry.name) && fs.existsSync(path.join(dir, entry.name, 'policy.json'))) {
        found.add(entry.name);
      } else if (entry.isFile() && entry.name.endsWith('.json')) {
        const id = entry.name.slice(0, -5);
        if (TENANT_ID_RE.test(id)) found.add(id);
      }
    }
    return Array.from(found).sort();
  }

  function getGate(tenantId) {
    if (!gates.has(tenantId)) return loadTenant(tenantId);
    return gates.get(tenantId);
  }

  return {
    listTenants,
    reload(tenantId) { return loadTenant(tenantId); },
    evaluate(tenantId, call) { return getGate(tenantId).evaluate(call); },
    stats(tenantId) { return backingStore.stats(tenantId); },
    async shutdown() { if (exporter && exporter.enabled) await exporter.shutdown(); },
    store: backingStore,
  };
}

// Both role policies set ceilings. An allowed transition still requires the
// matching role's original AND effective decision to be allow. The envelope
// owns the transaction and never accepts policy or actor data from tool input.
function createWorkflowGate({ tenantId, db, definition, policies, root = process.cwd(), clock, isCurrent }) {
  const gates = new Map();
  const digest = crypto.createHash('sha256');
  for (const role of ['agent', 'service']) {
    const policy = role === 'agent' ? policies?.agent : policies?.service;
    if (policy?.mode !== 'enforce' || !validatePolicy(policy).valid)
      throw failure('POLICY_INVALID', 'Each workflow role requires an enforce policy.');
    // Action references carry no business payload. Never treat a missing
    // amount, command or other conditional argument as a passed restriction.
    const conditional = [...(policy.toolActions.argumentRules || []),
      ...(policy.approvals?.rules || []).filter(rule => rule.argument || rule.command)];
    if (definition.functions.some(fn => fn.actor === role &&
        conditional.some(rule => glob.globMatch(fn.action, rule.tool, { commandMode:true }))))
      throw failure('WORKFLOW_ARGUMENTS_REQUIRED', 'This tool needs arguments outside the workflow reference.');
    gates.set(role, createGate({ policy, root }));
    digest.update(JSON.stringify([role, policy]));
  }
  return envelope.createRuntime({
    tenantId, db, definition, clock, isCurrent, guardRevision: digest.digest('hex'),
    guard({ id, action, subject, request, version, actor, now }) {
      const { record } = gates.get(actor).evaluate({
        decisionId: id, sessionId: request, toolName: action,
        toolInput: { subject, request, version }, occurredAt: new Date(now).toISOString(),
      });
      return record.originalDecision === 'allow' && record.effectiveDecision === 'allow';
    },
  });
}

// Exact allowlists for this workflow only. Keep the owner's original policies
// as ceilings. A generated role policy never adds a capability to them.
function planAgent({ specification, ceilings }) {
  const definition = envelope.describe(specification);
  const machine = envelope.compile(definition);
  const policies = {};
  for (const role of ['agent', 'service']) {
    const policy = structuredClone(role === 'agent' ? ceilings?.agent : ceilings?.service);
    if (policy?.mode !== 'enforce' || !validatePolicy(policy).valid)
      throw failure('POLICY_INVALID', 'Each role needs a reviewed enforce policy.');
    const actions = [...new Set(definition.functions.filter(fn => fn.actor === role).map(fn => fn.action))];
    if (actions.some(action => !/^mcp__[a-zA-Z0-9_-]+__[a-zA-Z0-9_-]+$/.test(action) ||
        !policy.toolActions.allowed.includes(action)))
      throw failure('OUTSIDE_CEILING', 'A feature needs a tool outside its role policy.');
    policy.toolActions.allowed = actions;
    policy.unknownTools = 'deny';
    if (role === 'agent') policies.agent = policy;
    else policies.service = policy;
  }
  return { definition, machine, policies };
}

function createAgentGate({ specification, ceilings, tenantId, db, root, clock, isCurrent }) {
  const { definition, policies } = planAgent({ specification, ceilings });
  return createWorkflowGate({ definition, policies, tenantId, db, root, clock, isCurrent });
}

module.exports = {
  planAgent,
  createAgentGate,
  createWorkflowGate,
  createServerGate,
  createTenantManager,
  createMemoryStore,
  createFileStore,
  createHttpStore,
};
