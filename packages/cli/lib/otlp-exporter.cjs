// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Real OTLP/HTTP JSON log exporter for Secvelope Tier 1 decisions (ENT-4).
// Off by default; enabled when SECVELOPE_OTLP_ENDPOINT or explicit endpoint config is provided.
// Supports Bearer / API-key auth headers, batching, retry with exponential backoff, and graceful flush.
const http = require('node:http');
const https = require('node:https');

const DEFAULT_BATCH_SIZE = 20;
const DEFAULT_FLUSH_MS = 2000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_RETRY_BASE_MS = 100;
const DEFAULT_TIMEOUT_MS = 5000;

function parseOtlpHeaders(raw) {
  const headers = new Map();
  if (!raw) return headers;
  if (typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) {
      if (typeof k === 'string' && k.trim() && v !== undefined && v !== null) {
        headers.set(k.trim(), String(v).trim());
      }
    }
    return headers;
  }
  const text = String(raw).trim();
  if (!text) return headers;
  if (text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof k === 'string' && k.trim() && v !== undefined && v !== null) {
            headers.set(k.trim(), String(v).trim());
          }
        }
        return headers;
      }
    } catch { /* fall through to key=value parsing */ }
  }
  for (const part of text.split(',')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key && val) headers.set(key, val);
  }
  return headers;
}

function resolveOtlpConfig({ env = process.env, config = null } = {}) {
  const envMap = new Map(Object.entries(env || {}));
  const cfg = config && typeof config === 'object' ? config : {};
  const endpoint = (typeof cfg.endpoint === 'string' && cfg.endpoint.trim())
    || (typeof envMap.get('SECVELOPE_OTLP_ENDPOINT') === 'string' && envMap.get('SECVELOPE_OTLP_ENDPOINT').trim())
    || '';
  if (!endpoint) return { enabled: false };

  let parsedUrl;
  try { parsedUrl = new URL(endpoint); } catch { return { enabled: false }; }
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') return { enabled: false };

  const headers = parseOtlpHeaders(cfg.headers || envMap.get('SECVELOPE_OTLP_HEADERS') || '');
  const bearer = (typeof cfg.bearerToken === 'string' && cfg.bearerToken.trim())
    || (typeof envMap.get('SECVELOPE_OTLP_BEARER_TOKEN') === 'string' && envMap.get('SECVELOPE_OTLP_BEARER_TOKEN').trim())
    || '';
  if (bearer && !headers.has('Authorization') && !headers.has('authorization')) {
    headers.set('Authorization', `Bearer ${bearer}`);
  }
  const apiKey = (typeof cfg.apiKey === 'string' && cfg.apiKey.trim())
    || (typeof envMap.get('SECVELOPE_OTLP_API_KEY') === 'string' && envMap.get('SECVELOPE_OTLP_API_KEY').trim())
    || '';
  if (apiKey && !headers.has('X-API-Key') && !headers.has('x-api-key')) {
    headers.set('X-API-Key', apiKey);
  }

  const intOr = (val, fallback) => {
    const n = Number(val);
    return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
  };
  return {
    enabled: true,
    endpoint: parsedUrl.toString(),
    headers: Object.fromEntries(headers.entries()),
    batchSize: Math.max(1, intOr(cfg.batchSize ?? envMap.get('SECVELOPE_OTLP_BATCH_SIZE'), DEFAULT_BATCH_SIZE)),
    flushIntervalMs: Math.max(50, intOr(cfg.flushIntervalMs ?? envMap.get('SECVELOPE_OTLP_FLUSH_MS'), DEFAULT_FLUSH_MS)),
    maxRetries: Math.min(10, intOr(cfg.maxRetries ?? envMap.get('SECVELOPE_OTLP_MAX_RETRIES'), DEFAULT_MAX_RETRIES)),
    retryBaseMs: Math.max(5, intOr(cfg.retryBaseMs, DEFAULT_RETRY_BASE_MS)),
    timeoutMs: Math.max(200, intOr(cfg.timeoutMs, DEFAULT_TIMEOUT_MS)),
    serviceName: typeof cfg.serviceName === 'string' && cfg.serviceName.trim() ? cfg.serviceName.trim() : 'secvelope-gate',
    serviceVersion: typeof cfg.serviceVersion === 'string' && cfg.serviceVersion.trim() ? cfg.serviceVersion.trim() : '0.5.1',
  };
}

function otlpAttr(key, value) {
  if (Array.isArray(value)) {
    return { key, value: { arrayValue: { values: value.map(v => ({ stringValue: String(v) })) } } };
  }
  if (typeof value === 'boolean') return { key, value: { boolValue: value } };
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Number.isInteger(value) ? { key, value: { intValue: String(value) } } : { key, value: { doubleValue: value } };
  }
  return { key, value: { stringValue: String(value) } };
}

function severityForDecision(decision) {
  if (decision === 'deny' || decision === 'block') return { number: 17, text: 'ERROR' };
  if (decision === 'approval' || decision === 'require-approval') return { number: 13, text: 'WARN' };
  return { number: 9, text: 'INFO' };
}

function toLogRecord(event) {
  const decision = String(event.decision || 'allow');
  const sev = severityForDecision(decision);
  const tsMs = event.timestamp ? Date.parse(event.timestamp) : Date.now();
  const timeUnixNano = String(BigInt(Number.isFinite(tsMs) ? tsMs : Date.now()) * 1000000n);
  const attrs = [
    otlpAttr('secvelope.decision', decision),
    otlpAttr('secvelope.tier', 'tier1'),
  ];
  if (event.code) attrs.push(otlpAttr('secvelope.code', event.code));
  if (event.ruleId) attrs.push(otlpAttr('secvelope.rule_id', event.ruleId));
  if (event.receipt) attrs.push(otlpAttr('secvelope.receipt', event.receipt));
  if (Array.isArray(event.owasp) && event.owasp.length) attrs.push(otlpAttr('secvelope.owasp', event.owasp));
  if (event.session) attrs.push(otlpAttr('secvelope.session', event.session));
  if (event.agent) attrs.push(otlpAttr('secvelope.agent', event.agent));
  if (event.tool) attrs.push(otlpAttr('secvelope.tool', event.tool));
  if (event.layer) attrs.push(otlpAttr('secvelope.layer', event.layer));
  if (event.mode) attrs.push(otlpAttr('secvelope.mode', event.mode));
  if (event.project) attrs.push(otlpAttr('secvelope.project', event.project));
  if (event.decisionId) attrs.push(otlpAttr('secvelope.decision_id', event.decisionId));
  if (event.tenantId) attrs.push(otlpAttr('secvelope.tenant_id', event.tenantId));

  return {
    timeUnixNano,
    observedTimeUnixNano: String(BigInt(Date.now()) * 1000000n),
    severityNumber: sev.number,
    severityText: sev.text,
    body: { stringValue: `secvelope.decision.${decision}${event.code ? `:${event.code}` : ''}` },
    attributes: attrs,
  };
}

function buildOtlpPayload(events, { serviceName = 'secvelope-gate', serviceVersion = '0.5.1' } = {}) {
  return {
    resourceLogs: [
      {
        resource: {
          attributes: [
            otlpAttr('service.name', serviceName),
            otlpAttr('service.version', serviceVersion),
            otlpAttr('telemetry.sdk.name', 'secvelope-otlp-http'),
            otlpAttr('telemetry.sdk.language', 'nodejs'),
          ],
        },
        scopeLogs: [
          {
            scope: { name: 'secvelope.tier1.decisions', version: serviceVersion },
            logRecords: events.map(toLogRecord),
          },
        ],
      },
    ],
  };
}

function postJson(urlStr, payloadBytes, headers, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === 'https:' ? https : http;
    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(payloadBytes.length),
          ...headers,
        },
        timeout: timeoutMs,
      },
      res => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString('utf8') }));
      }
    );
    req.on('timeout', () => { req.destroy(new Error('OTLP request timeout')); });
    req.on('error', reject);
    req.write(payloadBytes);
    req.end();
  });
}

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

function createOtlpExporter(options = {}) {
  const cfg = resolveOtlpConfig({ env: options.env, config: options.config || options });
  if (!cfg.enabled) {
    return {
      enabled: false,
      enqueue() {},
      async flush() { return { sent: 0, dropped: 0, attempts: 0 }; },
      async shutdown() { return { sent: 0, dropped: 0, attempts: 0 }; },
      stats() { return { enabled: false, sent: 0, dropped: 0, retries: 0, pending: 0 }; },
    };
  }

  let queue = [];
  let timer = null;
  let flushing = null;
  let totalSent = 0;
  let totalDropped = 0;
  let totalRetries = 0;

  async function sendBatch(batch) {
    const payload = buildOtlpPayload(batch, { serviceName: cfg.serviceName, serviceVersion: cfg.serviceVersion });
    const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
    let attempts = 0;
    for (let attempt = 0; attempt <= cfg.maxRetries; attempt += 1) {
      attempts += 1;
      try {
        const res = await postJson(cfg.endpoint, bytes, cfg.headers, cfg.timeoutMs);
        if (res.status >= 200 && res.status < 300) {
          totalSent += batch.length;
          return { ok: true, status: res.status, attempts };
        }
        // Do not retry non-429 4xx client/auth errors
        if (res.status >= 400 && res.status < 500 && res.status !== 429) {
          totalDropped += batch.length;
          return { ok: false, status: res.status, attempts };
        }
      } catch { /* retry on network/timeout errors */ }
      if (attempt < cfg.maxRetries) {
        totalRetries += 1;
        await sleep(cfg.retryBaseMs * Math.pow(2, attempt));
      }
    }
    totalDropped += batch.length;
    return { ok: false, status: 0, attempts };
  }

  async function flush() {
    if (flushing) await flushing;
    if (!queue.length) return { sent: 0, dropped: 0, attempts: 0 };
    const batch = queue;
    queue = [];
    if (timer) { clearTimeout(timer); timer = null; }
    let sent = 0, dropped = 0, attempts = 0;
    flushing = (async () => {
      for (let i = 0; i < batch.length; i += cfg.batchSize) {
        const slice = batch.slice(i, i + cfg.batchSize);
        const res = await sendBatch(slice);
        attempts += res.attempts;
        if (res.ok) sent += slice.length;
        else dropped += slice.length;
      }
    })();
    try { await flushing; } finally { flushing = null; }
    return { sent, dropped, attempts };
  }

  function enqueue(event) {
    if (!event || typeof event !== 'object') return;
    queue.push(event);
    if (queue.length >= cfg.batchSize) {
      flush().catch(() => {});
      return;
    }
    if (!timer) {
      timer = setTimeout(() => { timer = null; flush().catch(() => {}); }, cfg.flushIntervalMs);
      if (typeof timer.unref === 'function') timer.unref();
    }
  }

  async function shutdown() {
    if (timer) { clearTimeout(timer); timer = null; }
    return flush();
  }

  function stats() {
    return { enabled: true, endpoint: cfg.endpoint, sent: totalSent, dropped: totalDropped, retries: totalRetries, pending: queue.length };
  }

  return { enabled: true, config: cfg, enqueue, flush, shutdown, stats };
}

module.exports = { createOtlpExporter, buildOtlpPayload, parseOtlpHeaders, resolveOtlpConfig, toLogRecord };
