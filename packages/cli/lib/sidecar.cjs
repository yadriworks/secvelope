// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Each loopback listener owns one policy selected by the operator at startup.
const fs = require('node:fs');
const path = require('node:path');
const { createOtlpExporter } = require('./otlp-exporter.cjs');
const http = require('node:http');
const crypto = require('node:crypto');
const serverSdk = require('./server-sdk.cjs');

const MAX_BODY_BYTES = 512 * 1024;

function reply(res, status, body) {
  const payload = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': String(payload.length) });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) { reject(Object.assign(new Error('Body too large'), { code: 'SIDECAR_BODY_TOO_LARGE' })); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('Invalid JSON'), { code: 'SIDECAR_JSON_INVALID' })); }
    });
    req.on('error', reject);
  });
}

// Compares fixed-length SHA-256 digests, so the comparison time does not depend on the token length.
function authorized(req, token) {
  if (!token) return true;
  const supplied = req.headers.authorization || '';
  const digest = value => crypto.createHash('sha256').update(value, 'utf8').digest();
  return crypto.timingSafeEqual(digest(supplied), digest(`Bearer ${token}`));
}

function sidecarError(code, message) {
  return Object.assign(new Error(message), { code });
}

// A bearer token is required by default. allowUnauthenticated: true is the explicit local-dev opt-out.
function resolveSidecarToken({ token = null, allowUnauthenticated = false } = {}) {
  const value = typeof token === 'string' ? token.trim() : '';
  if (token !== null && token !== undefined && typeof token !== 'string') {
    throw sidecarError('SIDECAR_TOKEN_INVALID', 'The sidecar token must be a string.');
  }
  if (value) return value;
  if (allowUnauthenticated === true) return null;
  throw sidecarError('SIDECAR_TOKEN_REQUIRED',
    'The sidecar requires a bearer token. Set SECVELOPE_SIDECAR_TOKEN (or pass --token-env NAME / token), '
    + 'or pass --allow-unauthenticated (allowUnauthenticated: true) for local development only.');
}

async function startSidecar({ port = 0, host = '127.0.0.1', tenantsDir, root = process.cwd(), token = null, allowUnauthenticated = false, store = null, otlp = null }) {
  token = resolveSidecarToken({ token, allowUnauthenticated });
  if (host !== '127.0.0.1') throw sidecarError('SIDECAR_LOOPBACK_ONLY', 'Use 127.0.0.1 for the local policy listener.');
  const dir = path.resolve(tenantsDir);
  const candidates = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith('.json')) {
      candidates.push([entry.name.slice(0, -5), path.join(dir, entry.name)]);
    } else if (entry.isDirectory()) {
      const file = path.join(dir, entry.name, 'policy.json');
      if (fs.existsSync(file) && fs.lstatSync(file).isFile()) candidates.push([entry.name, file]);
    }
  }
  if (candidates.length !== 1) throw sidecarError('SIDECAR_ONE_POLICY', 'Provide exactly one local policy.');
  const [[id, policyFile]] = candidates;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)) throw sidecarError('TENANT_ID_INVALID', 'Invalid local policy name.');
  const workspace = path.join(dir, id, 'workspace');
  const exporter = otlp || createOtlpExporter({ env: process.env });
  const gate = serverSdk.createServerGate({
    policy: JSON.parse(fs.readFileSync(policyFile, 'utf8')),
    root: fs.existsSync(workspace) ? workspace : root, tenantId: id, store, otlp: exporter,
  });
  const manager = {
    store: gate.store,
    listTenants: () => [id],
    stats(name) {
      if (name !== id) throw sidecarError('TENANT_NOT_FOUND', 'Unknown local policy.');
      return gate.stats();
    },
    async shutdown() { if (exporter.enabled) await exporter.shutdown(); },
  };
  const startedAt = Date.now();

  const server = http.createServer(async (req, res) => {
    try {
      if (!authorized(req, token)) return reply(res, 401, { error: 'SIDECAR_UNAUTHORIZED' });
      const urlPath = (req.url || '/').split('?').at(0);

      if (req.method === 'GET' && urlPath === '/health') {
        return reply(res, 200, { ok: true, tenants: manager.listTenants(), uptimeMs: Date.now() - startedAt, storeType: manager.store.type });
      }

      const evalMatch = /^\/v1\/tenants\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/evaluate$/.exec(urlPath);
      if (req.method === 'POST' && (evalMatch || urlPath === '/evaluate')) {
        const tenantId = evalMatch ? evalMatch[1] : String(req.headers['x-tenant-id'] || '').trim();
        if (!tenantId) return reply(res, 400, { error: 'TENANT_ID_REQUIRED' });
        if (tenantId !== id) return reply(res, 404, { error: 'TENANT_NOT_FOUND' });
        const call = await readJsonBody(req);
        const result = await gate.evaluate(call);
        return reply(res, 200, result);
      }

      const statsMatch = /^\/v1\/tenants\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/stats$/.exec(urlPath);
      if (req.method === 'GET' && statsMatch) {
        return reply(res, 200, await manager.stats(statsMatch[1]));
      }

      return reply(res, 404, { error: 'SIDECAR_NOT_FOUND' });
    } catch (error) {
      const code = error && typeof error.code === 'string' ? error.code : 'SIDECAR_ERROR';
      const status = code === 'TENANT_NOT_FOUND' ? 404 : code === 'SIDECAR_BODY_TOO_LARGE' ? 413 : code === 'SIDECAR_JSON_INVALID' || code === 'TENANT_ID_INVALID' ? 400 : 500;
      return reply(res, status, { error: code, message: error.message });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const addr = server.address();
  return {
    server,
    port: addr.port,
    host,
    url: `http://${host}:${addr.port}`,
    manager,
    async close() {
      await manager.shutdown();
      await new Promise(resolve => server.close(resolve));
    },
  };
}

module.exports = { startSidecar, resolveSidecarToken };
