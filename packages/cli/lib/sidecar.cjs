// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Long-lived multi-tenant HTTP Sidecar for server-side agents (Item 10):
// Zero per-call process spawn, strict per-tenant policy isolation, shared-state store.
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

function authorized(req, token) {
  if (!token) return true;
  const supplied = req.headers.authorization || '';
  const expected = `Bearer ${token}`;
  if (supplied.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected));
}

async function startSidecar({ port = 0, host = '127.0.0.1', tenantsDir, root = process.cwd(), token = null, store = null, otlp = null }) {
  const manager = serverSdk.createTenantManager({ tenantsDir, root, store, otlp });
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
        const call = await readJsonBody(req);
        const result = await manager.evaluate(tenantId, call);
        return reply(res, 200, result);
      }

      const statsMatch = /^\/v1\/tenants\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/stats$/.exec(urlPath);
      if (req.method === 'GET' && statsMatch) {
        return reply(res, 200, await manager.stats(statsMatch[1]));
      }

      const reloadMatch = /^\/v1\/tenants\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/reload$/.exec(urlPath);
      if (req.method === 'POST' && reloadMatch) {
        manager.reload(reloadMatch[1]);
        return reply(res, 200, { reloaded: true, tenantId: reloadMatch[1] });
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

module.exports = { startSidecar };
