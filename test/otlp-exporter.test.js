// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const otlp = require('../packages/cli/lib/otlp-exporter.cjs');

test('Item 4: OTLP exporter is off by default when no endpoint is configured', async () => {
  const exp = otlp.createOtlpExporter({ env: {} });
  assert.equal(exp.enabled, false);
  exp.enqueue({ decision: 'deny', code: 'PATH_READDENY' });
  const res = await exp.flush();
  assert.equal(res.sent, 0);
});

test('Item 4: OTLP/HTTP exporter emits valid OTLP JSON logs with auth headers, batching, and retry/backoff', async t => {
  const received = [];
  let failCount = 1; // Simulate one transient 503 to verify retry/backoff

  const collector = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.headers.authorization !== 'Bearer siem-token-123' || req.headers['x-api-key'] !== 'key-999') {
        res.writeHead(401); res.end('unauthorized'); return;
      }
      if (failCount > 0) {
        failCount -= 1;
        res.writeHead(503); res.end('temporary overload'); return;
      }
      received.push({ headers: req.headers, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ partialSuccess: {} }));
    });
  });

  await new Promise(resolve => collector.listen(0, '127.0.0.1', resolve));
  t.after(() => collector.close());
  const endpoint = `http://127.0.0.1:${collector.address().port}/v1/logs`;

  const exp = otlp.createOtlpExporter({
    env: {
      SECVELOPE_OTLP_ENDPOINT: endpoint,
      SECVELOPE_OTLP_HEADERS: 'Authorization=Bearer siem-token-123,X-API-Key=key-999',
      SECVELOPE_OTLP_BATCH_SIZE: '2',
      SECVELOPE_OTLP_MAX_RETRIES: '3',
    },
    config: { retryBaseMs: 10 },
  });
  assert.equal(exp.enabled, true);

  exp.enqueue({ decision: 'deny', code: 'PATH_READDENY', ruleId: 'R-readDeny-1', receipt: 'abc12345', owasp: ['ASI03', 'LLM01'], session: 's1', agent: 'claude-code', tool: 'Read' });
  exp.enqueue({ decision: 'allow', code: null, ruleId: null, receipt: 'def67890', owasp: [], session: 's1', agent: 'claude-code', tool: 'Bash' });
  exp.enqueue({ decision: 'approval', code: 'APPROVAL_REQUIRED', ruleId: 'R-app-1', receipt: 'fed00001', owasp: ['ASI02'], session: 's1', agent: 'claude-code', tool: 'WebFetch' });

  const flushed = await exp.shutdown();
  assert.equal(flushed.dropped, 0);
  const st = exp.stats();
  assert.equal(st.sent, 3);
  assert.equal(st.retries, 1);
  assert.ok(received.length >= 1);

  const allRecords = received.flatMap(r => r.body.resourceLogs[0].scopeLogs[0].logRecords);
  assert.equal(allRecords.length, 3);
  const denyRec = allRecords.find(r => r.severityText === 'ERROR');
  assert.ok(denyRec);
  assert.equal(denyRec.severityNumber, 17);
  const attrs = new Map(denyRec.attributes.map(a => [a.key, a.value]));
  assert.equal(attrs.get('secvelope.decision').stringValue, 'deny');
  assert.equal(attrs.get('secvelope.code').stringValue, 'PATH_READDENY');
  assert.equal(attrs.get('secvelope.receipt').stringValue, 'abc12345');
  assert.deepEqual(attrs.get('secvelope.owasp').arrayValue.values.map(v => v.stringValue), ['ASI03', 'LLM01']);
});

test('Item 4: OTLP exporter does not retry 401 auth errors', async t => {
  let hits = 0;
  const collector = http.createServer((req, res) => { hits += 1; res.writeHead(401); res.end(); });
  await new Promise(resolve => collector.listen(0, '127.0.0.1', resolve));
  t.after(() => collector.close());

  const exp = otlp.createOtlpExporter({
    config: { endpoint: `http://127.0.0.1:${collector.address().port}/v1/logs`, maxRetries: 3, retryBaseMs: 5 },
  });
  exp.enqueue({ decision: 'deny', code: 'BASH_DENY' });
  const res = await exp.shutdown();
  assert.equal(res.dropped, 1);
  assert.equal(hits, 1);
});
