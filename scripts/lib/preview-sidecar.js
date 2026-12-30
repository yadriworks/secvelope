// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Run from the checkout after npm ci. All data and the HTTP listener are local.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { startSidecar } = require('../../packages/cli/lib/sidecar.cjs');
const { createOtlpExporter } = require('../../packages/cli/lib/otlp-exporter.cjs');

async function verifySidecar() {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-sidecar-check-')));
  const root = path.join(base, 'workspace');
  const tenantsDir = path.join(base, 'policies');
  const token = randomBytes(32).toString('hex');
  const tenantId = 'demo';
  const executed = [];
  let sidecar;
  try {
    fs.mkdirSync(root);
    fs.mkdirSync(tenantsDir);
    fs.writeFileSync(path.join(root, 'README.md'), 'public sample');
    fs.writeFileSync(path.join(root, '.env'), 'dummy only');
    fs.copyFileSync(path.join(__dirname, '../../packages/cli/lib/templates/owasp-baseline.json'), path.join(tenantsDir, tenantId + '.json'));
    sidecar = await startSidecar({ root, tenantsDir, token, host: '127.0.0.1', port: 0, otlp: createOtlpExporter({ env: {} }) });
    const endpoint = sidecar.url + '/v1/tenants/' + tenantId;
    const headers = { authorization: 'Bearer ' + token, 'content-type': 'application/json' };
    async function checkedRead(file, auth = headers) {
      assert.ok(['README.md', '.env'].includes(file));
      const decisionId = randomUUID();
      const call = { decisionId, toolName: 'Read', toolInput: { file_path: file } };
      let response;
      try {
        response = await fetch(endpoint + '/evaluate', { method: 'POST', headers: auth, body: JSON.stringify(call),
          redirect: 'error', signal: AbortSignal.timeout(10000) });
      } catch { return 'offline'; }
      if (!response.ok) return 'HTTP ' + response.status;
      const verdict = await response.json();
      assert.equal(verdict.tenantId, tenantId);
      assert.equal(verdict.record.decisionId, decisionId);
      assert.equal(verdict.record.toolName, 'Read');
      assert.equal(verdict.record.mode, 'enforce');
      if (verdict.decision !== 'allow') return verdict.code || 'refused';
      executed.push(file);
      return fs.readFileSync(path.join(root, file), 'utf8');
    }
    assert.equal(await checkedRead('README.md', {}), 'HTTP 401');
    console.log('No token        README.md   HTTP 401        skipped');
    assert.equal(await checkedRead('README.md'), 'public sample');
    console.log('Valid token     README.md   allow           read executed');
    assert.equal(await checkedRead('.env'), 'PATH_READDENY');
    console.log('Valid token     .env        PATH_READDENY   skipped');
    const stats = await (await fetch(endpoint + '/stats', { headers, signal: AbortSignal.timeout(10000) })).json();
    assert.equal(stats.total, 2);
    assert.equal(stats.deny, 1);
    await sidecar.close();
    sidecar = null;
    console.log('Stopping the sidecar ...');
    assert.equal(await checkedRead('README.md'), 'offline');
    console.log('Offline         README.md   no response     skipped');
    assert.deepEqual(executed, ['README.md']);
    console.log('Authenticated sidecar passed. Two policy decisions, one file read, one policy denial.');
    console.log('The dispatcher executed zero actions without authentication or while offline.');
  } finally {
    try { if (sidecar) await sidecar.close(); }
    finally { fs.rmSync(base, { recursive: true, force: true, maxRetries: 5 }); }
  }
}
module.exports = { verifySidecar };
