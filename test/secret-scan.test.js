// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { scanSecrets } = require('../scripts/check-secrets');

// Run with the pinned scanner and a full checkout in the secret-scan job.
for (const [commit, file] of [
  ['a12dc3d54b008db4a16e0560c3b3f76b66f311c2', 'test/audit-evidence.test.js'],
  ['80eb45e9bbb7e0035666fbd401d8a85fb0e67e69', 'test/kernel-telemetry.test.js'],
]) {
  test('the historical fixture is still detected in the current tree: ' + file, t => {
    const dir = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'scan-test-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const root = path.join(dir, 'source');
    fs.mkdirSync(path.join(root, 'test'), { recursive: true });
    const scan = () => scanSecrets(root, 'dir', process.env.SECVELOPE_GITLEAKS, dir);
    fs.copyFileSync(path.join(__dirname, '..', file), path.join(root, file));
    scan();
    const original = execFileSync('git', ['--no-replace-objects', 'show', commit + ':' + file],
      { cwd: __dirname });
    fs.writeFileSync(path.join(root, file), original);
    assert.throws(scan, { code: 'SECRET_SCAN_FAILED' });
  });
}
