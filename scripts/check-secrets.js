// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const POLICY = '[extend]\nuseDefault = true\n';
const BINARIES = new Set([
  '88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509',
  'ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f',
]);
function fail(code) { throw Object.assign(new Error(code), { code }); }
function scanSecrets(root, mode, executable, tmpParent) {
  if (!['dir', 'git'].includes(mode) || !executable || !path.isAbsolute(executable)) fail('SCANNER_UNAVAILABLE');
  const st = fs.lstatSync(executable);
  if (!st.isFile() || st.isSymbolicLink() || !BINARIES.has(crypto.createHash('sha256').update(fs.readFileSync(executable)).digest('hex')))
    fail('SCANNER_INTEGRITY');
  const temp = fs.mkdtempSync(path.join(tmpParent, '.secret-policy-'));
  try {
    const config = path.join(temp, 'policy.toml');
    fs.writeFileSync(config, POLICY, { mode: 0o600, flag: 'wx' });
    const args = [mode, root, '--config', config, '--gitleaks-ignore-path', '/dev/null',
      '--ignore-gitleaks-allow', '--redact', '--exit-code', '1', '--no-banner'];
    if (mode === 'git') args.push('--log-opts=--all');
    const result = spawnSync(executable, args, { cwd: root, encoding: 'utf8', timeout: 120000,
      maxBuffer: 4 * 1024 * 1024, env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: '/dev/null', GIT_NO_REPLACE_OBJECTS: '1', GIT_NO_LAZY_FETCH: '1' } });
    if (result.error || result.signal || result.status !== 0) fail('SECRET_SCAN_FAILED');
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
}
module.exports = { scanSecrets, POLICY };

const { repoRoot, runCli } = require('./lib/scan-utils');
function checkSecrets(root) {
  const parent = process.env.RUNNER_TEMP || path.dirname(root);
  scanSecrets(root, 'dir', process.env.SECVELOPE_GITLEAKS, parent);
  scanSecrets(root, 'git', process.env.SECVELOPE_GITLEAKS, parent);
  return [];
}
if (require.main === module) runCli('secrets', checkSecrets);
