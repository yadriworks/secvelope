// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Cross-platform path normalization and Windows portability helpers (drive letters,
// UNC paths, separator normalization, project-scope checks, and Windows cmd/PS shims).
const path = require('node:path');

const WIN_DRIVE_RE = /^([A-Za-z]):([\\/]|$)/;
const WIN_UNC_RE = /^(?:\\\\|\/\/)([^\\/]+)[\\/]([^\\/]+)(?:[\\/](.*))?$/;

function isWindowsPath(raw) {
  if (typeof raw !== 'string') return false;
  return WIN_DRIVE_RE.test(raw) || WIN_UNC_RE.test(raw) || raw.includes('\\');
}

function normalizeDriveLetter(raw) {
  const match = WIN_DRIVE_RE.exec(raw);
  if (!match) return raw;
  return match[1].toUpperCase() + ':' + raw.slice(2);
}

// Normalizes Windows or POSIX paths to forward-slash canonical form for policy matching.
function normalizePolicyPath(raw) {
  if (typeof raw !== 'string' || !raw.length) return '';
  let out = raw.replace(/\\/g, '/');
  out = normalizeDriveLetter(out);
  // Collapse redundant slashes while preserving UNC prefix //server/share
  if (out.startsWith('//')) {
    out = '//' + out.slice(2).replace(/\/+/g, '/');
  } else {
    out = out.replace(/\/+/g, '/');
  }
  if (out.length > 1 && out.endsWith('/') && !/^[A-Z]:\/$/.test(out)) {
    out = out.slice(0, -1);
  }
  return out;
}

function isWindowsDriveRoot(raw) {
  const norm = normalizePolicyPath(raw);
  return /^[A-Z]:\/?$/.test(norm) || /^\/\/[^/]+\/[^/]+\/?$/.test(norm);
}

function isContainedPath(target, root, { platform = process.platform } = {}) {
  const normTarget = normalizePolicyPath(target);
  const normRoot = normalizePolicyPath(root);
  if (!normTarget || !normRoot) return false;
  const caseInsensitive = platform === 'win32' || WIN_DRIVE_RE.test(normRoot);
  const t = caseInsensitive ? normTarget.toLowerCase() : normTarget;
  const r = caseInsensitive ? normRoot.toLowerCase() : normRoot;
  if (t === r) return true;
  const prefix = r.endsWith('/') ? r : r + '/';
  return t.startsWith(prefix);
}

// Checks whether a directory is a valid project root (rejects filesystem roots, drive roots,
// home directories, and Windows system folders).
function checkProjectScope(dir, { homeDir = '', platform = process.platform } = {}) {
  const normDir = normalizePolicyPath(dir);
  const normHome = homeDir ? normalizePolicyPath(homeDir) : '';
  if (!normDir || normDir === '/' || isWindowsDriveRoot(normDir)) {
    return { ok: false, code: 'E_PROJECT_SCOPE', reason: 'filesystem-root' };
  }
  const lower = normDir.toLowerCase();
  if (normHome && (platform === 'win32' || WIN_DRIVE_RE.test(normDir) ? lower === normHome.toLowerCase() : normDir === normHome)) {
    return { ok: false, code: 'E_PROJECT_SCOPE', reason: 'home-directory' };
  }
  if ((platform === 'win32' || WIN_DRIVE_RE.test(normDir)) && /^[a-z]:\/(windows|program files|program files \(x86\)|programdata)(\/|$)/.test(lower)) {
    return { ok: false, code: 'E_PROJECT_SCOPE', reason: 'system-directory' };
  }
  return { ok: true, normalized: normDir };
}

function windowsCmdShim(cliEntryPath) {
  const escaped = String(cliEntryPath).replace(/%/g, '%%');
  return [
    '@echo off',
    'setlocal',
    `node "${escaped}" %*`,
    'exit /b %ERRORLEVEL%',
    '',
  ].join('\r\n');
}

function windowsPs1Shim(cliEntryPath) {
  const escaped = String(cliEntryPath).replace(/'/g, "''");
  return [
    '# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0',
    '# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.',
    `& node '${escaped}' @args`,
    'exit $LASTEXITCODE',
    '',
  ].join('\r\n');
}

function relativePolicyPath(root, target, { platform = process.platform } = {}) {
  const normRoot = normalizePolicyPath(root);
  const normTarget = normalizePolicyPath(target);
  if (!isContainedPath(normTarget, normRoot, { platform })) return null;
  if (normTarget.length === normRoot.length) return '.';
  const offset = normRoot.endsWith('/') ? normRoot.length : normRoot.length + 1;
  return normTarget.slice(offset);
}

module.exports = {
  isWindowsPath,
  normalizeDriveLetter,
  normalizePolicyPath,
  isWindowsDriveRoot,
  isContainedPath,
  checkProjectScope,
  windowsCmdShim,
  windowsPs1Shim,
  relativePolicyPath,
  posixSep: path.posix.sep,
};
