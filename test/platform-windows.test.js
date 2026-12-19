// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const version = require('../packages/cli/lib/version.cjs');
const platformPath = require('../packages/cli/lib/platform-path.cjs');

const ROOT = path.resolve(__dirname, '..');

test('Item 5: Node 22.14.0 minimum version enforcement rejects Node 20 and 22.13 and accepts 22.14+', () => {
  assert.equal(version.MIN_NODE_VERSION, '22.14.0');
  assert.equal(version.isSupportedNode('20.18.0'), false);
  assert.equal(version.isSupportedNode('22.13.9'), false);
  assert.equal(version.isSupportedNode('22.14.0'), true);
  assert.equal(version.isSupportedNode('22.15.1'), true);
  assert.equal(version.isSupportedNode('24.0.0'), true);
  assert.throws(() => version.assertSupportedNode('20.18.0'), { code: 'E_NODE_VERSION' });
  assert.equal(version.assertSupportedNode('22.14.0'), true);
});

test('Item 5: Windows path normalization, drive-letter containment, project-scope checks, and shims', () => {
  assert.equal(platformPath.isWindowsPath('C:\\Work\\dev\\repo'), true);
  assert.equal(platformPath.normalizePolicyPath('c:\\Work\\dev\\repo\\.env'), 'C:/Work/dev/repo/.env');
  assert.equal(platformPath.normalizePolicyPath('\\\\server\\share\\dir\\'), '//server/share/dir');
  assert.equal(platformPath.isWindowsDriveRoot('C:\\'), true);
  assert.equal(platformPath.isWindowsDriveRoot('d:/'), true);
  assert.equal(platformPath.isWindowsDriveRoot('C:\\repo'), false);

  assert.equal(platformPath.isContainedPath('c:\\Repo\\src\\app.js', 'C:\\repo', { platform: 'win32' }), true);
  assert.equal(platformPath.isContainedPath('D:\\other\\app.js', 'C:\\repo', { platform: 'win32' }), false);
  assert.equal(platformPath.relativePolicyPath('C:\\repo', 'C:\\repo\\src\\index.js', { platform: 'win32' }), 'src/index.js');

  assert.equal(platformPath.checkProjectScope('C:\\', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, false);
  assert.equal(platformPath.checkProjectScope('C:\\Work\\demo', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, false);
  assert.equal(platformPath.checkProjectScope('C:\\Windows\\System32', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, false);
  assert.equal(platformPath.checkProjectScope('C:\\Work\\demo\\projects\\app', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, true);

  const cmd = platformPath.windowsCmdShim('C:\\Work\\demo\\AppData\\Local\\Ringwall\\app\\bin\\ringwall.cjs');
  assert.match(cmd, /@echo off/);
  assert.match(cmd, /ringwall\.cjs/);
  const ps1 = platformPath.windowsPs1Shim('C:\\Ringwall\\bin\\ringwall.cjs');
  assert.match(ps1, /& node/);
});

test('Item 5: scripts/install.sh and scripts/install.ps1 enforce Node >=22.14.0', () => {
  const sh = fs.readFileSync(path.join(ROOT, 'scripts', 'install.sh'), 'utf8');
  assert.match(sh, /Node\.js 22\.14\.0 or newer is required/);
  const ps1 = fs.readFileSync(path.join(ROOT, 'scripts', 'install.ps1'), 'utf8');
  assert.match(ps1, /Node\.js 22\.14\.0 or newer is required/);
  assert.match(ps1, /ringwall\.cmd/);
  assert.match(ps1, /ringwall\.ps1/);
});
