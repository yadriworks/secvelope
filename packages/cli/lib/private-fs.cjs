// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');

// Node exposes synthetic permission bits on Windows. Access there depends on
// the directory's ACL. Callers still check type, links, identity and size.
function owned(stat) {
  return process.platform === 'win32' || (typeof process.getuid === 'function' && stat.uid === process.getuid());
}
function matchesMode(stat, expected, mask = 0o777) {
  return process.platform === 'win32' || (stat.mode & mask) === expected;
}
function privateMode(stat, directory) {
  return owned(stat) && matchesMode(stat, directory ? 0o700 : 0o600);
}
function privateAccess(stat) {
  return owned(stat) && matchesMode(stat, 0, 0o077);
}
// Flush directory entries where supported. File data is flushed separately
// on all platforms. Do not suppress errors from supported filesystems.
function syncDirectory(folder) {
  if (process.platform === 'win32') return;
  const fd = fs.openSync(folder, fs.constants.O_RDONLY);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
module.exports = { owned, matchesMode, privateMode, privateAccess, syncDirectory };
