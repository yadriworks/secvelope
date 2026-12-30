// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');

// Windows reports synthetic modes, so these checks make no claim about ACLs.
// Always verify the actual entry type without following a link.
function assertPrivatePath(file, mode) {
  const stat = fs.lstatSync(file);
  assert.equal(stat.isSymbolicLink(), false, file);
  if (mode === 0o700) assert.ok(stat.isDirectory(), file);
  else {
    assert.equal(mode, 0o600);
    assert.ok(stat.isFile(), file);
    assert.equal(stat.nlink, 1, file);
  }
  if (process.platform !== 'win32') {
    assert.equal(stat.uid, process.getuid(), file);
    assert.equal(stat.mode & 0o777, mode, file);
  }
}
module.exports = { assertPrivatePath };
