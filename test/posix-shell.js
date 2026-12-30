// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const path = require('node:path');
const fs = require('node:fs');

// Some hook fixtures intentionally replace PATH. Resolve Git for Windows
// before installing that minimal environment and avoid the WSL bash shim.
function shell(name) {
  if (process.platform !== 'win32') return name === 'sh' ? '/bin/sh' : 'bash';
  const bin = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Git', 'bin', name + '.exe');
  return fs.existsSync(bin) ? bin : name + '.exe';
}
module.exports = { posixSh: shell('sh'), posixBash: shell('bash') };
