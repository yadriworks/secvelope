// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Windows cannot launch a shebang script. Keep the same fake macOS command,
// arguments, stdin and exit statuses, with Node as its explicit interpreter.
if (process.platform === 'win32') {
  const { mock, after } = require('node:test');
  const path = require('node:path');
  const child = require('node:child_process');
  const spawn = child.spawnSync;
  const fake = mock.method(child, 'spawnSync', (file, args, options) => {
    if (file !== 'security') return spawn(file, args, options);
    const env = options.env;
    const bin = env.FAKE_SECURITY_DIR && path.join(env.FAKE_SECURITY_DIR, 'bin');
    if (!bin || env.PATH.split(path.delimiter).at(0) !== bin) return { error: new Error('missing fixture') };
    return spawn(process.execPath, [path.resolve(__dirname, '../fixtures/mcp-config/fake-security.cjs'), ...args], options);
  });
  after(() => fake.mock.restore());
}
