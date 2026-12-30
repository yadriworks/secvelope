// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Private filesystem fixture: a real competing process publishes/holds one
// synthetic lock. It never imports a production internal or exposes a hook.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const root = process.argv.at(2), mode = process.argv.at(3);
const dir = path.join(root, '.receipt-writer.lock');
const token = 'a'.repeat(32), file = path.join(dir, `owner-${token}.json`);
fs.mkdirSync(dir, { mode: 0o700 });
if (mode === 'partial') fs.writeFileSync(file, '{"host":', { mode: 0o600 });
if (mode === 'live' || mode === 'dead') fs.writeFileSync(file, `${JSON.stringify({ host: os.hostname(), pid: process.pid, token, version: 1 })}\n`, { mode: 0o600 });
process.send('ready');
if (mode === 'dead') process.exit(0);
process.on('message', message => {
  if (message !== 'release') return;
  if (fs.existsSync(file)) fs.unlinkSync(file);
  fs.rmdirSync(dir);
  process.exit(0);
});
