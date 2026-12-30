// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Test-only. Secvelope reads managed settings from the system locations and no environment variable
// moves them (packages/cli/lib/managed-settings.cjs). Tests hand it fixture channels at the library
// boundary instead: in-process through the `sources` option, and for a spawned CLI by preloading this
// file (node -r test/helpers/managed-fixture.cjs), which passes the fixture channels named in
// SECVELOPE_TEST_MANAGED_SOURCES to injectSources before the CLI runs. Nothing outside test/ loads it.
const fs = require('node:fs');
const path = require('node:path');
const managedSettings = require('../../packages/cli/lib/managed-settings.cjs');

const PRELOAD = __filename;
const VARIABLE = 'SECVELOPE_TEST_MANAGED_SOURCES';
// A stand-in for /usr/bin/defaults: `read DOMAIN` prints <dir>/profile.plist when it exists, and
// otherwise says the domain does not exist (exit 1), as the real command does.
const FAKE_DEFAULTS = `#!/bin/sh
[ "$1" = read ] || exit 2
here=$(dirname "$0")
if [ -f "$here/profile.plist" ]; then cat "$here/profile.plist"; exit 0; fi
echo "Domain $2 does not exist" >&2
exit 1
`;
// Fixture channels rooted in `root`: <root>/settings is the managed-settings folder, <root>/profile.plist
// the configuration profile `defaults read` prints, and (only when given) a server-managed cache file.
function fixtureSources(root, { serverCache } = {}) {
  const dir = path.join(root, 'settings');
  fs.mkdirSync(dir, { recursive: true });
  const command = path.join(root, 'defaults');
  fs.writeFileSync(command, FAKE_DEFAULTS, { mode: 0o755 });
  const executable = process.platform === 'win32'
    ? { command: require('../posix-shell').posixSh, args: [command] } : { command };
  return { dir, defaults: { ...executable, domain: managedSettings.PROFILE_DOMAIN }, ...(serverCache ? { serverCache } : {}) };
}
// The environment entry and node arguments a spawned CLI needs to read these fixture channels.
function preloadArgs() { return ['-r', PRELOAD]; }
function preloadEnv(sources) { return Object.fromEntries([[VARIABLE, JSON.stringify(sources)]]); }

const given = new Map(Object.entries(process.env)).get(VARIABLE);
if (typeof given === 'string' && given) managedSettings.injectSources(JSON.parse(given));

module.exports = { fixtureSources, preloadArgs, preloadEnv, PRELOAD };
