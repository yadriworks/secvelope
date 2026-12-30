// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// TEST ONLY: never referenced by packages/ and never packed (scripts/pack-cli.js packs packages/ only).
// Suites that exercise what a loosening command does (hook claude --remove, init --mode audit on an
// existing project, policy accept) run the CLI with `node --require <this file>`, which stands in for a
// person at a terminal: presence.requireHuman (lib/presence.cjs) answers yes and prints the review
// policy accept would show on the terminal to stdout instead. The CLI calls it through the module object,
// so replacing the export here is enough. Code already running inside the CLI process can do anything,
// so this opens no route an agent's tool call does not already have; the real checks are covered by
// test/presence.test.js.
const presence = require('../../packages/cli/lib/presence.cjs');

presence.requireHuman = async function humanPresent({ preamble } = {}) {
  const given = typeof preamble === 'function' ? await preamble() : preamble;
  // policy accept passes { text, direction }; the text is what the terminal would show.
  const shown = given && typeof given === 'object' ? given.text : given;
  if (shown) process.stdout.write(`${shown}\n`);
  return given && typeof given === 'object' && given.direction === 'tighten' ? { ok: true, direction: 'tighten' } : { ok: true };
};
