// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const state = require('../packages/cli/lib/state.cjs');

async function fixture(t) {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ringwall-state-lifecycle-')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  await state.initialize(project);
  await state.writeRuntime(project, { pid: process.pid, port: 12345, bootId: crypto.randomUUID(), token: 'a'.repeat(64) });
  return { project, directory: path.join(project, '.ringwall'), runtime: path.join(project, '.ringwall', 'runtime.json') };
}

function removeAfterInventory(t, directory, name) {
  const readdir = fs.readdirSync;
  let removed = false;
  t.mock.method(fs, 'readdirSync', function (file, ...args) {
    const names = readdir.call(this, file, ...args);
    if (!removed && file === directory) {
      removed = true;
      assert.equal(names.includes(name), true);
      fs.rmSync(path.join(directory, name), { recursive: true });
    }
    return names;
  });
  return () => assert.equal(removed, true);
}

for (const name of ['runtime.json', 'service.lock', 'policy.lock']) {
  test(`state permits ${name} to disappear after its directory inventory`, async t => {
    const item = await fixture(t);
    if (name !== 'runtime.json') fs.writeFileSync(path.join(item.directory, name), '{}', { mode: 0o600 });
    const assertRemoved = removeAfterInventory(t, item.directory, name);
    const runtime = await state.readRuntime(item.project);
    assert.equal(runtime === null, name === 'runtime.json');
    assertRemoved();
  });
}

test('runtime disappearance between file validation and open means the service stopped', async t => {
  const item = await fixture(t), open = fs.openSync;
  let removed = false;
  t.mock.method(fs, 'openSync', function (file, ...args) {
    if (!removed && file === item.runtime) { removed = true; fs.unlinkSync(file); }
    return open.call(this, file, ...args);
  });
  assert.equal(await state.readRuntime(item.project), null);
  assert.equal(removed, true);
});

for (const name of ['config.json', 'policy.json', 'store']) {
  test(`required ${name} disappearance after inventory remains a failure`, async t => {
    const item = await fixture(t);
    const assertRemoved = removeAfterInventory(t, item.directory, name);
    await assert.rejects(state.loadState(item.project), { code: 'RINGWALL_STATE_INCOMPLETE' });
    assertRemoved();
  });
}

for (const replacement of ['malformed', 'symlink', process.platform === 'win32' ? 'hardlink' : 'unsafe-mode']) {
  test(`runtime ${replacement} replacement is not treated as a stopped service`, async t => {
    const item = await fixture(t), readdir = fs.readdirSync;
    let replaced = false;
    t.mock.method(fs, 'readdirSync', function (file, ...args) {
      const names = readdir.call(this, file, ...args);
      if (!replaced && file === item.directory) {
        replaced = true;
        if (replacement === 'malformed') fs.writeFileSync(item.runtime, '{');
        else if (replacement === 'hardlink') fs.linkSync(item.runtime, path.join(item.project, 'alias'));
        else if (replacement === 'unsafe-mode') fs.chmodSync(item.runtime, 0o644);
        else { fs.unlinkSync(item.runtime); fs.symlinkSync('config.json', item.runtime); }
      }
      return names;
    });
    await assert.rejects(state.readRuntime(item.project), { code: replacement === 'malformed' ? 'RINGWALL_STATE_INVALID' : 'RINGWALL_STATE_UNSAFE' });
    assert.equal(replaced, true);
  });
}
