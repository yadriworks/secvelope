// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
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
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-state-lifecycle-')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  await state.initialize(project);
  await state.writeRuntime(project, { pid: process.pid, port: 12345, bootId: crypto.randomUUID(), token: 'a'.repeat(64) });
  return { project, directory: path.join(project, '.secvelope'), runtime: path.join(project, '.secvelope', 'runtime.json') };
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
    await assert.rejects(state.loadState(item.project), { code: 'SECVELOPE_STATE_INCOMPLETE' });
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
    await assert.rejects(state.readRuntime(item.project), { code: replacement === 'malformed' ? 'SECVELOPE_STATE_INVALID' : 'SECVELOPE_STATE_UNSAFE' });
    assert.equal(replaced, true);
  });
}

// Exercise Windows sharing violations against real project files on every host.
function windows(t) {
  const original = process.platform;
  Object.defineProperty(process, 'platform', { value: 'win32' });
  t.after(() => Object.defineProperty(process, 'platform', { value: original }));
}
function sharingError(code) { return Object.assign(new Error(code), { code }); }

test('Windows retries transient service inventory failures and observes actual removal', async t => {
  const item = await fixture(t), lstat = fs.lstatSync;
  const lock = path.join(item.directory, 'service.lock');
  fs.writeFileSync(lock, '{}', { mode: 0o600 });
  windows(t);
  let locks = 0, runtimes = 0;
  t.mock.method(fs, 'lstatSync', function (file, ...args) {
    if (file === lock && ++locks === 1) { fs.unlinkSync(lock); throw sharingError('EPERM'); }
    if (file === item.runtime && ++runtimes === 1) throw sharingError('EBUSY');
    return lstat.call(this, file, ...args);
  });
  assert.equal((await state.readRuntime(item.project)).pid, process.pid);
  assert.equal(locks, 2);
  assert.ok(runtimes >= 2);
});

test('Windows retries runtime open, returns a verified record and only accepts confirmed disappearance', async t => {
  const item = await fixture(t), open = fs.openSync;
  const original = await state.readRuntime(item.project);
  windows(t);
  let attempts = 0;
  t.mock.method(fs, 'openSync', function (file, ...args) {
    if (file === item.runtime) {
      attempts++;
      if (attempts === 1) throw sharingError('EACCES');
      if (attempts === 3) { fs.unlinkSync(file); throw sharingError('EPERM'); }
    }
    return open.call(this, file, ...args);
  });
  assert.deepEqual(await state.readRuntime(item.project), original);
  assert.equal(await state.readRuntime(item.project), null);
  assert.equal(attempts, 3);
});

test('Windows checks runtime ownership again after a sharing violation', async t => {
  const item = await fixture(t), open = fs.openSync;
  windows(t);
  let opens = 0;
  t.mock.method(fs, 'openSync', function (file, ...args) {
    if (file === item.runtime && ++opens === 1) {
      fs.linkSync(file, path.join(item.project, 'alias'));
      throw sharingError('EBUSY');
    }
    return open.call(this, file, ...args);
  });
  await assert.rejects(state.readRuntime(item.project), { code: 'SECVELOPE_STATE_UNSAFE' });
  assert.equal(opens, 1);
});

test('Windows bounds retries and preserves a persistent runtime open error', async t => {
  const item = await fixture(t), open = fs.openSync;
  windows(t);
  let attempts = 0;
  t.mock.method(fs, 'openSync', function (file, ...args) {
    if (file === item.runtime) { attempts++; throw sharingError('EACCES'); }
    return open.call(this, file, ...args);
  });
  await assert.rejects(state.readRuntime(item.project), { code: 'EACCES' });
  assert.equal(attempts, 5);
});

test('Windows rejects a different enrollment after retrying a runtime read', async t => {
  const item = await fixture(t), open = fs.openSync;
  const replacement = path.join(item.project, 'replacement.json');
  const other = { ...await state.readRuntime(item.project), enrollmentId: crypto.randomUUID() };
  fs.writeFileSync(replacement, JSON.stringify(other), { mode: 0o600 });
  windows(t);
  let replaced = false;
  t.mock.method(fs, 'openSync', function (file, ...args) {
    if (file === item.runtime && !replaced) {
      replaced = true;
      fs.renameSync(replacement, file);
      throw sharingError('EPERM');
    }
    return open.call(this, file, ...args);
  });
  await assert.rejects(state.readRuntime(item.project), { code: 'SECVELOPE_RUNTIME_INVALID' });
  assert.ok(replaced);
});
