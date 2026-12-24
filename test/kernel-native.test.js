// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
test('NATIVE-1: the launcher build argv is unchanged', () => {
  const { compilerArgs } = require('../packages/cli/lib/kernel-native.cjs');
  assert.deepEqual(compilerArgs({ name: 'secvelope-build-0123456789abcdef', info: { uid: 1000, gid: 1000 }, state: '/srv/state', compilerImage: 'sha256:' + 'b'.repeat(64) }),
    ['run','--rm','--pull=never','--name','secvelope-build-0123456789abcdef','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000','--mount','type=bind,src=/srv/state,dst=/build','sha256:'+'b'.repeat(64),'cc','-static','-Os','-Wall','-Wextra','-Werror','-o','/build/landlock','/build/landlock.c']);
});
test('NATIVE-2: a launcher binary that changed after its build is refused', t => {
  const { assertBinaryUnchanged } = require('../packages/cli/lib/kernel-native.cjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-native-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const binary = path.join(dir, 'landlock');
  fs.writeFileSync(binary, 'BUILT');
  const built = { binary, binarySha256: crypto.createHash('sha256').update(fs.readFileSync(binary)).digest('hex') };
  assert.equal(assertBinaryUnchanged(built), undefined);
  fs.writeFileSync(binary, 'CHANGED');
  assert.throws(() => assertBinaryUnchanged(built), { code: 'KERNEL_BINARY_CHANGED' });
});
test('NATIVE-3: the build failure next step names where build-errors.txt is written', () => {
  const d = describeKernelError('KERNEL_NATIVE_BUILD_FAILED');
  assert.deepEqual(d, { message: 'The native kernel launcher failed to build inside the runtime.', next: 'The compiler output is in build-errors.txt inside the newest launch-* folder under ~/.secvelope/native; read it, then run secvelope setup again.' });
  assert.doesNotMatch(d.next, /See \.secvelope\//);
  assert.match(d.next, /build-errors\.txt/);
  assert.match(d.next, /~\/\.secvelope\/native/);
  assert.match(d.next, /secvelope setup/);
});
