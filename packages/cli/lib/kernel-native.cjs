// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The native launcher: built from packages/cli/native/landlock.c inside the pinned compiler image, into a
// private launch-* folder under ~/.secvelope/native, and re-hashed before it runs.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { refuse, sha } = require('./kernel-common.cjs');
const { IMAGES, nerdctl, removeOwned, imageIdentity } = require('./kernel-backend.cjs');
function compilerArgs({ name, info, state, compilerImage }) {
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--user',`${info.uid}:${info.gid}`,
      '--mount',`type=bind,src=${state},dst=/build`,compilerImage,
      'cc','-static','-Os','-Wall','-Wextra','-Werror','-o','/build/landlock','/build/landlock.c'];
}
async function prepareNative(info) {
  const owner = path.join(os.homedir(),'.secvelope'), parent = path.join(owner,'native');
  for (const directory of [owner,parent]) {
    try { fs.mkdirSync(directory,{mode:0o700}); } catch(error) { if(error.code!=='EEXIST') throw error; }
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o700 || fs.realpathSync(directory) !== directory)
      refuse('KERNEL_CACHE_OWNER_REQUIRED');
  }
  const state = fs.mkdtempSync(path.join(parent,'launch-'));
  fs.chmodSync(state,0o700);
  const source = fs.readFileSync(path.join(__dirname,'../native/landlock.c'));
  fs.writeFileSync(path.join(state,'landlock.c'),source,{mode:0o600});
  const compilerImage = await imageIdentity(IMAGES.compiler);
  const name = 'secvelope-build-' + crypto.randomBytes(8).toString('hex');
  let build;
  try {
    build = await nerdctl(compilerArgs({name,info,state,compilerImage}),{timeoutMs:30000});
    if (build.exitCode !== 0) {
      fs.writeFileSync(path.join(state,'build-errors.txt'),build.stderr,{mode:0o600});
      refuse('KERNEL_NATIVE_BUILD_FAILED');
    }
  } finally { await removeOwned(name); }
  const binary = path.join(state,'landlock');
  fs.chmodSync(binary,0o500);
  return {state,binary,binarySha256:sha(fs.readFileSync(binary)),sourceSha256:sha(source),compilerImage};
}
function assertBinaryUnchanged(built) {
  if (sha(fs.readFileSync(built.binary)) !== built.binarySha256) refuse('KERNEL_BINARY_CHANGED');
}
module.exports = { prepareNative, compilerArgs, assertBinaryUnchanged };
