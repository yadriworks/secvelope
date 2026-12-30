// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
function privateDirectory(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const s = fs.lstatSync(dir);
  if (
    fs.realpathSync.native(dir) !== dir ||
    !s.isDirectory() ||
    s.uid !== process.getuid() ||
    (s.mode & 0o077) !== 0
  )
    throw Error('Expected a private directory with mode 0700');
}
function eventSink(loaded, id) {
  const folder = path.join(loaded.stateDir, 'runs');
  privateDirectory(folder);
  const file = path.join(folder, id + '.ndjson');
  const fd = fs.openSync(file, 'wx', 0o600);
  const identity = fs.fstatSync(fd);
  function intact() {
    let now;
    try {
      now = fs.lstatSync(file);
    } catch {
      throw Error('Event file changed or unavailable. Restart Claude Code.');
    }
    if (now.ino !== identity.ino || now.dev !== identity.dev || now.nlink !== 1 || now.mode & 0o077)
      throw Error('Event file changed');
  }
  return {
    file,
    intact,
    record(type, fields) {
      intact();
      fs.writeFileSync(
        fd,
        JSON.stringify({
          at: new Date().toISOString(),
          runId: id,
          policySha256: loaded.policyDigest,
          policySource: 'local',
          type,
          ...fields
        }) + '\n'
      );
    },
    close() {
      fs.closeSync(fd);
    }
  };
}
module.exports = { privateDirectory, eventSink };
