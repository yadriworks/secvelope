// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Linux checks Docker availability before validating container arguments.
// Only the version probe should succeed. This fixture cannot start a workload.
function containerProbe(t) {
  if (process.platform !== 'linux') return {};
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-probe-'));
  t.after(() => fs.rmSync(bin, { recursive: true, force: true }));
  fs.writeFileSync(path.join(bin, 'docker'), `#!/bin/sh
[ "$*" = 'version --format {{.Server.Version}}' ] || exit 1
echo 29.1.3
`, { mode: 0o755 });
  return { SECVELOPE_BACKEND: 'container', PATH: bin };
}
module.exports = { containerProbe };
