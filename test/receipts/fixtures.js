// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

function record(id = 'decision-1', changes = {}) {
  return { version: 1, decisionId: id, sessionId: 'session-1', agentId: 'agent-1', toolName: 'Read',
    originalDecision: 'allow', effectiveDecision: 'allow', mode: 'enforce', layer: 'policy', ruleId: null,
    policyPointer: null, policyRevision: 'revision-1', policyDigest: 'a'.repeat(64), inputDigest: 'b'.repeat(64),
    occurredAt: '2026-09-25T00:00:00.000Z', reasonCodes: [], ...changes };
}
function root(t, prefix = 'receipts-') {
  const folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  fs.chmodSync(folder, 0o700);
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  return folder;
}
function files(folder) {
  return fs.readdirSync(path.join(folder, 'receipts')).sort().map(key => ({ key, raw: fs.readFileSync(path.join(folder, 'receipts', key)) }));
}
function lines(folder) {
  return files(folder).flatMap(file => file.raw.toString('utf8').trimEnd().split('\n').map((line, ordinal) =>
    ({ key: file.key, ordinal, raw: Buffer.from(`${line}\n`), outer: JSON.parse(line) })));
}
async function enrolled(t, receipts) {
  const folder = root(t);
  const authority = await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const writer = receipts.createWriter(authority);
  t.after(() => writer.close());
  return { folder, authority, writer };
}
module.exports = { record, root, files, lines, enrolled };
