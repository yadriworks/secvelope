// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Exercise Secvelope's Claude Code entry point with two synthetic PreToolUse
// payloads. Neither a Claude session nor a real project is opened.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../../packages/cli/bin/secvelope.cjs', import.meta.url));
const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hook-demo-')));
const session = randomUUID();
const project = path.join(base, 'project');
const home = path.join(base, 'home');
const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([name]) =>
    /^(SystemRoot|WINDIR|TMP|TEMP|TMPDIR)$/i.test(name))),
  HOME: home, USERPROFILE: home, PATH: path.dirname(process.execPath),
};
function call(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args, '--project', project], {
    cwd:project, env, input, encoding:'utf8', timeout:30000,
  });
}
function verify() {
  const result = call(['verify','--json']);
  assert.equal(result.status,0);
  const report = JSON.parse(result.stdout);
  assert.ok(report.valid && report.signaturesVerified && report.chainVerified);
  return report.recordCount;
}
function check(name) {
  return call(['gate','--agent','claude'], JSON.stringify({
    session_id:session, transcript_path:path.join(project,'demo.jsonl'), cwd:project, permission_mode:'default',
    hook_event_name:'PreToolUse', tool_name:'Read', tool_input:{file_path:path.join(project,name)},
    tool_use_id:'toolu_01' + randomUUID().replaceAll('-','').slice(0,22),
  }));
}
try {
  fs.mkdirSync(project);
  fs.mkdirSync(home);
  fs.writeFileSync(path.join(project,'README.md'),'Demo project\n');
  fs.writeFileSync(path.join(project,'.env'),'FICTIONAL=unused\n',{mode:0o600});
  const init = call(['init','--template','claude-code','--mode','enforce','--no-hooks','--json']);
  assert.equal(init.status,0);
  const before = verify();
  console.log('Claude Code hook replay · synthetic requests');
  const normal = check('README.md');
  assert.equal(normal.status,0);
  assert.equal(normal.stdout,'');
  console.log('ALLOW  Read README.md');
  const secret = check('.env');
  assert.equal(secret.status,2);
  const outcome = JSON.parse(secret.stdout).hookSpecificOutput;
  assert.equal(outcome.permissionDecision,'deny');
  assert.match(outcome.permissionDecisionReason,/PATH_READDENY/);
  console.log('DENY   Read .env   PATH_READDENY');
  assert.equal(verify() - before,2);
  console.log('PASS   Two additional signed decisions verified offline.');
} finally {
  call(['stop','--json']);
  fs.rmSync(base,{recursive:true,force:true,maxRetries:5});
}
