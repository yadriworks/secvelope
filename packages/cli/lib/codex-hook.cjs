#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Codex PreToolUse adapter. Codex runs a tool when its hook fails, so every
// error, unknown tool and unreadable input here is an explicit deny.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const CLI = path.join(__dirname, '..', 'bin', 'secvelope.cjs');
const HARMLESS = new Set(['update_plan']);

function deny(reason) {
  const text = String(reason).replace(/\s+/g, ' ').trim().slice(0, 600);
  process.stderr.write(text + '\n');
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: text } }));
}
// Leave path components intact for the gate's physical filesystem checks.
function anchored(cwd, value) {
  if (!value || value !== value.trim() || value.includes('\0')) throw Error('invalid path');
  return path.isAbsolute(value) ? value : cwd + path.sep + value;
}
function patchCalls(patch, cwd) {
  const calls = [];
  let current = null;
  const lines = patch.trim().split(/\r?\n/);
  if (lines.shift() !== '*** Begin Patch' || lines.pop() !== '*** End Patch') throw Error('incomplete patch');
  for (const line of lines) {
    const header = /^\*\*\* (Add File|Update File|Delete File|Move to): (.+)$/.exec(line);
    if (header) {
      current = { tool: 'write', path: anchored(cwd, header[2]), content: '' };
      calls.push(current);
    } else if (/^\s*\*\*\*/.test(line) && line !== '*** End of File') throw Error('unrecognised patch directive');
    else if (current && line.startsWith('+')) current.content += line.slice(1) + '\n';
  }
  if (!calls.length) throw Error('the patch names no file');
  return calls;
}
function callsFor(event) {
  const { tool_name: name, tool_input: input, cwd } = event;
  if (typeof name !== 'string' || typeof cwd !== 'string' || !path.isAbsolute(cwd)) throw Error('incomplete hook input');
  if (HARMLESS.has(name)) return [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw Error('incomplete tool input');
  if (name === 'Bash' || name === 'apply_patch') {
    if (typeof input.command !== 'string' || !input.command) throw Error('no command to check');
    if (name === 'apply_patch') return patchCalls(input.command, cwd);
    if (input.workdir !== undefined && typeof input.workdir !== 'string') throw Error('unreadable working directory');
    return [{ tool: 'shell', command: input.command, cwd: input.workdir ? anchored(cwd, input.workdir) : cwd }];
  }
  if (name === 'view_image' && typeof input.path === 'string') return [{ tool: 'read', path: anchored(cwd, input.path) }];
  if (name.startsWith('mcp__')) return [{ tool: name, arguments: input }];
  throw Error('tool ' + name.slice(0, 40) + ' has no Secvelope rule');
}
function decide(raw, project) {
  const event = JSON.parse(raw);
  if (event.hook_event_name !== 'PreToolUse') throw Error('unexpected hook event');
  // Leave time to emit a denial before the hook timeout, even for a large patch.
  const deadline = Date.now() + 50000;
  for (const call of callsFor(event)) {
    const timeout = Math.min(20000, deadline - Date.now());
    if (timeout <= 0) return 'Secvelope could not check every file in time. Split the patch into smaller changes.';
    const result = spawnSync(process.execPath, [CLI, 'check', '--agent', 'codex', '--project', project, '--json'],
      { input: JSON.stringify(call), encoding: 'utf8', cwd: project, timeout, killSignal: 'SIGKILL' });
    if (result.status !== 0) return result.stderr?.trim() || 'Secvelope could not approve this call.';
    const answer = JSON.parse(result.stdout);
    if (answer.decision !== 'allow' || !answer.receipt) return 'Secvelope returned no signed allow decision.';
  }
  return null;
}
function install(project) {
  if (process.platform === 'win32') throw Error('a POSIX shell is required');
  const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
  const dir = path.join(project, '.codex'), file = path.join(dir, 'hooks.json');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!fs.lstatSync(dir).isDirectory()) throw Error('the .codex directory cannot be a link');
  const command = [process.execPath, __filename, '--project', project].map(quote).join(' ') + ' || exit 2';
  fs.writeFileSync(file, JSON.stringify({ hooks: { PreToolUse: [{ matcher: '.*', hooks: [{ type: 'command', command, timeout: 60, statusMessage: 'Checking with Secvelope' }] }] } }, null, 2) + '\n', { flag: 'wx' });
  return { action: 'installed', file, next: 'In Codex, run /hooks, review the Secvelope hook and trust it before use.' };
}
function main(argv) {
  const at = argv.indexOf('--project');
  const project = fs.realpathSync(at >= 0 && argv.at(at + 1) ? argv.at(at + 1) : process.cwd());
  const reason = decide(fs.readFileSync(0, 'utf8'), project);
  if (reason) deny(reason);
}
if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch { deny('Secvelope could not validate this tool call. Check the hook input and project setup.'); }
}
module.exports = { patchCalls, callsFor, install };
