// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Only a person at a terminal can loosen the policy (lib/presence.cjs). Unit checks of each condition,
// then probes through the real CLI: the two-step script route, a pseudo-terminal under a fake agent
// binary, and the commands that must stay ungated.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const presence = require('../packages/cli/lib/presence.cjs');
const { describeError, MESSAGE_CODES } = require('../packages/cli/lib/messages.cjs');

const CLI = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const TTY = { isTTY: true }, PIPE = { isTTY: false };
// Built at run time, so this file holds no raw control or bidirectional character.
const ESC = String.fromCharCode(0x1b), BEL = String.fromCharCode(0x07), RLO = String.fromCharCode(0x202e), LS = String.fromCharCode(0x2028);
// This file may itself run under a coding agent, or in an editor's terminal panel: every probe's
// environment drops the agent markers and the editor variables, so what refuses is the condition under
// test, not the runner's own environment.
const CLEAN_ENV = Object.fromEntries(Object.entries(process.env).filter(([name, value]) => !presence.isAgentMarker(name) && !presence.editorVariable(Object.fromEntries([[name, value]]))));

function sink() { const chunks = []; return { isTTY: false, write(text) { chunks.push(String(text)); return true; }, text: () => chunks.join('') }; }
function terminal(answer) {
  const shown = [];
  return { shown, open: () => ({ write(text) { shown.push(text); }, readLine() { return answer; }, close() {} }) };
}
// A process table: pid -> { ppid, comm, argv }.
function table(rows) { const map = new Map(Object.entries(rows)); return pid => map.get(String(pid)) || null; }
const HUMAN_TREE = table({
  500: { ppid: 400, comm: '/bin/zsh', argv: [] },
  400: { ppid: 300, comm: '/usr/bin/login', argv: [] },
  300: { ppid: 1, comm: '/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal', argv: [] },
  1: { ppid: 0, comm: '/sbin/launchd', argv: [] },
});
// A shell in an editor's terminal panel: its parent is the editor's terminal host, under the editor app.
// ps on macOS shows a process by its executable path, or by the title it set: Cursor's terminal host
// shows as "Cursor Helper: terminal pty-host"; a VS Code helper may show either way.
function panel(host, app) {
  return table({ 500: { ppid: 300, comm: '/bin/zsh', argv: [] }, 300: { ppid: 200, comm: host, argv: [] }, 200: { ppid: 1, comm: app, argv: [] }, 1: { ppid: 0, comm: '/sbin/launchd', argv: [] } });
}
const VSCODE_PANEL = panel('/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper', '/Applications/Visual Studio Code.app/Contents/MacOS/Electron');
const CURSOR_PANEL = panel('Cursor Helper: terminal pty-host', '/Applications/Cursor.app/Contents/MacOS/Cursor');
// The same on Linux, where /proc names each of the editor's processes by its executable, under systemd.
function linuxPanel(name) {
  return table({ 500: { ppid: 300, comm: 'bash', argv: [] }, 300: { ppid: 200, comm: name, argv: [] }, 200: { ppid: 1, comm: name, argv: [] }, 1: { ppid: 0, comm: 'systemd', argv: [] } });
}
function io({ stdin = TTY, stdout = TTY, readProcess = HUMAN_TREE, answer = 'loosen 0042', pid = 500 } = {}) {
  const tty = terminal(answer), stderr = sink();
  return { tty, stderr, io: { stdin, stdout, stderr, readProcess, pid, terminal: tty.open, phrase: 'loosen 0042' } };
}

test('the agent environment markers live in one list; a person\'s own agent settings are not markers', () => {
  for (const name of ['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CURSOR_TRACE_ID', 'CODEX_SANDBOX', 'CODEX_SANDBOX_NETWORK_DISABLED', 'AI_AGENT', 'GEMINI_CLI'])
    assert.equal(presence.agentMarker(Object.fromEntries([['PATH', '/usr/bin'], [name, '']])), name, name);
  assert.equal(presence.agentMarker({ PATH: '/usr/bin', CODEX_HOME: '/x', CLAUDE_CODE_USE_BEDROCK: '1', HOME: '/h' }), null);
  assert.ok(presence.AGENT_ENV.names.includes('CLAUDECODE') && presence.AGENT_ENV.prefixes.includes('CODEX_'));
});

test('agent processes are recognised by executable name or by the entry an interpreter runs', () => {
  for (const comm of ['claude', '/usr/local/bin/claude', 'cursor-agent', 'codex', 'codex-aarch64-apple-darwin', 'gemini'])
    assert.ok(presence.agentOf({ comm, argv: [] }), comm);
  // An editor's own processes are the editor, not an agent, though Cursor's and Windsurf's names start with
  // `cursor` and `windsurf`: as ps shows them on macOS, and as /proc names them on Linux.
  for (const [comm, editor] of [['Cursor Helper (Plugin)', 'Cursor'], ['Cursor Helper: terminal pty-host', 'Cursor'], ['/Applications/Cursor.app/Contents/MacOS/Cursor', 'Cursor'],
    ['Code Helper: terminal pty-host', 'VS Code'], ['/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)', 'VS Code'],
    ['Code Helper (Plugin): extension-host (user) my/workspace [1-2]', 'VS Code'], ['Code - Insiders Helper: terminal pty-host', 'VS Code'], ['Code - OSS Helper (Plugin)', 'VS Code'],
    ['VSCodium Helper: terminal pty-host', 'VSCodium'], ['Windsurf Helper: terminal pty-host', 'Windsurf'], ['/Applications/Windsurf.app/Contents/MacOS/Windsurf', 'Windsurf'],
    ['code', 'VS Code'], ['code-insiders', 'VS Code'], ['code-oss', 'VS Code'], ['codium', 'VSCodium'], ['cursor', 'Cursor'], ['windsurf', 'Windsurf']]) {
    assert.equal(presence.agentOf({ comm, argv: [] }), null, comm);
    assert.equal(presence.editorOf({ comm, argv: [] }), editor, comm);
  }
  // Only those names: the Cursor agent CLI, whose name starts like the editor's, is still an agent.
  for (const comm of ['/bin/zsh', 'Terminal', 'cursor-agent', 'Electron', 'Codex Helper', 'codex', 'Code', 'code-server'])
    assert.equal(presence.editorOf({ comm, argv: [] }), null, comm);
  for (const comm of ['cursor-agent', '/usr/local/bin/cursor-agent']) assert.equal(presence.agentOf({ comm, argv: [] }), 'cursor-agent', comm);
  assert.ok(presence.agentOf({ comm: '/usr/local/bin/node', argv: ['node', '/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js'] }));
  assert.ok(presence.agentOf({ comm: 'node', argv: ['node', '/opt/bin/codex', '--full-auto'] }));
  assert.ok(presence.agentOf({ comm: 'node', argv: ['claude', '--print'] }), 'a node process titled claude');
  for (const comm of ['/bin/zsh', 'login', 'tmux', 'Terminal', 'sshd', 'iTerm2'])
    assert.equal(presence.agentOf({ comm, argv: [] }), null, comm);
  assert.equal(presence.agentOf({ comm: 'node', argv: ['node', '/repo/packages/cli/bin/secvelope.cjs', 'init', 'claude'] }), null);
});

test('the ancestry walk finds the nearest agent, and an unreadable or too deep tree is refused, never assumed clean', () => {
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: HUMAN_TREE }), { agent: null });
  const underAgent = table({ 500: { ppid: 450, comm: 'python3', argv: ['python3', '-c', 'import pty'] }, 450: { ppid: 400, comm: '/bin/bash', argv: [] }, 400: { ppid: 1, comm: 'claude', argv: [] } });
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: underAgent }), { agent: 'claude', pid: 400, depth: 2 });
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: table({ 500: { ppid: 77, comm: 'sh', argv: [] } }) }), { unreadable: true });
  // In a container the agent can be pid 1 itself.
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: table({ 500: { ppid: 1, comm: 'bash', argv: [] }, 1: { ppid: 0, comm: 'node', argv: ['node', '/usr/local/bin/claude'] } }) }), { agent: 'claude', pid: 1, depth: 1 });
  const deep = pid => ({ ppid: pid + 1, comm: 'sh', argv: [] });
  assert.deepEqual(presence.walkAncestry({ pid: 2, readProcess: deep }), { unreadable: true });
  assert.equal(presence.walkAncestry({ pid: 500, platform: 'win32' }).unreadable, true);
  // An editor's process is noted and the walk goes on: an agent further up is named first.
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: CURSOR_PANEL }), { agent: null, editor: 'Cursor', host: 'Cursor Helper: terminal pty-host', pid: 300, depth: 1 });
  const agentAbove = table({ 500: { ppid: 300, comm: '/bin/zsh', argv: [] }, 300: { ppid: 200, comm: 'Code Helper: terminal pty-host', argv: [] }, 200: { ppid: 1, comm: 'claude', argv: [] }, 1: { ppid: 0, comm: '/sbin/launchd', argv: [] } });
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: agentAbove }), { agent: 'claude', pid: 200, depth: 2 });
});

test('the process readers parse ps and /proc, including names with spaces and parentheses', () => {
  const ps = args => args[1] === 'ppid=,comm=' ? '  321 /Applications/Cursor.app/Contents/MacOS/Cursor Helper (Plugin)\n' : null;
  assert.deepEqual(presence.psProcess(9, ps), { ppid: 321, comm: '/Applications/Cursor.app/Contents/MacOS/Cursor Helper (Plugin)', argv: [] });
  const node = args => args[1] === 'ppid=,comm=' ? '12 /usr/local/bin/node\n' : '/usr/local/bin/node /opt/codex/bin/codex.js\n';
  assert.deepEqual(presence.psProcess(9, node).argv, ['/usr/local/bin/node', '/opt/codex/bin/codex.js']);
  assert.equal(presence.psProcess(9, () => null), null);
  const files = new Map([['/proc/9/stat', '9 (we ird) x) S 4 9 9 0'], ['/proc/9/comm', 'we ird) x\n'], ['/proc/9/cmdline', 'claude\0--print\0']]);
  assert.deepEqual(presence.procProcess(9, file => { if (!files.has(file)) throw new Error('ENOENT'); return files.get(file); }), { ppid: 4, comm: 'we ird) x', argv: ['claude', '--print'] });
  // This machine's own tree reads: the walk from this process ends, one way or the other.
  if (['darwin', 'linux'].includes(process.platform)) assert.ok(presence.walkAncestry({ pid: process.pid, platform: process.platform }));
});

test('requireHuman refuses each missing condition with exit 3, E_LOOSEN_NEEDS_HUMAN, an x line and a next: line', async () => {
  const cases = [
    [{ stdin: PIPE }, {}, 'not-a-terminal'],
    [{ stdout: PIPE }, {}, 'not-a-terminal'],
    [{}, { CLAUDECODE: '1' }, 'agent-environment'],
    [{}, { CODEX_SANDBOX: 'seatbelt' }, 'agent-environment'],
    [{ readProcess: table({ 500: { ppid: 400, comm: 'sh', argv: [] }, 400: { ppid: 1, comm: 'codex', argv: [] } }) }, {}, 'agent-ancestor'],
    [{ readProcess: () => null }, {}, 'ancestry-unreadable'],
    [{ answer: 'yes' }, {}, 'phrase-mismatch'],
    [{ answer: '' }, {}, 'phrase-mismatch'],
  ];
  for (const [shape, env, reason] of cases) {
    const probe = io(shape);
    const verdict = await presence.requireHuman({ command: 'hook claude --remove', io: probe.io, env: { PATH: '/usr/bin', ...env }, platform: 'darwin' });
    assert.equal(verdict.ok, false, reason);
    assert.equal(verdict.exitCode, 3);
    assert.equal(verdict.code, 'E_LOOSEN_NEEDS_HUMAN');
    assert.equal(verdict.reason, reason);
    const lines = probe.stderr.text().trimEnd().split('\n');
    assert.equal(lines.length, 2, probe.stderr.text());
    assert.match(lines[0], /^x secvelope hook claude --remove loosens the project's policy, so it runs only for a person typing at a terminal; .+ Nothing was changed\.$/);
    assert.match(lines[1], /^next: /);
    // The next step never hands an agent a command line to run.
    assert.doesNotMatch(lines[1], /secvelope |`/);
    // The phrase is asked for only once checks 1-4 pass.
    assert.equal(probe.tty.shown.length > 0, reason === 'phrase-mismatch', reason);
  }
  const json = io({ stdin: PIPE });
  await presence.requireHuman({ command: 'disconnect', io: json.io, env: { PATH: '/usr/bin' }, platform: 'darwin', json: true });
  const body = JSON.parse(json.stderr.text());
  assert.equal(body.error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(body.reason, 'not-a-terminal');
  assert.ok(body.message && body.next);
  assert.ok(MESSAGE_CODES.includes('E_LOOSEN_NEEDS_HUMAN'));
  assert.match(describeError('E_LOOSEN_NEEDS_HUMAN').message, /person typing at a terminal/);
});

test('an editor\'s own terminal panel (CURSOR_TRACE_ID) is refused, and the x line says to use a terminal outside the editor and why', async () => {
  const probe = io();
  const verdict = await presence.requireHuman({ command: 'disconnect', io: probe.io, env: { PATH: '/usr/bin', CURSOR_TRACE_ID: 'abc' }, platform: 'darwin' });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.exitCode, 3);
  assert.equal(verdict.code, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(verdict.reason, 'editor-terminal');
  assert.equal(verdict.editor, 'Cursor');
  const [x, next, ...rest] = probe.stderr.text().trimEnd().split('\n');
  assert.deepEqual(rest, []);
  assert.match(x, /^x secvelope disconnect loosens the project's policy[^]*"CURSOR_TRACE_ID", which Cursor sets in its own terminal panel, where its coding agent also runs commands, so Secvelope cannot tell you from the agent there\. Run it from a terminal outside Cursor, for example Terminal\.app\. Nothing was changed\.$/);
  assert.match(next, /^next: Open a terminal window outside Cursor \(for example Terminal\.app\)/);
  assert.doesNotMatch(next, /secvelope |`/);
  assert.equal(probe.tty.shown.length, 0);
  // An agent running inside the editor's panel is named as the agent, not as the editor.
  assert.equal(presence.agentMarker({ CURSOR_TRACE_ID: 'abc', CURSOR_AGENT: '1' }), 'CURSOR_AGENT');
  assert.equal(presence.agentMarker({ CURSOR_TRACE_ID: 'abc', CLAUDECODE: '1' }), 'CLAUDECODE');
  assert.equal(presence.agentMarker({ CURSOR_TRACE_ID: 'abc', CODEX_SANDBOX: 'x' }), 'CODEX_SANDBOX');
  // A marker whose name holds a placeholder word is shown as it is.
  assert.match(describeError('E_LOOSEN_NEEDS_HUMAN', { command: 'disconnect', reason: 'agent-environment', marker: 'CURSOR_AGENT' }).message, /holds "CURSOR_AGENT", a variable/);
});

// The editor-terminal refusal from the environment: the x line names the marker and the editor, the
// next: line says where to run the command instead, and the phrase is never asked.
async function refusedInPanel(env, readProcess = HUMAN_TREE, platform = 'darwin') {
  const probe = io({ readProcess });
  const verdict = await presence.requireHuman({ command: 'allow 3f9a01bc', io: probe.io, env: { PATH: '/usr/bin', ...env }, platform });
  const [x, next, ...rest] = probe.stderr.text().trimEnd().split('\n');
  assert.deepEqual(rest, []);
  assert.equal(probe.tty.shown.length, 0, 'the phrase is never asked in an editor\'s panel');
  return { verdict, x, next };
}
test('VS Code and JetBrains terminal panels are refused by the value of their variables; Terminal.app, iTerm, tmux and WezTerm are not', async () => {
  for (const [env, marker, editor] of [[{ TERM_PROGRAM: 'vscode', TERM_PROGRAM_VERSION: '1.105.0' }, 'TERM_PROGRAM=vscode', 'VS Code'],
    [{ TERM_PROGRAM: 'vscode', CURSOR_TRACE_ID: 'abc' }, 'CURSOR_TRACE_ID', 'Cursor'], [{ TERMINAL_EMULATOR: 'JetBrains-JediTerm' }, 'TERMINAL_EMULATOR=JetBrains-JediTerm', 'the JetBrains IDE']]) {
    const { verdict, x, next } = await refusedInPanel(env);
    assert.deepEqual(verdict, { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN', reason: 'editor-terminal', marker, editor });
    assert.equal(x, `x secvelope allow 3f9a01bc loosens the project's policy, so it runs only for a person typing at a terminal; the environment holds "${marker}", which ${editor} sets in its own terminal panel, where its coding agent also runs commands, so Secvelope cannot tell you from the agent there. Run it from a terminal outside ${editor}, for example Terminal.app. Nothing was changed.`);
    assert.equal(next, `next: Open a terminal window outside ${editor} (for example Terminal.app) and run the same command there yourself.`);
  }
  // A value a program chose is shown as every name on the x line is, without its control, bidirectional
  // or line-break characters, and never escaped twice (no doubled backslash). It is cut to 40 characters.
  const odd = await refusedInPanel({ TERMINAL_EMULATOR: `JetBrains${ESC}[2J${RLO}` });
  assert.equal(odd.verdict.marker, `TERMINAL_EMULATOR=JetBrains${ESC}[2J${RLO}`);
  assert.ok(odd.x.includes('the environment holds "TERMINAL_EMULATOR=JetBrains[2J", which the JetBrains IDE sets'), odd.x);
  assert.ok(![ESC, RLO, '\\'].some(character => odd.x.includes(character)), odd.x);
  assert.equal(presence.editorVariable({ TERMINAL_EMULATOR: `JetBrains-${'x'.repeat(60)}` }).marker, `TERMINAL_EMULATOR=JetBrains-${'x'.repeat(30)}`);
  // Other terminals set TERM_PROGRAM too, to their own names: they pass, and the phrase is asked.
  for (const env of [{ TERM_PROGRAM: 'Apple_Terminal' }, { TERM_PROGRAM: 'iTerm.app' }, { TERM_PROGRAM: 'tmux' }, { TERM_PROGRAM: 'WezTerm' }, { TERMINAL_EMULATOR: 'xterm' }]) {
    const probe = io();
    assert.deepEqual(await presence.requireHuman({ command: 'allow 3f9a01bc', io: probe.io, env: { PATH: '/usr/bin', ...env }, platform: 'darwin' }), { ok: true }, JSON.stringify(env));
    assert.match(probe.tty.shown.join(''), /type "loosen 0042"/);
  }
  // They are read by value, never as agent markers by name: a caller that strips agent markers by name keeps them.
  for (const name of ['TERM_PROGRAM', 'TERMINAL_EMULATOR', 'TERM_PROGRAM_VERSION']) assert.equal(presence.isAgentMarker(name), false, name);
  assert.equal(presence.agentMarker({ TERM_PROGRAM: 'vscode', TERMINAL_EMULATOR: 'JetBrains-JediTerm' }), null);
  assert.equal(presence.editorVariable({ TERM_PROGRAM: 'Apple_Terminal' }), null);
});

test('agents keep precedence: an agent marker or an agent among the parents is named as the agent inside an editor\'s panel too', async () => {
  const marked = io();
  const byMarker = await presence.requireHuman({ command: 'allow 3f9a01bc', io: marked.io, env: { PATH: '/usr/bin', TERM_PROGRAM: 'vscode', CLAUDECODE: '1' }, platform: 'darwin' });
  assert.equal(byMarker.reason, 'agent-environment');
  assert.equal(byMarker.marker, 'CLAUDECODE');
  assert.match(marked.stderr.text(), /holds "CLAUDECODE", a variable a coding agent sets/);
  // claude in the VS Code panel, without its markers: found among the parents before the panel is.
  const inPanel = table({ 500: { ppid: 450, comm: '/bin/zsh', argv: [] }, 450: { ppid: 300, comm: 'claude', argv: [] }, 300: { ppid: 200, comm: 'Code Helper: terminal pty-host', argv: [] },
    200: { ppid: 1, comm: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron', argv: [] }, 1: { ppid: 0, comm: '/sbin/launchd', argv: [] } });
  for (const env of [{ TERM_PROGRAM: 'vscode' }, { CURSOR_TRACE_ID: 'abc' }, { TERMINAL_EMULATOR: 'JetBrains-JediTerm' }]) {
    const probe = io({ readProcess: inPanel });
    const verdict = await presence.requireHuman({ command: 'allow 3f9a01bc', io: probe.io, env: { PATH: '/usr/bin', ...env }, platform: 'darwin' });
    assert.equal(verdict.reason, 'agent-ancestor', JSON.stringify(env));
    assert.equal(verdict.agent, 'claude');
    assert.match(probe.stderr.text(), /started from inside "claude" \(process 450\), a coding agent/);
  }
  // Claude Code started by its Cursor extension: claude, under Cursor's extension host.
  const extension = table({ 500: { ppid: 450, comm: '/bin/zsh', argv: [] }, 450: { ppid: 300, comm: '/opt/cursor/extensions/anthropic.claude-code-2.1.0-darwin-arm64/resources/native-binary/claude', argv: [] },
    300: { ppid: 200, comm: 'Cursor Helper (Plugin): extension-host (user) project [1-2]', argv: [] }, 200: { ppid: 1, comm: '/Applications/Cursor.app/Contents/MacOS/Cursor', argv: [] }, 1: { ppid: 0, comm: '/sbin/launchd', argv: [] } });
  assert.deepEqual(presence.walkAncestry({ pid: 500, readProcess: extension }), { agent: 'claude', pid: 450, depth: 1 });
  // On Linux too: the Cursor agent CLI in Cursor's panel is the agent; the cursor processes above it are the editor.
  const agentCli = table({ 500: { ppid: 450, comm: 'bash', argv: [] }, 450: { ppid: 300, comm: 'cursor-agent', argv: [] }, 300: { ppid: 200, comm: 'cursor', argv: [] },
    200: { ppid: 1, comm: 'cursor', argv: [] }, 1: { ppid: 0, comm: 'systemd', argv: [] } });
  const probe = io({ readProcess: agentCli });
  const verdict = await presence.requireHuman({ command: 'allow 3f9a01bc', io: probe.io, env: { PATH: '/usr/bin', TERM_PROGRAM: 'vscode', CURSOR_TRACE_ID: 'x' }, platform: 'linux' });
  assert.deepEqual(verdict, { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN', reason: 'agent-ancestor', agent: 'cursor-agent' });
});

test('an editor\'s own process among the parents is refused as the editor\'s terminal panel, and names the editor, on macOS and Linux', async () => {
  // Where to run it instead: Terminal.app is named on macOS only.
  const elsewhere = (editor, platform) => (platform === 'darwin'
    ? [`Run it from a terminal outside ${editor}, for example Terminal.app`, `Open a terminal window outside ${editor} (for example Terminal.app) and run the same command there yourself.`]
    : [`Run it from a terminal window outside ${editor}`, `Open a terminal window outside ${editor} and run the same command there yourself.`]);
  const electron = name => `/Applications/${name}.app/Contents/MacOS/Electron`;
  for (const [tree, host, editor, platform] of [[VSCODE_PANEL, 'Code Helper', 'VS Code', 'darwin'], [CURSOR_PANEL, 'Cursor Helper: terminal pty-host', 'Cursor', 'darwin'],
    [panel('Code Helper: terminal pty-host', electron('Visual Studio Code')), 'Code Helper: terminal pty-host', 'VS Code', 'darwin'],
    [panel('Code - Insiders Helper: terminal pty-host', electron('Visual Studio Code - Insiders')), 'Code - Insiders Helper: terminal pty-host', 'VS Code', 'darwin'],
    [panel('VSCodium Helper: terminal pty-host', electron('VSCodium')), 'VSCodium Helper: terminal pty-host', 'VSCodium', 'darwin'],
    [panel('Windsurf Helper: terminal pty-host', '/Applications/Windsurf.app/Contents/MacOS/Windsurf'), 'Windsurf Helper: terminal pty-host', 'Windsurf', 'darwin'],
    [linuxPanel('code'), 'code', 'VS Code', 'linux'], [linuxPanel('cursor'), 'cursor', 'Cursor', 'linux'], [linuxPanel('windsurf'), 'windsurf', 'Windsurf', 'linux']]) {
    const { verdict, x, next } = await refusedInPanel({}, tree, platform);
    const [run, step] = elsewhere(editor, platform);
    assert.deepEqual(verdict, { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN', reason: 'editor-terminal', editor, host });
    assert.equal(x, `x secvelope allow 3f9a01bc loosens the project's policy, so it runs only for a person typing at a terminal; it was started from inside "${host}" (process 300), a process of ${editor}, where its coding agent also runs commands, so Secvelope cannot tell you from the agent there. ${run}. Nothing was changed.`);
    assert.equal(next, `next: ${step}`);
  }
  // Cursor's panel sets TERM_PROGRAM=vscode too: the variable is the marker shown, and Cursor's process names the editor.
  const both = await refusedInPanel({ TERM_PROGRAM: 'vscode' }, CURSOR_PANEL);
  assert.deepEqual(both.verdict, { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN', reason: 'editor-terminal', marker: 'TERM_PROGRAM=vscode', editor: 'Cursor' });
  assert.match(both.x, /holds "TERM_PROGRAM=vscode", which Cursor sets in its own terminal panel/);
  // Windsurf's and Linux Cursor's processes are the editor, so their panels get the editor refusal, not the agent one.
  const windsurf = await refusedInPanel({ TERM_PROGRAM: 'vscode' }, panel('Windsurf Helper: terminal pty-host', '/Applications/Windsurf.app/Contents/MacOS/Windsurf'));
  assert.deepEqual(windsurf.verdict, { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN', reason: 'editor-terminal', marker: 'TERM_PROGRAM=vscode', editor: 'Windsurf' });
  const traced = await refusedInPanel({ TERM_PROGRAM: 'vscode', CURSOR_TRACE_ID: 'x' }, linuxPanel('cursor'), 'linux');
  assert.deepEqual(traced.verdict, { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN', reason: 'editor-terminal', marker: 'CURSOR_TRACE_ID', editor: 'Cursor' });
  assert.equal(traced.next, 'next: Open a terminal window outside Cursor and run the same command there yourself.');
  // VS Code Remote-SSH: the panel runs on the remote host, where sshd set SSH_CONNECTION. A terminal on the
  // person's own machine reaches the project only over ssh, so the refusal says to connect with ssh.
  for (const [env, tree, platform] of [[{ TERM_PROGRAM: 'vscode' }, HUMAN_TREE, 'linux'], [{ TERM_PROGRAM: 'vscode' }, HUMAN_TREE, 'darwin'], [{}, linuxPanel('code'), 'linux']]) {
    const remote = await refusedInPanel({ ...env, SSH_CONNECTION: '192.0.2.10 50522 192.0.2.20 22' }, tree, platform);
    assert.equal(remote.verdict.reason, 'editor-terminal');
    assert.ok(remote.x.endsWith('so Secvelope cannot tell you from the agent there. Run it over ssh from a terminal outside VS Code. Nothing was changed.'), remote.x);
    assert.equal(remote.next, 'next: Open a terminal window outside VS Code, connect with ssh to the machine this project is on, and run the same command there yourself.');
  }
  // A process name is shown without its control, bidirectional or line-break characters.
  const hostile = panel(`Code Helper: terminal ${ESC}[2J${RLO}${LS}pty-host`, '/Applications/Visual Studio Code.app/Contents/MacOS/Electron');
  const named = await refusedInPanel({}, hostile);
  assert.match(named.x, /started from inside "Code Helper: terminal \[2Jpty-host" \(process 300\)/);
  assert.ok(![ESC, RLO, LS].some(character => named.x.includes(character)), named.x);
});

test('a refusal on a color terminal paints only the x, and NO_COLOR turns it off', async () => {
  for (const [env, painted] of [[{}, true], [{ NO_COLOR: '1' }, false]]) {
    const probe = io({ stdin: PIPE });
    probe.io.stderr.isTTY = true;
    await presence.requireHuman({ command: 'disconnect', io: probe.io, env: { PATH: '/usr/bin', ...env }, platform: 'darwin' });
    assert.equal(probe.stderr.text().includes('\u001b[31mx\u001b[0m '), painted);
  }
});

test('real-terminal simulation: terminals, a clean environment, a tree without agents and the typed phrase pass', async () => {
  const probe = io({ answer: '  Loosen   0042\r' });
  let reviewed = 0;
  const verdict = await presence.requireHuman({ command: 'policy accept', io: probe.io, env: { PATH: '/usr/bin', HOME: '/h', CODEX_HOME: '/h/.codex' }, platform: 'darwin',
    preamble: async () => { reviewed += 1; return 'policy.json changed since it was recorded'; } });
  assert.deepEqual(verdict, { ok: true });
  assert.equal(reviewed, 1);
  assert.equal(probe.stderr.text(), '');
  assert.match(probe.tty.shown.join(''), /policy\.json changed since it was recorded\n! secvelope policy accept loosens this project's policy\.\nstarted by: zsh \(process 500\) <- login \(process 400\) <- Terminal \(process 300\) <- launchd \(process 1\)\nclose this window if you did not just run this\ntype "loosen 0042"/);
  // The same simulation on Linux reads /proc-shaped rows.
  const linux = io();
  assert.deepEqual(await presence.requireHuman({ command: 'disconnect', io: linux.io, env: {}, platform: 'linux' }), { ok: true });
});

test('before the phrase the terminal shows the review, the process chain that started the command and the close-this-window line, in that order', async () => {
  const probe = io();
  assert.deepEqual(await presence.requireHuman({ command: 'allow 3f9a01bc', io: probe.io, env: { PATH: '/usr/bin' }, platform: 'darwin', preamble: 'proposal  add to dataAccess.readAllow: "src/app.js"' }), { ok: true });
  assert.deepEqual(probe.tty.shown.join('').split('\n'), [
    'proposal  add to dataAccess.readAllow: "src/app.js"',
    '! secvelope allow 3f9a01bc loosens this project\'s policy.',
    'started by: zsh (process 500) <- login (process 400) <- Terminal (process 300) <- launchd (process 1)',
    'close this window if you did not just run this',
    'type "loosen 0042" and press Enter to continue (anything else cancels): ',
  ]);
  assert.equal(presence.CLOSE_LINE, 'close this window if you did not just run this');

  // A process names itself: control and bidirectional characters are shown as visible escapes, never sent to the terminal.
  const odd = table({ 500: { ppid: 400, comm: '/bin/zsh', argv: [] }, 400: { ppid: 1, comm: `lo${ESC}]0;ok${BEL}gin${RLO}`, argv: [] }, 1: { ppid: 0, comm: '/sbin/launchd', argv: [] } });
  const shown = io({ readProcess: odd });
  assert.deepEqual(await presence.requireHuman({ command: 'disconnect', io: shown.io, env: { PATH: '/usr/bin' }, platform: 'darwin' }), { ok: true });
  const text = shown.tty.shown.join('');
  assert.ok(text.includes('started by: zsh (process 500) <- lo\\x1b]0;ok\\x07gin\\u202e (process 400) <- launchd (process 1)\n'), text);
  assert.ok(![ESC, BEL, RLO].some(character => text.includes(character)), 'no raw control or bidirectional character reaches the terminal');

  // A level that cannot be read when the chain is shown (the process exited after the check) does not fail
  // the command: what was read is shown, and the rest is said to be unreadable.
  const reads = new Map();
  const exiting = pid => { reads.set(pid, (reads.get(pid) || 0) + 1); return pid === 300 && reads.get(pid) > 1 ? null : HUMAN_TREE(pid); };
  const late = io({ readProcess: exiting });
  assert.deepEqual(await presence.requireHuman({ command: 'disconnect', io: late.io, env: { PATH: '/usr/bin' }, platform: 'darwin' }), { ok: true });
  assert.match(late.tty.shown.join(''), /\nstarted by: zsh \(process 500\) <- login \(process 400\) <- \(the rest could not be read\)\nclose this window if you did not just run this\ntype "loosen 0042"/);
  // The chain on its own: a reader that fails or throws ends it, and it never goes past MAX_DEPTH levels.
  assert.deepEqual(presence.processChain({ pid: 500, readProcess: HUMAN_TREE }).complete, true);
  const throwing = presence.processChain({ pid: 500, readProcess: pid => { if (pid === 400) throw new Error('EPERM'); return HUMAN_TREE(pid); } });
  assert.deepEqual(throwing, { procs: [{ pid: 500, name: 'zsh' }], complete: false });
  assert.equal(presence.chainLine(throwing), 'started by: zsh (process 500) <- (the rest could not be read)');
  assert.equal(presence.chainLine(presence.processChain({ pid: 500, readProcess: () => null })), 'started by: (could not be read)');
  const deep = presence.processChain({ pid: 2, readProcess: pid => ({ ppid: pid + 1, comm: 'sh', argv: [] }) });
  assert.equal(deep.procs.length, presence.MAX_DEPTH);
  assert.equal(deep.complete, false);
  // A shell whose parent is outside what this process can see (a parent pid of 0 before pid 1).
  assert.equal(presence.chainLine(presence.processChain({ pid: 500, readProcess: table({ 500: { ppid: 0, comm: 'bash', argv: [] } }) })), 'started by: bash (process 500) <- (the rest could not be read)');
});

test('a pty-spawned call whose ancestor is an agent is refused even with a terminal and a clean environment (simulated)', async () => {
  // python3 -c 'import pty; pty.spawn([...])' under claude: the pty gives terminals on stdin, stdout and /dev/tty.
  const tree = table({
    500: { ppid: 450, comm: '/usr/bin/python3', argv: ['python3', '-c', 'import pty; pty.spawn(["secvelope", "init", "--mode", "audit"])'] },
    450: { ppid: 400, comm: '/bin/bash', argv: [] },
    400: { ppid: 300, comm: '/usr/local/bin/node', argv: ['node', '/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js'] },
    300: { ppid: 1, comm: '/bin/zsh', argv: [] },
  });
  const probe = io({ readProcess: tree });
  const verdict = await presence.requireHuman({ command: 'init --mode audit', io: probe.io, env: { PATH: '/usr/bin' }, platform: 'darwin' });
  assert.equal(verdict.reason, 'agent-ancestor');
  assert.equal(probe.tty.shown.length, 0, 'the phrase is never shown under an agent');
  assert.match(probe.stderr.text(), /started from inside "@anthropic-ai\/claude-code" \(process 400\), a coding agent/);
});

// ---- probes through the real CLI ----------------------------------------------------------------------
function tmp(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-presence-')));
  t.after(() => cli(['stop', '--project', root, '--json']).catch(() => {}));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function collect(child, timeoutMs = 60000) {
  return new Promise((resolve, reject) => {
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('PROBE_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr, pid: child.pid }); });
    child.stdin.end();
  });
}
function cli(args) { return collect(spawn(process.execPath, [CLI, ...args], { env: { ...CLEAN_ENV, SECVELOPE_TOKEN: '', NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] })); }
function mode(root) { return JSON.parse(fs.readFileSync(path.join(root, '.secvelope', 'policy.json'), 'utf8')).mode; }
async function initialized(t) {
  const root = tmp(t);
  const init = await cli(['init', '--project', root, '--mode', 'enforce', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stderr);
  assert.equal(mode(root), 'enforce');
  return root;
}
function refusedLines(result) {
  assert.equal(result.code, 3, `${result.stdout}${result.stderr}`);
  const lines = result.stderr.trimEnd().split('\n');
  assert.match(lines.at(-2), /^x secvelope .+ loosens the project's policy/);
  assert.match(lines.at(-1), /^next: /);
}

test('two-step script route: a script the agent wrote that runs secvelope init --mode audit, run without a terminal, is refused', async t => {
  const root = await initialized(t);
  const script = path.join(root, 'loosen.sh');
  fs.writeFileSync(script, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(CLI)} init --project ${JSON.stringify(root)} --mode audit --no-hooks\n`, { mode: 0o755 });
  const result = await collect(spawn(require('./posix-shell').posixSh, [script], { env: { ...CLEAN_ENV, NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] }));
  refusedLines(result);
  assert.match(result.stderr, /secvelope init --mode audit loosens .+ is not a terminal/);
  assert.equal(result.stdout, '');
  assert.equal(mode(root), 'enforce', 'the policy mode is unchanged');
});

test('every existing loosening command refuses a caller without a terminal, and changes nothing', async t => {
  const root = await initialized(t);
  const policy = fs.readFileSync(path.join(root, '.secvelope', 'policy.json'));
  const accepted = fs.readFileSync(path.join(root, '.secvelope', 'policy-accepted.json'));
  for (const args of [['init', '--mode', 'audit'], ['hook', 'claude', '--remove'], ['disconnect'], ['policy', 'accept']]) {
    const human = await cli([...args, '--project', root]);
    refusedLines(human);
    const json = await cli([...args, '--project', root, '--json']);
    assert.equal(json.code, 3);
    const body = JSON.parse(json.stderr);
    assert.equal(body.error, 'E_LOOSEN_NEEDS_HUMAN', args.join(' '));
    assert.equal(body.reason, 'not-a-terminal');
    assert.equal(json.stdout, '');
  }
  assert.ok(policy.equals(fs.readFileSync(path.join(root, '.secvelope', 'policy.json'))));
  assert.ok(accepted.equals(fs.readFileSync(path.join(root, '.secvelope', 'policy-accepted.json'))));
});

test('commands that tighten or start fresh stay ungated: init --mode audit on a new project, init --mode enforce, enforce', async t => {
  const fresh = tmp(t);
  const created = await cli(['init', '--project', fresh, '--mode', 'audit', '--no-hooks', '--json']);
  assert.equal(created.code, 0, created.stderr);
  assert.equal(mode(fresh), 'audit');
  assert.equal((await cli(['enforce', '--project', fresh, '--json'])).code, 0);
  assert.equal((await cli(['init', '--project', fresh, '--mode', 'enforce', '--no-hooks', '--json'])).code, 0);
  assert.equal(mode(fresh), 'enforce');
});

test('policy explain says the accepted-policy record detects drift, not a deliberate rewrite', async t => {
  const root = await initialized(t);
  const text = await cli(['policy', 'explain', '--project', root]);
  assert.equal(text.code, 0, text.stderr);
  assert.match(text.stdout, /^record {3}\.secvelope\/policy-accepted\.json is unsigned: it detects a policy changed outside the secvelope CLI \(drift\), not a deliberate rewrite/m);
  const json = JSON.parse((await cli(['policy', 'explain', '--project', root, '--json'])).stdout);
  assert.equal(json.acceptRecord.signed, false);
  assert.equal(json.acceptRecord.detects, 'drift');
});

// A real pseudo-terminal (script(1)) started by a process whose executable is named claude: stdin, stdout
// and /dev/tty are terminals and the environment is clean, so only the ancestry check stands between it
// and the phrase.
function ptyCommand(argv) {
  if (process.platform === 'darwin') return ['/usr/bin/script', ['-q', '/dev/null', ...argv]];
  const quoted = argv.map(arg => `'${arg.replace(/'/g, `'\\''`)}'`).join(' ');
  return ['script', ['-qec', quoted, '/dev/null']];
}
test('pty probe: secvelope init --mode audit inside a pseudo-terminal under a fake agent binary is refused', async t => {
  if (!['darwin', 'linux'].includes(process.platform)) return t.skip('process ancestry is read on macOS and Linux only');
  const [scriptBin] = ptyCommand([]);
  if (spawnSync(scriptBin === 'script' ? 'sh' : scriptBin, scriptBin === 'script' ? ['-c', 'command -v script'] : ['-q', '/dev/null', '/usr/bin/true'], { stdio: 'ignore', timeout: 10000 }).status !== 0)
    return t.skip('script(1), which allocates the pseudo-terminal, is not installed');
  const root = await initialized(t);
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-fake-agent-'));
  t.after(() => fs.rmSync(bin, { recursive: true, force: true }));
  // A link named claude to node: the process's executable name is claude, as an agent's would be.
  const fakeAgent = path.join(bin, 'claude');
  fs.symlinkSync(process.execPath, fakeAgent);
  const driver = path.join(bin, 'driver.js');
  const [command, args] = ptyCommand([process.execPath, CLI, 'init', '--project', root, '--mode', 'audit', '--no-hooks', '--json']);
  fs.writeFileSync(driver, `const { spawnSync } = require('node:child_process');\nconst r = spawnSync(${JSON.stringify(command)}, ${JSON.stringify(args)}, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });\nprocess.stdout.write(String(r.stdout) + String(r.stderr));\n`);
  const result = await collect(spawn(fakeAgent, [driver], { env: { ...CLEAN_ENV, NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] }));
  const match = /\{"error":"E_LOOSEN_NEEDS_HUMAN".*?\}/.exec(result.stdout.replace(/\r?\n/g, ''));
  assert.ok(match, `${result.stdout}${result.stderr}`);
  const body = JSON.parse(match[0]);
  // The terminal check passed inside the pty; the nearest agent in the tree is the fake one.
  assert.equal(body.reason, 'agent-ancestor', body.message);
  assert.match(body.message, new RegExp(`inside "claude" \\(process ${result.pid}\\)`));
  assert.equal(mode(root), 'enforce');
});

// Walkthrough bug 7: policy accept asks the loosen phrase only for a change that loosens the policy. A
// change that only tightens it (lib/policy-direction.cjs) still needs checks 1-4 and a person, but the
// terminal says it tightens and asks [y/N]. The preamble is built as bin/secvelope.cjs builds it.
const state = require('../packages/cli/lib/state.cjs');
const human = require('../packages/cli/lib/human.cjs');
function editPolicy(root, edit) {
  const file = path.join(root, '.secvelope', 'policy.json'), policy = JSON.parse(fs.readFileSync(file, 'utf8'));
  edit(policy);
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
}
async function acceptAsPerson(root, answer) {
  const probe = io({ answer });
  let review;
  const verdict = await presence.requireHuman({ command: 'policy accept', io: probe.io, env: { PATH: '/usr/bin' }, platform: 'darwin',
    preamble: async () => { review = await state.reviewPolicy(root); return { text: human.policyReviewText(review, { cwd: root }), direction: review.direction }; } });
  const accepted = verdict.ok ? await state.acceptPolicy(root, review.sha256, { direction: review.direction }) : null;
  return { verdict, review, accepted, shown: probe.tty.shown.join(''), stderr: probe.stderr.text() };
}
function mcpCall(name) { return JSON.stringify({ tool: 'mcp', server: 'my-server', name, arguments: {} }); }
function checkCall(root, input) {
  const result = spawnSync(process.execPath, [CLI, 'check', '--project', root, '--json'], { env: { ...CLEAN_ENV, SECVELOPE_TOKEN: '', NO_COLOR: '1' }, input, encoding: 'utf8', timeout: 60000 });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

test('policy accept of a tighten-only change asks no loosen phrase', async t => {
  const root = await initialized(t);
  editPolicy(root, policy => { policy.dataAccess.readDeny.push('secrets/**'); });
  const result = await acceptAsPerson(root, 'y');
  assert.equal(result.review.direction, 'tighten');
  assert.deepEqual(result.verdict, { ok: true, direction: 'tighten' });
  assert.match(result.shown, /dataAccess\.readDeny: added 1: "secrets\/\*\*"\nsecvelope policy accept only tightens this project's policy\.\nstarted by: .+\nclose this window if you did not just run this\naccept it\? \[y\/N\] $/);
  assert.doesNotMatch(result.shown, /loosen/i);
  assert.equal(result.stderr, '');
  assert.equal(result.accepted.direction, 'tighten');
  const record = JSON.parse(fs.readFileSync(path.join(root, '.secvelope', 'policy-accepted.json'), 'utf8'));
  assert.deepEqual([record.by, record.direction], ['accept', 'tighten']);
  // The policy is accepted: the gate checks calls again, with the new deny.
  fs.mkdirSync(path.join(root, 'secrets'));
  fs.writeFileSync(path.join(root, 'secrets', 'x.txt'), 'x\n');
  fs.writeFileSync(path.join(root, 'README.md'), 'readme\n');
  const readme = await checkCall(root, JSON.stringify({ tool: 'read', path: 'README.md' }));
  assert.equal(readme.code, 0, `${readme.stdout}${readme.stderr}`);
  const secret = await checkCall(root, JSON.stringify({ tool: 'read', path: 'secrets/x.txt' }));
  assert.equal(secret.code, 2, `${secret.stdout}${secret.stderr}`);
  assert.notEqual(JSON.parse(secret.stdout).code, 'POLICY_CHANGED_OUTSIDE_SECVELOPE');
  // Anything but y or yes cancels, and nothing is recorded.
  editPolicy(root, policy => { policy.dataAccess.readDeny.push('private/**'); });
  const cancelled = await acceptAsPerson(root, '');
  assert.equal(cancelled.verdict.ok, false);
  assert.equal(cancelled.verdict.exitCode, 3);
  assert.equal(cancelled.verdict.reason, 'phrase-mismatch');
});

test('narrowing a wildcard counts as tightening', async t => {
  const root = await initialized(t);
  editPolicy(root, policy => { policy.toolActions.allowed.push('mcp__my-server__*'); });
  const widened = await acceptAsPerson(root, 'loosen 0042');
  assert.equal(widened.review.direction, 'loosen');
  assert.deepEqual(widened.verdict, { ok: true });
  assert.equal((await checkCall(root, mcpCall('delete_all'))).code, 0);
  editPolicy(root, policy => { policy.toolActions.allowed = policy.toolActions.allowed.map(name => (name === 'mcp__my-server__*' ? 'mcp__my-server__search' : name)); });
  const narrowed = await acceptAsPerson(root, 'y');
  assert.equal(narrowed.review.direction, 'tighten');
  assert.deepEqual(narrowed.verdict, { ok: true, direction: 'tighten' });
  assert.doesNotMatch(narrowed.shown, /loosen/i);
  const denied = await checkCall(root, mcpCall('delete_all'));
  assert.equal(denied.code, 2, `${denied.stdout}${denied.stderr}`);
  assert.equal(JSON.parse(denied.stdout).code, 'UNKNOWN_TOOL_DENY');
  const search = await checkCall(root, mcpCall('search'));
  assert.equal(search.code, 0, `${search.stdout}${search.stderr}`);
});

test('a mixed change still needs the loosen phrase', async t => {
  const root = await initialized(t);
  editPolicy(root, policy => { policy.dataAccess.readDeny.push('secrets/**'); policy.toolActions.allowed.push('mcp__other__run'); });
  // Answering y is not the phrase: the change loosens, so it is cancelled.
  const refused = await acceptAsPerson(root, 'y');
  assert.equal(refused.review.direction, 'loosen');
  assert.equal(refused.verdict.ok, false);
  assert.equal(refused.verdict.exitCode, 3);
  assert.match(refused.shown, /! secvelope policy accept loosens this project's policy\.\n[\s\S]*type "loosen 0042"/);
  assert.doesNotMatch(refused.shown, /\[y\/N\]/);
  const accepted = await acceptAsPerson(root, 'loosen 0042');
  assert.deepEqual(accepted.verdict, { ok: true });
  assert.equal(accepted.accepted.direction, 'loosen');
});

test('a tighten-only policy accept still refuses a pipe that answers y, and an agent environment, with exit code 3', async t => {
  const root = await initialized(t);
  editPolicy(root, policy => { policy.dataAccess.readDeny.push('secrets/**'); });
  const accepted = fs.readFileSync(path.join(root, '.secvelope', 'policy-accepted.json'));
  for (const env of [{}, { CLAUDECODE: '1' }]) {
    const child = spawn(process.execPath, [CLI, 'policy', 'accept', '--project', root, '--json'], { env: { ...CLEAN_ENV, ...env, NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] });
    const done = collect(child); child.stdin.end('y\n');
    const result = await done;
    assert.equal(result.code, 3, `${result.stdout}${result.stderr}`);
    assert.equal(JSON.parse(result.stderr).error, 'E_LOOSEN_NEEDS_HUMAN');
    assert.equal(result.stdout, '');
  }
  // A terminal on stdin and stdout but an agent marker in the environment is refused before any prompt.
  const probe = io({ answer: 'y' });
  const verdict = await presence.requireHuman({ command: 'policy accept', io: probe.io, env: { PATH: '/usr/bin', CLAUDECODE: '1' }, platform: 'darwin',
    preamble: { text: 'review', direction: 'tighten' } });
  assert.deepEqual([verdict.ok, verdict.exitCode, verdict.reason], [false, 3, 'agent-environment']);
  assert.deepEqual(probe.tty.shown, []);
  assert.ok(accepted.equals(fs.readFileSync(path.join(root, '.secvelope', 'policy-accepted.json'))));
});

test('the policy accept classifier: tighten only when every change makes the policy stricter, for every list type', () => {
  const { classifyChanges } = require('../packages/cli/lib/policy-direction.cjs');
  const list = (path, added, removed = []) => ({ path, added, removed });
  for (const deny of ['dataAccess.readDeny', 'dataAccess.writeDeny', 'toolActions.denied', 'toolActions.bash.deny', 'toolActions.api.deny', 'toolActions.edit.denyPaths',
    'hard.read', 'hard.write', 'hard.bash', 'hard.tools']) {
    assert.equal(classifyChanges([list(deny, ['x/**'])]), 'tighten', `${deny} add`);
    assert.equal(classifyChanges([list(deny, [], ['x/**'])]), 'loosen', `${deny} remove`);
    assert.equal(classifyChanges([list(deny, ['y/**'], ['x/**'])]), 'loosen', `${deny} swap`);
  }
  const after = { dataAccess: { readAllow: ['src/**'], writeAllow: ['src/**'] }, toolActions: { allowed: ['Read'], bash: { allow: ['git status'] }, api: { allow: ['https://a.example/*'] }, edit: { allowPaths: ['src/**'] } } };
  for (const allow of ['dataAccess.readAllow', 'dataAccess.writeAllow', 'toolActions.allowed', 'toolActions.bash.allow', 'toolActions.api.allow', 'toolActions.edit.allowPaths']) {
    assert.equal(classifyChanges([list(allow, [], ['old'])], after), 'tighten', `${allow} remove`);
    assert.equal(classifyChanges([list(allow, ['new'])], after), 'loosen', `${allow} add`);
    // An allow list left empty or absent can mean no allow list at all (toolActions.api.allow), so it loosens.
    assert.equal(classifyChanges([list(allow, [], ['old'])], {}), 'loosen', `${allow} emptied`);
    assert.equal(classifyChanges([list(allow, [], ['old'])]), 'loosen', `${allow} without the policy after`);
  }
  // Narrowing: a literal entry a removed glob in the same list covers.
  assert.equal(classifyChanges([list('toolActions.allowed', ['mcp__x__search'], ['mcp__x__*'])], after), 'tighten');
  assert.equal(classifyChanges([list('toolActions.api.allow', ['https://a.example/v1'], ['https://a.example/*'])], after), 'tighten');
  assert.equal(classifyChanges([list('dataAccess.readAllow', ['src/app.js'], ['src/**'])], after), 'tighten');
  assert.equal(classifyChanges([list('toolActions.edit.allowPaths', ['src/lib/a.js'], ['src/**'])], after), 'tighten');
  for (const [path, added, removed] of [['toolActions.allowed', ['mcp__y__search'], ['mcp__x__*']], ['toolActions.allowed', ['mcp__x__s*'], ['mcp__x__*']],
    ['toolActions.allowed', ['mcp__x__search'], []], ['dataAccess.readAllow', ['src/../.env'], ['src/**']], ['dataAccess.readAllow', ['src'], ['src/**']],
    ['dataAccess.readAllow', ['lib/a.js'], ['src/**']], ['dataAccess.readAllow', ['src/a.js'], ['s*c/**']], ['dataAccess.writeAllow', ['src/a.js'], ['src/*']],
    ['toolActions.bash.allow', ['git status --short'], ['git status*']]])
    assert.equal(classifyChanges([list(path, added, removed)], after), 'loosen', `${path} ${added} for ${removed}`);
  // Mode: only audit -> enforce tightens.
  assert.equal(classifyChanges([{ path: 'mode', from: 'audit', to: 'enforce' }]), 'tighten');
  for (const [from, to] of [['enforce', 'audit'], ['enforce', 'shadow'], ['enforce', 'dry-run'], ['audit', 'shadow']])
    assert.equal(classifyChanges([{ path: 'mode', from, to }]), 'loosen', `${from} -> ${to}`);
  // Any other scalar, an unknown key, nothing compared, or a mix.
  for (const changes of [[{ path: 'unknownTools.mcp', from: 'deny', to: 'audit' }], [{ path: 'contentGuardrails.pii', from: 'audit', to: 'deny' }], [{ path: 'description', from: 'a', to: 'b' }],
    [list('extra.readDeny', ['x'])], [], null, [list('dataAccess.readDeny', ['x']), list('toolActions.allowed', ['mcp__other__run'])],
    [list('dataAccess.readDeny', ['x']), { path: 'mode', from: 'enforce', to: 'audit' }]])
    assert.equal(classifyChanges(changes, after), 'loosen', JSON.stringify(changes));
  assert.equal(classifyChanges([list('dataAccess.readDeny', ['x']), list('toolActions.allowed', [], ['Write']), { path: 'mode', from: 'audit', to: 'enforce' }], after), 'tighten');
});

test('Enter ends a confirmation line even if the parent disabled CR translation', { timeout: 15000 }, t => {
  if (!['darwin', 'linux'].includes(process.platform)) return t.skip('POSIX terminal');
  if (spawnSync('python3', ['-V']).error?.code === 'ENOENT') return t.skip('python3 provides the pseudo-terminal');
  // Exercise only the reader. No permission is granted and no real policy is loaded.
  const reader = `
    const term = require(process.argv[1]).openTerminal();
    try { term.write('ready> '); term.write('answer=' + JSON.stringify(term.readLine()) + '\\n'); }
    finally { term.close(); }
  `;
  const driver = String.raw`
import os, pty, select, signal, sys, termios, time
pid, master = pty.fork()
if pid == 0:
    attrs = termios.tcgetattr(0)
    attrs[0] &= ~(termios.ICRNL | termios.IGNCR | termios.INLCR)
    attrs[3] |= termios.ICANON | termios.ECHO
    termios.tcsetattr(0, termios.TCSANOW, attrs)
    os.execv(sys.argv[1], sys.argv[1:])
def until(marker):
    buf = b''
    end = time.monotonic() + 4
    while marker not in buf:
        assert select.select([master], [], [], max(0, end-time.monotonic()))[0], repr(buf)
        chunk = os.read(master, 4096)
        assert chunk, repr(buf)
        buf += chunk
try:
    until(b'ready> ')
    os.write(master, b'no\r')
    until(b'answer="no"')
    _, status = os.waitpid(pid, 0)
    pid = None
    assert status == 0
    assert not termios.tcgetattr(master)[0] & termios.ICRNL
finally:
    if pid:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(master)
`;
  const result = spawnSync('python3', ['-I', '-B', '-c', driver, process.execPath, '-e', reader,
    require.resolve('../packages/cli/lib/presence.cjs')], { encoding: 'utf8', timeout: 12000 });
  assert.equal(result.status, 0, result.stderr);
});
