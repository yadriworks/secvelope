// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// requireHuman: the gate in front of every CLI command that loosens the policy (policy accept, init --mode
// audit on an existing project, hook claude --remove, disconnect, and the later allow, remove and mcp
// unprotect). It passes only when ALL of these hold, checked in this order:
//   1. stdin and stdout are terminals;
//   2. the environment carries none of the agent markers in AGENT_ENV below (an editor's own marker,
//      AGENT_ENV.editors, is check 4);
//   3. no ancestor process (up to MAX_DEPTH levels) is a known coding agent (AGENT_BINARIES, or an
//      interpreter running one of AGENT_ENTRIES);
//   4. it is not an editor's own terminal panel, where the editor's coding agent runs commands too: no
//      editor marker in the environment (AGENT_ENV.editors, EDITOR_TERMINALS) and no editor process among
//      the ancestors (EDITOR_HOSTS). It comes after 2 and 3, so an agent inside an editor is named as the
//      agent it is;
//   5. the person types the confirmation phrase shown on the terminal, read from /dev/tty, not stdin.
//      Before it the terminal shows the review, the process chain that started the command and CLOSE_LINE.
// Otherwise it prints one x line and one next: line (or one JSON object with --json) on stderr and returns
// { ok: false, exitCode: 3, code: 'E_LOOSEN_NEEDS_HUMAN' }; the caller stops before changing anything.
//
// This is as far as a CLI can go, and it is best-effort. A program that allocates a pseudo-terminal
// (python pty.spawn, script, expect) gets a terminal on stdin, stdout and /dev/tty and can read and type
// the phrase. Only checks 2 to 4 catch it, and an agent can remove its environment markers and detach
// from its own process tree (a double fork re-parents it to init). Code that runs as the user can also
// edit .secvelope directly; see docs/threat-model.md, "Loosening the policy".
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { describeError } = require('./messages.cjs');
const { renderSafe } = require('./render-safe.cjs');

const CODE = 'E_LOOSEN_NEEDS_HUMAN';
const EXIT_CODE = 3;
// How many ancestors are read before the walk stops; a deeper tree is refused as unreadable.
const MAX_DEPTH = 64;
// The one list of environment variables that say a coding agent started this process. Any of `names`
// present (even empty), or any name starting with one of `prefixes` except `userSettings` (variables a
// person sets in their own shell profile to configure the agent, which say nothing about who runs this).
//   CLAUDECODE, CLAUDE_CODE_ENTRYPOINT, CLAUDE_CODE_SESSION_ID: set by Claude Code for its tools and hooks.
//   AI_AGENT: set by agents that follow the AI_AGENT convention (Claude Code among them).
//   CURSOR_TRACE_ID, CURSOR_AGENT: set by Cursor and its agent CLI (also inside Cursor's own terminal panel).
//   CODEX_*: set by the Codex CLI for its sandboxed commands; CODEX_HOME is the user's own setting.
//   GEMINI_CLI: set by Gemini CLI for the commands it runs.
// `editors` names the markers an editor also sets in its own built-in terminal panel, with the editor's
// name: a person typing there is refused too (the editor's agent runs commands in the same panel), and the
// refusal says to use a terminal outside the editor.
const AGENT_ENV = Object.freeze({
  names: Object.freeze(['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_CODE_SESSION_ID', 'AI_AGENT', 'CURSOR_TRACE_ID', 'CURSOR_AGENT', 'GEMINI_CLI']),
  prefixes: Object.freeze(['CODEX_']),
  userSettings: Object.freeze(['CODEX_HOME']),
  editors: new Map([['CURSOR_TRACE_ID', 'Cursor']]),
});
// Variables an editor's terminal panel sets to a value naming the editor: TERM_PROGRAM=vscode (VS Code and
// the editors built on it) and TERMINAL_EMULATOR=JetBrains-JediTerm (the JetBrains IDEs). Only these values
// count, matched exactly or, with `prefix`, by their start: Terminal.app, iTerm, tmux and WezTerm set
// TERM_PROGRAM to their own names. So neither variable is an agent marker by name; isAgentMarker never
// matches it, and a caller that strips agent markers by name keeps it.
const EDITOR_TERMINALS = Object.freeze([
  Object.freeze({ name: 'TERM_PROGRAM', value: 'vscode', prefix: false, editor: 'VS Code' }),
  Object.freeze({ name: 'TERMINAL_EMULATOR', value: 'JetBrains', prefix: true, editor: 'the JetBrains IDE' }),
]);
// An editor's own processes, by the name ps shows (processName), exactly or by its start: a shell in the
// editor's terminal panel descends from one of them. On macOS, the helper processes of VS Code ("Code
// Helper", "Code Helper (Plugin)" and the like; one hosts its terminals), of its Insiders and OSS builds,
// of VSCodium, Cursor and Windsurf (Cursor's terminal host shows as "Cursor Helper: terminal pty-host"),
// and the Cursor and Windsurf apps (VS Code's own app is named Electron, too common a name to count). On
// Linux, /proc names each by its executable. Cursor's and Windsurf's processes are the editor, not an
// agent, though their names start with `cursor` and `windsurf` (AGENT_BINARIES); only the names listed
// here are the editor's, so cursor-agent is still an agent.
const editorHost = (name, editor, prefix = false) => Object.freeze({ name, prefix, editor });
const EDITOR_HOSTS = Object.freeze([
  editorHost('Code Helper', 'VS Code', true), editorHost('Code - Insiders Helper', 'VS Code', true), editorHost('Code - OSS Helper', 'VS Code', true),
  editorHost('VSCodium Helper', 'VSCodium', true), editorHost('Cursor Helper', 'Cursor', true), editorHost('Cursor', 'Cursor'),
  editorHost('Windsurf Helper', 'Windsurf', true), editorHost('Windsurf', 'Windsurf'),
  editorHost('code', 'VS Code'), editorHost('code-insiders', 'VS Code'), editorHost('code-oss', 'VS Code'), editorHost('codium', 'VSCodium'),
  editorHost('cursor', 'Cursor'), editorHost('windsurf', 'Windsurf'),
]);
// Shown under the process chain, before the phrase. A window an agent had opened for it (open -a Terminal
// on a .command file) descends from Terminal and launchd, not from the agent, so the chain cannot name the
// agent; this line is what tells a person who did not start the command to close the window.
const CLOSE_LINE = 'close this window if you did not just run this';
// Executable names of coding agents. A process matches when the first word of its lowercased executable
// name (split at space, '-', '_' or '.') is one of these: claude, cursor-agent, codex-<arch>. An editor's
// own process (EDITOR_HOSTS: Cursor's and Windsurf's apps and helpers) never matches.
const AGENT_BINARIES = Object.freeze(['claude', 'cursor', 'codex', 'gemini', 'aider', 'opencode', 'windsurf']);
// An interpreter (node, bun, deno, python) whose command line names an agent's package or entry point.
const INTERPRETERS = /^(?:node|nodejs|bun|deno|python(?:\d+(?:\.\d+)?)?)$/;
const AGENT_ENTRIES = Object.freeze(['@anthropic-ai/claude-code', '/claude-code/cli', '@openai/codex', '@google/gemini-cli', 'cursor-agent', '/bin/aider', 'opencode-ai']);
// ps is run by absolute path with a fixed environment: a ps earlier on PATH could answer anything.
const PS_PATHS = Object.freeze(['/bin/ps', '/usr/bin/ps']);
const PS_ENV = Object.freeze({ PATH: '/usr/bin:/bin', LC_ALL: 'C' });
const PHRASE_LIMIT = 128;
// The answers that confirm a change that only tightens the policy; anything else cancels.
const TIGHTEN_ANSWERS = Object.freeze(['y', 'yes']);

function isAgentMarker(name) {
  if (AGENT_ENV.names.includes(name)) return true;
  return !AGENT_ENV.userSettings.includes(name) && AGENT_ENV.prefixes.some(prefix => name.startsWith(prefix));
}
function isEditorMarker(name) { return AGENT_ENV.editors.has(name); }
// The first agent marker in env (the named ones first, then by name), or null. An editor's own marker
// comes last, so an agent running inside the editor's terminal panel is named as the agent it is.
function agentMarker(env) {
  const names = Object.keys(env || {});
  const found = AGENT_ENV.names.filter(name => names.includes(name)).concat(names.sort().filter(name => !AGENT_ENV.names.includes(name) && isAgentMarker(name)));
  return found.find(name => !isEditorMarker(name)) || found[0] || null;
}
// The first EDITOR_TERMINALS variable env holds with its editor's value, as { marker: NAME=value, editor },
// or null. The value is kept as set, cut to 40 characters: a program can set any value, and the refusal
// shows it as it shows every name (quoted in lib/messages.cjs), without control, bidirectional or
// line-break characters. Escaping it here as well would show each escape with a doubled backslash.
function editorVariable(env) {
  const vars = new Map(Object.entries(env || {}));
  for (const entry of EDITOR_TERMINALS) {
    const value = vars.get(entry.name);
    if (typeof value === 'string' && (entry.prefix ? value.startsWith(entry.value) : value === entry.value))
      return { marker: `${entry.name}=${Array.from(value).slice(0, 40).join('')}`, editor: entry.editor };
  }
  return null;
}
function firstWord(executable) {
  return path.basename(String(executable || '')).toLowerCase().split(/[\s._-]/)[0];
}
// The name ps shows for a process: the file name of an executable path, or the title a process set for
// itself, kept whole (Cursor's terminal host shows as "Cursor Helper: terminal pty-host").
function processName(comm) {
  const text = String(comm || '');
  return text.startsWith('/') ? path.basename(text) : text;
}
// The editor this process belongs to (a name to show), or null.
function editorOf(proc) {
  const name = processName(proc && proc.comm);
  const host = EDITOR_HOSTS.find(entry => (entry.prefix ? name.startsWith(entry.name) : name === entry.name));
  return host ? host.editor : null;
}
// The agent this process is (a name to show), or null: from its executable, or from the entry its interpreter runs.
function agentOf(proc) {
  if (editorOf(proc)) return null;
  const word = firstWord(proc.comm);
  if (AGENT_BINARIES.includes(word)) return path.basename(String(proc.comm));
  const argv = Array.isArray(proc.argv) ? proc.argv : [];
  const argv0 = firstWord(argv[0]);
  if (AGENT_BINARIES.includes(argv0)) return path.basename(String(argv[0]));
  if (!INTERPRETERS.test(path.basename(String(proc.comm || '')).toLowerCase()) && !INTERPRETERS.test(path.basename(String(argv[0] || '')).toLowerCase())) return null;
  const line = argv.join(' ').toLowerCase().split(path.sep).join('/');
  const entry = AGENT_ENTRIES.find(pattern => line.includes(pattern));
  if (entry) return entry;
  // The script an interpreter runs: its first argument that is not an option.
  const script = argv.slice(1).find(arg => typeof arg === 'string' && !arg.startsWith('-'));
  return script && AGENT_BINARIES.includes(firstWord(script)) ? path.basename(script) : null;
}
function psPath() { return PS_PATHS.find(file => { try { return fs.statSync(file).isFile(); } catch { return false; } }) || null; }
function runPs(args) {
  const ps = psPath();
  if (!ps) return null;
  const result = spawnSync(ps, args, { env: PS_ENV, encoding: 'utf8', timeout: 2000, maxBuffer: 65536 });
  return result.status === 0 && typeof result.stdout === 'string' ? result.stdout : null;
}
// One process as { ppid, comm, argv } on macOS and the BSDs: `ps -o ppid=,comm=` (comm is the last
// column, so a name with spaces stays whole), and the command line only for an interpreter.
function psProcess(pid, ps = runPs) {
  const out = ps(['-o', 'ppid=,comm=', '-p', String(pid)]);
  const match = out && /^\s*(\d+)\s+(.*?)\s*$/.exec(out.split('\n')[0]);
  if (!match) return null;
  const proc = { ppid: Number(match[1]), comm: match[2], argv: [] };
  if (INTERPRETERS.test(path.basename(proc.comm).toLowerCase())) {
    const args = ps(['-o', 'args=', '-p', String(pid)]);
    if (args === null) return null;
    proc.argv = args.trim().split(/\s+/);
  }
  return proc;
}
// One process on Linux, from /proc: the parent from stat (after the last ')', since comm may hold one),
// the name from comm, the command line from cmdline.
function procProcess(pid, read = file => fs.readFileSync(file, 'utf8')) {
  try {
    const stat = read(`/proc/${pid}/stat`);
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    const ppid = Number(fields[1]);
    if (!Number.isSafeInteger(ppid)) return null;
    let argv = [];
    try { argv = read(`/proc/${pid}/cmdline`).split('\0').filter(Boolean); } catch { /* a kernel thread or another user's process */ }
    return { ppid, comm: read(`/proc/${pid}/comm`).trim(), argv };
  } catch { return null; }
}
function readerFor(platform, readProcess) {
  return readProcess || (platform === 'linux' ? procProcess : platform === 'darwin' || platform === 'freebsd' || platform === 'openbsd' ? psProcess : null);
}
// Walks from `pid` (this process's parent) up to and including pid 1 (in a container the agent can be
// pid 1). Returns { agent, pid, depth } for the first known agent; { agent: null } for a tree without
// one, plus the nearest editor process as { editor, host, pid, depth } when there is one (the walk goes on
// past it: an agent further up is named first); or { unreadable: true } when a level cannot be read or
// the tree is deeper than MAX_DEPTH: an unknown ancestry is refused, never assumed clean.
function walkAncestry({ pid, platform, readProcess }) {
  const read = readerFor(platform, readProcess);
  if (!read) return { unreadable: true, unsupported: true };
  let current = pid, editor = null;
  const clean = () => (editor ? { agent: null, ...editor } : { agent: null });
  for (let depth = 0; depth < MAX_DEPTH; depth += 1) {
    if (!Number.isSafeInteger(current) || current < 1) return clean();
    const proc = read(current);
    if (!proc) return { unreadable: true };
    const agent = agentOf(proc);
    if (agent) return { agent, pid: current, depth };
    const host = editor ? null : editorOf(proc);
    if (host) editor = { editor: host, host: processName(proc.comm), pid: current, depth };
    if (current === 1 || proc.ppid === current) return clean();
    current = proc.ppid;
  }
  return { unreadable: true };
}
// The processes that started this command, for the person to read before the phrase: from `pid` (this
// process's parent) up to pid 1, with the reader walkAncestry uses and the same MAX_DEPTH bound. This only
// shows what is there (walkAncestry already decided), so it never fails: a level that cannot be read ends
// the chain, and { procs, complete } says whether it reached pid 1.
function processChain({ pid, platform, readProcess }) {
  const read = readerFor(platform, readProcess), procs = [];
  let current = pid;
  while (read && procs.length < MAX_DEPTH && Number.isSafeInteger(current) && current >= 1) {
    let proc = null;
    try { proc = read(current); } catch { proc = null; }
    if (!proc) break;
    procs.push({ pid: current, name: processName(proc.comm) });
    if (current === 1 || proc.ppid === current) break;
    current = proc.ppid;
  }
  return { procs, complete: procs.length > 0 && procs.at(-1).pid === 1 };
}
// One line, nearest process first. A name is whatever the process set for itself, so it goes through the
// strict renderer: a control or bidirectional character shows as a visible escape, never as a terminal
// sequence.
function chainLine({ procs, complete }) {
  const shown = procs.map(proc => `${renderSafe(proc.name || '?', 80)} (process ${proc.pid})`);
  if (!complete) shown.push(procs.length ? '(the rest could not be read)' : '(could not be read)');
  return `started by: ${shown.join(' <- ')}`;
}
// A launcher can leave the terminal in canonical mode with CR translation off.
// Enter then echoes ^M and never delivers a line to readSync. Change only the
// dedicated terminal, after the presence checks, and put its settings back.
function prepareLineInput(fd) {
  if (process.platform !== 'darwin' && process.platform !== 'linux') return null;
  const stty = fs.existsSync('/bin/stty') ? '/bin/stty' : '/usr/bin/stty';
  function run(args) {
    return spawnSync(stty, args, { stdio: [fd, 'pipe', 'ignore'], env: PS_ENV, encoding: 'utf8', timeout: 2000 });
  }
  const saved = run(['-g']);
  if (saved.status !== 0 || !saved.stdout.trim()) return null;
  const restore = () => run([saved.stdout.trim()]);
  if (run(['icrnl', '-igncr', '-inlcr', 'icanon', 'isig']).status !== 0) {
    restore();
    return null;
  }
  return restore;
}
// The terminal itself, opened apart from stdin: a pipe on stdin cannot answer the phrase.
function openTerminal() {
  let fd;
  try { fd = fs.openSync('/dev/tty', 'r+'); } catch { return null; }
  const restore = prepareLineInput(fd);
  return {
    write(text) { fs.writeSync(fd, text); },
    readLine() {
      const buffer = Buffer.alloc(PHRASE_LIMIT); let length = 0;
      while (length < PHRASE_LIMIT) {
        let count;
        try { count = fs.readSync(fd, buffer, length, 1, null); }
        catch (error) { if (error.code === 'EAGAIN') { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50); continue; } throw error; }
        if (count === 0) break;
        if (buffer.readUInt8(length) === 0x0a) break;
        length += count;
      }
      return buffer.subarray(0, length).toString('utf8');
    },
    close() {
      try { if (restore) restore(); }
      finally { fs.closeSync(fd); }
    },
  };
}
function newPhrase() { return `loosen ${String(crypto.randomInt(0, 10000)).padStart(4, '0')}`; }
function normalized(text) { return String(text).replace(/\r/g, '').trim().replace(/\s+/g, ' ').toLowerCase(); }
function useColor(stream, env) {
  const noColor = env ? env.NO_COLOR : undefined;
  return Boolean(stream && stream.isTTY) && !(typeof noColor === 'string' && noColor.length > 0);
}
function refuse({ command, io, env, json }, detail) {
  const { message, next } = describeError(CODE, { command, ...detail });
  const stderr = io.stderr || process.stderr;
  if (json) stderr.write(JSON.stringify({ error: CODE, reason: detail.reason, message, next }) + '\n');
  else {
    const x = useColor(stderr, env) ? `${String.fromCharCode(27)}[31mx${String.fromCharCode(27)}[0m` : 'x';
    stderr.write(`${x} ${message}\nnext: ${next}\n`);
  }
  return { ok: false, exitCode: EXIT_CODE, code: CODE, reason: detail.reason, ...(detail.marker ? { marker: detail.marker } : {}), ...(detail.agent ? { agent: detail.agent } : {}),
    ...(detail.editor ? { editor: detail.editor } : {}), ...(detail.host ? { host: detail.host } : {}) };
}
// Why this looks like an editor's own terminal panel (check 4), as the refusal detail, or null. The editor is
// named by the most specific sign: CURSOR_TRACE_ID names Cursor; otherwise an editor process among the
// parents names it over an EDITOR_TERMINALS variable (Cursor's panel sets TERM_PROGRAM=vscode too), and the
// variable, when there is one, is still the marker shown.
function editorPanel(env, ancestry) {
  const names = Object.keys(env || {});
  const traced = [...AGENT_ENV.editors.keys()].find(name => names.includes(name));
  if (traced) return { marker: traced, editor: AGENT_ENV.editors.get(traced) };
  const variable = editorVariable(env);
  if (variable) return ancestry.editor ? { ...variable, editor: ancestry.editor } : variable;
  return ancestry.editor ? { editor: ancestry.editor, host: ancestry.host, pid: ancestry.pid } : null;
}
// The session came in over ssh: sshd sets SSH_CONNECTION, and the terminals of VS Code Remote-SSH, which
// run on the remote host, inherit it. The editor refusal then says to connect with ssh (lib/messages.cjs).
function overSsh(env) { const value = env ? env.SSH_CONNECTION : undefined; return typeof value === 'string' && value.length > 0; }
// command: what is being loosened, as the person typed it ('hook claude --remove'). io: { stdin, stdout,
// stderr } and, for tests, readProcess(pid), pid (where the walk and the shown chain start; this process's
// parent by default), terminal() (an object with write, readLine and close) and phrase (fixed instead of
// random). env and platform default to this process's. preamble: text, or an async function returning it,
// shown on the terminal only after checks 1-4 pass, before the process chain, CLOSE_LINE and the phrase
// (the review policy accept prints), or an object { text, direction }: with direction 'tighten' the
// terminal says the command only tightens the policy and asks [y/N] instead of the phrase. json: a refusal
// is one JSON object. Resolves to { ok: true } ({ ok: true, direction: 'tighten' } after a [y/N]) or the
// refusal; it never changes anything itself.
async function requireHuman({ command, io = {}, env = process.env, platform = process.platform, json = false, preamble } = {}) {
  const context = { command, io, env, json };
  const stdin = io.stdin || process.stdin, stdout = io.stdout || process.stdout;
  if (!(stdin && stdin.isTTY) || !(stdout && stdout.isTTY)) return refuse(context, { reason: 'not-a-terminal' });
  // An editor's own marker waits for check 4, so an agent inside the editor is named as the agent.
  const marker = agentMarker(env);
  if (marker && !isEditorMarker(marker)) return refuse(context, { reason: 'agent-environment', marker });
  const start = io.pid === undefined ? process.ppid : io.pid;
  const ancestry = walkAncestry({ pid: start, platform, readProcess: io.readProcess });
  if (ancestry.unreadable) return refuse(context, { reason: ancestry.unsupported ? 'platform-unsupported' : 'ancestry-unreadable' });
  if (ancestry.agent) return refuse(context, { reason: 'agent-ancestor', agent: ancestry.agent, pid: ancestry.pid });
  const panel = editorPanel(env, ancestry);
  // Where to run it instead depends on the platform (Terminal.app is named only on macOS) and on ssh.
  if (panel) return refuse(context, { reason: 'editor-terminal', ...panel, platform, remote: overSsh(env) });
  const terminal = io.terminal ? io.terminal() : openTerminal();
  if (!terminal) return refuse(context, { reason: 'no-terminal-device' });
  try {
    const given = typeof preamble === 'function' ? await preamble() : preamble;
    // A preamble may also say the change only tightens the policy ({ text, direction: 'tighten' }; policy
    // accept, from lib/policy-direction.cjs). Checks 1-4 still held above; only the confirmation is lighter.
    const tighten = Boolean(given) && typeof given === 'object' && given.direction === 'tighten';
    const shown = given && typeof given === 'object' ? given.text : given;
    if (shown) terminal.write(`${shown}\n`);
    if (command === 'policy apply') terminal.write('Review the policy changes above before confirming this version.\n');
    else if (command === 'run active') terminal.write('Confirm one launch with the existing policy. The pending protections will not apply.\n');
    else if (command === 'workflow setup') terminal.write('Create this isolated exercise for review?\n');
    else if (command === 'workflow sample') terminal.write('Approve this one simulated refund?\n');
    else if (command === 'workflow confirm') terminal.write('Confirm this version for offline review only. The active workflow stays unchanged.\n');
    else if (command === 'workflow enforce') terminal.write('Activate this version for integrated workflow hosts.\n');
    else terminal.write(tighten ? `secvelope ${command} only tightens this project's policy.\n` : `! secvelope ${command} loosens this project's policy.\n`);
    terminal.write(`${chainLine(processChain({ pid: start, platform, readProcess: io.readProcess }))}\n${CLOSE_LINE}\n`);
    if (tighten) {
      terminal.write('accept it? [y/N] ');
      if (!TIGHTEN_ANSWERS.includes(normalized(terminal.readLine()))) return refuse(context, { reason: 'phrase-mismatch' });
      return { ok: true, direction: 'tighten' };
    }
    const phrase = io.phrase || newPhrase();
    terminal.write(`type "${phrase}" and press Enter to continue (anything else cancels): `);
    const typed = terminal.readLine();
    if (normalized(typed) !== phrase) return refuse(context, { reason: 'phrase-mismatch' });
    return { ok: true };
  } finally { terminal.close(); }
}

module.exports = { requireHuman, openTerminal, CODE, EXIT_CODE, MAX_DEPTH, AGENT_ENV, AGENT_BINARIES, AGENT_ENTRIES, EDITOR_TERMINALS, EDITOR_HOSTS, CLOSE_LINE, isAgentMarker, agentMarker,
  editorVariable, editorOf, agentOf, walkAncestry, processChain, chainLine, psProcess, procProcess };
