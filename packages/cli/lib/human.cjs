// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { managedLine, managedMatters, managedSource } = require('./managed-settings.cjs');
const { renderSafe } = require('./render-safe.cjs');
const { weakerLine } = require('./hollow-policy.cjs');
const mcpAllow = require('./mcp-allow.cjs');
const ESC = String.fromCharCode(27);
// What each mode blocks, as the gate decides it (packages/core/src/gate/mode.js and
// self-protection.js; decision classes in decision-class.cjs). Self-protection (Secvelope's own
// state and commands, the agent's settings, hooks and MCP config, the keys) blocks in every mode.
const MODE_TEXT = new Map([
  ['audit', 'audit: tool calls the policy would deny are recorded, not blocked; changes to Secvelope\'s own controls and some calls Secvelope cannot check are blocked'],
  ['enforce', 'enforce: tool calls that break the policy are blocked'],
  ['frozen', 'frozen: every tool call is denied'],
  ['shadow', 'shadow: tool calls are evaluated and recorded, not blocked, except changes to Secvelope\'s own controls'],
  ['dry-run', 'dry-run: tool calls are evaluated, nothing is enforced except changes to Secvelope\'s own controls'],
]);
// secvelope init's template line: the mode's meaning and its opt-out, so a person reading `mode
// audit` on their own screen sees plainly what is and is not blocked yet, not just the mode's name.
// Only the two modes `secvelope init --mode` accepts have an init-specific line.
const INIT_MODE_TEXT = new Map([
  ['enforce', 'enforce: denied tool calls are blocked (secvelope init --mode audit records them, does not block)'],
  ['audit', 'audit: policy denies are recorded, not blocked (secvelope enforce blocks them)'],
]);
// secvelope init on an existing audit project without --mode: the mode is kept, never switched.
const KEPT_AUDIT_LINE = 'note     this project stays in audit (init keeps an existing project\'s mode); new projects now start in enforce; secvelope enforce turns blocking on';
// The static block rate of the init summary: the 50 should-deny rows of CORPUS-4 under the
// claude-code template, evaluated in each mode. test/cli/stop-tally.test.js recomputes both numbers
// from the corpus and fails when the gate changes them.
const KNOWN_BAD = Object.freeze({ total: 50, audit: 12, enforce: 50 });
// A plugin's files under ~/.claude/plugins are outside the project, so enforce blocks a change to
// them (PATH_OUTSIDE_SCOPE); they are not in the hard set, so audit only records it.
const SELF_CONTROLS = 'Secvelope\'s own controls (its state and commands; the agent\'s settings, hooks and agent folders, but not a plugin\'s files under ~/.claude/plugins, which only enforce blocks; the MCP config; git hooks and config; the keychain)';
// What audit mode means, one fact per line, by decision class.
const AUDIT_LINES = [
  `audit    blocked in every mode: changes to ${SELF_CONTROLS}, and calls Secvelope cannot check that name them`,
  'audit    recorded, not blocked: calls the policy would deny (would deny in enforce) and most calls Secvelope cannot check (ran unchecked); a call it cannot check may still be blocked',
  'tally    each Claude Code session ends with one line when something was not simply allowed: allowed, would deny in enforce, ran unchecked, blocked',
];
// The block-rate line: what each mode does with Secvelope's own known-bad test set.
function blockRateLine(mode) {
  if (mode === 'audit') return `block rate  audit blocks ${KNOWN_BAD.audit} of ${KNOWN_BAD.total} known-bad calls; enforce blocks ${KNOWN_BAD.enforce} of ${KNOWN_BAD.total}`;
  if (mode === 'enforce') return `block rate  enforce blocks ${KNOWN_BAD.enforce} of ${KNOWN_BAD.total} known-bad calls`;
  return null;
}
// The content-guardrail families the policy blocks (deny, or egress for a call that can send data off
// the machine) and whether the mode blocks them: in audit they are only recorded.
function guardrailsLine(policy, mode) {
  const guard = policy && policy.contentGuardrails;
  if (!guard || typeof guard !== 'object' || guard.provider !== 'local') return null;
  const fields = new Map(Object.entries(guard)), original = !['injection', 'unsafe', 'pii'].some(name => fields.has(name));
  const action = name => original || !fields.has(name) ? 'deny' : fields.get(name);
  const names = [['injection', 'injection phrasings'], ['unsafe', 'unsafe-content phrasings'], ['pii', 'personal data']]
    .filter(([name]) => ['deny', 'egress'].includes(action(name))).map(([name, label]) => action(name) === 'egress' ? `${label} in calls that can send it off the machine` : label);
  if (!names.length) return 'guardrails on: recording only';
  if (mode === 'enforce') return 'guardrails on: blocking ' + names.join(', ');
  if (mode === 'frozen') return null;
  return 'guardrails on: recording only (' + names.join(', ') + ' are recorded, not blocked; secvelope enforce blocks them)';
}
// The folders outside the project the init grants opened (state.cjs initGrants), named by kind.
function grantsLine(policy) {
  const writes = ((policy && policy.dataAccess && policy.dataAccess.writeAllow) || [])
    .filter(entry => typeof entry === 'string').map(entry => entry.split(path.sep).join('/'))
    .filter(entry => path.isAbsolute(entry) && entry.endsWith('/**'));
  if (!writes.length) return null;
  const real = folder => { try { return fs.realpathSync(folder).split(path.sep).join('/'); } catch (_) { return null; } };
  const temp = real(os.tmpdir()), plans = real(path.join(os.homedir(), '.claude', 'plans'));
  const names = writes.map(entry => {
    const root = entry.slice(0, -3);
    if (/\/claude-\d+\/[^/]+$/.test(root)) return 'Claude\'s task folder';
    if (root === plans || /\/\.claude\/plans$/.test(root)) return '~/.claude/plans';
    // The system /tmp is named /tmp before the OS temp check: on Linux os.tmpdir() is /tmp itself, and the
    // line reads the same there as on macOS, where /tmp is a link to /private/tmp.
    if (root === '/tmp' || root === '/private/tmp') return '/tmp';
    if (root === temp) return 'the OS temp folder';
    return root;
  });
  const unique = [...new Set(names)];
  const list = unique.length > 1 ? unique.slice(0, -1).join(', ') + ' and ' + unique.at(-1) : unique.at(0);
  return 'grants   writable outside the project, in every mode: ' + list + ' (see readAllow and writeAllow in .secvelope/policy.json)';
}
// What secvelope verify can and cannot tell (plan section 1.1): a store damaged in place is caught;
// a rewrite signed with this machine's key is caught only against a cut saved earlier.
const VERIFY_LIMIT_LINE = 'verify   secvelope verify checks every receipt offline; it detects damage to this store, but a rewrite by someone who holds this machine\'s key is caught only against a saved cut (secvelope verify --expected-cut FILE)';
// Under the init receipt's own verify line (which then replaces VERIFY_LIMIT_LINE): the same limit, once.
const VERIFY_LIMIT_NOTE = '   it detects damage to this store, but a rewrite by someone who holds this machine\'s key is caught only against a saved cut like this one';
// Status verifies only the latest receipt segment; say so, and point at the full check.
function receiptsLine(view) {
  const rv = view.receiptVerification;
  if (rv && Number.isSafeInteger(rv.streamRecordCount))
    return `${rv.streamRecordCount} signed decisions; status checked the latest segment (${rv.verifiedRecordCount}); secvelope verify checks every signature`;
  return `${view.receiptCount} signed decisions; secvelope verify checks every signature`;
}
// NO_COLOR (https://no-color.org): present and non-empty disables color. A stream that is not a terminal never gets color.
function useColor(stream, env) {
  const noColor = env ? env.NO_COLOR : undefined;
  return Boolean(stream && stream.isTTY) && !(typeof noColor === 'string' && noColor.length > 0);
}
function paint(on, code, text) { return on ? ESC + '[' + code + 'm' + text + ESC + '[0m' : text; }
function shown(file, cwd) {
  const relative = path.relative(cwd, file);
  return relative && !relative.startsWith('..') && !path.isAbsolute(relative) ? relative.split(path.sep).join('/') : file;
}
// An otlp URL can carry credentials; it is never printed.
function eventsLabel(target, cwd) {
  if (target === null || target === undefined) return 'off';
  if (target === '-') return 'stderr';
  if (target.startsWith('otlp:')) return 'otlp';
  return shown(path.resolve(cwd, target), cwd);
}
function runSummary(report, { plan, mode, events, cwd, color }) {
  const kernel = report.kernel || {};
  const rules = plan && Array.isArray(plan.rules) ? plan.rules : null;
  const roots = rules ? rules.filter(rule => rule.startsWith('c\t/workspace/')).map(rule => rule.slice('c\t/workspace/'.length)) : [];
  const count = rules ? rules.length + ' project rule' + (rules.length === 1 ? '' : 's') : 'unknown project rules';
  const creation = kernel.creation === 'safe-subtrees' ? 'new files only in ' + (roots.length ? roots.join(', ') : 'granted subtrees') : 'no new files';
  const exit = Number.isInteger(report.exitCode) ? 'exit ' + report.exitCode : 'exit signal ' + (report.signal || 'unknown');
  // Separate the optional guest counter from output-derived estimates.
  const { openObservation, openPhrase } = require('./runs.cjs');
  const denials = report.denials && Number.isInteger(report.denials.count) ? report.denials : null;
  const measured = openObservation(denials);
  const denialsBit = measured ? openPhrase(denials.count) : !denials ? 'denials not observable' : denials.count === 0 ? 'no refused file access in the output · incomplete coverage' : null;
  const refused = !measured && denials && denials.count > 0;
  const parts = [
    'tier 2 kernel ' + (kernel.restricted === true ? 'restricted' : 'not restricted') + ' (Landlock ABI ' + kernel.abi + (kernel.qualified === false ? ', not release-qualified' : '') + ')',
    'mode ' + mode,
    'policy ' + report.policySource + ' ' + String(report.policySha256).slice(0, 8),
    'kernel ' + count + ', ' + creation + (denialsBit ? ', ' + denialsBit : ''),
    paint(color, report.exitCode === 0 ? (refused ? '33' : '32') : '31', exit),
  ];
  if (refused) {
    const noun = denials.count === 1 ? ' permission error hint' : ' permission error hints';
    const first = typeof denials.first === 'string' ? ' (first: ' + denials.first.replace(/[\x00-\x1f\x7f-\x9f]/g, ' ') + ')' : '';
    parts.push(paint(color, '33', denials.count + noun + ' in workload output' + first + ' — check the output; a test runner may have run nothing'));
  }
  if (report.stopped) parts.push('stopped ' + report.stopped);
  // Content guardrails are an agent-hook control; a run with them is never shown as if they applied.
  if (Array.isArray(report.notApplied) && report.notApplied.includes('contentGuardrails')) parts.push('content guardrails not applied in the run (agent hook only)');
  if (kernel.backend === 'colima-container-landlock') parts.push('macOS host processes not confined');
  parts.push('run ' + report.runId, 'events ' + eventsLabel(events, cwd));
  return paint(color, '1', 'secvelope:') + ' ' + parts.join(' · ');
}
// The running service's build next to this CLI's (secvelope status); nothing when status was not given builds.
function serviceBuildText(view) {
  if (view.cliBuild === undefined) return '';
  if (view.serviceBuildMatches === true) return ', build ' + view.serviceBuild + ' (the same as this CLI)';
  const running = view.serviceBuild === null ? 'unknown (an older Secvelope started it)' : view.serviceBuild;
  if (view.cliBuild === null) return ', build ' + running + '; this CLI could not read its own build';
  return ', build ' + running + ', not this CLI\'s ' + view.cliBuild + ': the next checked tool call or secvelope init replaces it';
}
// Cursor loads .claude/settings*.json hooks; Secvelope's Claude hook refuses every Cursor event (exit 2).
const CURSOR_TEXT = 'Cursor loads this project\'s Claude hooks and Secvelope blocks every Cursor tool call here (not supported yet)';
const CURSOR_NEXT = 'use Claude Code in this project; to use Cursor here, route its tool calls through the secvelope check wrapper (docs/any-agent.md)';
const CURSOR_INIT_NEXT = 'Cursor tool calls are blocked here, so to use Cursor, route its tool calls through the secvelope check wrapper (docs/any-agent.md)';
// Observed liveness: a hook counts as live only after a receipt from a real Claude Code session (not a
// self-test) exists. Until then the line says so; a history that could not be read is never "none seen".
const NO_LIVE = 'hook installed, no live decision seen yet';
function liveText(live, color) {
  const warn = paint(color, '33', '!');
  if (!live || live.error) return warn + ' hook installed; whether a live decision was seen is not known (' + ((live && live.error) || 'RECEIPT_UNAVAILABLE') + ')';
  if (live.seen) return 'ok live decision seen at ' + live.lastAt + ' (session ' + live.sessionId + ')';
  return warn + ' ' + NO_LIVE + (live.scope === 'recent-segments' ? ' (the newest receipt segments were read)' : '');
}
// One line per MCP server: its name, scope and label (lib/mcp-config.cjs serverLabels).
function mcpRows(servers) {
  return (Array.isArray(servers) ? servers : []).map(item => item.name + (item.scope ? ' (' + item.scope + ' scope)' : '') + ': ' +
    (item.label || (item.status === 'drift' ? 'drift: not as secvelope mcp protect wrote it' : item.status)));
}
// A time since `iso` as status shows it: "12s ago", "5m ago", "3h ago", "2d ago"; "never" for null.
function age(iso, now = Date.now()) {
  const at = typeof iso === 'string' ? Date.parse(iso) : NaN;
  if (Number.isNaN(at)) return 'never';
  const seconds = Math.max(0, Math.floor((now - at) / 1000));
  if (seconds < 60) return seconds + 's ago';
  if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
  if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
  return Math.floor(seconds / 86400) + 'd ago';
}
// The connection row: `connected <host> · <N> pending · last upload <age> · parked <K>` for a connected
// project (upload-only: the local policy still decides), or why the saved connection cannot be used.
function connectionRow(connection, now = Date.now()) {
  if (!connection || connection.mode === 'local') return 'local (not connected)';
  if (connection.mode === 'invalid') return '.secvelope/remote.json is not a valid connection (' + connection.error + '); run secvelope connect again, or secvelope disconnect';
  const upload = connection.upload || {};
  const pending = Number.isSafeInteger(upload.pending) ? upload.pending + ' pending' : 'pending unknown';
  const parked = Number.isSafeInteger(upload.parked) ? 'parked ' + upload.parked : 'parked unknown';
  const last = upload.state === 'unreadable' ? 'upload checkpoint unreadable' : 'last upload ' + age(upload.lastUploadAt, now);
  return 'connected ' + connection.host + ' · ' + pending + ' · ' + last + ' · ' + parked;
}
// Offline boundary preflight: what the host alone can say about where checks apply. Reads only the platform and
// architecture it is given; it starts nothing and observes no kernel, so every protection that needs one is listed
// as unverified. Process scope names where `secvelope run` would place a command, never that it has been confined.
function processScopeText(platform) {
  switch (platform) {
    case 'darwin':
      return 'macOS: secvelope run targets a Linux guest, which may be a shared Colima guest; no confirmed dedicated guest; host processes are not confined';
    case 'linux':
      return 'Linux: possible native Linux confinement or a container sharing this host\'s kernel; neither confirmed; no confirmed dedicated guest; processes started outside secvelope run are not confined';
    case 'win32':
      return 'Windows: secvelope run delegates to WSL2; no confirmed dedicated guest; Windows host processes are not confined';
    default:
      return 'no supported secvelope run boundary for this platform; no confirmed dedicated guest';
  }
}
const SUPPORTED_PLATFORMS = new Set(['darwin', 'linux', 'win32']);
function boundaryPreflight({ platform, arch } = {}) {
  return {
    platform: String(platform), arch: String(arch),
    routedChecks: 'tool calls routed through the Secvelope hook only (tier 1); other processes are not checked',
    processScope: processScopeText(platform),
    unverified: [
      'kernel confinement (not observed by status)',
      'kernel and guest features such as Landlock (not read from the host)',
      '/proc visibility and access restrictions (not read by status)',
      'interactive session support and a dedicated guest (not observed by status)',
      'release qualification (qualified: false)',
      'server-managed and user settings',
    ],
    next: SUPPORTED_PLATFORMS.has(platform)
      ? 'secvelope doctor probes the kernel layer and may start a probe container; run it only where that is acceptable'
      : 'no supported secvelope run boundary here: do not rely on it; keep to the hook-routed checks (tier 1) and run secvelope doctor only where a probe is acceptable',
  };
}
function boundaryPreflightRows(preflight) {
  const row = (label, text) => '  ' + label.padEnd(12) + text;
  return [
    row('boundary', preflight.platform + '/' + preflight.arch + ' (offline preflight; nothing launched)'),
    row('routed', preflight.routedChecks),
    row('process', preflight.processScope),
    row('unverified', preflight.unverified.join('; ')),
    row('safe next', preflight.next),
  ];
}
function statusView(view, { cwd, color }) {
  const row = (label, text) => '  ' + label.padEnd(12) + text;
  const ready = view.service === 'ready';
  // Managed settings are shown when they say something about the hook (managedMatters); user settings are never read.
  const managed = managedMatters(view.managedSettings) ? view.managedSettings : null;
  const seen = view.managedSettings;
  const unchecked = !seen || !seen.checked ? 'user and managed settings not checked'
    : seen.unreadable && seen.unreadable.length ? 'managed settings not all readable; server-managed and user settings not checked'
      : 'managed settings checked; server-managed and user settings not checked';
  const blocked = Boolean(managed && managed.blocksProjectHooks);
  const wiredHere = Boolean(view.agentHooks && view.agentHooks.wired && !blocked);
  // Cursor runs this project's Claude hooks, so with the hook wired every Cursor tool call is refused here.
  const cursorShown = Boolean(wiredHere && view.cursor && view.cursor.present);
  // Every channel is reported as read or not checked; the row is a fact like the others.
  const managedRow = seen && seen.checked ? managedLine(seen) : null;
  const hooks = blocked
    ? 'hook will not load: managed settings ' + (managed.reason === 'managed-disable-all-hooks' ? 'disable all hooks' : 'allow managed hooks only') + ' (' + managedSource(managed) + ')'
    : view.agentHooks && view.agentHooks.disabledIn
    ? 'not wired: hooks disabled in ' + view.agentHooks.disabledIn + ' ("disableAllHooks": true, so Claude Code runs no hooks; ' + unchecked + ')'
    : view.agentHooks && view.agentHooks.wired
    ? 'a Secvelope hook is wired in ' + view.agentHooks.files.join(', ') + (view.agentHooks.loadedAt ? '; tier 1 loaded: a Claude Code session started at ' + view.agentHooks.loadedAt
      : view.agentHooks.loadRecord === 'unreadable' ? '; the load record .secvelope/agent-hooks.json could not be read, so whether a Claude Code session loaded tier 1 is unknown'
        : '; not yet observed by status (tier 1 requested until a Claude Code session starts)')
    : 'no Secvelope hook found in .claude/settings.json or .claude/settings.local.json (' + unchecked + ')';
  const modeText = MODE_TEXT.get(view.mode) || view.mode;
  const modeRow = view.mode === 'enforce' ? modeText : modeText + '; secvelope run refuses to launch';
  const next = blocked ? 'ask an admin to add the Secvelope hook to ' + managedSource(managed) + ' (secvelope init prints the exact entries), then run secvelope status'
    : !ready ? 'secvelope init (starts the local service; safe to rerun)'
    : cursorShown ? CURSOR_NEXT
    : view.mode === 'enforce' ? 'secvelope run -- COMMAND [ARGS...]'
      : view.mode === 'audit' ? 'secvelope enforce (audit records policy denies but does not block them)'
        : 'secvelope enforce (secvelope run launches only in enforce mode)';
  return [
    'Secvelope status for ' + shown(view.project, cwd),
    row('mode', modeRow),
    row('policy', shown(view.policyPath, cwd)),
    ...(view.standardLine ? [row('standard', view.standardLine)] : []),
    row('service', ready ? paint(color, view.serviceBuildMatches === false ? '33' : '32', 'ready at ' + view.address + serviceBuildText(view)) : paint(color, '33', 'stopped')),
    row('connection', connectionRow(view.connection)),
    row('receipts', receiptsLine(view)),
    row('tier 1', 'tool-call gate: service ' + (ready ? 'ready' : 'stopped') + '; ' + hooks),
    ...(managedRow ? [row('managed', blocked ? paint(color, '31', managedRow) : managedRow)] : []),
    ...(wiredHere && view.liveDecision ? [row('live', liveText(view.liveDecision, color))] : []),
    ...(cursorShown ? ['  ' + paint(color, '33', '!') + ' cursor  ' + CURSOR_TEXT] : []),
    ...mcpRows(view.mcp).map(text => row('mcp', text)),
    row('tier 2', 'kernel: not observed by status — run secvelope doctor'),
    ...(view.boundaryPreflight ? boundaryPreflightRows(view.boundaryPreflight) : []),
    // A policy that names a shipped template but lacks rules its mapping claims (hollow-policy.cjs).
    ...(Array.isArray(view.weakerThanTemplate) && view.weakerThanTemplate.length ? [weakerLine(view.weakerThanTemplate)] : []),
    'next: ' + next,
  ].join('\n');
}
function denyCounts(policy) {
  const data = policy.dataAccess || {};
  const bash = policy.toolActions && policy.toolActions.bash ? policy.toolActions.bash : {};
  return { read: (data.readDeny || []).length, write: (data.writeDeny || []).length, command: (bash.deny || []).length };
}
// The summary's denies / lets through / not contained lines, generated from the loaded policy rather
// than hardcoded, so they stay true if the template's denies/allows change. Only meaningful for the claude-code template;
// the default template has no bash/subprocess/unknownTools shape to summarize this way.
// Each part names a group of rules that is present in the loaded policy, in the words of what those
// rules enforce, so the line never claims a broader category ("destructive commands") than the patterns
// actually cover.
function deniesText(policy) {
  const data = (policy && policy.dataAccess) || {}, actions = (policy && policy.toolActions) || {};
  const bashDeny = (actions.bash && actions.bash.deny) || [], apiDeny = (actions.api && actions.api.deny) || [];
  const writeDeny = data.writeDeny || [];
  const has = (list, test) => list.some(pattern => test(pattern));
  const parts = [];
  if ((data.readDeny || []).length) parts.push('reading secret files');
  const git = [];
  if (has(bashDeny, p => p.startsWith('git push') && /--force|-f\*|\+\*/.test(p))) git.push('force-push');
  if (has(bashDeny, p => p.startsWith('git reset --hard'))) git.push('reset --hard');
  if (has(bashDeny, p => p.startsWith('git clean'))) git.push('clean');
  const homeOrRoot = has(bashDeny, p => /^rm -\*[rR]\* (?:~|\/|\$HOME)/.test(p));
  if (git.length || homeOrRoot) {
    const last = homeOrRoot ? 'recursive deletes of home, root or paths outside the project' : null;
    const all = last ? [...git, last] : git;
    parts.push(all.length > 1 ? all.slice(0, -1).join(', ') + ' and ' + all.at(-1) : all.at(0));
  }
  if (has(writeDeny, p => p.includes('.claude/settings') || p.includes('.claude/hooks') || p.includes('.mcp.json'))) {
    parts.push(has(writeDeny, p => p.includes('.claude/commands') || p.includes('.claude/agents'))
      ? 'direct edits to agent settings, hooks, MCP config and agent folders (commands, agents, skills)'
      : 'direct edits to agent settings, hooks and MCP config');
  }
  if (has(bashDeny, p => /^(?:npm|pnpm|yarn) publish|^twine upload|^cargo publish/.test(p))) parts.push('publishing packages');
  if (has(bashDeny, p => /^curl\* (?:-d|--data)\*https/.test(p))) parts.push('the listed data-sending calls');
  if (has(apiDeny, p => /^https?:\/\/(?:10\.|192\.168\.|169\.254\.)/.test(p))) parts.push('fetches of private and metadata addresses');
  // Content guardrails, as the gate reads them: {provider:'local'} alone denies every family; an absent family key denies.
  const guard = policy && policy.contentGuardrails;
  if (guard && typeof guard === 'object' && guard.provider === 'local') {
    const fields = new Map(Object.entries(guard)), original = !['injection', 'unsafe', 'pii'].some(name => fields.has(name));
    const action = name => original || !fields.has(name) ? 'deny' : fields.get(name);
    const phrasings = ['injection', 'unsafe'].filter(name => action(name) === 'deny').map(name => name === 'unsafe' ? 'unsafe-content' : name);
    if (phrasings.length) parts.push(`tool inputs holding listed ${phrasings.join(' or ')} phrasings`);
    if (action('pii') === 'egress') parts.push('personal data in calls that can send it off the machine');
    else if (action('pii') === 'deny') parts.push('personal data in tool inputs');
  }
  return parts.join('; ');
}
function wiredFor(result) { return Boolean(result.hooks && ['installed', 'updated', 'unchanged'].includes(result.hooks.action)); }
function templateShape(policy) {
  const data = policy.dataAccess || {}, bash = (policy.toolActions && policy.toolActions.bash) || {};
  const deniesLine = deniesText(policy);
  const wideRead = (data.readAllow || []).includes('**'), wideWrite = (data.writeAllow || []).includes('**');
  // A content search over a folder is decided on the denied entries present in it, so a search of a
  // folder that holds a secret (for example the project root while it holds an unignored .env) is refused:
  // "reading and writing anywhere" on its own would overstate what the policy lets through.
  const letsThrough = wideRead && wideWrite
    ? 'reading and writing most files in the project, searches of folders that hold no secret files (see README Known limits), and everyday git/npm/test commands'
    : 'the paths and commands this policy explicitly allows';
  const notContainedParts = [];
  // A script the agent writes and then runs is one allowed write plus one recorded command: what the
  // script does is not seen by the gate.
  if (policy.subprocessPolicy === 'audit') notContainedParts.push('scripts the agent writes and runs', 'subprocess I/O once allowed');
  // The recursive-delete rules name home, root, absolute and parent paths only; `rm -rf src` is allowed.
  if (wideWrite && (bash.allow || []).includes('*')) notContainedParts.push('deletes inside the project (' + ((bash.deny || []).includes('git restore .') ? 'rm -rf src' : 'rm -rf src, git restore .') + ')');
  notContainedParts.push('env-var secrets');
  // The object form sets MCP tools apart: { mcp: 'deny', other: 'audit' } records only the non-MCP ones.
  const unknown = policy.unknownTools;
  if (unknown === 'audit' || (unknown && typeof unknown === 'object' && unknown.mcp === 'audit' && unknown.other === 'audit')) notContainedParts.push('unknown tools recorded not blocked');
  else if (unknown && typeof unknown === 'object' && unknown.other === 'audit') notContainedParts.push('unlisted tools other than MCP recorded not blocked');
  else if (unknown && typeof unknown === 'object' && unknown.mcp === 'audit') notContainedParts.push('unlisted MCP tools recorded not blocked');
  return { denies: deniesLine || 'nothing beyond the allow list', letsThrough, notContained: notContainedParts.join(', ') };
}
// The human secvelope init summary for one project. --json keeps the machine output (the `result`
// object) unchanged; this is the human view only.
function initSummary(result, { mode, policy, policyHold, projectType, gitRoot, agents, selfTest, selfTestOutcome, hookNode, color, standardLine, mcpServers, managed, receipt, live, cursor, mcpLabels, mcpLiteral } = {}) {
  const lines = [];
  const agentsShown = agents && agents.length ? agents.join(', ') : 'none';
  lines.push('project  ' + gitRoot + (projectType ? ' · ' + projectType : '') + ' · agents: ' + agentsShown);
  if (policyHold) {
    lines.push('mode     ' + mode + ' · every routed call is blocked pending policy review');
    lines.push(policyHold === 'missing' ? 'policy   No usable acceptance record was found. This alone does not show that the policy was edited.' :
      'policy   The current policy differs from the last accepted file.');
    lines.push('review   Inspect .secvelope/policy.json and run secvelope policy check.');
    for (const text of mcpRows(mcpLabels)) lines.push('mcp      ' + text);
    if (selfTest) lines.push('self-test failed  The gate requires an accepted policy before the hook can be tested.');
    lines.push('next: only if you approve this policy, run secvelope policy accept in a terminal, then secvelope init again');
    return lines.join('\n');
  }
  lines.push('template ' + result.template + ' · mode ' + (INIT_MODE_TEXT.get(mode) || mode));
  if (standardLine) lines.push('policy   ' + standardLine);
  // init allows no MCP tool on its own: each configured server is named with the way to allow one tool.
  if (mcpServers && !mcpServers.servers.length) lines.push('mcp      no MCP servers in .mcp.json; MCP tools are denied until you add them to toolActions.allowed');
  if (mcpServers) for (const server of mcpServers.servers) lines.push('mcp      ' + server + ' (.mcp.json): its tools are denied until listed; to allow one, ' + mcpAllow.optInGuidance(server));
  if (mcpServers && mcpServers.skipped) lines.push('mcp      ' + mcpServers.skipped + ' server name(s) in .mcp.json were not named (names must be letters, digits, _ or -)');
  for (const text of mcpRows(mcpLabels)) lines.push('mcp      ' + text);
  // Literal credentials still in .mcp.json: the gateway moves them to the Keychain (at rest).
  if (Array.isArray(mcpLiteral) && mcpLiteral.length) lines.push(paint(color, '33', '!') + ' mcp literal credentials in .mcp.json -> secvelope mcp protect --all');
  if (result.modeChange) lines.push('note     mode ' + result.modeChange.from + ' -> ' + result.modeChange.to);
  // init never switches an existing project's mode on its own: an audit project rerun without --mode
  // stays in audit, even though new projects now start in enforce.
  if (result.modeSource === 'kept' && mode === 'audit') lines.push(KEPT_AUDIT_LINE);
  if (Array.isArray(result.weakerThanTemplate) && result.weakerThanTemplate.length) lines.push(weakerLine(result.weakerThanTemplate));
  const hookDefault = policy.version === 'claude-default@1' || policy.version === 'codex-default@1';
  const mapped = !hookDefault && (result.template === 'claude-code' || result.template === 'owasp-baseline');
  const rate = mapped ? blockRateLine(mode) : null;
  if (rate) lines.push(rate);
  if (mode === 'audit') lines.push(...AUDIT_LINES);
  const guardrails = guardrailsLine(policy, mode);
  if (guardrails) lines.push(guardrails);
  const grants = grantsLine(policy);
  if (grants) lines.push(grants);
  lines.push('ok policy    ' + (result.template === 'claude-code' ? 'Claude Code template, ' : '') + '.secvelope/policy.json');
  lines.push('ok keys      receipt signing key ready');
  lines.push('ok gate      loopback, this project');
  const wired = result.hooks && ['installed', 'updated', 'unchanged'].includes(result.hooks.action);
  if (result.hooks && result.hooks.action === 'skipped') lines.push('no claude    not wired (--no-hooks)');
  else if (policy.version === 'codex-default@1' && !wired) lines.push('codex        Policy selected. Check hook trust in Codex with /hooks.');
  else if (result.hooks && result.hooks.action === 'not-detected') lines.push('no claude    no Claude Code found (no .claude folder here and no claude on PATH)');
  // Render the action Secvelope actually took (a rerun prints "unchanged") instead of always claiming a
  // fresh "installed".
  else lines.push('ok claude    hooks ' + result.hooks.action + ': PreToolUse + SessionStart + Stop · remove: secvelope hook claude --remove');
  // Managed settings outrank the project file the hook was written to: under allowManagedHooksOnly
  // (without the Secvelope hook in them) or disableAllHooks it never loads, so init claims nothing.
  const blocked = Boolean(wiredFor(result) && managed && managed.view && managed.view.blocksProjectHooks);
  if (blocked) {
    const view = managed.view;
    if (view.reason === 'managed-disable-all-hooks') {
      lines.push(paint(color, '31', 'x') + ' hook will not load: managed settings disable all hooks (' + managedSource(view) + ')');
      lines.push('  an admin removes "disableAllHooks": true from ' + managedSource(view) + '; Claude Code runs no hooks while it is set');
    } else {
      lines.push(paint(color, '31', 'x') + ' hook will not load: managed settings allow managed hooks only');
      lines.push('  an admin adds these entries to the "hooks" of ' + managedSource(view) + ':');
      for (const line of String(managed.snippet || '').split('\n')) lines.push('    ' + line);
    }
  } else if (wiredFor(result) && managed && managed.view && managed.view.checked && (managed.view.allowManagedHooksOnly || managed.view.unreadable.length || managed.view.reason)) {
    const line = managedLine(managed.view);
    lines.push(line.startsWith('!') ? paint(color, '33', '!') + line.slice(1) : line);
  }
  // The self-test's outcome is checked before claiming "ok self-test". A broken hook (timeout, crash,
  // wrong exit code) gets a failure line instead, and audit mode, which never blocks anything, gets its
  // own unmistakable line rather than the enforce-only "ok self-test" / "first block" shape.
  // After a failed self-test the summary must not say "tier 1 requested" or "next: claude", and
  // removing and reinstalling the hook would pin the same interpreter again when that interpreter is
  // the cause. So a failed self-test names the pinned interpreter, says tier 1 is not working, and
  // makes the fix the next step.
  const failed = Boolean(wired && selfTest && !(selfTestOutcome && selfTestOutcome.ok));
  const receiptLines = () => {
    if (!receipt) return;
    if (receipt.id) {
      lines.push('ok receipt     ' + receipt.id.slice(0, 16) + ' signed for this decision (the receipt in the sentence above)');
      lines.push('   verify offline: ' + receipt.verifyCommand);
      lines.push(VERIFY_LIMIT_NOTE);
    } else lines.push(paint(color, '33', '!') + ' receipt      the signed receipt of this decision could not be read back' + (receipt.code ? ' (' + receipt.code + ')' : '') + '; secvelope verify checks the whole history');
  };
  if (wired && selfTest) {
    if (!failed && mode === 'enforce') {
      lines.push('ok self-test');
      const mark = color ? '✓' : 'ok';
      lines.push(mark + ' first block  Read .env → denied in ' + selfTest.ms + ' ms. This is what claude will see:');
      lines.push('  ' + selfTest.sentence);
      receiptLines();
    } else if (!failed && mode === 'audit') {
      lines.push('would deny  Read .env in ' + selfTest.ms + ' ms (audit: recorded, not blocked; secvelope enforce would block it).');
      receiptLines();
    } else {
      lines.push('self-test failed  ' + (selfTestOutcome ? selfTestOutcome.reason : 'no result') + '.' + (hookNode ? ' The hook runs ' + hookNode + '.' : ''));
    }
  }
  // The verify limit, once: under the receipt's verify line when one was printed, here otherwise.
  if (!lines.includes(VERIFY_LIMIT_NOTE)) lines.push(VERIFY_LIMIT_LINE);
  lines.push('claude code  tier 1 ' + (blocked ? 'NOT loading (managed settings outrank .claude/settings.local.json)' : failed ? 'NOT working (self-test failed)' : wired ? 'requested (hooks wired; confirmed on your next claude session)' : 'not wired'));
  // Observed liveness: until a real Claude Code session's decision is in the receipts, say so.
  if (wired && !blocked && !failed && live && !live.seen) lines.push(liveText(live, color));
  const cursorShown = Boolean(wired && cursor && cursor.present);
  if (cursorShown) lines.push(paint(color, '33', '!') + ' cursor  ' + CURSOR_TEXT);
  if (wired && !failed) lines.push('policy   Describe Claude permissions with secvelope policy draft, or an agent job with secvelope workflow draft --help');
  lines.push('other agents  call `secvelope check` before each tool call · docs/any-agent.md');
  lines.push('scripts      tier 2 kernel confinement is separate and per command (secvelope run -- COMMAND)');
  if (policy.version === 'daily-developer@1') {
    lines.push('developer    Review active rules with secvelope policy explain. Only use build and test commands in trusted projects.');
    lines.push('sandbox      The Mac preview saves existing-file edits only. Shell tools and network access are restricted.');
  }
  if (hookDefault) lines.push(mode === 'audit'
    ? 'hook only    Audit records test and build commands without blocking them.'
    : 'hook only    Project test and build commands are blocked. Run tests yourself or use secvelope run with a supported sandbox.');
  if (policy.version === 'daily-developer@1' || hookDefault || result.template === 'claude-code' || result.template === 'owasp-baseline') {
    const shape = templateShape(policy);
    // In audit only self-protection blocks; the rest of this list is what enforce denies.
    lines.push('denies        ' + (mode === 'audit' ? 'in every mode: changes to Secvelope\'s own controls; in enforce: ' : '') + shape.denies);
    lines.push('lets through  ' + shape.letsThrough);
    lines.push('not contained ' + shape.notContained);
  } else {
    const counts = denyCounts(policy);
    lines.push('covers        ' + counts.read + ' read denies, ' + counts.write + ' write denies, ' + counts.command + ' command denies');
  }
  // The no-stable-node fallback warning lives on result.hooks.warnings (claude-hook.cjs's own
  // hookSummary prints it too); printing only the top-level warnings would let secvelope init pin
  // process.execPath with no warning in its own output.
  for (const warning of (result.hooks && result.hooks.warnings) || []) lines.push('warning  ' + warning);
  for (const warning of result.warnings || []) lines.push('warning  ' + warning);
  // secvelope init pins the first node 20+ it finds on PATH again, so a working node first on PATH is a real fix.
  const fix = 'fix the hook (' + (hookNode ? 'check that ' + hookNode + ' --version prints v20 or newer, or put a working node first on PATH; ' : '') +
    'secvelope status checks the gate), then run secvelope init again';
  const admin = blocked ? 'ask an admin to ' + (managed.view.reason === 'managed-disable-all-hooks' ? 'remove "disableAllHooks" from ' : 'add the entries above to ') + managedSource(managed.view) + ', then run secvelope init again' : null;
  const agentNext = result.next?.startsWith('secvelope run claude') ? 'secvelope run claude' : 'secvelope status';
  if(wired && !blocked && !failed && !result.workflow && agentNext==='secvelope run claude')
    lines.push('sandbox  starts with secvelope run claude · watch in a second terminal with secvelope trustview');
  lines.push('next: ' + (admin || (failed ? fix : result.workflow ? result.next : cursorShown ? agentNext + '; ' + CURSOR_INIT_NEXT : wired ? agentNext : result.next)));
  return lines.join('\n');
}
// secvelope policy accept: what changed since the policy was last recorded, one line per setting or rule list.
const REVIEW_ITEMS = 5, REVIEW_LINES = 20;
// JSON escapes C0 controls; renderSafe makes C1 and bidirectional characters visible too.
function reviewValue(value) {
  return value === undefined ? '(absent)' : renderSafe(JSON.stringify(value), 80);
}
function reviewList(label, items) {
  const listed = items.slice(0, REVIEW_ITEMS).map(item => reviewValue(item)).join(', ');
  return `${label} ${items.length}: ${listed}${items.length > REVIEW_ITEMS ? `, and ${items.length - REVIEW_ITEMS} more` : ''}`;
}
function policyReviewText(review, { cwd = process.cwd() } = {}) {
  const file = shown(review.policyPath, cwd).split(path.sep).join('/'), short = digest => digest ? digest.slice(0, 12) : 'none';
  if (review.unchanged) return `${file} is the policy already recorded (sha256 ${short(review.sha256)}); nothing changed.`;
  if (review.recordedSha256 === null) return `${file} has no usable record of an accepted policy; recording the current file (sha256 ${short(review.sha256)}) without a comparison.`;
  const lines = [`${file} changed since it was recorded (sha256 ${short(review.recordedSha256)} -> ${short(review.sha256)}):`];
  const changes = review.changes || [];
  for (const change of changes.slice(0, REVIEW_LINES)) {
    if (change.added || change.removed) {
      const parts = [];
      if (change.removed.length) parts.push(reviewList('removed', change.removed));
      if (change.added.length) parts.push(reviewList('added', change.added));
      lines.push(`  ${change.path}: ${parts.join('; ')}`);
    } else lines.push(`  ${change.path}: ${reviewValue(change.from)} -> ${reviewValue(change.to)}`);
  }
  if (changes.length > REVIEW_LINES) lines.push(`  and ${changes.length - REVIEW_LINES} more changed settings`);
  if (!changes.length) lines.push('  the rules are the same; only the file\'s formatting changed');
  return lines.join('\n');
}
function policyAcceptedText(accepted) {
  return `accepted: sha256 ${accepted.sha256.slice(0, 12)} is now the recorded policy; the gate checks calls against it again.`;
}
// secvelope enforce: the audit-mode tally of the last days, read before the switch, then the switch.
// One fact per line; a tally that could not be read is a warning and ends with a next line.
function tallyCounts(tally) {
  return (tally.allowed + (tally.advisory || 0)) + ' allowed · ' + tally.wouldDeny + ' would deny in enforce · ' + (tally.ranUnchecked || 0) + ' ran unchecked · ' + tally.blocked + ' blocked';
}
function enforceTallyText(tally) {
  const days = tally && Number.isInteger(tally.days) ? tally.days : 7;
  if (!tally || tally.error) return '! audit     the audit-mode tally of the last ' + days + ' days could not be read (' + ((tally && tally.error) || 'RECEIPT_UNAVAILABLE') + ')';
  if (tally.calls === 0) return 'ok audit    no audit-mode tool calls recorded in the last ' + days + ' days';
  return 'ok audit    last ' + days + ' days in audit mode: ' + tallyCounts(tally) + (tally.scope === 'recent-segments' ? ' (newest 4 receipt segments read)' : '');
}
function enforceModeText({ tally, previousMode, mode }) {
  const lines = ['ok mode     ' + (MODE_TEXT.get(mode) || mode) + (previousMode && previousMode !== mode ? ' (was ' + previousMode + ')' : ' (unchanged)')];
  if (!tally || tally.error) lines.push('next: secvelope verify');
  return lines.join('\n');
}
// secvelope remove: one fact per line, ok / ! / x first, and a next: line last.
function removeSummary(report, { color } = {}) {
  const mark = kind => kind === 'ok' ? paint(color, '32', 'ok') : kind === '!' ? paint(color, '33', '!') : paint(color, '31', 'x');
  const lines = report.lines.map(([kind, text]) => mark(kind) + ' ' + text);
  lines.push('next: ' + report.next);
  return lines.join('\n');
}
module.exports = { KNOWN_BAD, AUDIT_LINES, VERIFY_LIMIT_LINE, VERIFY_LIMIT_NOTE, blockRateLine, guardrailsLine, grantsLine, useColor, runSummary, statusView, boundaryPreflight, connectionRow, age, initSummary, removeSummary, deniesText, policyReviewText, policyAcceptedText, enforceTallyText, enforceModeText };
