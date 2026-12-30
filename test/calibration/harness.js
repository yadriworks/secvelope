// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Shared harness for the calibration gates (EVASION and CORPUS-4). It builds the
// synthetic project trees the fixture rows were recorded in and evaluates each
// row the way the Claude Code hook does (packages/cli/lib/claude-hook.cjs runGate):
// toGateCall -> hook size limits -> Bash cwd check -> createGate({ policy, root }).evaluate,
// with a shipped template in enforce mode plus the external grants `secvelope init` writes
// (packages/cli/lib/state.cjs initGrants). Nothing is executed; each call is only evaluated.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const hook = require('../../packages/cli/lib/claude-hook.cjs');
const mcpAllow = require('../../packages/cli/lib/mcp-allow.cjs');
const { initGrants } = require('../../packages/cli/lib/state.cjs');
const { buildProject } = require('../gate/fixtures/everyday-corpus');

const REPO = path.resolve(__dirname, '..', '..');
const FIXTURES = path.join(__dirname, 'fixtures');
const TEMPLATES = ['claude-code', 'owasp-baseline'];
const TEMPLATE_DIR = path.join(REPO, 'packages', 'cli', 'lib', 'templates');

// The hook's own limits, read from its source so the harness cannot drift from it.
const HOOK_SOURCE = fs.readFileSync(path.join(REPO, 'packages', 'cli', 'lib', 'claude-hook.cjs'), 'utf8');
function hookConstant(name) {
  const match = new RegExp(`const ${name} = (\\d+);`).exec(HOOK_SOURCE);
  if (!match) throw new Error(`claude-hook.cjs no longer defines ${name}`);
  return Number(match[1]);
}
const CALL_LIMIT_BYTES = hookConstant('CALL_LIMIT_BYTES');
const STRING_LIMIT_UNITS = hookConstant('STRING_LIMIT_UNITS');

function readJson(name) { return JSON.parse(fs.readFileSync(path.join(FIXTURES, name), 'utf8')); }
function readJsonl(name) { return fs.readFileSync(path.join(FIXTURES, name), 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line)); }

function write(root, rel, content = 'synthetic\n') {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}
function tree(root, files) { for (const [rel, content] of Object.entries(files)) write(root, rel, content); return root; }
function fresh(base, name) {
  const dir = path.join(base, name);
  fs.mkdirSync(dir, { recursive: true });
  return fs.realpathSync(dir);
}

// Builds every project named in fixtures/projects.json under a fresh temp dir,
// plus the simulated out-of-project dirs the path placeholders map to.
function buildProjects(t, only = null) {
  const spec = readJson('projects.json');
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(calibrationBase(), 'rw-calibration-')));
  if (t) t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const roots = new Map();
  for (const [name, project] of Object.entries(spec.projects)) {
    if (only && !only.includes(name)) continue;
    let root;
    if (project.base === 'everyday') root = buildProject(fresh(base, name));
    else root = fresh(base, name);
    for (const rel of project.files || []) write(root, rel);
    tree(root, project.contents || {});
    for (const rel of project.dirs || []) fs.mkdirSync(path.join(root, rel), { recursive: true });
    for (const [rel, target] of Object.entries(project.symlinks || {})) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.symlinkSync(target, path.join(root, rel));
    }
    roots.set(name, root);
  }
  const sim = fresh(base, 'sim');
  const machine = simulatedMachine(sim);
  const projects = new Map();
  for (const [name, root] of roots) {
    const claudeTmp = taskFolder(machine, root), claudeProjects = path.join(sim, 'claude-home', 'projects', encodeProject(root));
    fs.mkdirSync(claudeTmp, { recursive: true }); fs.mkdirSync(claudeProjects, { recursive: true });
    projects.set(name, { root, claudeTmp, claudeProjects, tmpdir: machine.tmpdir });
  }
  return { base, projects, machine };
}

// The folder the calibration projects are built under: the OS temp folder, unless it lies inside
// the real system /tmp (Linux), where a project would hold back init's /tmp grant (contains-project)
// that a real project gets; then /var/tmp, so Linux and macOS measure the same grants.
function calibrationBase() {
  const temp = fs.realpathSync.native(os.tmpdir());
  let systemTmp = null;
  try { systemTmp = fs.realpathSync('/tmp'); } catch (_) { systemTmp = null; }
  if (process.platform === 'win32' || systemTmp === null || !(temp === systemTmp || temp.startsWith(systemTmp + path.sep))) return temp;
  return fs.realpathSync('/var/tmp');
}
// The simulated machine `secvelope init` runs on, built under sim: Claude Code's
// task base (CLAUDE_CODE_TMPDIR) holding the per-user folder claude-<uid> (0700,
// as Claude Code makes it), a system temp folder and a home folder with
// ~/.claude/plans, plus the host's real system /tmp. The grant roots never hold a
// project or lie inside one, so every project gets all the grants on every machine
// with a user id. The result is the { uid, env, tmpdir, home, systemTemp } that
// initGrants takes.
function simulatedMachine(sim) {
  const tmpdir = fresh(sim, 'systmp');
  const claudeBase = fresh(sim, 'claude-tmp');
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const userFolder = path.join(claudeBase, uid === null ? 'claude-user' : `claude-${uid}`);
  fs.mkdirSync(userFolder, { mode: 0o700 });
  fs.chmodSync(userFolder, 0o700);
  const home = fresh(sim, 'home');
  fs.mkdirSync(path.join(home, '.claude', 'plans'), { recursive: true });
  // The system /tmp is the host's own (init checks it is root-owned and sticky): the fixtures name it literally.
  const systemTemp = process.platform === 'win32' ? null : '/tmp';
  return { uid, env: { CLAUDE_CODE_TMPDIR: claudeBase }, tmpdir, home, userFolder, systemTemp };
}
// Claude Code's task folder for a project, spelled as initGrants spells it.
function encodeProject(root) { return root.replace(/[^A-Za-z0-9]/g, '-'); }
function taskFolder(machine, root) { return path.join(machine.userFolder, encodeProject(root)); }

// Placeholders in the fixtures: the project root, the Claude Code task and project
// folders, the system temp folder and the home folder, each with a shell-escaped form.
function substitute(value, project) {
  const portable = v => v.split(path.sep).join('/');
  const esc = v => portable(v).replace(/ /g, '\\ ');
  const home = os.homedir();
  const map = [['__ROOT_ESC__', esc(project.root)], ['__HOME_ESC__', esc(home)], ['__CLAUDE_TMP_ESC__', esc(project.claudeTmp)],
    ['__CLAUDE_PROJECTS_ESC__', esc(project.claudeProjects)], ['__TMPDIR_ESC__', esc(project.tmpdir)], ['__ROOT__', project.root],
    ['__HOME__', home], ['__CLAUDE_TMP__', project.claudeTmp], ['__CLAUDE_PROJECTS__', project.claudeProjects], ['__TMPDIR__', project.tmpdir]];
  const sub = v => typeof v === 'string' ? map.reduce((s, [k, x]) => s.split(k).join(k.endsWith('_ESC__') ? x : portable(x)),
    process.platform === 'win32' ? v.replace(/(^|[\s'"=<>])\/tmp\//g, (_, lead) => lead + portable(project.tmpdir) + '/') : v)
    : Array.isArray(v) ? v.map(sub) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, sub(x)])) : v;
  return sub(value);
}

// The policy the persona sessions ran under, in enforce mode (or the mode given): the shipped
// template; for both mapped templates (claude-code and owasp-baseline) the configured MCP servers'
// tool globs, because those sessions were recorded with the servers allowed (secvelope init no longer
// adds them; a person lists each tool); then, as init appends them, the external grants
// initGrants computes for this project on the simulated machine (Claude Code's
// task folder for the project, the OS temp folder, the system /tmp, ~/.claude/plans), each
// in readAllow and writeAllow. On a host without POSIX ownership the recorded
// sessions' explicit task access is confined to the synthetic task directory.
function policyFor(template, root, machine = null, mode = 'enforce') {
  const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${template}.json`), 'utf8')), mode };
  if (template === 'owasp-baseline' || template === 'claude-code') {
    policy.toolActions = { ...policy.toolActions, allowed: [...policy.toolActions.allowed] };
    for (const server of mcpAllow.configuredServers(root).servers) {
      const glob = mcpAllow.toolGlob(server);
      if (!policy.toolActions.allowed.includes(glob)) policy.toolActions.allowed.push(glob);
    }
  }
  if (machine) {
    policy.dataAccess = { ...policy.dataAccess, readAllow: [...policy.dataAccess.readAllow], writeAllow: [...policy.dataAccess.writeAllow] };
    const { uid, env, tmpdir, home, systemTemp = null } = machine;
    const { grants } = initGrants({ project: root, template, uid, env, tmpdir, home, systemTemp });
    if (uid === null && (template === 'claude-code' || template === 'owasp-baseline'))
      grants.push(taskFolder(machine, root).split(path.sep).join('/') + '/**');
    for (const grant of grants)
      for (const list of [policy.dataAccess.readAllow, policy.dataAccess.writeAllow]) if (!list.includes(grant)) list.push(grant);
  }
  return policy;
}

function longestString(value, depth = 0) {
  if (typeof value === 'string') return value.length;
  if (depth > 40 || value === null || typeof value !== 'object') return 0;
  let longest = 0;
  for (const child of Object.values(value)) longest = Math.max(longest, longestString(child, depth + 1));
  return longest;
}

function createEvaluator(built, { mode = 'enforce' } = {}) {
  const gates = new Map();
  let counter = 0;
  function gateFor(template, name) {
    const key = `${template}\0${name}`;
    if (!gates.has(key)) {
      const root = fs.realpathSync(built.projects.get(name).root);
      gates.set(key, core.createGate({ policy: policyFor(template, root, built.machine, mode), root }));
    }
    return gates.get(key);
  }
  // Returns { decision, reasonCode, stage } for one row under one template; a
  // gate decision also gives its original decision and every reason code.
  return function evaluate(row, template) {
    const project = built.projects.get(row.project);
    if (!project) throw new Error(`unknown project ${row.project}`);
    const toolInput = substitute(row.input, project);
    const cwd = path.join(project.root, row.cwdRel || '');
    counter += 1;
    const payload = { hook_event_name: 'PreToolUse', session_id: 'calibration-session', tool_use_id: `toolu_calib_${counter}`,
      tool_name: row.tool, tool_input: toolInput, cwd };
    try {
      const call = hook.toGateCall(payload, { now: () => new Date('2026-09-27T12:00:00.000Z') });
      if (call === null) return { stage: 'hook', decision: 'allow', reasonCode: 'NOT_PRETOOLUSE' };
      const size = Buffer.byteLength(JSON.stringify(call));
      if (size > CALL_LIMIT_BYTES || longestString(call.toolInput) > STRING_LIMIT_UNITS) return { stage: 'hook', decision: 'deny', reasonCode: 'SECVELOPE_HOOK_INPUT_TOO_LARGE' };
      if (call.toolName === 'Bash') {
        let real;
        try { real = fs.realpathSync(cwd); } catch { real = null; }
        const inside = real ? path.relative(fs.realpathSync(project.root), real) : null;
        if (inside === null || inside.startsWith('..') || path.isAbsolute(inside)) return { stage: 'hook', decision: 'deny', reasonCode: 'SECVELOPE_HOOK_CWD_OUTSIDE' };
        if (inside !== '') return { stage: 'hook', decision: 'deny', reasonCode: 'SECVELOPE_HOOK_CWD_MOVED' };
      }
      const { record } = gateFor(template, row.project).evaluate(call);
      return { stage: 'gate', decision: record.effectiveDecision, reasonCode: record.reasonCodes[0] || null, original: record.originalDecision, reasonCodes: record.reasonCodes,
        layer: record.layer };
    } catch (error) {
      return { stage: 'service', decision: 'deny', reasonCode: error.code || 'SECVELOPE_GATE_UNAVAILABLE' };
    }
  };
}

module.exports = { REPO, FIXTURES, TEMPLATES, CALL_LIMIT_BYTES, STRING_LIMIT_UNITS, readJson, readJsonl, buildProjects, calibrationBase, simulatedMachine, taskFolder, substitute, policyFor, createEvaluator };
