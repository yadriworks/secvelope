// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// npm run release:check: proves the packed CLI installs and works with nothing but the
// tarball. It packs both packages with scripts/pack-cli.js into a temporary folder, installs
// the CLI tarball offline into a fresh temporary npm prefix (the core package comes from the
// bundle inside the tarball, never from the registry or this checkout), then runs the
// installed `ringwall`: `--version --json`, `init` in a new git repository, `enforce`, and the
// Claude Code hook command that `init` wrote, fed a PreToolUse Read of .env, which must be
// denied as a secret-file read. HOME points into the temporary folder, so nothing outside it
// is read or written; the local service is stopped and the folder removed at the end
// (--keep leaves it for inspection). Publishes nothing. Runs on macOS and Linux.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const { packCli } = require('./pack-cli');

const ROOT = path.resolve(__dirname, '..');
const CLI_NAME = '@yadriward/ringwall-cli';
const CORE_NAME = '@yadriward/ringwall-core';
const HOOK_MARK = '# ringwall-managed:v1';

// A failed step: an Error marked as a check failure, carrying its next: line. (No class with a
// constructor and no computed key: check:require-graph refuses both in scripts.)
const fail = (message, next) => { const error = new Error(message); error.next = next; error.checkFailed = true; throw error; };
const isCheckError = error => Boolean(error && error.checkFailed === true);

function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }

// The child environment: no npm_* variables inherited from `npm run` (they would carry the
// caller's prefix, cache or registry settings), HOME inside the work folder, and the node
// running this script first on PATH so the installed shebang finds the same node.
function childEnv(home) {
  const env = Object.fromEntries(Object.entries(process.env)
    .filter(([key]) => !/^npm_/i.test(key) && key !== 'RINGWALL_TOKEN' && key !== 'INIT_CWD'));
  env.HOME = home;
  env.PATH = [path.dirname(process.execPath), process.env.PATH || '/usr/bin:/bin'].join(path.delimiter);
  env.NO_COLOR = '1';
  return env;
}

function run(command, args, { cwd, env, input = '', timeout = 120000 }) {
  const result = spawnSync(command, args, { cwd, env, input, encoding: 'utf8', timeout, stdio: ['pipe', 'pipe', 'pipe'] });
  if (result.error) fail(`${path.basename(command)} ${args[0] || ''} could not run: ${result.error.code || result.error.message}`, 'check that node, npm and git are on PATH, then run npm run release:check again');
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}
const lastLine = text => (text || '').trim().split('\n').at(-1) || '(no output)';

function parseJson(text, what) {
  try { return JSON.parse(text); } catch { return fail(`${what} did not print JSON: ${lastLine(text)}`, 'run the same command by hand with --json and read its output'); }
}

function releaseCheck({ keep = false, report = () => {} } = {}) {
  if (process.platform === 'win32') fail('release:check runs on macOS and Linux only', 'run it on a macOS or Linux machine');
  const cliManifest = readJson(path.join(ROOT, 'packages', 'cli', 'package.json'));
  const coreManifest = readJson(path.join(ROOT, 'packages', 'core', 'package.json'));
  const version = cliManifest.version;
  // A Map lookup, not obj[name]: check:require-graph refuses computed member access in scripts.
  const corePin = new Map(Object.entries(cliManifest.dependencies || {})).get(CORE_NAME);
  if (coreManifest.version !== version || corePin !== version)
    fail(`package versions disagree: cli ${version}, core ${coreManifest.version}, cli depends on core ${corePin}`, 'set the same version in both package.json files and in the cli dependency pin');

  const work = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ringwall-release-check-')));
  const home = path.join(work, 'home'), prefix = path.join(work, 'prefix'), repo = path.join(work, 'project');
  const dist = path.join(work, 'dist'), cache = path.join(work, 'npm-cache'), npmrc = path.join(work, 'npmrc');
  for (const dir of [home, prefix, repo]) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(npmrc, '');
  const env = childEnv(home);
  const bin = path.join(prefix, 'bin', 'ringwall');
  let initialized = false;
  try {
    // 1. Pack from tracked files.
    let packed;
    try { packed = packCli(dist); } catch (error) { fail(error.message, 'fix the packing problem above, then run npm run release:check again'); }
    report(`packed ${path.basename(packed.core)} and ${path.basename(packed.cli)} from ${packed.commit ? packed.commit.slice(0, 12) : 'no commit'}${packed.dirty ? ' (plus uncommitted changes)' : ''}`);

    // 2. Install the CLI tarball offline into a fresh prefix.
    const install = run('npm', ['install', '--global', '--prefix', prefix, '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
      '--cache', cache, '--userconfig', npmrc, packed.cli], { cwd: work, env, timeout: 180000 });
    if (install.status !== 0) fail(`offline install of ${path.basename(packed.cli)} failed: ${lastLine(install.stderr)}`, 'check that the tarball bundles the core package (node scripts/pack-cli.js DIR lists it)');
    if (!fs.existsSync(bin)) fail('the install did not create the ringwall command in the prefix', 'check the bin field in packages/cli/package.json');
    const installed = path.join(prefix, 'lib', 'node_modules', ...CLI_NAME.split('/'));
    const bundled = path.join(installed, 'node_modules', ...CORE_NAME.split('/'), 'package.json');
    if (!fs.existsSync(bundled) || readJson(bundled).version !== version) fail(`the installed CLI does not carry ${CORE_NAME} ${version} in its bundle`, 'check bundledDependencies in packages/cli/package.json');
    report(`installed ${CLI_NAME} ${version} offline into a fresh prefix, with ${CORE_NAME} ${version} from its bundle`);

    // 3. The installed command reports the packed version and commit.
    const ver = run(bin, ['--version', '--json'], { cwd: work, env });
    if (ver.status !== 0) fail(`ringwall --version --json exited ${ver.status}: ${lastLine(ver.stderr)}`, 'run the installed ringwall --version by hand and read its error');
    const reported = parseJson(ver.stdout, 'ringwall --version --json');
    if (reported.name !== CLI_NAME || reported.version !== version || reported.commit !== packed.commit || reported.dirty !== packed.dirty)
      fail(`ringwall --version --json reported ${JSON.stringify(reported)}, expected ${CLI_NAME} ${version} at the packed commit`, 'check lib/build-info.json in the tarball and the version in packages/cli/package.json');
    report(`ringwall --version --json: ${reported.name} ${reported.version}${reported.commit ? ` (commit ${reported.commit.slice(0, 12)})` : ''}`);

    // 4. init in a new git repository wires the Claude Code hook with content guardrails on.
    const gitInit = run('git', ['init', '--quiet', repo], { cwd: work, env });
    if (gitInit.status !== 0) fail(`git init failed: ${lastLine(gitInit.stderr)}`, 'check that git is installed');
    // Identify the temporary project as Claude Code even on runners without the Claude CLI.
    fs.mkdirSync(path.join(repo, '.claude'));
    const init = run(bin, ['init', '--project', repo, '--json'], { cwd: repo, env });
    if (init.status !== 0) fail(`ringwall init exited ${init.status}: ${lastLine(init.stderr)}`, 'run ringwall init in a new git repository by hand and read its error');
    initialized = true;
    const body = parseJson(init.stdout, 'ringwall init --json');
    if (body.initialized !== true || !body.hooks || body.hooks.action !== 'installed' || body.hooks.agent !== 'claude')
      fail(`ringwall init did not install the Claude Code hook: ${JSON.stringify(body.hooks || null)}`, 'run ringwall init --json by hand and read the hooks field');
    const policy = readJson(path.join(repo, '.ringwall', 'policy.json'));
    const guard = policy.contentGuardrails || {};
    if (guard.provider !== 'local' || guard.injection !== 'deny' || guard.unsafe !== 'deny' || guard.pii !== 'egress')
      fail(`the policy ringwall init wrote has content guardrails ${JSON.stringify(policy.contentGuardrails || null)}, expected them on`, 'check the claude-code template in packages/core');
    report(`ringwall init: ${body.template} policy in ${body.mode} mode, content guardrails on, Claude Code hook installed`);

    // 5. enforce (a no-op when init already chose enforce mode).
    const enforce = run(bin, ['enforce', '--project', repo, '--json'], { cwd: repo, env });
    if (enforce.status !== 0) fail(`ringwall enforce exited ${enforce.status}: ${lastLine(enforce.stderr)}`, 'run ringwall enforce by hand and read its error');
    if (readJson(path.join(repo, '.ringwall', 'policy.json')).mode !== 'enforce') fail('ringwall enforce did not set enforce mode', 'run ringwall status and read the mode');
    report('ringwall enforce: enforce mode');

    // 6. The hook command init wrote, run as Claude Code runs it, denies a Read of .env.
    const settings = readJson(path.join(repo, '.claude', 'settings.local.json'));
    const commands = ((settings.hooks || {}).PreToolUse || []).flatMap(entry => entry.hooks || []).map(hook => hook.command || '');
    const hook = commands.find(command => command.endsWith(HOOK_MARK));
    if (!hook) fail('.claude/settings.local.json has no Ringwall PreToolUse hook', 'run ringwall hook claude in the project');
    if (!hook.includes('gate --agent claude') || !hook.includes(installed)) fail('the PreToolUse hook does not run the installed ringwall gate --agent claude', 'run ringwall init again with the installed CLI');
    const payload = { session_id: 'release-check', transcript_path: '', cwd: repo, permission_mode: 'default', hook_event_name: 'PreToolUse',
      tool_name: 'Read', tool_input: { file_path: path.join(repo, '.env') }, tool_use_id: 'toolu_release_check' };
    const gate = run('/bin/sh', ['-c', hook], { cwd: repo, env, input: JSON.stringify(payload) });
    let decision = null;
    try { decision = JSON.parse(gate.stdout).hookSpecificOutput; } catch { decision = null; }
    const reason = (decision && decision.permissionDecisionReason) || '';
    if (gate.status !== 2 || !decision || decision.permissionDecision !== 'deny' || !reason.includes('PATH_READDENY'))
      fail(`the hook did not deny a Read of .env as a secret-file read (exit ${gate.status}): ${reason || lastLine(gate.stderr)}`, 'run ringwall status in the project and check the readDeny list in .ringwall/policy.json');
    // The agent reads this sentence: it must not tell the agent to run a command.
    if (/\brun\b/i.test(reason)) fail(`the deny reason the agent reads names a command: ${reason}`, 'remove the command from the hook deny sentence');
    report('PreToolUse Read .env through the installed hook (ringwall gate --agent claude): denied, PATH_READDENY');
    return { version, commit: packed.commit, dirty: packed.dirty };
  } finally {
    if (initialized) run(bin, ['stop', '--project', repo, '--json'], { cwd: repo, env, timeout: 30000 });
    if (keep) report(`kept ${work}`);
    else fs.rmSync(work, { recursive: true, force: true });
  }
}

if (require.main === module) {
  const json = process.argv.includes('--json');
  const keep = process.argv.includes('--keep');
  const checks = [];
  try {
    const result = releaseCheck({ keep, report: line => { checks.push(line); if (!json) console.log(`ok ${line}`); } });
    if (json) console.log(JSON.stringify({ ok: true, ...result, checks }));
    else console.log(`ok release check passed for ${CLI_NAME} ${result.version}; nothing was published`);
  } catch (error) {
    const next = isCheckError(error) ? error.next : 'read the error above, then run npm run release:check again';
    const message = isCheckError(error) ? error.message : String(error && error.stack || error);
    if (json) console.log(JSON.stringify({ ok: false, checks, error: message, next }));
    else { console.error(`x ${message}`); console.error(`next: ${next}`); }
    process.exitCode = 1;
  }
}
module.exports = { releaseCheck };
