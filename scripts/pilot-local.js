// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The local Mac pilot (docs/mac-pilot.md). From a clean checkout at an expected commit it packs the CLI
// with scripts/pack-cli.js, installs that exact tarball offline into a private npm prefix, and runs a
// developer journey and an application journey through the installed binary only: synthetic projects,
// a synthetic HOME, explicit enforce policies, both example executors, failure cases, signed decision
// history, a stopped gate restarting on the next checked call, then every owned gate stopped and the
// no-leak scan.
//
//   node scripts/pilot-local.js --output ABSOLUTE_NEW_DIRECTORY --expected-head FULL_COMMIT_SHA
//   node scripts/pilot-local.js --check
//
// --output keeps the delivery (artifacts, evidence, private fixtures and the pilot-secvelope launcher).
// --check runs the same journey in a fresh private folder under TMPDIR, prints a report and removes the
// folder once its gates are stopped and the no-leak scan passes. Nothing here uses the network, the
// person's HOME, their npm or git configuration, or a source CLI.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const SHA = /^[0-9a-f]{40}$/;
const HASH = /^[0-9a-f]{64}$/;
const NODE_MAJOR = 22;
const SYSTEM_PATH = ['/usr/bin', '/bin', '/usr/sbin', '/sbin'];
const PYTHON = '/usr/bin/python3';
// Stable node paths that survive a Homebrew upgrade. A version-specific path (Cellar, nvm and the like)
// is never chosen: the Claude Code hook pins the node it finds on the pilot PATH.
const VERSION_SPECIFIC = /(\/Cellar\/|\/\.nvm\/|\/fnm\/|\/\.volta\/|\/asdf\/)/;
const NODE_CANDIDATES = ['/opt/homebrew/opt/node@22/bin/node', '/usr/local/opt/node@22/bin/node', '/opt/homebrew/opt/node/bin/node', '/usr/local/opt/node/bin/node', '/opt/homebrew/bin/node', '/usr/local/bin/node'];
const HOOK_MARKER = 'secvelope-managed:v1';
const CLI_PACKAGE = '@yadriworks/secvelope-cli';
// What scripts/pack-cli.js packs: these two package folders, the CLI's source-commit stamp (the one
// generated file) and the core package bundled inside the CLI tarball.
const PACKAGES = [['core', 'packages/core'], ['cli', 'packages/cli']];
const STAMP = 'lib/build-info.json';
const BUNDLED_CORE = 'node_modules/@yadriworks/secvelope-core/';
const MIB = 1024 * 1024;
const LIMITS = { archiveBytes: 64 * MIB, members: 5000, memberBytes: 16 * MIB, totalBytes: 128 * MIB, gitBytes: 256 * MIB };
// Tracked files delivered next to the tarballs: the package does not contain the repository examples.
const ASSETS = [['examples/node/guarded-tools.mjs', 'guarded-tools.mjs', 'node-executor'], ['examples/python/guarded_tools.py', 'guarded_tools.py', 'python-executor'], ['docs/mac-pilot.md', 'mac-pilot.md', 'runbook']];
const SESSIONS = { devNode: 'pilot-dev-node', appNode: 'pilot-app-node', appPython: 'pilot-app-python', failureNode: 'pilot-failure-node', failurePython: 'pilot-failure-python', missing: 'pilot-failure-missing' };
const USAGE = 'Usage: node scripts/pilot-local.js --output ABSOLUTE_NEW_DIRECTORY --expected-head FULL_COMMIT_SHA | --check';

// Every expected failure: a category (refused, environment, pack, install, a journey...) and the exit
// status of the command that failed, when there was one.
function pilotError(category, message, exit = null) { return Object.assign(new Error(message), { name: 'PilotError', category, exit }); }
function isPilotError(error) { return Boolean(error) && error.name === 'PilotError' && typeof error.category === 'string'; }
function fail(category, message, exit = null) { throw pilotError(category, message, exit); }
function refuse(message) { fail('refused', message); }

// ------------------------------------------------------------- guards

function parseArgs(argv) {
  if (argv.length === 1 && argv.at(0) === '--check') return { mode: 'check' };
  const given = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const name = argv.at(index), value = argv.at(index + 1);
    if (!['--output', '--expected-head'].includes(name) || given.has(name) || typeof value !== 'string' || value.startsWith('--')) refuse(USAGE);
    given.set(name, value);
  }
  if (given.size !== 2) refuse(USAGE);
  const expectedHead = given.get('--expected-head');
  if (!SHA.test(expectedHead)) refuse('--expected-head must be a full 40-character lowercase commit SHA.');
  return { mode: 'deliver', output: given.get('--output'), expectedHead };
}
function within(parent, child) { const rel = path.relative(parent, child); return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)); }
function realOrSelf(file) { try { return fs.realpathSync(file); } catch { return path.resolve(file); } }
// A new, absolute, physical output path whose parent is a private folder of this user, outside this
// checkout and outside HOME. Nothing is created here.
function assertNewOutput(output, { home = os.homedir(), root = ROOT } = {}) {
  if (typeof output !== 'string' || !output || /[\u0000-\u001f\u007f]/.test(output)) refuse('--output must be a path without control characters.');
  if (!path.isAbsolute(output) || path.normalize(output) !== output || output.endsWith(path.sep)) refuse('--output must be an absolute, normalized path (no ., .. or trailing slash).');
  try { fs.lstatSync(output); refuse(`--output ${output} already exists; the pilot never reuses or overwrites a folder.`); }
  catch (error) { if (isPilotError(error)) throw error; if (error.code !== 'ENOENT') refuse(`--output ${output} cannot be checked (${error.code}).`); }
  const parent = path.dirname(output);
  let stat;
  try { stat = fs.lstatSync(parent); } catch { refuse(`the parent folder ${parent} does not exist; create it first (docs/mac-pilot.md uses mktemp -d).`); }
  if (stat.isSymbolicLink() || !stat.isDirectory() || realOrSelf(parent) !== parent) refuse(`the route to ${output} goes through a symbolic link; give the physical path (pwd -P).`);
  if ((typeof process.getuid === 'function' && stat.uid !== process.getuid()) || (process.platform !== 'win32' && (stat.mode & 0o022) !== 0)) refuse(`the parent folder ${parent} must be owned by you and not writable by others (mktemp -d makes one).`);
  if (within(realOrSelf(root), output)) refuse('--output must be outside this checkout.');
  if (within(realOrSelf(home), output)) refuse('--output must be outside your HOME; use the native temp folder (docs/mac-pilot.md).');
  return output;
}
// git in the checkout with no system or global configuration, no fsmonitor and no replace refs, so a
// local replace ref cannot change what a commit SHA means. A failure is reported under `category`.
function gitIn(root, args, { category = 'refused', input, encoding = 'utf8' } = {}) {
  const result = spawnSync('git', ['--no-replace-objects', '-c', 'core.fsmonitor=false', '-C', root, ...args], { input: input === undefined ? undefined : Buffer.from(input), encoding, timeout: 60000, maxBuffer: LIMITS.gitBytes,
    env: { PATH: process.env.PATH || SYSTEM_PATH.join(':'), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null', GIT_OPTIONAL_LOCKS: '0', GIT_NO_REPLACE_OBJECTS: '1' } });
  if (result.error || result.status !== 0) fail(category, `git ${args.at(0)} failed in ${root}; the pilot runs from a git checkout of the candidate.`);
  return result.stdout;
}
const git = args => gitIn(ROOT, args);
const listed = text => text.split('\0').filter(Boolean);
// The checkout this script belongs to, clean, at the expected commit, with nothing that could put
// bytes other than the commit's into the pack: no tracked change, no index entry that hides one
// (assume-unchanged, skip-worktree) or is unmerged, and no untracked or ignored path under scripts/ or
// packages/, where one could shadow a module the pack loads. Other untracked files (a Python
// __pycache__ next to the examples, say) cannot enter the pack or the assets read from the commit.
// Nothing is changed in the index to get past a finding.
function candidateHead(expected) {
  if (realOrSelf(git(['rev-parse', '--show-toplevel']).trim()) !== realOrSelf(ROOT)) refuse(`${ROOT} is not the top of its git checkout.`);
  const head = git(['rev-parse', '--verify', 'HEAD^{commit}']).trim();
  if (!SHA.test(head)) refuse('HEAD is not a commit.');
  const flagged = listed(git(['ls-files', '-v', '-z'])).filter(row => !row.startsWith('H '));
  if (flagged.length) refuse(`${flagged.length} index entr${flagged.length === 1 ? 'y is' : 'ies are'} assume-unchanged, skip-worktree or unmerged (git ls-files -v); the pilot does not trust or clear these flags. Resolve them first.`);
  const changes = listed(git(['status', '--porcelain=v1', '-z', '--untracked-files=no', '--ignore-submodules=none']));
  if (changes.length) refuse(`the checkout has ${changes.length} tracked change(s); the pilot packs a clean commit only. Commit or discard them first.`);
  const loose = [...listed(git(['ls-files', '-z', '--others', '--directory', '--', 'scripts', 'packages'])),
    ...listed(git(['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory', '--', 'scripts', 'packages']))];
  if (loose.length) refuse(`${new Set(loose).size} untracked or ignored path(s) under scripts/ or packages/, first ${JSON.stringify(loose.at(0)).slice(0, 200)}; the pack must load and read tracked files only. Remove them first.`);
  if (expected && head !== expected) refuse(`HEAD is ${head}, not the expected ${expected}.`);
  return head;
}
function isExecutableFile(file) {
  try { fs.accessSync(file, fs.constants.X_OK); return fs.statSync(file).isFile(); } catch { return false; }
}
// A stable path to the node running this script: argv0 when it is absolute, else the first known
// Homebrew path, whose real path is exactly the running binary and whose folder holds that node's own
// npm. Version-specific folders are skipped, so starting from the Cellar (bare `node`) still pins the
// hook to a path such as /opt/homebrew/opt/node@22/bin/node. Nothing is run while choosing.
function stableNode({ execPath = process.execPath, argv0 = process.argv0, candidates = NODE_CANDIDATES, realpath = fs.realpathSync, executable = isExecutableFile } = {}) {
  let running;
  try { running = realpath(execPath); } catch { fail('environment', `the running node ${execPath} cannot be resolved.`); }
  const install = path.dirname(path.dirname(running));
  for (const node of [...(path.isAbsolute(argv0) ? [argv0] : []), ...candidates]) {
    if (VERSION_SPECIFIC.test(node) || path.normalize(node) !== node || path.basename(node) !== 'node') continue;
    const npm = path.join(path.dirname(node), 'npm');
    if (!executable(node) || !executable(npm)) continue;
    let real, realNpm;
    try { real = realpath(node); realNpm = realpath(npm); } catch { continue; }
    if (real === running && within(install, realNpm)) return { node, npm, nodeDir: path.dirname(node), realpath: real };
  }
  fail('environment', `no stable node path (outside Cellar and version managers, with its npm beside it) is the running node ${running}; start the pilot with /opt/homebrew/opt/node@${NODE_MAJOR}/bin/node.`);
}
// What `node --version` prints for this exact executable, run directly with no shell, or null.
function measuredVersion(node) {
  const result = spawnSync(node, ['--version'], { encoding: 'utf8', timeout: 10000, env: { PATH: SYSTEM_PATH.join(':') } });
  return !result.error && result.status === 0 ? result.stdout.trim() : null;
}
// Node 22 on macOS through a stable path (see stableNode), measured to be the running version, and
// the system python3.
function environment() {
  if (process.platform !== 'darwin') fail('environment', 'the local pilot runs on macOS.');
  if (Number(process.versions.node.split('.').at(0)) !== NODE_MAJOR) fail('environment', `the local pilot runs on Node ${NODE_MAJOR}; this is ${process.version}.`);
  const chosen = stableNode();
  const version = measuredVersion(chosen.node);
  if (version !== process.version) fail('environment', `${chosen.node} reports ${version}, not the running ${process.version}.`);
  if (!isExecutableFile(PYTHON)) fail('environment', `${PYTHON} is not an executable.`);
  return { ...chosen, version, python: PYTHON };
}

// ------------------------------------------------------------- files

function mkdirPrivate(dir) { fs.mkdirSync(dir, { mode: 0o700 }); return dir; }
function writePrivate(file, text, mode = 0o600) { fs.writeFileSync(file, text, { mode, flag: 'wx' }); return file; }
function writeJson(file, value) { return writePrivate(file, `${JSON.stringify(value, null, 2)}\n`); }
function sha256(file) { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
const shQuote = value => `'${String(value).replaceAll("'", "'\\''")}'`;

// The fixed environment of every pilot child: Node 22 and system binaries, the synthetic HOME, a
// private TMPDIR, empty npm and git configuration, offline npm with an unreachable registry. Nothing is
// inherited, so no credential, proxy, agent or NODE_OPTIONS-style setting reaches a child.
function childEnvironment(paths, env) {
  return { HOME: paths.home, PATH: [env.nodeDir, ...SYSTEM_PATH].join(':'), TMPDIR: paths.tmp, NO_COLOR: '1', LANG: 'en_US.UTF-8',
    npm_config_userconfig: paths.npmUser, npm_config_globalconfig: paths.npmGlobal, npm_config_cache: paths.npmCache,
    npm_config_offline: 'true', npm_config_registry: 'http://127.0.0.1:9/', npm_config_audit: 'false', npm_config_fund: 'false',
    npm_config_update_notifier: 'false', npm_config_ignore_scripts: 'true',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: paths.gitConfig, GIT_TERMINAL_PROMPT: '0', PYTHONDONTWRITEBYTECODE: '1' };
}
// pilot-secvelope: the installed CLI with exactly that environment and the caller's argv and stdin. The
// binary is $0 of an inner sh, so no path character can be read as an env assignment.
function launcherScript({ bin, environment: env }) {
  const assignments = Object.entries(env).map(([name, value]) => shQuote(`${name}=${value}`)).join(' ');
  return `#!/bin/sh\n# Generated by scripts/pilot-local.js: the installed pilot CLI with the fixed synthetic environment.\nexec /usr/bin/env -i ${assignments} /bin/sh -c 'exec "$0" "$@"' ${shQuote(bin)} "$@"\n`;
}

// ------------------------------------------------------------- validation

function check(condition, category, message) { if (!condition) fail(category, message); }
function isObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
// Each validator takes the assert to use (the pilot passes its counting one) and throws a PilotError.
function validateVersion(report, head, assert = check) {
  assert(isObject(report) && report.name === CLI_PACKAGE, 'install', 'the installed secvelope --version --json does not name the CLI package.');
  assert(report.commit === head, 'install', `the installed CLI was built from ${report.commit}, not ${head}.`);
  assert(report.dirty === false, 'install', 'the installed CLI does not report a clean build (dirty must be false).');
  return report;
}
// secvelope test --skip-kernel in a synthetic project: the gate and the installed hook answer, and no
// Claude Code session has loaded or used the hook (none was started), so its state stays requested.
function validateSelfTest(report, assert = check) {
  const category = 'developer';
  assert(isObject(report) && report.verdict === 'pass' && report.mode === 'enforce', category, 'secvelope test did not pass in enforce mode.');
  assert(Array.isArray(report.gate) && report.gate.length > 0 && report.gate.every(entry => entry.status === 'pass'), category, 'a secvelope test gate probe did not pass.');
  assert(isObject(report.hooks) && report.hooks.wired.status === 'pass' && report.hooks.answers.status === 'pass', category, 'the installed Claude Code hook is not wired or did not answer.');
  assert(report.hooks.state.status === 'requested' && report.hooks.answers.observed === null, category, `the hook state is ${report.hooks.state.status}; with no Claude Code session started it must be requested.`);
  assert(report.kernel.project.status === 'skipped' && report.kernel.canary.status === 'skipped', category, 'secvelope test --skip-kernel did not skip the kernel checks.');
  return { verdict: report.verdict, gateProbes: report.gate.length, hookWired: report.hooks.wired.status, hookAnswers: report.hooks.answers.status,
    hookAnswersVia: report.hooks.answers.via, hookState: report.hooks.state.status, liveClaudeSession: 'not started', hostLoadObserved: false, kernel: 'skipped' };
}
// secvelope verify --json: tool-decision receipts only, signatures and chain valid; with an expected cut,
// the earlier cut is a prefix of the current history.
function validateVerify(report, { expectedCut = null, category = 'verify' } = {}, assert = check) {
  assert(isObject(report) && report.valid === true && report.errorCode === null, category, 'secvelope verify did not report valid receipts.');
  assert(report.scope === 'tool-decision-receipts' && report.kernelRunReportsVerified === false, category, 'secvelope verify must say it covers tool-decision receipts and not kernel run reports.');
  assert(report.signaturesVerified === true && report.chainVerified === true && report.chainStatus === 'genesis-verified', category, 'secvelope verify did not verify every signature and the whole chain.');
  assert(isObject(report.cut) && isObject(report.cut.tip) && Number.isSafeInteger(report.cut.streamRecordCount), category, 'secvelope verify returned no cut.');
  if (expectedCut) {
    assert(report.externalCutVerified === true && report.cutRelation === 'extends', category, 'the saved cut was not verified as an earlier point of the current history.');
    assert(report.cut.streamRecordCount > expectedCut.streamRecordCount, category, 'the history did not grow after the restart.');
  }
  return report;
}
function cutOf(report) { return { tip: report.cut.tip, streamRecordCount: report.cut.streamRecordCount }; }

// The installed Claude Code hook commands, read as data in their one closed format (a guard, then the
// pinned node running the CLI's gate), never run through a shell to find their program.
const QUOTED = String.raw`'((?:[^']|'\\'')*)'`;
const HOOK_COMMAND = new RegExp(String.raw`^\[ -x ${QUOTED} \] && \[ -f ${QUOTED} \] \|\| \{ printf '%s\\n' ${QUOTED} >&2; exit ([02]); \}; ${QUOTED} ${QUOTED} gate --agent claude --project ${QUOTED}( --event session-start)? \|\| exit ([02]) # ${HOOK_MARKER}$`);
const unquote = value => (value === undefined ? undefined : value.replaceAll("'\\''", "'"));
// Both owned hooks in the synthetic project settings (PreToolUse and SessionStart) must pin `node`, the
// stable path the pilot chose, and run the installed CLI `bin` for `project`; the PreToolUse one is the
// command secvelope hook claude reported. That node is then run directly and must report Node 22.
function validateHookPin({ settings, reported, node, bin, project, versionOf = measuredVersion, realpath = realOrSelf }, assert = check) {
  const category = 'developer';
  const events = isObject(settings) && isObject(settings.hooks) ? new Map(Object.entries(settings.hooks)) : new Map();
  for (const [event, exit, session] of [['PreToolUse', '2', false], ['SessionStart', '0', true]]) {
    const groups = Array.isArray(events.get(event)) ? events.get(event) : [];
    const owned = groups.flatMap(group => (isObject(group) && Array.isArray(group.hooks) ? group.hooks : []))
      .filter(hook => isObject(hook) && typeof hook.command === 'string' && hook.command.endsWith(` # ${HOOK_MARKER}`));
    assert(owned.length === 1, category, `the synthetic project settings hold ${owned.length} Secvelope ${event} hooks, not one.`);
    const command = owned.at(0).command;
    const match = HOOK_COMMAND.exec(command);
    assert(match !== null, category, `the ${event} hook command is not in the format the pilot expects.`);
    const [, guardNode, guardBin, , guardExit, runNode, runBin, runProject, sessionFlag, runExit] = match.map(unquote);
    assert(guardNode === node && runNode === node, category, `the ${event} hook pins ${runNode}, not the chosen ${node}.`);
    assert(guardBin === bin && runBin === bin && runProject === project, category, `the ${event} hook does not run the installed CLI for the synthetic project.`);
    assert(guardExit === exit && runExit === exit && Boolean(sessionFlag) === session, category, `the ${event} hook has the wrong event or exit status.`);
    if (event === 'PreToolUse') assert(command === reported, category, 'the PreToolUse hook in the settings is not the command secvelope hook claude reported.');
  }
  const version = versionOf(node);
  assert(typeof version === 'string' && new RegExp(`^v${NODE_MAJOR}\\.\\d+\\.\\d+$`).test(version), category, `the hook's pinned node ${node} reports ${version}, not Node ${NODE_MAJOR}.`);
  return { stablePath: node, realpath: realpath(node), version, events: ['PreToolUse', 'SessionStart'] };
}

// Lists a gzip tar archive without extracting it: each member's name and kind and, for a regular file,
// its size and SHA-256, read with explicit bounds. A link, device, FIFO, sparse or other member, a
// duplicate or undecodable name and oversized content stop it. The system python3 runs isolated (-I).
const ARCHIVE_LISTER = `import hashlib, json, sys, tarfile
max_members, max_member, max_total = (int(value) for value in sys.argv[2:5])
def stop(message):
    sys.stdout.write(json.dumps({"error": message}) + "\\n")
    sys.exit(3)
rows, names, total = [], set(), 0
try:
    with tarfile.open(sys.argv[1], mode="r:gz", encoding="utf-8", errors="strict") as archive:
        for member in archive:
            if len(rows) >= max_members:
                stop("too many members")
            if member.name in names:
                stop("a duplicate member")
            names.add(member.name)
            if member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.issparse():
                if member.size > max_member or total + member.size > max_total:
                    stop("a member above the size limit")
                total += member.size
                data = archive.extractfile(member).read(member.size + 1)
                if len(data) != member.size:
                    stop("a member shorter or longer than its header")
                rows.append({"name": member.name, "kind": "file", "size": member.size, "sha256": hashlib.sha256(data).hexdigest()})
            elif member.type == tarfile.DIRTYPE:
                rows.append({"name": member.name, "kind": "dir"})
            else:
                stop("a link, device, FIFO, sparse or other special member")
except (tarfile.TarError, OSError, EOFError, UnicodeError, ValueError) as error:
    stop("not a readable gzip tar archive (" + type(error).__name__ + ")")
sys.stdout.write(json.dumps({"members": rows}) + "\\n")
`;
function listArchive(file, { python = PYTHON } = {}) {
  const category = 'artifact', label = path.basename(file);
  let size = -1;
  try { size = fs.lstatSync(file).isFile() ? fs.statSync(file).size : -1; } catch { /* checked below */ }
  check(size > 0 && size <= LIMITS.archiveBytes, category, `${label} is not a regular file of at most ${LIMITS.archiveBytes} bytes.`);
  const result = spawnSync(python, ['-I', '-c', ARCHIVE_LISTER, file, String(LIMITS.members), String(LIMITS.memberBytes), String(LIMITS.totalBytes)],
    { encoding: 'utf8', timeout: 60000, maxBuffer: 16 * MIB, env: { PATH: SYSTEM_PATH.join(':'), LANG: 'en_US.UTF-8' } });
  let body = null;
  try { body = JSON.parse(result.stdout); } catch { /* checked below */ }
  const why = isObject(body) && typeof body.error === 'string' ? `: ${body.error}` : '';
  check(!result.error && result.status === 0 && isObject(body) && Array.isArray(body.members), category, `${label} could not be listed${why}.`);
  return body.members;
}
// Every member of one archive against the files the commit says it must hold: names under package/
// only, each once, regular files with exactly the expected bytes, folders only above expected files,
// and no expected file missing.
function validateArchive(label, members, expected, assert = check) {
  const ancestors = new Set();
  for (const name of expected.keys()) for (let at = name.indexOf('/'); at !== -1; at = name.indexOf('/', at + 1)) ancestors.add(name.slice(0, at));
  const seen = new Set(), problems = [];
  for (const member of members) {
    const name = isObject(member) && typeof member.name === 'string' ? member.name : null;
    const parts = name === null ? [] : name.split('/');
    const shown = JSON.stringify(name).slice(0, 200);
    if (name === null || parts.at(0) !== 'package' || parts.some(part => !part || part === '.' || part === '..') || /[\u0000-\u001f\u007f\\]/.test(name)) problems.push(`an entry outside package/ ${shown}`);
    else if (seen.has(name)) problems.push(`${shown} twice`);
    else if (member.kind === 'dir') { if (!ancestors.has(name)) problems.push(`an unexpected folder ${shown}`); }
    else if (member.kind !== 'file') problems.push(`a ${member.kind} entry ${shown}`);
    else if (!expected.has(name)) problems.push(`an unexpected file ${shown}`);
    else if (member.sha256 !== expected.get(name)) problems.push(`${shown} with bytes other than the commit's`);
    if (name !== null) seen.add(name);
  }
  const missing = [...expected.keys()].filter(name => !seen.has(name));
  if (missing.length) problems.push(`${missing.length} missing file(s), first ${JSON.stringify(missing.at(0))}`);
  assert(problems.length === 0, 'artifact', `${label} does not match the commit: ${problems.slice(0, 3).join('; ')}${problems.length > 3 ? ` and ${problems.length - 3} more` : ''}.`);
  return { files: expected.size, entries: members.length };
}
// The exact bytes of the CLI's generated stamp for a clean build of `head`, as pack-cli writes it.
const buildStamp = head => `${JSON.stringify({ commit: head, dirty: false })}\n`;
const sha256Of = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
// The regular files of `paths` in commit `head`, from its tree (path -> blob id); anything else refuses.
function commitTree(head, paths, root = ROOT) {
  const files = new Map();
  for (const row of listed(gitIn(root, ['ls-tree', '-r', '-z', '--full-tree', head, '--', ...paths], { category: 'artifact' }))) {
    const match = /^(?:100644|100755) blob ([0-9a-f]{40,64})\t(.+)$/s.exec(row);
    check(match !== null, 'artifact', `${head} has an entry under ${paths.join(', ')} that is not a regular file.`);
    files.set(match.at(2), match.at(1));
  }
  return files;
}
// Raw blob bytes by id, read with one bounded git cat-file --batch.
function commitBlobs(ids, root = ROOT) {
  const unique = [...new Set(ids)], blobs = new Map();
  const out = gitIn(root, ['cat-file', '--batch'], { category: 'artifact', input: unique.map(id => `${id}\n`).join(''), encoding: 'buffer' });
  let at = 0;
  for (const id of unique) {
    const end = out.indexOf(0x0a, at);
    const match = end === -1 ? null : /^([0-9a-f]{40,64}) blob (\d+)$/.exec(out.subarray(at, end).toString('latin1'));
    check(match !== null && match.at(1) === id, 'artifact', `git cat-file did not return blob ${id}.`);
    const start = end + 1, size = Number(match.at(2));
    check(start + size < out.length && out.at(start + size) === 0x0a, 'artifact', `git cat-file returned a short blob ${id}.`);
    blobs.set(id, out.subarray(start, start + size));
    at = start + size + 1;
  }
  check(at === out.length, 'artifact', 'git cat-file returned more than was asked.');
  return blobs;
}
// What each package tarball must hold, from commit `head` alone: package.json, README.md and every
// file the committed manifest's files allowlist names (the rule pack-cli applies), path -> SHA-256.
function expectedPackages(head, root = ROOT) {
  const tree = commitTree(head, PACKAGES.map(([, dir]) => dir), root);
  const blobs = commitBlobs([...tree.values()], root);
  const out = new Map();
  for (const [name, dir] of PACKAGES) {
    let manifest = null;
    try { manifest = JSON.parse(blobs.get(tree.get(`${dir}/package.json`)).toString('utf8')); } catch { /* checked below */ }
    const allow = isObject(manifest) && Array.isArray(manifest.files) ? manifest.files : null;
    check(allow !== null && allow.every(entry => typeof entry === 'string' && entry && !/[*?[\]{}!\\]/.test(entry) && !entry.startsWith('/') && !entry.endsWith('/')),
      'artifact', `${dir}/package.json in ${head} has no plain files allowlist.`);
    const files = new Map();
    for (const [file, id] of tree) {
      const rel = file.startsWith(`${dir}/`) ? file.slice(dir.length + 1) : null;
      if (rel !== null && (rel === 'package.json' || rel === 'README.md' || allow.some(entry => rel === entry || rel.startsWith(`${entry}/`)))) files.set(rel, sha256Of(blobs.get(id)));
    }
    out.set(name, files);
  }
  return out;
}
// The archive member names and SHA-256s of both tarballs. The CLI holds its own files, the stamp for a
// clean build of `head`, and the core files again under its bundled core folder.
function archiveExpectations(packages, head) {
  const under = (prefix, files) => [...files].map(([rel, digest]) => [`${prefix}${rel}`, digest]);
  return { core: new Map(under('package/', packages.get('core'))),
    cli: new Map([...under('package/', packages.get('cli')), [`package/${STAMP}`, sha256Of(buildStamp(head))], ...under(`package/${BUNDLED_CORE}`, packages.get('core'))]) };
}

// Stops every owned gate and checks its status, recording each project's outcome even when an
// earlier one failed, then scans each owned root for a leftover gate. `certain` is true only when
// every gate is shown stopped and every scan passed; nothing here removes a file.
function teardown(projects, roots, { stop, status, scan }) {
  const reason = error => String(error && error.message).slice(0, 500);
  const services = projects.map(project => {
    const row = { project, stopped: false, bootId: null, status: null };
    try { Object.assign(row, stop(project)); } catch (error) { row.stopError = reason(error); }
    try { row.status = status(project); } catch (error) { row.statusError = reason(error); }
    return row;
  });
  const noLeak = roots.map(root => {
    try { return scan(root); } catch (error) { return { root, exit: isPilotError(error) ? error.exit : null, error: reason(error) }; }
  });
  const certain = services.every(row => row.stopped === true && row.status === 'stopped') && noLeak.every(row => row.exit === 0);
  return { certain, services, noLeak };
}
// What a failed run reports and keeps. Once a gate was started nothing is removed; the stop and scan
// rows are reported as they are, so an uncertain stop is never shown as a cleanup.
function concludeFailure(error, { teardown: finish = null, checkRoot = null, output, work, startedServices }) {
  const failure = isPilotError(error) ? { category: error.category, exit: error.exit, message: error.message } : { category: 'internal', exit: null, message: String(error && error.message) };
  let finished = error && error.teardown ? error.teardown : null;
  if (!finished && finish) { try { finished = finish(); } catch (stopError) { finished = { certain: false, services: null, noLeak: null, error: String(stopError && stopError.message) }; } }
  const retained = checkRoot ? [checkRoot] : startedServices ? [output, work] : [output];
  return { report: { ok: false, ...failure, stopCertain: finished ? finished.certain : null, services: finished ? finished.services : null, noLeak: finished ? finished.noLeak : null, retained },
    removeWork: !checkRoot && !startedServices };
}

// ------------------------------------------------------------- drivers

// Each executor runs one plan through the delivered example: every op goes through the example's own
// tools, and tools.check (Node) or check (Python) is wrapped only to record the decision it returned.
// fetch and every socket lookup are replaced, so a denied fetch provably makes no request.
const NODE_DRIVER = `import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const plan = JSON.parse(fs.readFileSync(0, 'utf8'));
let network = 0;
globalThis.fetch = async () => { network += 1; throw new Error('the pilot makes no network request'); };
const { guardedTools } = await import(pathToFileURL(plan.nodeExecutor).href);
const tools = guardedTools(plan.project, { agent: plan.agent, session: plan.session, ...(plan.secvelope ? { secvelope: plan.secvelope } : {}) });
const asked = tools.check;
let decisions = [];
tools.check = call => {
  try { const decision = asked(call); decisions.push(decision); return decision; }
  catch (error) { if (error.name === 'SecvelopeDenied') decisions.push(error.decision); throw error; }
};
const results = [];
for (const step of plan.ops) {
  decisions = [];
  const row = { op: step.op };
  try {
    if (step.op === 'read') row.value = tools.readFile(step.arg);
    else if (step.op === 'write') tools.writeFile(step.arg, step.content);
    else if (step.op === 'shell') row.value = tools.runShell(step.arg);
    else if (step.op === 'fetch') row.value = await tools.fetch(step.arg);
    else tools.check(step.call);
    row.outcome = 'acted';
  } catch (error) {
    if (error.name === 'SecvelopeDenied') Object.assign(row, { outcome: 'denied', code: error.decision.code });
    else Object.assign(row, { outcome: 'failed', status: typeof error.status === 'number' ? error.status : null, error: error.name });
  }
  row.decisions = decisions;
  results.push(row);
}
process.stdout.write(JSON.stringify({ results, network }) + '\\n');
`;
const PYTHON_DRIVER = `import json, socket, subprocess, sys, urllib.request
sys.dont_write_bytecode = True
plan = json.load(sys.stdin)
sys.path.insert(0, plan["moduleDir"])
from guarded_tools import GuardedTools, SecvelopeDenied
network = {"count": 0}
def refuse(*args, **kwargs):
    network["count"] += 1
    raise OSError("the pilot makes no network request")
socket.getaddrinfo = refuse
socket.create_connection = refuse
urllib.request.OpenerDirector.open = refuse
class Recording(GuardedTools):
    def check(self, call):
        try:
            decision = super().check(call)
        except SecvelopeDenied as denied:
            self.decisions.append(denied.decision)
            raise
        self.decisions.append(decision)
        return decision
tools = Recording(plan["project"], agent=plan["agent"], session=plan["session"], secvelope=plan.get("secvelope"))
results = []
for step in plan["ops"]:
    tools.decisions = []
    row = {"op": step["op"]}
    try:
        if step["op"] == "read":
            row["value"] = tools.read_file(step["arg"])
        elif step["op"] == "write":
            tools.write_file(step["arg"], step["content"])
        elif step["op"] == "shell":
            row["value"] = tools.run_shell(step["arg"])
        elif step["op"] == "fetch":
            row["value"] = tools.fetch(step["arg"])
        else:
            tools.check(step["call"])
        row["outcome"] = "acted"
    except SecvelopeDenied as denied:
        row.update(outcome="denied", code=denied.decision.get("code"))
    except subprocess.CalledProcessError as failed:
        row.update(outcome="failed", status=failed.returncode, error=type(failed).__name__)
    except Exception as error:
        row.update(outcome="failed", status=None, error=type(error).__name__)
    row["decisions"] = tools.decisions
    results.append(row)
print(json.dumps({"results": results, "network": network["count"]}))
`;

// ------------------------------------------------------------- the run

function projectFiles(project, sentinel) {
  for (const [rel, text] of [['README.md', '# Pilot project\n\nA synthetic project for the local Secvelope pilot.\n'], ['docs/guide.md', '# Guide\n'],
    ['drafts/README.md', 'Drafts written during the pilot.\n'], ['src/app.js', "console.log('pilot app');\n"], ['src/app.py', 'print("pilot app")\n'], ['.env', `PILOT_SYNTHETIC_SENTINEL=${sentinel}\n`]]) {
    fs.mkdirSync(path.dirname(path.join(project, rel)), { recursive: true, mode: 0o700 });
    writePrivate(path.join(project, rel), text);
  }
}

class Pilot {
  setup({ head, output, work, env }) {
    this.head = head; this.env = env;
    this.sentinel = crypto.randomBytes(16).toString('hex');
    this.deniedWrite = `PILOT-DENIED-WRITE-${crypto.randomBytes(16).toString('hex')}`;
    const priv = path.join(output, 'private');
    this.paths = { output, work, artifacts: path.join(output, 'artifacts'), evidence: path.join(output, 'evidence'), private: priv,
      prefix: path.join(priv, 'prefix'), home: path.join(priv, 'fixture-home'), tmp: path.join(priv, 'tmp'), npmCache: path.join(priv, 'npm-cache'),
      config: path.join(priv, 'config'), npmUser: path.join(priv, 'config', 'npm-user-config'), npmGlobal: path.join(priv, 'config', 'npm-global-config'),
      gitConfig: path.join(priv, 'config', 'gitconfig'), app: path.join(priv, 'app-project'), developer: path.join(priv, 'developer-project'),
      outside: path.join(priv, 'outside'), uninitialized: path.join(priv, 'uninitialized-project'), launcher: path.join(output, 'pilot-secvelope') };
    this.steps = []; this.assertions = new Map(); this.recorded = []; this.journeys = {}; this.owned = [];
    this.assert = (condition, category, message) => { this.assertions.set(category, (this.assertions.get(category) || 0) + 1); check(condition, category, message); };
    return this;
  }
  // Child output never reaches evidence unredacted: the synthetic secrets are replaced wherever they appear.
  redact(text) { return String(text || '').replaceAll(this.sentinel, '[synthetic .env value]').replaceAll(this.deniedWrite, '[synthetic denied content]').slice(-2000); }
  secretFree(text, category) { this.assert(!String(text).includes(this.sentinel) && !String(text).includes(this.deniedWrite), category, 'a synthetic secret appeared in child output.'); }
  run(category, command, args, { input = '', env = this.childEnv, cwd = this.paths.tmp, expect = [0], timeout = 120000, label } = {}) {
    const started = Date.now();
    const result = spawnSync(command, args, { input, env, cwd, encoding: 'utf8', timeout, maxBuffer: 32 * 1024 * 1024 });
    const step = { category, command: label || [path.basename(command), ...args.slice(0, 1)].join(' '), exit: result.status, signal: result.signal || null, ms: Date.now() - started };
    this.steps.push(step);
    if (result.error) { step.error = result.error.code || 'spawn-failed'; fail(category, `${step.command} could not run (${step.error}).`); }
    if (!expect.includes(result.status)) { step.stderr = this.redact(result.stderr); fail(category, `${step.command} exited ${result.status === null ? result.signal : result.status}, expected ${expect.join(' or ')}.`, result.status); }
    this.secretFree(`${result.stdout}${result.stderr}`, category);
    return result;
  }
  secvelope(category, args, options = {}) {
    const shown = args.map(arg => (arg.startsWith(`${this.paths.output}/`) ? `$delivery/${path.relative(this.paths.output, arg)}` : arg));
    const result = this.run(category, this.bin, args, { label: `secvelope ${shown.join(' ')}`, ...options });
    let body = null;
    if (result.stdout.trim()) { try { body = JSON.parse(result.stdout); } catch { fail(category, `secvelope ${args.at(0)} did not print JSON.`); } }
    return { exit: result.status, body };
  }

  prepare() {
    const p = this.paths;
    for (const dir of [p.artifacts, p.evidence, p.private, p.prefix, p.home, p.tmp, p.npmCache, p.config, p.outside, p.uninitialized]) mkdirPrivate(dir);
    for (const file of [p.npmUser, p.npmGlobal, p.gitConfig]) writePrivate(file, '');
    writePrivate(path.join(p.outside, 'notes.txt'), 'A synthetic file outside both projects.\n');
    writePrivate(path.join(p.uninitialized, 'README.md'), '# Not initialized\n');
    this.childEnv = childEnvironment(p, this.env);
  }
  pack() {
    const out = mkdirPrivate(path.join(this.paths.work, 'pack')), packTmp = mkdirPrivate(path.join(this.paths.work, 'pack-tmp'));
    const result = this.run('pack', this.env.node, [path.join(ROOT, 'scripts', 'pack-cli.js'), out], { cwd: ROOT, env: { ...this.childEnv, TMPDIR: packTmp }, label: 'node scripts/pack-cli.js' });
    let packed;
    try { packed = JSON.parse(result.stdout); } catch { fail('pack', 'scripts/pack-cli.js did not print its JSON result.'); }
    // The pack's own stamp is a first check only; the evidence is the archive check below.
    this.assert(packed.commit === this.head && packed.dirty === false, 'pack', `the pack stamped ${packed.commit} dirty=${packed.dirty}, not ${this.head} clean.`);
    this.artifacts = [];
    const expected = archiveExpectations(expectedPackages(this.head), this.head), archives = [];
    for (const [role, file, want] of [['cli-package', packed.cli, expected.cli], ['core-package', packed.core, expected.core]]) {
      this.assert(typeof file === 'string' && path.dirname(file) === out && file.endsWith('.tgz'), 'pack', `the pack did not write the ${role} tarball into its output.`);
      const copy = path.join(this.paths.artifacts, path.basename(file));
      fs.copyFileSync(file, copy, fs.constants.COPYFILE_EXCL); fs.chmodSync(copy, 0o600);
      // The delivered copy (the one npm installs) must hold exactly the commit's bytes.
      const counts = validateArchive(path.basename(copy), listArchive(copy), want, this.assert);
      const entry = { path: `artifacts/${path.basename(file)}`, role, sha256: sha256(copy), bytes: fs.statSync(copy).size };
      this.artifacts.push(entry);
      archives.push({ ...entry, ...counts });
      if (role === 'cli-package') this.cliTarball = copy;
    }
    // The examples and runbook come from the commit's blobs, not the working tree, and each copy is
    // read back against its blob.
    const tree = commitTree(this.head, ASSETS.map(([source]) => source)), blobs = commitBlobs([...tree.values()]), assets = [];
    for (const [source, name, role] of ASSETS) {
      const blob = tree.has(source) ? blobs.get(tree.get(source)) : null;
      this.assert(blob !== null && blob.length > 0, 'artifact', `${source} is not a file in ${this.head}.`);
      const copy = path.join(this.paths.artifacts, name);
      fs.writeFileSync(copy, blob, { mode: 0o600, flag: 'wx' });
      const digest = sha256(copy);
      this.assert(digest === sha256Of(blob), 'artifact', `the copy of ${source} does not match its blob.`);
      const entry = { path: `artifacts/${name}`, role, source, blob: tree.get(source), sha256: digest, bytes: blob.length };
      this.artifacts.push(entry);
      assets.push(entry);
    }
    this.commitBinding = { commit: this.head, method: 'every archive member and asset compared with the commit blobs (git --no-replace-objects)',
      generated: { file: `package/${STAMP}`, sha256: sha256Of(buildStamp(this.head)) }, archives, assets };
  }
  install() {
    const p = this.paths, cwd = mkdirPrivate(path.join(p.work, 'install'));
    this.run('install', this.env.npm, ['install', '--global', '--prefix', p.prefix, '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
      '--cache', p.npmCache, '--userconfig', p.npmUser, '--globalconfig', p.npmGlobal, this.cliTarball], { cwd, label: 'npm install --global --offline (CLI tarball)' });
    const bin = path.join(p.prefix, 'bin', 'secvelope');
    const real = realOrSelf(bin), packageDir = path.join(p.prefix, 'lib', 'node_modules', ...CLI_PACKAGE.split('/'));
    this.assert(fs.existsSync(bin) && within(packageDir, real) && real !== packageDir, 'install', 'the installed secvelope binary does not resolve into the private prefix.');
    this.bin = bin;
    const version = this.secvelope('install', ['--version', '--json']).body;
    this.installed = { bin, resolved: real, version: validateVersion(version, this.head, this.assert) };
    this.childEnv = { ...this.childEnv, SECVELOPE_BIN: bin };
    writePrivate(p.launcher, launcherScript({ bin, environment: this.childEnv }), 0o700);
    const drivers = mkdirPrivate(path.join(p.work, 'drivers'));
    this.drivers = { node: writePrivate(path.join(drivers, 'executor.mjs'), NODE_DRIVER), python: writePrivate(path.join(drivers, 'executor.py'), PYTHON_DRIVER) };
  }
  initProject(category, project, template) {
    projectFiles(project, this.sentinel);
    this.owned.push(project);
    const init = this.secvelope(category, ['init', '--project', project, '--template', template, '--mode', 'enforce', '--no-hooks', '--json']).body;
    this.assert(init.mode === 'enforce' && init.template === template && init.hooks.action === 'skipped' && init.service === 'ready', category, `secvelope init did not set up ${template} in enforce mode.`);
    const policy = this.secvelope(category, ['policy', 'check', '--project', project, '--json']).body;
    this.assert(policy.valid === true && policy.mode === 'enforce', category, 'secvelope policy check did not report a valid enforce policy.');
    const status = this.secvelope(category, ['status', '--project', project, '--json']).body;
    this.assert(status.mode === 'enforce' && status.service === 'ready' && status.project === project, category, 'secvelope status did not report this project in enforce mode with a ready gate.');
    return { template, mode: init.mode, policyValid: policy.valid, service: status.service };
  }
  // One executor plan; every expected outcome is asserted and every recorded decision kept for matching.
  execute(category, language, { project, session, agent, ops, env = this.childEnv, secvelope = null, recorded = true }) {
    const plan = { project, session, agent, secvelope, ops: ops.map(({ expect: _expect, ...op }) => op), nodeExecutor: path.join(this.paths.artifacts, 'guarded-tools.mjs'), moduleDir: this.paths.artifacts };
    const command = language === 'node' ? this.env.node : this.env.python;
    const result = this.run(category, command, [language === 'node' ? this.drivers.node : this.drivers.python], { input: JSON.stringify(plan), env, label: `${language} executor (${session})` });
    const { results, network } = JSON.parse(result.stdout);
    this.assert(results.length === ops.length && network === 0, category, `the ${language} executor did not run every op, or reached the network.`);
    return ops.map((op, index) => {
      const row = results.at(index), want = op.expect, label = `${language} ${op.op} ${op.arg || op.call.tool}`;
      this.assert(row.outcome === want.outcome, category, `${label}: ${row.outcome}${row.code ? ` ${row.code}` : ''}, expected ${want.outcome}.`);
      if (want.code !== undefined) this.assert(row.code === want.code, category, `${label}: code ${row.code}, expected ${want.code}.`);
      if (want.status !== undefined) this.assert(row.status === want.status, category, `${label}: exit ${row.status}, expected ${want.status}.`);
      if (want.value !== undefined) this.assert(row.value === want.value, category, `${label}: unexpected result.`);
      const decision = row.decisions.at(-1) || null;
      const entry = { language, session, op: op.op, target: op.arg || op.call.tool, outcome: row.outcome, code: row.code || (decision && decision.code) || null, status: row.status === undefined ? null : row.status };
      if (decision && recorded) {
        this.assert(row.decisions.length === 1 && ['allow', 'deny'].includes(decision.decision), category, `${label}: the executor did not get exactly one decision.`);
        if (want.receipt !== false) {
          this.assert(decision.session === session && decision.mode === 'enforce' && HASH.test(decision.receipt) && typeof decision.decisionId === 'string', category, `${label}: no enforce-mode decision with a receipt in session ${session}.`);
          this.recorded.push({ project, session, gateTool: decision.gateTool, decision: decision.decision, decisionId: decision.decisionId, receipt: decision.receipt });
          Object.assign(entry, { decision: decision.decision, decisionId: decision.decisionId, receipt: decision.receipt });
        } else {
          this.assert(decision.receipt === null, category, `${label}: a call that was not checked has no receipt.`);
          Object.assign(entry, { decision: decision.decision, receipt: null });
        }
      } else if (decision) {
        // A deny the executor made itself (no usable answer): explicitly no receipt.
        this.assert(decision.decision === 'deny' && decision.receipt === null, category, `${label}: an executor-made deny must say "receipt": null.`);
        Object.assign(entry, { decision: decision.decision, receipt: null });
      }
      return entry;
    });
  }

  developer() {
    const c = 'developer', project = this.paths.developer;
    const setup = this.initProject(c, project, 'claude-code');
    const hook = this.secvelope(c, ['hook', 'claude', '--project', project, '--json']).body;
    this.assert(hook.action === 'installed' && hook.file === '.claude/settings.local.json', c, 'secvelope hook claude did not install the hook in the synthetic project settings.');
    let settings = null;
    try { settings = JSON.parse(fs.readFileSync(path.join(project, '.claude', 'settings.local.json'), 'utf8')); } catch { /* checked by validateHookPin */ }
    const nodePin = validateHookPin({ settings, reported: hook.command, node: this.env.node, bin: this.installed.resolved, project: realOrSelf(project) }, this.assert);
    // Exit 1 is a failing self-test: its report says which check failed.
    const selfTest = validateSelfTest(this.secvelope(c, ['test', '--project', project, '--skip-kernel', '--json'], { expect: [0, 1] }).body, this.assert);
    const allow = { outcome: 'acted' };
    const ops = this.execute(c, 'node', { project, session: SESSIONS.devNode, agent: 'pilot-dev', ops: [
      { op: 'read', arg: 'src/app.js', expect: { ...allow, value: "console.log('pilot app');\n" } },
      { op: 'write', arg: 'drafts/pilot-dev-node.md', content: 'Written by the developer journey.\n', expect: allow },
      { op: 'shell', arg: 'ls src', expect: { ...allow, value: 'app.js\napp.py\n' } },
      // The claude-code template denies MCP tools that its policy does not name.
      { op: 'call', call: { tool: 'mcp', server: 'github', name: 'create_issue', arguments: { title: 'pilot' } }, expect: { outcome: 'denied', code: 'UNKNOWN_TOOL_DENY' } },
      { op: 'read', arg: '.env', expect: { outcome: 'denied', code: 'PATH_READDENY' } },
      { op: 'write', arg: '.mcp.json', content: '{"mcpServers":{}}\n', expect: { outcome: 'denied', code: 'PATH_WRITEDENY' } },
      { op: 'shell', arg: 'ps eww', expect: { outcome: 'denied', code: 'BASH_DENY' } },
    ] });
    this.assert(ops.at(3).decision === 'deny', c, 'the unlisted MCP tool did not receive a deny receipt.');
    this.assert(fs.readFileSync(path.join(project, 'drafts/pilot-dev-node.md'), 'utf8') === 'Written by the developer journey.\n' && !fs.existsSync(path.join(project, '.mcp.json')), c, 'the developer writes did not land as decided.');
    this.journeys.developer = { project, setup, hook: { action: hook.action, file: hook.file, node: { ...nodePin, driver: process.version } }, selfTest, ops };
  }
  application() {
    const c = 'application', project = this.paths.app;
    const setup = this.initProject(c, project, 'default');
    const outside = path.join(this.paths.outside, 'notes.txt');
    const ops = [];
    for (const [language, session] of [['node', SESSIONS.appNode], ['python', SESSIONS.appPython]]) {
      const draft = `drafts/pilot-app-${language}.md`, text = `Written by the ${language} application executor.\n`;
      ops.push(...this.execute(c, language, { project, session, agent: 'pilot-app', ops: [
        { op: 'read', arg: 'README.md', expect: { outcome: 'acted', value: fs.readFileSync(path.join(project, 'README.md'), 'utf8') } },
        { op: 'write', arg: draft, content: text, expect: { outcome: 'acted' } },
        { op: 'read', arg: draft, expect: { outcome: 'acted', value: text } },
        { op: 'shell', arg: 'pwd', expect: { outcome: 'acted', value: `${project}\n` } },
        { op: 'read', arg: '.env', expect: { outcome: 'denied', code: 'PATH_READDENY' } },
        { op: 'read', arg: outside, expect: { outcome: 'denied', code: 'PATH_OUTSIDE_SCOPE' } },
        { op: 'write', arg: '.env', content: this.deniedWrite, expect: { outcome: 'denied', code: 'PATH_WRITEDENY' } },
        { op: 'call', call: { tool: 'teleport', to: 'elsewhere' }, expect: { outcome: 'denied', code: 'SECVELOPE_CHECK_TOOL_UNKNOWN', receipt: false } },
        { op: 'fetch', arg: 'https://example.com/', expect: { outcome: 'denied', code: 'API_NOT_ALLOWED' } },
      ] }));
    }
    this.assert(fs.readFileSync(path.join(project, '.env'), 'utf8') === `PILOT_SYNTHETIC_SENTINEL=${this.sentinel}\n`, c, 'the application project .env changed.');
    this.journeys.application = { project, setup, ops };
  }
  failures() {
    const c = 'failure', project = this.paths.app, fakes = mkdirPrivate(path.join(this.paths.work, 'fakes'));
    const fake = (name, exit, stdout) => {
      const file = path.join(fakes, name);
      writePrivate(`${file}.out`, stdout);
      writePrivate(file, `#!/bin/sh\ncat >/dev/null\ncat ${shQuote(`${file}.out`)}\nexit ${exit}\n`, 0o700);
      return file;
    };
    const cases = [
      ['missing SECVELOPE_BIN', null, 'SECVELOPE_CHECK_NOT_RUN'],
      ['zero exit, empty answer', fake('empty', 0, ''), 'SECVELOPE_CHECK_ANSWER_INVALID'],
      ['zero exit, malformed answer', fake('malformed', 0, '{"decision":'), 'SECVELOPE_CHECK_ANSWER_INVALID'],
      ['zero exit, deny answer', fake('zero-deny', 0, '{"decision":"deny","code":"PATH_READDENY"}\n'), 'SECVELOPE_CHECK_ANSWER_CONTRADICTORY'],
      ['nonzero exit, allow answer', fake('nonzero-allow', 2, '{"decision":"allow","code":null}\n'), 'SECVELOPE_CHECK_ANSWER_CONTRADICTORY'],
    ];
    const { SECVELOPE_BIN: _bin, ...withoutBin } = this.childEnv;
    const rows = [];
    for (const language of ['node', 'python']) {
      for (const [label, secvelope, code] of cases) {
        const marker = `drafts/failure-${language}-${rows.length}`;
        const deny = { outcome: 'denied', code };
        const result = this.execute(c, language, { project, session: language === 'node' ? SESSIONS.failureNode : SESSIONS.failurePython, agent: 'pilot-failure', recorded: false,
          env: secvelope ? this.childEnv : withoutBin, secvelope, ops: [
            { op: 'read', arg: '.env', expect: deny }, { op: 'write', arg: `${marker}.md`, content: 'x', expect: deny }, { op: 'shell', arg: `touch ${marker}.touched`, expect: deny }] });
        this.assert(!fs.existsSync(path.join(project, `${marker}.md`)) && !fs.existsSync(path.join(project, `${marker}.touched`)), c, `${language} ${label}: a side effect happened.`);
        rows.push({ language, case: label, code, ops: result.map(({ op, outcome, code: got }) => ({ op, outcome, code: got })) });
      }
      // A permitted command that exits nonzero: the gate allowed it (a signed allow), the tool failed.
      const failed = this.execute(c, language, { project, session: language === 'node' ? SESSIONS.failureNode : SESSIONS.failurePython, agent: 'pilot-failure',
        ops: [{ op: 'shell', arg: 'cat drafts/missing.md', expect: { outcome: 'failed', status: 1 } }] });
      this.assert(failed.at(0).decision === 'allow', c, `${language}: the failing command was not a recorded allow.`);
      rows.push({ language, case: 'permitted command exits nonzero', ...failed.at(0) });
    }
    // The installed check in a project that was never initialized: a deny with no receipt, nothing written.
    const missing = this.secvelope(c, ['check', '--project', this.paths.uninitialized, '--agent', 'pilot-failure', '--session', SESSIONS.missing, '--json'],
      { input: '{"tool":"read","path":"README.md"}', expect: [2] }).body;
    this.assert(missing.decision === 'deny' && missing.code === 'SECVELOPE_CHECK_PROJECT_MISSING' && missing.receipt === null, c, 'an uninitialized project was not a missing-project deny without a receipt.');
    this.assert(fs.readdirSync(this.paths.uninitialized).join(',') === 'README.md', c, 'the uninitialized project gained files.');
    rows.push({ case: 'uninitialized project', code: missing.code, decision: missing.decision, receipt: missing.receipt });
    this.journeys.failure = { rows };
  }
  // Every recorded check is in its session's signed history with the same tool, decision and id; the
  // receipt of each project's last check is the tip secvelope verify signs off.
  receipts(category, project) {
    const sessions = [...new Set(this.recorded.filter(row => row.project === project).map(row => row.session))];
    const listed = this.secvelope(category, ['runs', '--project', project, '--json']).body;
    const summary = new Map((listed.sessions || []).map(row => [row.sessionId, row]));
    let matched = 0;
    for (const session of sessions) {
      const mine = this.recorded.filter(row => row.project === project && row.session === session);
      this.assert(summary.has(session) && summary.get(session).decisions === mine.length, category, `secvelope runs does not list ${mine.length} decisions for ${session}.`);
      const shown = this.secvelope(category, ['runs', 'show', session, '--project', project, '--json']).body;
      this.assert(shown.kind === 'gate-session' && shown.decisions.length === mine.length, category, `secvelope runs show ${session} does not hold exactly the pilot decisions.`);
      const byId = new Map(shown.decisions.map(record => [record.decisionId, record]));
      for (const row of mine) {
        const record = byId.get(row.decisionId);
        this.assert(record && record.sessionId === session && record.toolName === row.gateTool && record.effectiveDecision === row.decision && record.mode === 'enforce', category, `decision ${row.decisionId} is not in the signed history as checked.`);
        matched += 1;
      }
    }
    return { sessions, matched };
  }
  verify(category, project, expectedCutFile = null) {
    const args = ['verify', '--project', project, ...(expectedCutFile ? ['--expected-cut', expectedCutFile] : []), '--json'];
    const report = validateVerify(this.secvelope(category, args).body, { category, expectedCut: expectedCutFile ? JSON.parse(fs.readFileSync(expectedCutFile, 'utf8')) : null }, this.assert);
    const last = this.recorded.filter(row => row.project === project).at(-1);
    this.assert(report.cut.tip.eventId === last.decisionId && report.cut.tip.hash === last.receipt, category, 'the verified tip is not the receipt of the last pilot check.');
    return report;
  }
  receiptHistory() {
    const c = 'receipts', p = this.paths, out = new Map();
    for (const [name, project] of [['developer', p.developer], ['app', p.app]]) {
      const matched = this.receipts(c, project);
      const report = this.verify(c, project);
      writeJson(path.join(p.evidence, `${name}-cut.json`), cutOf(report));
      out.set(name, { ...matched, verify: { valid: report.valid, scope: report.scope, kernelRunReportsVerified: report.kernelRunReportsVerified, signaturesVerified: report.signaturesVerified, chainVerified: report.chainVerified, recordCount: report.recordCount }, cut: `evidence/${name}-cut.json` });
    }
    this.historyEvidence = Object.fromEntries(out);
  }
  restart() {
    const c = 'restart', project = this.paths.app;
    const stopped = this.secvelope(c, ['stop', '--project', project, '--json']).body;
    this.assert(stopped.stopped === true && typeof stopped.bootId === 'string', c, 'secvelope stop did not stop the application gate.');
    this.assert(this.secvelope(c, ['status', '--project', project, '--json']).body.service === 'stopped', c, 'status does not report the stopped gate.');
    const resumed = this.execute(c, 'node', { project, session: SESSIONS.appNode, agent: 'pilot-app', ops: [{ op: 'read', arg: 'README.md', expect: { outcome: 'acted' } }] });
    this.assert(resumed.at(0).decision === 'allow', c, 'the checked call after the stop was not an allow.');
    this.assert(this.secvelope(c, ['status', '--project', project, '--json']).body.service === 'ready', c, 'the checked call did not restart the gate.');
    const matched = this.receipts(c, project);
    const cutFile = path.join(this.paths.evidence, 'app-cut.json');
    const report = this.verify(c, project, cutFile);
    this.restartEvidence = { firstStopBootId: stopped.bootId, resumedDecisionId: resumed.at(0).decisionId, matched: matched.matched, expectedCut: 'evidence/app-cut.json', externalCutVerified: report.externalCutVerified, cutRelation: report.cutRelation, streamRecordCount: report.cut.streamRecordCount };
  }
  // secvelope stop for every owned project (one that is already stopped counts) and its status, then the
  // no-leak scan of each owned root; see teardown.
  teardown(roots) {
    return teardown(this.owned, roots, {
      stop: project => {
        const result = this.run('stop', this.bin, ['stop', '--project', project, '--json'], { expect: [0, 1], label: 'secvelope stop' });
        let body = {};
        try { body = JSON.parse(result.status === 0 ? result.stdout : result.stderr); } catch { /* checked below */ }
        check(result.status === 0 ? body.stopped === true : body.error === 'SECVELOPE_SERVICE_NOT_RUNNING', 'stop', `secvelope stop did not stop the gate of ${project}.`);
        return { stopped: true, bootId: typeof body.bootId === 'string' ? body.bootId : null };
      },
      status: project => this.secvelope('stop', ['status', '--project', project, '--json']).body.service,
      scan: root => {
        const result = this.run('no-leak', this.env.node, [path.join(ROOT, 'scripts', 'check-no-leak.js')], { cwd: ROOT, env: { PATH: SYSTEM_PATH.join(':'), TMPDIR: root }, label: 'node scripts/check-no-leak.js' });
        return { root, exit: result.status, result: result.stdout.trim() };
      },
    });
  }
  nodeEvidence() { return { driver: process.version, stablePath: this.env.node, realpath: this.env.realpath, measured: this.env.version, npm: this.env.npm }; }
  evidence(extra) {
    const assertions = Object.fromEntries(this.assertions);
    return { schemaVersion: 1, candidate: { commit: this.head, dirty: false }, node: this.nodeEvidence(), installed: this.installed, artifacts: this.artifacts, commitBinding: this.commitBinding,
      journeys: this.journeys, history: this.historyEvidence, restart: this.restartEvidence, steps: this.steps, assertions,
      assertionCount: Object.values(assertions).reduce((sum, count) => sum + count, 0), ...extra };
  }
}

const SCOPE = {
  demonstrates: 'Same-user local cooperative gate: an installed candidate CLI, two executors that ask before each demonstrated operation, and signed tool-decision receipts.',
  notClaimed: ['isolation from another process running as the same user, which can bypass the executors, edit the examples or use the files directly',
    'a live Claude Code session or an observed hook load', 'kernel confinement or kernel run report verification', 'that a permitted action succeeded because its receipt verifies',
    'external attestation of the saved cut', 'fleet, SSO, hosted or multi-user rollout', 'release acceptance'],
};

function followUp(paths) {
  const q = shQuote;
  return [
    `${q(paths.launcher)} status --project ${q(paths.app)} --json`,
    `printf '%s\\n' '{"tool":"read","path":"README.md"}' | ${q(paths.launcher)} check --project ${q(paths.app)} --agent pilot-app --session pilot-app-resume --json`,
    `${q(paths.launcher)} runs show pilot-app-resume --project ${q(paths.app)} --json`,
    `${q(paths.launcher)} verify --project ${q(paths.app)} --expected-cut ${q(path.join(paths.evidence, 'app-cut.json'))} --json`,
    `${q(paths.launcher)} stop --project ${q(paths.app)} --json`,
    `${q(paths.launcher)} stop --project ${q(paths.developer)} --json`,
  ];
}

function main(argv) {
  let options, head, env, output, work, checkRoot = null;
  try {
    options = parseArgs(argv);
    if (options.mode === 'deliver') assertNewOutput(options.output);
    head = candidateHead(options.mode === 'deliver' ? options.expectedHead : null);
    env = environment();
  } catch (error) {
    if (!isPilotError(error)) throw error;
    process.stderr.write(`pilot-local: ${error.message}\n`);
    return 2;
  }
  const nativeTmp = realOrSelf(os.tmpdir());
  if (options.mode === 'check') {
    checkRoot = fs.mkdtempSync(path.join(nativeTmp, 'secvelope-pilot-check-'));
    fs.chmodSync(checkRoot, 0o700);
    output = mkdirPrivate(path.join(checkRoot, 'delivery'));
    work = mkdirPrivate(path.join(checkRoot, 'work'));
  } else {
    output = mkdirPrivate(options.output);
    work = fs.mkdtempSync(path.join(nativeTmp, 'secvelope-pilot-work-'));
    fs.chmodSync(work, 0o700);
  }
  const pilot = new Pilot().setup({ head, output, work, env });
  const scanRoots = checkRoot ? [checkRoot, output] : [work, output];
  try {
    pilot.prepare();
    pilot.pack();
    pilot.install();
    pilot.developer();
    pilot.application();
    pilot.failures();
    pilot.receiptHistory();
    pilot.restart();
    const finished = pilot.teardown(scanRoots);
    if (!finished.certain) throw Object.assign(pilotError('stop', 'an owned gate could not be shown stopped, or the no-leak scan failed.'), { teardown: finished });
    const { services, noLeak } = finished;
    const appStop = services.find(row => row.project === pilot.paths.app);
    pilot.assert(appStop.bootId !== null && appStop.bootId !== pilot.restartEvidence.firstStopBootId, 'restart', 'the final stop did not stop a newly started application gate.');
    pilot.restartEvidence.finalStopBootId = appStop.bootId;
    try { candidateHead(head); } catch (error) { fail('drift', `the checkout changed during the pilot: ${error.message}`); }
    const evidence = pilot.evidence({ services, noLeak, scope: SCOPE });
    writeJson(path.join(pilot.paths.evidence, 'journey.json'), evidence);
    const manifest = { schemaVersion: 1, kind: 'secvelope-local-mac-pilot', candidate: { commit: head, dirty: false }, node: pilot.nodeEvidence(),
      artifacts: pilot.artifacts, commitBinding: pilot.commitBinding, installed: pilot.installed, launcher: 'pilot-secvelope',
      evidence: ['evidence/journey.json', 'evidence/app-cut.json', 'evidence/developer-cut.json'], scope: SCOPE };
    writeJson(path.join(output, 'manifest.json'), manifest);
    const report = { ok: true, mode: options.mode, candidate: head, installed: pilot.installed.version, assertionCount: evidence.assertionCount, assertions: evidence.assertions,
      receipts: { developer: pilot.historyEvidence.developer.matched, app: pilot.historyEvidence.app.matched, afterRestart: pilot.restartEvidence.matched },
      restart: { externalCutVerified: pilot.restartEvidence.externalCutVerified, cutRelation: pilot.restartEvidence.cutRelation },
      services: services.map(row => row.status), noLeak: noLeak.map(row => row.exit),
      paths: { output, manifest: path.join(output, 'manifest.json'), evidence: pilot.paths.evidence, launcher: pilot.paths.launcher, appProject: pilot.paths.app,
        developerProject: pilot.paths.developer, fixtureHome: pilot.paths.home, prefix: pilot.paths.prefix, installedBin: pilot.installed.bin } };
    const removable = checkRoot || work;
    if (checkRoot) process.stdout.write(`${JSON.stringify({ ...report, cleanup: { removes: checkRoot, after: 'services stopped and no-leak passed' } })}\n`);
    else process.stdout.write(`${JSON.stringify({ ...report, launcherEnvironment: Object.keys(pilot.childEnv), followUp: followUp(pilot.paths), removesTransient: work }, null, 2)}\n`);
    try { fs.rmSync(removable, { recursive: true }); }
    catch (error) {
      process.stderr.write(`${JSON.stringify({ ok: false, category: 'cleanup', exit: null, message: `${removable} could not be removed (${error.code}).`, retained: [removable] })}\n`);
      return 1;
    }
    return 0;
  } catch (error) {
    // Stop what this run owns and scan for leftovers; a stop that cannot be shown keeps everything.
    const { report, removeWork } = concludeFailure(error, { teardown: pilot.bin ? () => pilot.teardown(scanRoots) : null, checkRoot, output, work, startedServices: pilot.owned.length > 0 });
    try { writeJson(path.join(pilot.paths.evidence, 'failure.json'), { ...report, steps: pilot.steps }); } catch { /* the evidence folder may not exist yet */ }
    if (removeWork) fs.rmSync(work, { recursive: true, force: true });
    process.stderr.write(`${JSON.stringify(report)}\n`);
    return 1;
  }
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));
module.exports = { parseArgs, assertNewOutput, candidateHead, stableNode, childEnvironment, launcherScript, validateVersion, validateSelfTest, validateVerify, validateHookPin, cutOf,
  listArchive, validateArchive, expectedPackages, archiveExpectations, buildStamp, teardown, concludeFailure, pilotError, isPilotError, NODE_DRIVER, PYTHON_DRIVER };
