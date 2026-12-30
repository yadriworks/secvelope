// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// External grants that secvelope init writes into the policy: Claude Code's
// task folder, the OS temp folder and ~/.claude/plans. The run tier mounts only
// the project, so it drops those grants instead of refusing the policy.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const kernel = require('../../packages/cli/lib/kernel.cjs');
const { calibrationBase } = require('../calibration/harness.js');

const TEMPLATES = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const load = name => JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8'));

function tmpDir(t, prefix) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function kernelProject(t) {
  const root = tmpDir(t, 'grants-kernel-');
  for (const [rel, content] of [['docs/guide.md', '# guide\n'], ['drafts/existing.txt', 'x\n'], ['src/app.js', 'x\n'], ['.env', 'API_KEY=synthetic\n']]) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), content);
  }
  return root;
}
function appendGrants(policy, grants) {
  const copy = JSON.parse(JSON.stringify(policy));
  copy.dataAccess.readAllow.push(...grants);
  copy.dataAccess.writeAllow.push(...grants);
  return copy;
}
const same = compiled => ({ rules: compiled.rules, creationRoots: compiled.creationRoots, writableFiles: compiled.writableFiles,
  mounts: compiled.mounts, listingRoots: compiled.listingRoots, withheld: compiled.withheld });

test('GRANTS-5: the run tier drops absolute <folder>/** allow grants and compiles the same rules', t => {
  const root = kernelProject(t), outside = tmpDir(t, 'grants-outside-');
  const grants = [`${outside}/claude-1000/task/**`, `${outside}/**`, '/srv/plans-missing/**'];
  const template = { ...load('claude-code'), mode: 'enforce' };
  assert.deepEqual(same(kernel.compileRules(root, appendGrants(template, grants))), same(kernel.compileRules(root, template)));
  const creation = { agentId: 'a', mode: 'enforce', identity: { role: 'r' }, toolActions: { edit: { allowPaths: [] } },
    dataAccess: { readAllow: ['docs/**', 'drafts/**'], writeAllow: ['drafts/**'], readDeny: ['**/.env'], writeDeny: ['**/.env'], allowCreate: true } };
  const withGrants = appendGrants(creation, grants);
  withGrants.toolActions.edit.allowPaths.push(...grants);
  const expected = kernel.compileRules(root, creation, { allowCreation: true }), actual = kernel.compileRules(root, withGrants, { allowCreation: true });
  assert.deepEqual(actual.creationRoots, ['drafts']);
  assert.deepEqual(same(actual), same(expected));
});

test('GRANTS-5: an absolute deny and any other absolute allow form still refuse the run', t => {
  const root = kernelProject(t), template = { ...load('claude-code'), mode: 'enforce' };
  const refused = mutate => {
    const policy = JSON.parse(JSON.stringify(template));
    mutate(policy);
    assert.throws(() => kernel.compileRules(root, policy), { code: 'KERNEL_POLICY_PATH_UNSUPPORTED' });
  };
  refused(policy => policy.dataAccess.readDeny.push('/srv/secrets/**'));
  refused(policy => policy.dataAccess.writeDeny.push('/srv/secrets/**'));
  refused(policy => { policy.toolActions.edit = { ...(policy.toolActions.edit || {}), denyPaths: ['/srv/secrets/**'] }; });
  for (const pattern of ['/srv/data/file.txt', '/srv/data/*', '/srv/*/data/**', '/srv/da?a/**', '/**', '//**', '/srv/data/**/*.md']) {
    refused(policy => policy.dataAccess.readAllow.push(pattern));
    refused(policy => policy.dataAccess.writeAllow.push(pattern));
  }
});

// ---- the grants secvelope init computes ----------------------------------------

const state = require('../../packages/cli/lib/state.cjs');
const core = require('../../packages/core/index.js');
const hasUid = typeof process.getuid === 'function';
const UID = hasUid ? process.getuid() : 1000;
const encode = project => project.replace(/[^A-Za-z0-9]/g, '-');
// A folder outside the system /tmp on every OS. On Linux os.tmpdir() is /tmp itself, and a project or
// home made there would make init skip the /tmp grant (contains-project, contains-home), so the grant
// would never be exercised; calibrationBase() then picks /var/tmp.
function outsideSystemTmp(t, prefix) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(calibrationBase(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const tmp of ['/tmp', '/private/tmp']) assert.equal(dir.startsWith(`${tmp}/`), false, `${dir} lies inside ${tmp}`);
  return dir;
}
// Stand-ins: project P, OS temp folder T, Claude Code task base B, home H. P and H lie outside the
// system /tmp so the /tmp grant is decided by its own checks on Linux exactly as on macOS.
function standIns(t) {
  const P = outsideSystemTmp(t, 'grants-project.my_app-'), T = tmpDir(t, 'grants-temp-'), B = tmpDir(t, 'grants-base-'), H = outsideSystemTmp(t, 'grants-home-');
  return { P, T, B, H, user: path.join(B, `claude-${UID}`), plans: path.join(H, '.claude', 'plans') };
}
function compute({ P, T, B, H }, extra = {}) {
  return state.initGrants({ project: P, template: 'claude-code', uid: UID, env: { CLAUDE_CODE_TMPDIR: B }, tmpdir: T, home: H, systemTemp: null, ...extra });
}
// The system /tmp grant init adds on this host (none when /tmp is unusable or holds the project).
function systemTempGrant(project) {
  const found = process.platform === 'win32' ? {} : state.systemTempRoot('/tmp');
  return found.real && !project.startsWith(`${found.real}/`) ? [`${found.real}/**`] : [];
}
const why = (result, root) => (result.skipped.find(item => item.root === root) || {}).why;

const posixGrants = { skip: !hasUid && 'requires POSIX user IDs and modes' };

test('GRANTS-1: the task folder, the OS temp folder and an existing plans folder, as real paths in both families', posixGrants, t => {
  const s = standIns(t);
  fs.mkdirSync(s.user, { mode: 0o700 }); fs.chmodSync(s.user, 0o700);
  const first = compute(s);
  assert.deepEqual(first.grants, [`${s.user}/${encode(s.P)}/**`, `${s.T}/**`]);
  assert.equal(why(first, s.plans), 'missing');
  fs.mkdirSync(s.plans, { recursive: true });
  assert.deepEqual(compute(s).grants, [`${s.user}/${encode(s.P)}/**`, `${s.T}/**`, `${s.plans}/**`]);
  // Every character outside A-Z, a-z and 0-9 becomes a hyphen; the folder itself need not exist.
  assert.deepEqual(state.initGrants({ project: '/srv/work/my.app', template: 'owasp-baseline', uid: UID, env: { CLAUDE_CODE_TMPDIR: s.B }, tmpdir: s.T, home: s.H }).grants.at(0),
    `${s.user}/-srv-work-my-app/**`);
  // CLAUDE_CODE_TMPDIR picks the base; without it the base is /tmp (a per-user folder that does not exist here).
  const other = tmpDir(t, 'grants-base-');
  assert.equal(compute(s, { env: { CLAUDE_CODE_TMPDIR: other } }).grants.at(0), `${other}/claude-${UID}/${encode(s.P)}/**`);
  const unusedUid = 2147483000;
  assert.equal(compute(s, { env: {}, uid: unusedUid }).grants.at(0), `${fs.realpathSync('/tmp')}/claude-${unusedUid}/${encode(s.P)}/**`);
  // Paths reached through links come back as the real folders they name (macOS: /tmp and /var are links).
  const links = tmpDir(t, 'grants-links-');
  for (const [name, target] of [['base', s.B], ['temp', s.T], ['home', s.H]]) fs.symlinkSync(target, path.join(links, name));
  const viaLinks = compute(s, { env: { CLAUDE_CODE_TMPDIR: path.join(links, 'base') }, tmpdir: path.join(links, 'temp'), home: path.join(links, 'home') });
  assert.deepEqual(viaLinks.grants, [`${s.user}/${encode(s.P)}/**`, `${s.T}/**`, `${s.plans}/**`]);
  assert.deepEqual(state.initGrants({ project: s.P, template: 'default', uid: UID, env: { CLAUDE_CODE_TMPDIR: s.B }, tmpdir: s.T, home: s.H }), { grants: [], skipped: [] });
  // Only a stat: init never creates the task folder or its per-user parent.
  assert.equal(fs.existsSync(path.join(s.user, encode(s.P))), false);
});

test('GRANTS-2: unsafe, containing, contained and unusable roots are skipped and reported, never thrown', posixGrants, t => {
  const s = standIns(t);
  const taskOnly = result => result.grants.filter(grant => grant.startsWith(`${s.user}/`));
  // A per-user folder that is a link, writable by group or others, owned by someone else, or not a folder.
  const real = tmpDir(t, 'grants-real-');
  fs.symlinkSync(real, s.user);
  assert.equal(why(compute(s), s.user), 'symlink');
  fs.unlinkSync(s.user); fs.mkdirSync(s.user);
  for (const mode of [0o777, 0o775, 0o757]) {
    fs.chmodSync(s.user, mode);
    assert.equal(why(compute(s), s.user), 'group-or-other-writable', mode.toString(8));
    assert.deepEqual(taskOnly(compute(s)), []);
  }
  fs.chmodSync(s.user, 0o755);
  assert.equal(taskOnly(compute(s)).length, 1);
  assert.equal(why(compute(s, { uid: UID + 1, env: { CLAUDE_CODE_TMPDIR: s.B } }), path.join(s.B, `claude-${UID + 1}`)), undefined);
  fs.mkdirSync(path.join(s.B, `claude-${UID + 1}`), { mode: 0o700 });
  assert.equal(why(compute(s, { uid: UID + 1 }), path.join(s.B, `claude-${UID + 1}`)), 'other-owner');
  if (UID === 0) {
    fs.chownSync(s.user, 4242, 4242);
    assert.equal(why(compute(s), s.user), 'other-owner');
    fs.chownSync(s.user, 0, 0);
  }
  fs.rmSync(s.user, { recursive: true }); fs.writeFileSync(s.user, 'x');
  assert.equal(why(compute(s), s.user), 'not-a-directory');
  fs.rmSync(s.user);
  // A task folder that exists as a file is unusable; one that is a link, even one that leads nowhere, is skipped.
  fs.mkdirSync(s.user, { mode: 0o700 }); fs.chmodSync(s.user, 0o700);
  fs.writeFileSync(path.join(s.user, encode(s.P)), 'x');
  assert.equal(why(compute(s), path.join(s.user, encode(s.P))), 'unusable');
  fs.rmSync(path.join(s.user, encode(s.P)));
  fs.symlinkSync(path.join(real, 'gone'), path.join(s.user, encode(s.P)));
  assert.equal(why(compute(s), path.join(s.user, encode(s.P))), 'symlink');
  fs.rmSync(path.join(s.user, encode(s.P)));
  // A task or plans folder that is a link to the home folder would grant all of it.
  fs.symlinkSync(s.H, path.join(s.user, encode(s.P)));
  fs.mkdirSync(path.join(s.H, '.claude'));
  fs.symlinkSync(s.H, s.plans);
  const linked = compute(s);
  assert.equal(why(linked, path.join(s.user, encode(s.P))), 'symlink');
  assert.equal(why(linked, s.plans), 'symlink');
  assert.deepEqual(linked.grants, [`${s.T}/**`]);
  fs.rmSync(path.join(s.user, encode(s.P))); fs.rmSync(s.plans);
  // A root that holds the home folder is skipped, also when the home folder is named through a link.
  assert.equal(why(compute(s, { tmpdir: s.H }), s.H), 'contains-home');
  fs.mkdirSync(path.join(s.T, 'user'));
  const homeLink = path.join(real, 'home-link');
  fs.symlinkSync(path.join(s.T, 'user'), homeLink);
  for (const home of [path.join(s.T, 'user'), homeLink]) {
    const result = compute(s, { home });
    assert.equal(why(result, s.T), 'contains-home', home);
    assert.deepEqual(result.grants, [`${s.user}/${encode(s.P)}/**`], home);
  }
  // A root holding the project, or inside it, would widen in-project access.
  assert.equal(why(compute(s, { tmpdir: path.dirname(s.P) }), path.dirname(s.P)), 'contains-project');
  assert.equal(why(compute(s, { tmpdir: s.P }), s.P), 'contains-project');
  fs.mkdirSync(path.join(s.P, 'tmp'));
  assert.equal(why(compute(s, { tmpdir: path.join(s.P, 'tmp') }), path.join(s.P, 'tmp')), 'inside-project');
  assert.equal(why(compute(s, { env: { CLAUDE_CODE_TMPDIR: s.P } }), path.join(s.P, `claude-${UID}`, encode(s.P))), 'inside-project');
  // A root the gate would read differently from how it is written, or a missing temp or plans folder.
  for (const name of ['we*ird', 'pct%41', 'back\\slash', 'rtl\u202ename', 'tab\tname']) {
    const odd = path.join(s.T, name); fs.mkdirSync(odd);
    assert.equal(why(compute(s, { tmpdir: odd }), odd), 'unsupported-path', name);
  }
  assert.equal(why(compute(s, { tmpdir: path.join(s.T, 'gone') }), path.join(s.T, 'gone')), 'missing');
  assert.equal(why(compute(s), s.plans), 'missing');
  assert.equal(why(compute(s, { env: { CLAUDE_CODE_TMPDIR: 'relative/base' } }), 'relative/base'), 'unsupported-path');
  assert.equal(why(compute(s, { uid: 'x' }), s.B), 'no-user-id');
  // The same root reached twice is written once.
  fs.mkdirSync(s.plans, { recursive: true });
  assert.deepEqual(compute(s, { tmpdir: s.plans }).grants, [`${s.user}/${encode(s.P)}/**`, `${s.plans}/**`]);
});

// Points the real lookups (CLAUDE_CODE_TMPDIR, os.tmpdir(), os.homedir()) at stand-ins for one test.
// A test may call it more than once; the values from before its first call come back, once, when it ends,
// so no later test in the same process inherits a stand-in this test has removed.
const savedEnv = new WeakMap();
function useStandIns(t, { B, T, H }) {
  if (!savedEnv.has(t)) {
    const saved = { base: process.env.CLAUDE_CODE_TMPDIR, temp: process.env.TMPDIR, home: process.env.HOME,
      tmp: process.env.TMP, winTemp: process.env.TEMP, profile: process.env.USERPROFILE };
    savedEnv.set(t, saved);
    t.after(() => {
      if (process.platform === 'win32') {
        if (saved.tmp === undefined) delete process.env.TMP; else process.env.TMP = saved.tmp;
        if (saved.winTemp === undefined) delete process.env.TEMP; else process.env.TEMP = saved.winTemp;
        if (saved.profile === undefined) delete process.env.USERPROFILE; else process.env.USERPROFILE = saved.profile;
      }
      if (saved.base === undefined) delete process.env.CLAUDE_CODE_TMPDIR; else process.env.CLAUDE_CODE_TMPDIR = saved.base;
      if (saved.temp === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved.temp;
      if (saved.home === undefined) delete process.env.HOME; else process.env.HOME = saved.home;
    });
  }
  if (process.platform === 'win32') {
    process.env.TEMP = T; process.env.TMP = T; process.env.USERPROFILE = H;
  }
  process.env.CLAUDE_CODE_TMPDIR = B; process.env.TMPDIR = T; process.env.HOME = H;
}
const policyFile = root => path.join(root, '.secvelope', 'policy.json');

test('GRANTS-3: init writes the template plus the grants, once, and its self-test passes with the task folder missing', async t => {
  for (const name of ['claude-code', 'owasp-baseline']) {
    const s = standIns(t);
    fs.mkdirSync(s.plans, { recursive: true });
    useStandIns(t, s);
    const expectedPaths = [`${s.user}/${encode(s.P)}/**`, `${s.T}/**`, ...systemTempGrant(s.P), `${s.plans}/**`];
    const grants = (hasUid ? expectedPaths : expectedPaths.slice(1)).map(value => value.split(path.sep).join('/'));
    assert.deepEqual(state.initGrants({ project: s.P, template: name }).grants, grants);
    const initialized = await state.initialize(s.P, { mode: 'enforce', template: name });
    assert.equal(initialized.mode, 'enforce');
    const expected = { ...load(name), mode: 'enforce' };
    expected.dataAccess = { ...expected.dataAccess, readAllow: [...expected.dataAccess.readAllow, ...grants], writeAllow: [...expected.dataAccess.writeAllow, ...grants] };
    const bytes = fs.readFileSync(policyFile(s.P));
    assert.deepEqual(JSON.parse(bytes), expected);
    assert.doesNotThrow(() => core.loadPolicy(JSON.parse(bytes)));
    assert.equal(fs.existsSync(s.user), false, 'init never creates the task folder');
    // Re-running init on an existing project changes nothing, whatever the folders look like now.
    fs.rmSync(s.plans, { recursive: true });
    await state.initialize(s.P, { mode: 'audit', template: name });
    assert.deepEqual(fs.readFileSync(policyFile(s.P)), bytes);
    // The gate built from the stored policy grants the folders that exist and the deny lists still apply there.
    fs.mkdirSync(path.join(s.user, encode(s.P), 'session', 'tasks'), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(s.user, encode(s.P), 'session', 'tasks', 'x.output'), 'done\n');
    const gate = core.createGate({ policy: JSON.parse(bytes), root: s.P });
    const decide = (toolName, toolInput) => gate.evaluate({ decisionId: 'g', sessionId: 's', toolName, toolInput, occurredAt: new Date().toISOString() }).record;
    if (hasUid) assert.equal(decide('Bash', { command: `tail -40 "${path.join(s.user, encode(s.P), 'session', 'tasks', 'x.output')}"` }).effectiveDecision, 'allow');
    assert.equal(decide('Write', { file_path: path.join(s.T, 'notes.md'), content: 'x' }).effectiveDecision, 'allow');
    assert.deepEqual(decide('Read', { file_path: path.join(s.T, '.env') }).reasonCodes, ['PATH_READDENY']);
    assert.deepEqual(decide('Bash', { command: `git -C ${s.T.split(path.sep).join('/')} status` }).reasonCodes, ['PATH_OUTSIDE_SCOPE']);
  }
  const s = standIns(t);
  useStandIns(t, s);
  await state.initialize(s.P, { mode: 'enforce', template: 'default' });
  const stored = JSON.parse(fs.readFileSync(policyFile(s.P), 'utf8'));
  assert.deepEqual([...stored.dataAccess.readAllow, ...stored.dataAccess.writeAllow].filter(pattern => path.isAbsolute(pattern)), []);
});

test('GRANTS-6: init adds no agent-state profile, and an enrolled profile leaves the run tier rules unchanged', posixGrants, t => {
  const s = standIns(t);
  fs.mkdirSync(s.plans, { recursive: true });
  for (const name of ['claude-code', 'owasp-baseline']) {
    const result = compute(s, { template: name });
    // Init writes the same three grants as plain patterns; it never enrolls dataAccess.agentState.
    assert.deepEqual(result.grants, [`${s.user}/${encode(s.P)}/**`, `${s.T}/**`, `${s.plans}/**`]);
    assert.equal(result.grants.every(grant => typeof grant === 'string'), true);
    assert.equal(Object.hasOwn(load(name).dataAccess, 'agentState'), false);
    const root = kernelProject(t), template = { ...load(name), mode: 'enforce' };
    const enrolled = JSON.parse(JSON.stringify(template));
    enrolled.dataAccess.agentState = { project: root, tasks: `${s.user}/${encode(root)}`, projects: `${s.H}/.claude/projects/${encode(root)}`, plans: s.plans };
    assert.deepEqual(same(kernel.compileRules(root, enrolled)), same(kernel.compileRules(root, template)));
    assert.deepEqual(same(kernel.compileRules(root, appendGrants(enrolled, result.grants))), same(kernel.compileRules(root, template)));
  }
});

// ---- the system /tmp grant -------------------------------------------------------
// A fake filesystem for /tmp (injected through systemTempFs) so the root-owner and sticky-bit
// checks run without root. Entries: path -> { dir, link, uid, mode }.
function fakeFs(entries) {
  const stat = entry => ({ isSymbolicLink: () => Boolean(entry.link), isDirectory: () => Boolean(entry.dir), uid: entry.uid, mode: entry.mode });
  const missing = () => Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
  const map = new Map(Object.entries(entries));
  return {
    lstatSync: p => { if (!map.has(p) || !map.get(p)) throw missing(); return stat(map.get(p)); },
    readlinkSync: p => { const entry = map.get(p); if (!entry || !entry.link) throw Object.assign(new Error('EINVAL'), { code: 'EINVAL' }); return entry.link; }
  };
}
const ROOT_STICKY = { dir: true, uid: 0, mode: 0o41777 };

test('GRANTS-7: the system /tmp is granted only as a root-owned sticky directory, directly or through /tmp -> /private/tmp', posixGrants, t => {
  const s = standIns(t);
  const withTmp = (entries, extra = {}) => compute(s, { systemTemp: '/tmp', systemTempFs: fakeFs(entries), ...extra });
  const tmpGrants = result => result.grants.filter(grant => grant === '/tmp/**' || grant === '/private/tmp/**');
  // Granted: a root-owned sticky /tmp (Linux), and the macOS link (absolute or relative spelling) to one.
  assert.deepEqual(tmpGrants(withTmp({ '/tmp': ROOT_STICKY })), ['/tmp/**']);
  assert.deepEqual(tmpGrants(withTmp({ '/tmp': { link: 'private/tmp' }, '/private/tmp': ROOT_STICKY })), ['/private/tmp/**']);
  assert.deepEqual(tmpGrants(withTmp({ '/tmp': { link: '/private/tmp' }, '/private/tmp': ROOT_STICKY })), ['/private/tmp/**']);
  // Written like the other grants, right after the OS temp folder (the plans folder is missing here).
  assert.equal(withTmp({ '/tmp': ROOT_STICKY }).grants.at(-1), '/tmp/**');
  // Skipped and reported, never thrown.
  const skipped = (entries, extra) => { let result; assert.doesNotThrow(() => { result = withTmp(entries, extra); }); assert.deepEqual(tmpGrants(result), []); return why(result, '/tmp'); };
  assert.equal(skipped({ '/tmp': { link: '/var/evil' }, '/var/evil': ROOT_STICKY }), 'symlink');
  assert.equal(skipped({ '/tmp': { link: s.T } }), 'symlink');
  assert.equal(skipped({ '/tmp': { link: '/private/tmp' }, '/private/tmp': { link: '/elsewhere' } }), 'symlink');
  assert.equal(skipped({ '/tmp': { dir: true, uid: 501, mode: 0o41777 } }), 'other-owner');
  assert.equal(skipped({ '/tmp': { link: '/private/tmp' }, '/private/tmp': { dir: true, uid: 501, mode: 0o41777 } }), 'other-owner');
  assert.equal(skipped({ '/tmp': { dir: true, uid: 0, mode: 0o40777 } }), 'not-sticky');
  assert.equal(skipped({ '/tmp': { dir: false, uid: 0, mode: 0o101777 } }), 'not-a-directory');
  assert.equal(skipped({}), 'missing');
  assert.equal(skipped({ '/tmp': { link: '/private/tmp' } }), 'missing');
  // An lstat or readlink that fails other than ENOENT is reported as unreadable.
  const eacces = () => Object.assign(new Error('EACCES'), { code: 'EACCES' });
  const failing = (entries, override) => ({ ...fakeFs(entries), ...override });
  const unreadable = fsApi => { let result; assert.doesNotThrow(() => { result = compute(s, { systemTemp: '/tmp', systemTempFs: fsApi }); }); assert.deepEqual(tmpGrants(result), []); return why(result, '/tmp'); };
  assert.equal(unreadable(failing({ '/tmp': ROOT_STICKY }, { lstatSync: () => { throw eacces(); } })), 'unreadable');
  assert.equal(unreadable(failing({ '/tmp': { link: '/private/tmp' }, '/private/tmp': ROOT_STICKY }, { readlinkSync: () => { throw eacces(); } })), 'unreadable');
  const linkFs = fakeFs({ '/tmp': { link: '/private/tmp' }, '/private/tmp': ROOT_STICKY });
  assert.equal(unreadable(failing({}, { lstatSync: p => { if (p === '/private/tmp') throw eacces(); return linkFs.lstatSync(p); }, readlinkSync: linkFs.readlinkSync })), 'unreadable');
  // A relative systemTemp is never granted, even when it checks out as a root-owned sticky directory.
  const relative = compute(s, { systemTemp: 'tmp', systemTempFs: fakeFs({ tmp: ROOT_STICKY }) });
  assert.deepEqual(relative.grants.filter(grant => grant === 'tmp/**' || grant === '/tmp/**' || grant === '/private/tmp/**'), []);
  assert.equal(why(relative, 'tmp'), 'unsupported-path');
  // A link anywhere but /tmp itself is not the macOS layout.
  const other = compute(s, { systemTemp: '/scratch', systemTempFs: fakeFs({ '/scratch': { link: '/private/tmp' }, '/private/tmp': ROOT_STICKY }) });
  assert.equal(why(other, '/scratch'), 'symlink');
  // The contains-project and contains-home skips apply: a project or home inside /tmp loses the grant.
  const inside = state.initGrants({ project: '/tmp/work/app', template: 'claude-code', uid: UID, env: { CLAUDE_CODE_TMPDIR: s.B }, tmpdir: s.T, home: s.H, systemTemp: '/tmp', systemTempFs: fakeFs({ '/tmp': ROOT_STICKY }) });
  assert.deepEqual(tmpGrants(inside), []);
  assert.equal(why(inside, '/tmp'), 'contains-project');
  const viaLink = state.initGrants({ project: '/private/tmp/work/app', template: 'claude-code', uid: UID, env: { CLAUDE_CODE_TMPDIR: s.B }, tmpdir: s.T, home: s.H, systemTemp: '/tmp', systemTempFs: fakeFs({ '/tmp': { link: 'private/tmp' }, '/private/tmp': ROOT_STICKY }) });
  assert.equal(why(viaLink, '/private/tmp'), 'contains-project');
  // A project made under the system /tmp (as os.tmpdir() places it on Linux) loses the grant the same way.
  const tmpProject = compute({ ...s, P: path.join('/tmp', path.basename(s.P)) }, { systemTemp: '/tmp', systemTempFs: fakeFs({ '/tmp': ROOT_STICKY }) });
  assert.deepEqual(tmpGrants(tmpProject), []);
  assert.deepEqual(tmpProject.skipped.filter(item => item.root === '/tmp'), [{ root: '/tmp', why: 'contains-project' }]);
  const homeInside = compute(s, { home: '/tmp/home', systemTemp: '/tmp', systemTempFs: fakeFs({ '/tmp': ROOT_STICKY }) });
  assert.equal(why(homeInside, '/tmp'), 'contains-home');
  // Off by default only on Windows; null turns it off.
  assert.deepEqual(tmpGrants(compute(s, { systemTemp: null, systemTempFs: fakeFs({ '/tmp': ROOT_STICKY }) })), []);
  // The default template has no grants at all.
  assert.deepEqual(state.initGrants({ project: s.P, template: 'default', systemTemp: '/tmp', systemTempFs: fakeFs({ '/tmp': ROOT_STICKY }) }), { grants: [], skipped: [] });
});

test('GRANTS-7: on Windows the system /tmp is off by default: no grant and no skip entry', t => {
  const s = standIns(t);
  // process.platform is a configurable, enumerable, read-only data property; restore that exact shape.
  const platform = { value: process.platform, writable: false, enumerable: true, configurable: true };
  Object.defineProperty(process, 'platform', { ...platform, value: 'win32' });
  t.after(() => Object.defineProperty(process, 'platform', platform));
  // No systemTemp argument: the default applies. The fake /tmp would pass every check if it were consulted.
  const result = state.initGrants({ project: s.P, template: 'claude-code', uid: UID, env: { CLAUDE_CODE_TMPDIR: s.B }, tmpdir: s.T, home: s.H, systemTempFs: fakeFs({ '/tmp': ROOT_STICKY }) });
  assert.deepEqual(result.grants.filter(grant => grant === '/tmp/**' || grant === '/private/tmp/**'), []);
  assert.deepEqual(result.skipped.filter(item => item.root === '/tmp' || item.root === '/private/tmp'), []);
});

test('GRANTS-8: the real /tmp on this host is granted exactly when it passes the checks', t => {
  if (process.platform === 'win32') return t.skip('no system /tmp on Windows');
  const s = standIns(t);
  let stat = null, real = null;
  try { stat = fs.lstatSync('/tmp'); } catch (_) { /* missing */ }
  if (stat && stat.isSymbolicLink() && path.resolve('/', fs.readlinkSync('/tmp')) === '/private/tmp') { real = '/private/tmp'; stat = fs.lstatSync(real); }
  else if (stat && !stat.isSymbolicLink()) real = '/tmp';
  const ok = stat && real && stat.isDirectory() && stat.uid === 0 && (stat.mode & 0o1000) !== 0;
  const result = compute(s, { systemTemp: '/tmp' });
  // The stand-in project and home lie outside the system /tmp, so only the folder's own checks decide.
  assert.deepEqual(result.grants.filter(grant => grant === `${real}/**`), ok ? [`${real}/**`] : []);
});

test('without a POSIX user ID only eligible temp and plans roots are granted with policy separators', t => {
  const s = standIns(t);
  fs.mkdirSync(s.plans, { recursive: true });
  const result = compute(s, { uid: null });
  const pattern = folder => folder.split(path.sep).join('/') + '/**';
  assert.deepEqual(result.grants, [pattern(s.T), pattern(s.plans)]);
  assert.equal(why(result, s.B), 'no-user-id');
  for (const folder of [s.P, path.dirname(s.P), s.H]) {
    assert.deepEqual(compute(s, { uid: null, tmpdir: folder }).grants, [pattern(s.plans)]);
  }
  const prefix = pattern(s.T);
  const next = require('../../packages/cli/lib/relocate.cjs').planPolicyRelocation(
    { dataAccess: { writeAllow: [prefix] } }, { from: s.P, to: path.join(s.T, 'project'), uid: null });
  assert.deepEqual(next.next.dataAccess.writeAllow, []);
});
