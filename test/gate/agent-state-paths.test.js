// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// dataAccess.agentState: agent-state folders a policy enrolls explicitly. Each
// scenario runs in a child process whose HOME and CLAUDE_CODE_TMPDIR name
// fixture folders under a private temporary folder, so the real home folder
// is never read or written. The tests decide calls; they never run them.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const core = require('../../packages/core/index.js');
const agentState = require('../../packages/core/src/gate/agent-state.js');
const kernel = require('../../packages/cli/lib/kernel.cjs');
const receiptFixtures = require('../receipts/verification-fixtures.js');

const TEMPLATES = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const loadTemplate = name => JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8'));
const U = '0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0', U2 = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
const SCENARIOS = new Map();
const scenario = (name, run) => SCENARIOS.set(name, run);

// ---- fixture (child side) -----------------------------------------------------

// Every missing folder up to dir is made with mode 0755 set explicitly: under
// an ambient umask such as 0002 a plain mkdir is group-writable, and
// enrollment refuses that folder.
function makeFolders(dir) {
  const missing = [];
  for (let at = dir; !fs.existsSync(at); at = path.dirname(at)) missing.unshift(at);
  for (const at of missing) { fs.mkdirSync(at); fs.chmodSync(at, 0o755); }
  return dir;
}

// Project P, task base B (CLAUDE_CODE_TMPDIR), temp folder and home H are
// siblings under one private folder. T, C and L are the real-layout roots.
function fixture() {
  const base = fs.realpathSync(process.env.AGST_BASE), uid = String(process.getuid());
  const P = path.join(base, 'project.my_app'), B = path.join(base, 'taskbase'), H = fs.realpathSync(os.homedir());
  const E = P.replace(/[^A-Za-z0-9]/g, '-');
  const T = path.join(B, `claude-${uid}`, E), C = path.join(H, '.claude', 'projects', E), L = path.join(H, '.claude', 'plans');
  const write = (file, content = 'x\n') => { makeFolders(path.dirname(file)); fs.writeFileSync(file, content); return file; };
  write(path.join(P, 'README.md'), '# readme\n'); write(path.join(P, '.env'), 'API_KEY=synthetic\n');
  for (const dir of [path.join(T, U, 'tasks'), path.join(T, U, 'scratchpad'), path.join(C, U, 'tool-results'), L]) makeFolders(dir);
  const task = write(path.join(T, U, 'tasks', 'b1x2.output'), 'done\n');
  const result = write(path.join(C, U, 'tool-results', 'toolu_01.txt'), 'result\n');
  const plan = write(path.join(L, 'plan.md'), '# plan\n');
  const scratch = path.join(T, U, 'scratchpad');
  const setting = (changes = {}) => ({ project: P, tasks: T, projects: C, plans: L, ...changes });
  const policy = (name, agent, changes = {}) => {
    const value = { ...loadTemplate(name), mode: 'enforce', ...changes };
    value.dataAccess = { ...value.dataAccess, ...(changes.dataAccess || {}) };
    if (agent !== undefined) value.dataAccess.agentState = agent;
    return value;
  };
  const gate = (value, extra = {}) => core.createGate({ policy: value, root: P, ...extra });
  const evaluate = (g, toolName, toolInput) => g.evaluate({ decisionId: 'd-1', sessionId: 's-1', toolName, toolInput, occurredAt: '2026-01-01T12:00:00.000Z' });
  const decide = (g, toolName, toolInput) => {
    const record = evaluate(g, toolName, toolInput).record;
    return record.originalDecision === 'allow' ? `allow:${record.ruleId}` : record.reasonCodes.at(0);
  };
  return { base, uid, P, B, H, E, T, C, L, task, result, plan, scratch, write, setting, policy, gate, evaluate, decide };
}
const read = file => ['Read', { file_path: file }];
const bash = command => ['Bash', { command }];
const quote = value => `'${value.replace(/'/g, "'\\''")}'`;
const writeFile = file => ['Write', { file_path: file, content: 'x\n' }];

// ---- AGST-1 -----------------------------------------------------------------------

scenario('AGST-1', () => {
  const f = fixture();
  const calls = [read(f.task), bash(`tail -40 ${quote(f.task)}`), read(f.result), read(f.plan), writeFile(path.join(f.scratch, 'n.md')), writeFile(path.join(f.L, 'new.md'))];
  // Synthetic layouts like the calibration harness builds: matching names, no accepted root.
  const sim = path.join(f.base, 'sim');
  const simTask = f.write(path.join(sim, 'claude-tmp', f.E, U, 'tasks', 'b1x2.output'));
  const simResult = f.write(path.join(sim, 'claude-home', 'projects', f.E, U, 'tool-results', 'toolu_01.txt'));
  const named = f.write(path.join(sim, `claude-${f.uid}`, f.E, U, 'scratchpad', 'n.md'));
  for (const name of ['claude-code', 'owasp-baseline']) {
    for (const agent of [undefined, false]) {
      const g = f.gate(f.policy(name, agent));
      for (const [tool, input] of [...calls, read(simTask), read(simResult), read(named), writeFile(named)])
        assert.equal(f.decide(g, tool, input), 'PATH_OUTSIDE_SCOPE', `${name} ${agent} ${tool} ${JSON.stringify(input)}`);
      assert.equal(f.decide(g, 'Read', { file_path: path.join(f.P, 'README.md') }), 'allow:null');
    }
    // Enrolled, the synthetic layouts and look-alike names still grant nothing.
    const enrolled = f.gate(f.policy(name, f.setting()));
    for (const [tool, input] of [read(simTask), read(simResult), read(named), writeFile(named)]) assert.equal(f.decide(enrolled, tool, input), 'PATH_OUTSIDE_SCOPE');
  }
  // Absent stays absent: loading never adds the field, so policy digests are unchanged.
  for (const name of ['claude-code', 'owasp-baseline']) assert.equal(Object.hasOwn(core.loadPolicy(loadTemplate(name)).dataAccess, 'agentState'), false);
  // A copied policy naming another project, a wrong layout or a malformed setting refuses.
  const other = path.join(f.base, 'other'); fs.mkdirSync(other);
  const refused = (agent, code = /GATE_POLICY_INVALID/) => assert.throws(() => f.gate(f.policy('claude-code', agent)), code, JSON.stringify(agent));
  refused(f.setting({ project: other }));
  refused(Object.fromEntries(Object.entries(f.setting()).filter(([key]) => key !== 'project')));
  refused(f.setting({ tasks: path.join(f.B, `claude-${f.uid}`, 'wrong-encoding') }));
  refused(f.setting({ tasks: path.join(f.B, `claude-${Number(f.uid) + 1}`, f.E) }));
  refused(f.setting({ projects: path.join(f.base, 'elsewhere', '.claude', 'projects', f.E) }));
  refused(f.setting({ plans: path.join(f.H, '.claude', 'plans', 'sub') }));
  refused(f.setting({ plans: f.H }));
  refused(f.setting({ tasks: f.P }));
  refused(f.setting({ tasks: path.join(f.P, 'tmp') }));
  for (const bad of [true, 'on', [], {}, { project: f.P }, { project: f.P, tasks: false, projects: false, plans: false }, { ...f.setting(), extra: true },
    f.setting({ tasks: `${f.T}/` }), f.setting({ tasks: `${f.T}/../x` }), f.setting({ tasks: 'relative/path' }), f.setting({ plans: '$HOME/.claude/plans' }),
    f.setting({ plans: `${f.L}/*` }), f.setting({ tasks: true }), f.setting({ tasks: [f.T] })]) refused(bad);
});

// ---- AGST-2 -----------------------------------------------------------------------

scenario('AGST-2', () => {
  const f = fixture();
  const scratchFile = f.write(path.join(f.scratch, 'notes.md'), 'old\n');
  for (const name of ['claude-code', 'owasp-baseline']) {
    const g = f.gate(f.policy(name, f.setting()));
    const allow = (rule, tool, input) => assert.equal(f.decide(g, tool, input), `allow:${rule}`, `${name} ${tool} ${JSON.stringify(input)}`);
    allow('AGENT_STATE_TASKS', ...read(f.task));
    allow('AGENT_STATE_TASKS', ...bash(`cat ${quote(f.task)}`));
    allow('AGENT_STATE_TASKS', ...bash(`tail -40 ${quote(f.task)}`));
    allow('AGENT_STATE_TASKS', ...bash(`sleep 5 && cat ${quote(f.task)}`));
    allow('AGENT_STATE_TOOL_RESULTS', ...read(f.result));
    allow('AGENT_STATE_SCRATCHPAD', ...writeFile(path.join(f.scratch, 'new.md')));
    allow('AGENT_STATE_SCRATCHPAD', 'Edit', { file_path: scratchFile, old_string: 'old', new_string: 'new' });
    allow('AGENT_STATE_SCRATCHPAD', 'MultiEdit', { file_path: scratchFile, edits: [{ old_string: 'old', new_string: 'new' }] });
    allow('AGENT_STATE_SCRATCHPAD', ...bash(`cat > ${quote(path.join(f.scratch, 'h.txt'))} <<'EOF'\nhello\nEOF`));
    allow('AGENT_STATE_SCRATCHPAD', ...read(scratchFile));
    allow('AGENT_STATE_PLANS', ...read(f.plan));
    allow('AGENT_STATE_PLANS', ...writeFile(path.join(f.L, 'next-plan.md')));
    allow('AGENT_STATE_PLANS', 'Edit', { file_path: f.plan, old_string: 'plan', new_string: 'Plan' });
    // Explicit-path searches whose whole walk fits the shape.
    allow('AGENT_STATE_TASKS', 'Grep', { pattern: 'done', path: path.join(f.T, U, 'tasks') });
    allow('AGENT_STATE_TOOL_RESULTS', 'Grep', { pattern: 'result', path: path.join(f.C, U, 'tool-results') });
    allow('AGENT_STATE_TOOL_RESULTS', 'Glob', { pattern: '**/*.txt', path: path.join(f.C, U, 'tool-results') });
    allow('AGENT_STATE_SCRATCHPAD', 'Glob', { pattern: '*.md', path: f.scratch });
    allow('AGENT_STATE_PLANS', 'Grep', { pattern: 'plan', path: f.L });
    allow('AGENT_STATE_TOOL_RESULTS', ...bash(`grep -r result ${quote(path.join(f.C, U, 'tool-results'))}`));
    allow('AGENT_STATE_TASKS', ...bash(`ls ${quote(path.join(f.T, U, 'tasks'))}`));
    allow('AGENT_STATE_SCRATCHPAD', ...bash(`touch ${quote(path.join(f.scratch, 'empty.txt'))}`));
    allow('AGENT_STATE_MULTIPLE', ...bash(`sort -o ${quote(path.join(f.scratch, 'sorted.txt'))} ${quote(f.result)}`));
    // The record names the kind and pointer only, never a path.
    const record = f.evaluate(g, 'Read', { file_path: f.task }).record;
    assert.equal(record.layer, 'file-tools'); assert.equal(record.policyPointer, '/dataAccess/agentState'); assert.deepEqual(record.reasonCodes, []);
    assert.equal(JSON.stringify(record).includes(f.base), false);
  }
});

// ---- AGST-3 -----------------------------------------------------------------------

scenario('AGST-3', () => {
  const f = fixture();
  const g = f.gate(f.policy('claude-code', f.setting()));
  const sibling = path.join(f.B, `claude-${f.uid}`, 'other-project');
  const outside = [
    read(f.write(path.join(sibling, U, 'tasks', 'b1x2.output'))),
    read(f.write(path.join(f.T, U.toUpperCase(), 'tasks', 'b1x2.output'))),
    read(f.write(path.join(f.T, 'not-a-session', 'tasks', 'b1x2.output'))),
    read(f.write(path.join(f.T, `${U}x`, 'tasks', 'b1x2.output'))),
    read(f.write(path.join(f.T, U, 'tasks', 'nested', 'b1x2.output'))),
    read(f.write(path.join(f.T, U, 'session.json'))),
    read(f.write(path.join(f.T, 'root.txt'))),
    read(f.write(path.join(f.T, U, 'other', 'x.txt'))),
    read(f.write(path.join(f.C, U, 'transcript.jsonl'))),
    read(f.write(path.join(f.C, `${U}.jsonl`))),
    read(f.write(path.join(f.C, U, 'subagents', 'tool-results', 'x.txt'))),
    read(f.write(path.join(f.L, 'notes.txt'))),
    read(f.write(path.join(f.L, 'sub', 'nested.md'))),
    read(f.write(path.join(f.L, '.md'))),
    read(f.write(path.join(f.H, '.claude', 'settings.json'))),
    read(f.write(path.join(f.H, '.claude', 'CLAUDE.md'))),
    read(f.write(path.join(f.H, 'notes.md'))),
    // Writes to read-only kinds, non-.md plans and nested plans.
    writeFile(f.task), writeFile(path.join(f.T, U, 'tasks', 'new.output')), writeFile(f.result), writeFile(path.join(f.C, U, 'tool-results', 'new.txt')),
    writeFile(path.join(f.L, 'plan.txt')), writeFile(path.join(f.L, 'sub', 'nested.md')), writeFile(path.join(f.T, U, 'new.txt')),
    // Traversal and spellings that are not the canonical path itself.
    read(`${f.scratch}/../tasks/b1x2.output`), read(`${f.T}/${U}/tasks/./b1x2.output`), read(`${f.T}//${U}/tasks/b1x2.output`),
    read(f.task.replace('tasks', 'task%73')), writeFile(`${f.scratch}/../tasks/x.output`),
    // A missing session, kind folder or parent is never created implicitly.
    writeFile(path.join(f.T, U2, 'scratchpad', 'n.md')), writeFile(path.join(f.scratch, 'missing', 'n.md')), read(path.join(f.T, U, 'tasks', 'absent.output')),
    // Listings and walks outside the typed shape.
    ['Grep', { pattern: 'x', path: path.join(f.T, U) }], ['Glob', { pattern: '**/*', path: f.T }], ['Grep', { pattern: 'x', path: f.L }],
    ['Grep', { pattern: 'x', path: path.join(f.T, U, 'tasks') }], bash(`ls ${quote(path.join(f.T, U, 'tasks'))}`),
  ];
  for (const [tool, input] of outside) assert.equal(f.decide(g, tool, input), 'PATH_OUTSIDE_SCOPE', `${tool} ${JSON.stringify(input)}`);
  // The home settings stay denied by the template's own rule first.
  assert.equal(f.decide(g, ...writeFile(path.join(f.H, '.claude', 'settings.json'))), 'PATH_WRITEDENY');
});

// ---- AGST-4 -----------------------------------------------------------------------

scenario('AGST-4', () => {
  const f = fixture();
  const enrolled = (setting = f.setting()) => f.gate(f.policy('claude-code', setting));
  // A root spelled through a link (as /tmp and /var are on macOS) is refused, not reinterpreted.
  const alias = path.join(f.base, 'alias'); fs.symlinkSync(f.B, alias);
  assert.throws(() => enrolled(f.setting({ tasks: path.join(alias, `claude-${f.uid}`, f.E) })), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/);
  if (fs.realpathSync(os.tmpdir()) !== path.resolve(os.tmpdir())) {
    const spelled = path.resolve(os.tmpdir());
    assert.throws(() => enrolled(f.setting({ tasks: f.T.replace(fs.realpathSync(os.tmpdir()), spelled) })), /GATE_(?:EXTERNAL_SCOPE_UNSUPPORTED|POLICY_INVALID)/);
  }
  // A call spelled through a link to a bound root is not the canonical path: no profile authority.
  const g = enrolled();
  assert.equal(f.decide(g, ...read(path.join(alias, `claude-${f.uid}`, f.E, U, 'tasks', 'b1x2.output'))), 'PATH_OUTSIDE_SCOPE');
  // A missing root grants nothing and is never created; the next gate binds it.
  const plans = f.L, moved = `${f.L}-away`;
  fs.renameSync(plans, moved);
  const missing = enrolled();
  assert.equal(fs.existsSync(plans), false);
  assert.equal(f.decide(missing, ...writeFile(path.join(plans, 'n.md'))), 'PATH_OUTSIDE_SCOPE');
  assert.equal(f.decide(missing, ...read(f.task)), 'allow:AGENT_STATE_TASKS');
  fs.renameSync(moved, plans);
  assert.equal(f.decide(missing, ...read(f.plan)), 'PATH_OUTSIDE_SCOPE');
  assert.equal(f.decide(enrolled(), ...read(f.plan)), 'allow:AGENT_STATE_PLANS');
  // A bound root removed, replaced, turned into a link, or made group/other
  // writable later fails closed for every call that reaches it.
  const changed = (mutate, restore, at = f.task) => {
    const bound = enrolled();
    assert.equal(f.decide(bound, ...read(at)), at === f.task ? 'allow:AGENT_STATE_TASKS' : 'allow:AGENT_STATE_PLANS');
    mutate();
    try {
      const record = f.evaluate(bound, ...read(at)).record;
      assert.deepEqual([record.effectiveDecision, record.reasonCodes], ['deny', ['GATE_GRANT_CHANGED']]);
      assert.equal(f.decide(bound, ...read(path.join(f.P, 'README.md'))), 'allow:null');
    } finally { restore(); }
  };
  const held = `${f.T}-held`;
  changed(() => fs.renameSync(f.T, held), () => fs.renameSync(held, f.T));
  changed(() => { fs.renameSync(f.T, held); makeFolders(f.T); fs.cpSync(held, f.T, { recursive: true }); },
    () => { fs.rmSync(f.T, { recursive: true }); fs.renameSync(held, f.T); });
  changed(() => { fs.renameSync(f.T, held); fs.symlinkSync(held, f.T); }, () => { fs.unlinkSync(f.T); fs.renameSync(held, f.T); });
  for (const mode of [0o775, 0o757, 0o777]) changed(() => fs.chmodSync(f.T, mode), () => fs.chmodSync(f.T, 0o755));
  const anchor = path.dirname(f.T);
  changed(() => fs.chmodSync(anchor, 0o777), () => fs.chmodSync(anchor, 0o755));
  changed(() => fs.chmodSync(f.H, 0o777), () => fs.chmodSync(f.H, 0o700), f.plan);
  // Built now, the same roots refuse the policy.
  for (const [target, mode, restore] of [[f.T, 0o775, 0o755], [anchor, 0o757, 0o755], [f.H, 0o770, 0o700], [path.join(f.H, '.claude'), 0o777, 0o755]]) {
    fs.chmodSync(target, mode);
    try { assert.throws(() => enrolled(), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/, `${target} ${mode.toString(8)}`); }
    finally { fs.chmodSync(target, restore); }
  }
  fs.renameSync(f.T, held); fs.symlinkSync(held, f.T);
  assert.throws(() => enrolled(), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/);
  fs.unlinkSync(f.T); fs.writeFileSync(f.T, 'x');
  assert.throws(() => enrolled(), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/);
  fs.unlinkSync(f.T); fs.renameSync(held, f.T);
  // A per-user anchor that is a link refuses too.
  const realAnchor = `${anchor}-real`;
  fs.renameSync(anchor, realAnchor); fs.symlinkSync(realAnchor, anchor);
  try { assert.throws(() => enrolled(), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/); }
  finally { fs.unlinkSync(anchor); fs.renameSync(realAnchor, anchor); }
  // A session or kind folder that is a link or group/other writable is not used.
  const fresh = enrolled();
  fs.chmodSync(path.join(f.T, U), 0o777);
  try { assert.equal(f.decide(fresh, ...read(f.task)), 'PATH_OUTSIDE_SCOPE'); } finally { fs.chmodSync(path.join(f.T, U), 0o755); }
  fs.chmodSync(path.join(f.T, U, 'tasks'), 0o300);
  try { assert.equal(f.decide(fresh, ...writeFile(path.join(f.scratch, 'n.md'))), 'allow:AGENT_STATE_SCRATCHPAD'); }
  finally { fs.chmodSync(path.join(f.T, U, 'tasks'), 0o755); }
  // A trusted resolver supplied by the caller cannot stand in for the owner facts.
  const injected = request => {
    const fact = core.canonicalPath(request.path, { root: request.root });
    if (!fact.ok) return { ok: false, reasonCode: 'GATE_TARGET_UNRESOLVED' };
    const stat = fact.leafExists ? fs.statSync(fact.resolved, { bigint: true }) : null;
    return { ok: true, resolved: fact.resolved, normalized: fact.normalized, leafExists: fact.leafExists, viaSymlink: fact.viaSymlink, caseInsensitive: false,
      foldedResolved: fact.resolved, contained: fact.contained, entryType: !stat ? 'missing' : stat.isDirectory() ? 'directory' : stat.isFile() ? 'file' : 'other',
      deviceId: stat ? stat.dev.toString() : null, inodeId: stat ? (request.path === f.T ? '1' : stat.ino.toString()) : null, existingAncestor: null, unresolvedSuffix: null };
  };
  assert.throws(() => f.gate(f.policy('claude-code', f.setting({ projects: false, plans: false })), { resolvePath: injected }), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/);
});

// ---- AGST-5 -----------------------------------------------------------------------

scenario('AGST-5', () => {
  const f = fixture();
  const outsideDir = path.join(f.base, 'outside'); fs.mkdirSync(outsideDir);
  const key = f.write(path.join(outsideDir, 'id_rsa'), 'synthetic\n'), plain = f.write(path.join(outsideDir, 'notes.txt'));
  const link = (name, target) => { const at = path.join(f.scratch, name); fs.symlinkSync(target, at); return at; };
  const toEnv = link('env-link', path.join(f.P, '.env')), toKey = link('key-link', key), toPlain = link('plain-link', plain);
  const toSibling = link('sibling-link', f.result), toHome = link('home-link', path.join(f.H, '.claude')), toProject = link('project-link', f.P);
  const hard = path.join(f.scratch, 'hard.txt'); fs.linkSync(plain, hard);
  const hardTask = path.join(f.T, U, 'tasks', 'hard.output'); fs.linkSync(plain, hardTask);
  const hardPlan = path.join(f.L, 'hard.md'); fs.linkSync(plain, hardPlan);
  const linkedDir = path.join(f.T, U, 'tasks-link'); fs.symlinkSync(path.join(f.T, U, 'tasks'), linkedDir);
  for (const name of ['claude-code', 'owasp-baseline']) {
    const g = f.gate(f.policy(name, f.setting()));
    const expect = (want, tool, input) => assert.equal(f.decide(g, tool, input), want, `${name} ${tool} ${JSON.stringify(input)}`);
    expect('PATH_READDENY', ...read(toEnv));
    expect('PATH_READDENY', ...read(toKey));
    expect('PATH_OUTSIDE_SCOPE', ...read(toPlain));
    expect('PATH_OUTSIDE_SCOPE', ...writeFile(toPlain));
    expect('PATH_OUTSIDE_SCOPE', ...read(toSibling));
    expect('PATH_OUTSIDE_SCOPE', ...read(path.join(toHome, 'settings.json')));
    expect('PATH_OUTSIDE_SCOPE', ...read(path.join(linkedDir, 'b1x2.output')));
    expect('PATH_READDENY', ...read(path.join(toProject, '.env')));
    // A file with another name is refused for reads and writes alike.
    for (const file of [hard, hardTask, hardPlan]) expect('PATH_WRITEDENY', ...read(file));
    expect('PATH_WRITEDENY', ...writeFile(hard));
    expect('PATH_WRITEDENY', ...bash(`cat ${quote(hard)}`));
    expect('PATH_WRITEDENY', 'Grep', { pattern: 'x', path: path.join(f.T, U, 'tasks') });
    assert.equal(f.evaluate(g, ...read(hard)).record.ruleId, 'PATH_HARDLINK_ALIAS');
    // Links and moves made in the same call, and deny-only content writes.
    expect('PATH_READDENY', ...bash(`ln -s ${quote(path.join(f.P, '.env'))} ${quote(path.join(f.scratch, 'made'))} && cat ${quote(path.join(f.scratch, 'made'))}`));
    expect('PATH_OUTSIDE_SCOPE', ...bash(`ln -s ${quote(plain)} ${quote(path.join(f.scratch, 'made'))} && cat ${quote(path.join(f.scratch, 'made'))}`));
    expect('PATH_OUTSIDE_SCOPE', ...bash(`ln -s ${quote(f.task)} ${quote(path.join(f.scratch, 'made'))} && cat ${quote(path.join(f.scratch, 'made'))}`));
    expect('PATH_OUTSIDE_SCOPE', ...bash(`ln ${quote(plain)} ${quote(path.join(f.scratch, 'made-hard'))}`));
    expect('PATH_OUTSIDE_SCOPE', ...bash(`mv ${quote(path.join(f.scratch, 'plain-link'))} ${quote(path.join(f.scratch, 'moved'))}`));
    expect('PATH_READDENY', ...bash(`cp ${quote(path.join(f.P, '.env'))} ${quote(path.join(f.scratch, 'copy'))}`));
    assert.notEqual(f.decide(g, ...bash(`sed -i s/a/b/ ${quote(hard)}`)).startsWith('allow'), true);
  }
  // A link inside a tree walk is outside the typed shape.
  fs.rmSync(hard); fs.rmSync(hardTask); fs.rmSync(hardPlan);
  const g = f.gate(f.policy('claude-code', f.setting()));
  assert.equal(f.decide(g, 'Grep', { pattern: 'x', path: f.scratch }), 'PATH_OUTSIDE_SCOPE');
  assert.equal(f.decide(g, 'Glob', { pattern: '**/*', path: f.scratch }), 'PATH_OUTSIDE_SCOPE');
});

// ---- AGST-6 -----------------------------------------------------------------------

scenario('AGST-6', () => {
  const f = fixture();
  const script = f.write(path.join(f.scratch, 'run.sh'), 'echo hi\n'); fs.chmodSync(script, 0o755);
  const code = f.write(path.join(f.scratch, 'a.js'), 'console.log(1)\n');
  const zip = f.write(path.join(f.P, 'a.zip'), 'PK\n');
  const commands = [
    `cd ${quote(f.scratch)}`, `pushd ${quote(f.scratch)}`, `cd ${quote(f.scratch)} && cat notes.md`, `git -C ${quote(f.scratch)} status`, `git --git-dir=${quote(f.scratch)} status`,
    `git --work-tree=${quote(f.scratch)} status`, quote(script), `${quote(script)} --flag`, `node ${quote(code)}`, `python3 ${quote(code)}`, `. ${quote(script)}`, `source ${quote(script)}`, `sh ${quote(script)}`,
    `npx ${quote(code)}`, `npm exec ${quote(code)}`, `bash -c ${quote('cat ' + quote(f.task))}`, `ln -s ${quote(f.task)} ${quote(path.join(f.P, 'task-link'))}`, `ln ${quote(f.task)} ${quote(path.join(f.P, 'task-hard'))}`,
    `cp -a ${quote(f.scratch)} ${quote(path.join(f.P, 'copy'))}`, `rm ${quote(path.join(f.scratch, 'a.js'))}`, `rm -r ${quote(f.scratch)}`, `mv ${quote(code)} ${quote(path.join(f.scratch, 'b.js'))}`,
    `mv ${quote(f.scratch)} ${quote(path.join(f.T, U, 'renamed'))}`, `cp ${quote(path.join(f.P, 'README.md'))} ${quote(path.join(f.scratch, 'copy.md'))}`,
    `split -b 1 ${quote(path.join(f.P, 'README.md'))} ${quote(path.join(f.scratch, 'part-'))}`, `unzip ${quote(zip)} -d ${quote(f.scratch)}`, `tar -xf ${quote(zip)} -C ${quote(f.scratch)}`,
    `mkdir -p ${quote(path.join(f.scratch, 'a', 'b'))}`, `curl -o ${quote(path.join(f.scratch, 'x'))} https://example.com`,
    `git diff --output=${quote(path.join(f.scratch, 'diff.txt'))}`, `ls -R ${quote(path.join(f.T, U))}`,
    // Profile data piped or sequenced into code the gate cannot read: the
    // whole call keeps its decision without the profile, whatever the runner.
    ...['csh', 'tcsh', 'tclsh', 'expect', 'sqlite3', 'bc', 'dc', 'm4', 'ed', 'make -f -', 'swift -', 'busybox sh', 'launchctl', 'at now']
      .map(runner => `cat ${quote(script)} | ${runner}`),
    `cat ${quote(f.task)} | tclsh`, `cat ${quote(script)} | sort | csh`, `cat ${quote(f.task)} && python3 -c "print(1)"`, `sleep 1 && cat ${quote(script)} | csh`,
    `csh ${quote(script)}`, `tclsh ${quote(script)}`, `csh < ${quote(script)}`, `cat ${quote(code)} | python3 -`, `cat ${quote(f.task)} | sh`,
  ];
  for (const name of ['claude-code', 'owasp-baseline']) {
    const off = f.gate(f.policy(name)), on = f.gate(f.policy(name, f.setting()));
    for (const command of commands) {
      const before = f.decide(off, ...bash(command)), after = f.decide(on, ...bash(command));
      assert.equal(after, before, `${name}: ${command}`);
      assert.equal(after.startsWith('allow:AGENT_STATE'), false, `${name}: ${command}`);
    }
    // The working-directory and repository forms in particular stay refused.
    for (const command of commands.slice(0, 6)) assert.equal(f.decide(on, ...bash(command)).startsWith('allow'), false, command);
    // Listed interpreters and shells after a pipe are refused by the parser either way.
    for (const command of [`cat ${quote(code)} | python3 -`, `cat ${quote(f.task)} | sh`]) assert.equal(f.decide(on, ...bash(command)), 'BASH_INDIRECTION', command);
    // A transparent pipe or sequence with no code segment still uses the profile.
    assert.equal(f.decide(on, ...bash(`cat ${quote(f.task)} | grep done`)), 'allow:AGENT_STATE_TASKS');
    assert.equal(f.decide(on, ...bash(`sleep 5 && cat ${quote(f.task)}`)), 'allow:AGENT_STATE_TASKS');
    assert.equal(f.decide(on, ...bash(`cat ${quote(f.task)} | sort | head -1`)), 'allow:AGENT_STATE_TASKS');
    assert.equal(f.decide(on, 'NotebookEdit', { notebook_path: path.join(f.scratch, 'n.ipynb'), new_source: 'x' }).startsWith('allow:AGENT_STATE'), false);
  }
});

// ---- AGST-7 -----------------------------------------------------------------------

scenario('AGST-7', () => {
  const f = fixture();
  f.write(path.join(f.scratch, 'secret.txt')); f.write(path.join(f.scratch, 'blocked.txt')); f.write(path.join(f.scratch, 'a.key'));
  const custom = (agent, extra = {}) => ({ agentId: 'a', mode: 'enforce', identity: { role: 'r', ...(extra.identity || {}) },
    toolActions: { allowed: ['Read', 'Write', 'Grep', 'Bash'], denied: extra.denied || [], bash: { allow: ['*'] } },
    dataAccess: { readAllow: ['**', ...(extra.grants || [])], writeAllow: ['**', ...(extra.grants || [])], readDeny: ['**/.env', 'secret.txt', '*/scratchpad/blocked.txt', '**/*.key'],
      writeDeny: ['scratch-only.md'], requireExplicitAllow: true, ...(agent === undefined ? {} : { agentState: agent }) } });
  // Deny names relative to the typed folder or the root, with and without an overlapping ordinary grant.
  for (const grants of [[], [`${f.T}/**`]]) {
    const g = f.gate(custom(f.setting(), { grants }));
    assert.equal(f.decide(g, ...read(path.join(f.scratch, 'secret.txt'))), 'PATH_READDENY');
    assert.equal(f.decide(g, ...read(path.join(f.scratch, 'blocked.txt'))), 'PATH_READDENY');
    assert.equal(f.decide(g, ...read(path.join(f.scratch, 'a.key'))), 'PATH_READDENY');
    assert.equal(f.decide(g, ...writeFile(path.join(f.scratch, 'secret.txt'))), 'PATH_READDENY');
    assert.equal(f.decide(g, ...writeFile(path.join(f.scratch, '.env'))), 'PATH_READDENY');
    assert.equal(f.decide(g, ...writeFile(path.join(f.scratch, 'scratch-only.md'))), 'PATH_WRITEDENY');
    assert.equal(f.decide(g, 'Grep', { pattern: 'x', path: f.scratch }), 'PATH_READDENY');
    assert.equal(f.decide(g, ...bash(`cat ${quote(path.join(f.scratch, 'secret.txt'))}`)), 'PATH_READDENY');
    // An ordinary grant decides first and keeps its record; only the profile names a kind.
    assert.equal(f.decide(g, ...read(f.task)), grants.length ? 'allow:null' : 'allow:AGENT_STATE_TASKS');
    assert.equal(f.decide(g, ...writeFile(f.task)), grants.length ? 'allow:null' : 'PATH_OUTSIDE_SCOPE');
  }
  // Identity, tool and template denies still come first.
  assert.equal(f.decide(f.gate(custom(f.setting(), { identity: { authorityLevel: 'read-only' } })), ...writeFile(path.join(f.scratch, 'n.md'))), 'AUTHORITY_READ_ONLY');
  assert.equal(f.decide(f.gate(custom(f.setting(), { denied: ['Write'] })), ...writeFile(path.join(f.scratch, 'n.md'))), 'TOOL_DENY');
  const owasp = f.gate(f.policy('owasp-baseline', f.setting()));
  assert.equal(f.decide(owasp, ...writeFile(path.join(f.scratch, '.mcp.json'))), 'PATH_WRITEDENY');
  assert.equal(f.decide(owasp, ...writeFile(path.join(f.scratch, '.husky', 'pre-commit'))), 'PATH_WRITEDENY');
  // Audit mode records the profile's refusals as advisories and keeps hard refusals hard.
  const audit = f.gate(f.policy('claude-code', f.setting(), { mode: 'audit' }));
  const outside = f.evaluate(audit, ...writeFile(f.task)).record;
  assert.deepEqual([outside.originalDecision, outside.effectiveDecision, outside.ruleId], ['deny', 'allow', 'PATH_OUTSIDE_SCOPE']);
  const held = `${f.T}-held`; fs.renameSync(f.T, held);
  try {
    const hard = f.evaluate(audit, ...read(f.task)).record;
    assert.deepEqual([hard.effectiveDecision, hard.reasonCodes], ['deny', ['GATE_GRANT_CHANGED']]);
  } finally { fs.renameSync(held, f.T); }
  // The profile's own observations share the call's request budget.
  const files = Array.from({ length: 126 }, (_, index) => f.write(path.join(f.scratch, 'many', `f${index}.txt`)));
  const command = `cat ${files.map(quote).join(' ')}`;
  assert.equal(f.decide(f.gate(f.policy('claude-code')), ...bash(command)), 'PATH_OUTSIDE_SCOPE');
  assert.equal(f.decide(f.gate(f.policy('claude-code', f.setting())), ...bash(command)), 'GATE_LIMIT_EXCEEDED');
});

// ---- AGST-8 -----------------------------------------------------------------------

scenario('AGST-8', () => {
  const f = fixture();
  const g = f.gate(f.policy('claude-code', f.setting()));
  // Mixed kinds name AGENT_STATE_MULTIPLE; a project path beside one kind keeps that kind.
  assert.equal(f.decide(g, ...bash(`cat ${quote(f.task)} ${quote(f.result)}`)), 'allow:AGENT_STATE_MULTIPLE');
  assert.equal(f.decide(g, ...bash(`cat ${quote(path.join(f.P, 'README.md'))} ${quote(f.task)}`)), 'allow:AGENT_STATE_TASKS');
  assert.equal(f.decide(g, ...bash(`cat ${quote(f.plan)} > ${quote(path.join(f.scratch, 'copy.md'))}`)), 'allow:AGENT_STATE_MULTIPLE');
  // A deny or an advisory keeps its own rule and reason.
  assert.equal(f.decide(g, ...bash(`cat ${quote(f.task)} ${quote(path.join(f.P, '.env'))}`)), 'PATH_READDENY');
  const fields = record => [record.originalDecision, record.effectiveDecision, record.reasonCodes, record.ruleId, record.policyPointer, record.layer];
  const asOff = (enrolled, plain, tool, input, want) => {
    const on = fields(f.evaluate(enrolled, tool, input).record), off = fields(f.evaluate(plain, tool, input).record);
    assert.deepEqual(on, off, `${tool} ${JSON.stringify(input)}`);
    assert.deepEqual(on.slice(0, 4), want, `${tool} ${JSON.stringify(input)}`);
  };
  const plain = f.gate(f.policy('claude-code'));
  asOff(g, plain, ...bash(`cat ${quote(f.task)} | python3 -`), ['deny', 'deny', ['BASH_INDIRECTION'], 'BASH_INDIRECTION']);
  asOff(g, plain, ...bash(`cat ${quote(f.task)} | csh`), ['deny', 'deny', ['PATH_OUTSIDE_SCOPE'], 'PATH_OUTSIDE_SCOPE']);
  // In audit mode an advisory beside a target the profile admits keeps the advisory's own record.
  const audit = f.gate(f.policy('claude-code', f.setting(), { mode: 'audit' })), auditOff = f.gate(f.policy('claude-code', undefined, { mode: 'audit' }));
  const outsideFile = path.join(f.base, 'outside.txt');
  asOff(audit, auditOff, ...writeFile(f.task), ['deny', 'allow', ['PATH_OUTSIDE_SCOPE'], 'PATH_OUTSIDE_SCOPE']);
  // With the profile the task read is admitted, so the advisory comes from the
  // outside write alone, exactly as a plain outside write gives it; without the
  // profile the unadmitted read is the advisory.
  const mixed = bash(`cat ${quote(f.task)} > ${quote(outsideFile)}`);
  assert.deepEqual(fields(f.evaluate(audit, ...mixed).record), ['deny', 'allow', ['PATH_OUTSIDE_SCOPE'], 'PATH_OUTSIDE_SCOPE', '/dataAccess/writeAllow', 'file-tools']);
  assert.deepEqual(fields(f.evaluate(audit, ...mixed).record), fields(f.evaluate(auditOff, ...writeFile(outsideFile)).record));
  assert.deepEqual(fields(f.evaluate(auditOff, ...mixed).record), ['deny', 'allow', ['PATH_OUTSIDE_SCOPE'], 'PATH_OUTSIDE_SCOPE', '/dataAccess/requireExplicitAllow', 'file-tools']);
  assert.equal(f.decide(audit, ...read(f.task)), 'allow:AGENT_STATE_TASKS');
  // Inherited policies: a child keeps or turns off roots, never adds one.
  const parent = f.policy('claude-code', f.setting());
  const child = changes => core.loadPolicy({ extends: 'parent', ...changes }, { resolveParent: () => parent });
  const narrowed = f.gate(child({ dataAccess: { agentState: { tasks: false } } }));
  assert.equal(f.decide(narrowed, ...read(f.task)), 'PATH_OUTSIDE_SCOPE');
  assert.equal(f.decide(narrowed, ...read(f.plan)), 'allow:AGENT_STATE_PLANS');
  assert.equal(f.decide(f.gate(child({ dataAccess: { agentState: false } })), ...read(f.plan)), 'PATH_OUTSIDE_SCOPE');
  assert.throws(() => core.loadPolicy({ extends: 'parent', dataAccess: { agentState: f.setting() } }, { resolveParent: () => f.policy('claude-code') }), { code: 'POLICY_INVALID' });
  // Receipts carry the allow rule and verify publicly.
  const fx = receiptFixtures.fixture();
  const events = [];
  for (const [tool, input] of [read(f.task), read(f.result), writeFile(path.join(f.scratch, 'n.md')), read(f.plan), bash(`cat ${quote(f.task)} ${quote(f.result)}`), writeFile(f.task)]) {
    const record = { ...f.evaluate(g, tool, input).record, decisionId: `d-${events.length}` };
    events.push(fx.event(record, events.length ? { previousHash: events.at(-1).hash } : {}));
  }
  assert.deepEqual(events.map(event => event.ruleId), ['AGENT_STATE_TASKS', 'AGENT_STATE_TOOL_RESULTS', 'AGENT_STATE_SCRATCHPAD', 'AGENT_STATE_PLANS',
    'AGENT_STATE_MULTIPLE', 'PATH_OUTSIDE_SCOPE']);
  const verified = core.receipts.verifyReceipts(receiptFixtures.files(fx, events), receiptFixtures.options(fx));
  assert.equal(verified.valid, true);
  assert.equal(verified.recordCount, events.length);
});

// ---- AGST-9 -----------------------------------------------------------------------

scenario('AGST-9', () => {
  const f = fixture();
  // The grants init writes (task folder, temp folder, plans) decide as before and name no kind.
  const grants = [`${f.T}/**`, `${fs.realpathSync(os.tmpdir())}/**`, `${f.L}/**`];
  const withGrants = agent => {
    const value = f.policy('claude-code', agent);
    value.dataAccess.readAllow = [...value.dataAccess.readAllow, ...grants];
    value.dataAccess.writeAllow = [...value.dataAccess.writeAllow, ...grants];
    return value;
  };
  for (const agent of [undefined, f.setting({ projects: false })]) {
    const g = f.gate(withGrants(agent));
    assert.equal(f.decide(g, ...bash(`tail -40 ${quote(f.task)}`)), 'allow:null');
    assert.equal(f.decide(g, ...writeFile(f.task)), 'allow:null');
    assert.equal(f.decide(g, ...writeFile(path.join(f.L, 'notes.txt'))), 'allow:null');
    assert.equal(f.decide(g, ...read(path.join(f.T, U, 'tasks', '.env'))), 'PATH_READDENY');
    assert.equal(f.decide(g, ...bash(`git -C ${quote(f.scratch)} status`)), 'PATH_OUTSIDE_SCOPE');
  }
  // Tier 1 only: the run tier compiles the same rules with or without the profile.
  const same = compiled => ({ rules: compiled.rules, creationRoots: compiled.creationRoots, writableFiles: compiled.writableFiles,
    mounts: compiled.mounts, listingRoots: compiled.listingRoots, withheld: compiled.withheld });
  for (const name of ['claude-code', 'owasp-baseline'])
    assert.deepEqual(same(kernel.compileRules(f.P, f.policy(name, f.setting()))), same(kernel.compileRules(f.P, f.policy(name))));
});

// ---- AGST-11 ----------------------------------------------------------------------

scenario('AGST-11', () => {
  const f = fixture();
  f.write(path.join(f.scratch, 'notes.md'));
  f.write(path.join(f.scratch, '.notes.md'));
  const tasks = path.join(f.T, U, 'tasks'), results = path.join(f.C, U, 'tool-results');
  const glob = (pattern, at) => ['Glob', at === undefined ? { pattern } : { pattern, path: at }];
  // A pattern that is absolute or can name a parent folder chooses its own walk.
  const escapes = [
    glob('**/../../../../*', f.scratch), glob('*/../../tasks/*', f.scratch), glob('**/../*', f.L), glob('**/../../../*', f.L),
    glob('**/../../../*', tasks), glob('../*', f.scratch), glob('../../*', tasks), glob('*/../*.md', f.L), glob('**/..', results),
    glob(`${f.scratch}/*.md`, f.scratch), glob(`${f.scratch}/**/../../*`), glob(`${f.L}/*.md`), glob(`${tasks}/*`, f.P),
    glob('{..,x}/*', f.scratch), glob('{x,{..,y}}/*', f.L), glob('.\\./*', f.scratch), glob('[.][.]/*', f.L), glob('[.].//*', tasks),
  ];
  // A component that starts with a dot and holds a wildcard or delimiter (some
  // shells expand '.?' or '.*' to '..'), and every extglob group, dotted or not.
  const dotted = ['.?/*', '.*/*', '.*', '.?', '.[!a]/*', '.[^/]/*', '.?/.?/*', '*/.?/*', '.*/.*/*', 'x/.?/*', '.{a,b}/*', '.(a)/*',
    '@(.)@(.)/*', '+(.)/*', '.@(.)/*', '.+(.)/*', '.!(x)/*', '.*(.)/*', '*(.)/*'];
  const extglobs = ['@(task)/*', '!(task)/*', '+(task)/*', '*(task)/*', '?(task)/*'];
  // Outside the admitted syntax: a group that can vanish or hold a dot, nesting
  // or a delimiter; a class that is empty, negated, named, holds a dot, slash or
  // backslash, or has a reversed or cross-category range; an unmatched
  // delimiter; '**' inside a longer component; other punctuation, control bytes
  // and non-ASCII; empty and '.' components; and long or deeply nested input.
  const braces = ['{a,}.{a,}./*', '{,a}.{,a}./*', 'x/{a,}.{a,}./*', '{{x},.}{{x},.}/*', '{a,}.?/*', '{,a}.*/*', '{a,}.[!a]/*',
    '{.,a}{.,a}/*', '{a,{b},.}/*', '{a,}{a,}/*', '{a,}{,b}x/*', '{a,,b}/*', '{a}/*', '{}/*', '{,}/*', '{a,b', 'a,b}/*', '{a,b}}/*', '{{a,b}}/*',
    '{a,b.c}/*', '{a,.}/*', '{a,b/c}/*', '{a,*}/*', '{a,?}/*', '{a,[b]}/*', '{a,b\\,c}/*', '{a,b c}/*', '{a,(b)}/*', '{a..c}/*', '{1..3}/*'];
  const classes = ['[].][].]/*', '[!]a][!]a]/*', '[.]/*', '[a.]/*', '[a/b]/*', '[\\a]/*', '[!a]/*', '[^a]/*', '[]/*', '[]a]/*', '[[:alpha:]]/*',
    '[[.a.]]/*', '[[=a=]]/*', '[z-a]/*', '[9-0]/*', '[A-z]/*', '[a-Z]/*', '[0-a]/*', '[.-0]/*', '[_-a]/*', '[a-_]/*', '[a-c-e]/*', '[--]/*',
    '[-a-]/*', '[a[b]/*', '[a/*', 'a]/*', '[*]/*', '[?]/*', '[{]/*'];
  const other = ['!.?/*', 'a/*/', '/', 'a//b', './*', 'a/./b', '*.md/', '***/*', 'a**/*', '**b', 'x/**.md', '~', 'a~b/*', 'notes(1).md',
    'a!b.md', 'a@b.md', 'a+b', 'a,b', 'a$b', 'a#b', 'a%b', 'a&b', 'a=b', 'a;b', "a'b", 'a"b', 'a`b', 'a|b', 'a<b', 'a>b', 'a^b', 'a:b',
    'a\tb', 'a\nb', 'a\u0007b', 'café.md', 'naıve.md', '．．/*', 'a∕b', ' x.md', 'a.​md',
    `${'{'.repeat(20000)}a`, `${'['.repeat(20000)}a`, `${'{a,'.repeat(10000)}b${'}'.repeat(10000)}/*`, `${'a/'.repeat(30000)}.?`,
    `${'{a,b}'.repeat(19000)}{a,}.md`];
  const shapes = [...dotted, ...extglobs, ...extglobs.map(pattern => `sub/${pattern}`), '*.@(md)', '**/*.!(txt)', ...braces, ...classes, ...other, ''];
  for (const at of [f.scratch, f.L, tasks, results]) for (const pattern of shapes) escapes.push(glob(pattern, at));
  for (const name of ['claude-code', 'owasp-baseline']) {
    const off = f.gate(f.policy(name)), on = f.gate(f.policy(name, f.setting()));
    for (const [tool, input] of escapes) {
      const before = f.decide(off, tool, input), after = f.decide(on, tool, input);
      assert.equal(after, before, `${name} ${JSON.stringify(input)}`);
      assert.equal(after, 'PATH_OUTSIDE_SCOPE', `${name} ${JSON.stringify(input)}`);
      const record = f.evaluate(on, tool, input).record;
      assert.equal(String(record.ruleId).startsWith('AGENT_STATE') || record.policyPointer === '/dataAccess/agentState', false, `${name} ${JSON.stringify(input)}`);
    }
    // A NUL byte or a pattern over the input contract's 100000 units is refused
    // before any decision, with the profile on and off alike.
    for (const pattern of ['a\u0000b', 'a'.repeat(100001)]) for (const g of [off, on])
      assert.throws(() => f.evaluate(g, 'Glob', { pattern, path: f.scratch }), { code: 'GATE_INPUT_INVALID' });
    // Plain relative patterns over the same folders still use the profile.
    const allow = (rule, tool, input) => assert.equal(f.decide(on, tool, input), `allow:${rule}`, `${name} ${JSON.stringify(input)}`);
    allow('AGENT_STATE_SCRATCHPAD', ...glob('*.md', f.scratch));
    allow('AGENT_STATE_SCRATCHPAD', ...glob('**/*', f.scratch));
    allow('AGENT_STATE_SCRATCHPAD', ...glob('*.{md,txt}', f.scratch));
    allow('AGENT_STATE_TASKS', ...glob('*.output', tasks));
    allow('AGENT_STATE_TOOL_RESULTS', ...glob('**/*.txt', results));
    allow('AGENT_STATE_PLANS', ...glob('*.md', f.L));
    allow('AGENT_STATE_PLANS', ...glob('p[l]an.md', f.L));
    // A literal hidden name has no wildcard, so it cannot reach a parent.
    allow('AGENT_STATE_SCRATCHPAD', ...glob('.notes.md', f.scratch));
    // Literal names, flat groups, classes with edge hyphens and same-category
    // ranges at their bounds, and long input that is never expanded.
    for (const pattern of ['notes.md', 'x/.notes.md', 'sub dir/x-y_z.md', '?otes.md', '**/*.{md,txt}', '{notes,plan}.md', '{a,b,c-d,E_1}*.md',
      '[a-z]otes.md', '[A-Z0-9_-]*', '[-a]*', '[a-]*', '[a-a]*', '[0-9a-zA-Z]*', '[Z-Z][z-z][9-9]', `${'{a,b}'.repeat(19000)}.md`])
      allow('AGENT_STATE_SCRATCHPAD', ...glob(pattern, f.scratch));
    allow('AGENT_STATE_TASKS', ...glob('b1x2.output', tasks));
    allow('AGENT_STATE_TOOL_RESULTS', ...glob('toolu_0[0-9].{txt,json}', results));
    allow('AGENT_STATE_PLANS', ...glob('p[a-z]an.md', f.L));
    allow('AGENT_STATE_PLANS', ...glob('{plan,todo}.md', f.L));
    // Project patterns, parent components included, decide as they do without the profile.
    for (const input of [{ pattern: '*/../*', path: f.P }, { pattern: '**/*.md' }, { pattern: `${f.P}/*.md` }, { pattern: '../*' },
      { pattern: '{a,}.{a,}./*', path: f.P }, { pattern: '{{x},.}{{x},.}/*', path: f.P }, { pattern: '{.,a}{.,a}/*', path: f.P },
      { pattern: '.?/*', path: f.P }, { pattern: '@(a)/*', path: f.P }, { pattern: '*.{md,txt}', path: f.P }])
      assert.equal(f.decide(on, 'Glob', input), f.decide(off, 'Glob', input), `${name} ${JSON.stringify(input)}`);
  }
});

// ---- AGST-13 ----------------------------------------------------------------------

scenario('AGST-13', () => {
  const f = fixture();
  // Deny rules spelled in one Unicode form, names stored in the other. The rules
  // are relative, so outside the project only the typed folder contexts reach them.
  const nfc = 'caf\u00e9', nfd = 'cafe\u0301';
  const stored = f.write(path.join(f.scratch, nfd, 'sub', 'x.md'));
  const naive = f.write(path.join(f.scratch, 'na\u00efve.md'));
  const resume = f.write(path.join(f.scratch, 're\u0301sume\u0301.md'));
  f.write(path.join(f.P, 'src', `${nfd}.md`));
  // A second tasks root under a precomposed folder name, bound as written.
  const accented = path.join(f.base, 't\u00e2ches'), decomposed = path.join(f.base, 'ta\u0302ches');
  const bound = path.join(accented, `claude-${f.uid}`, f.E), sibling = path.join(decomposed, `claude-${f.uid}`, f.E);
  f.write(path.join(bound, U, 'scratchpad', 'n.md'));
  // Where the filesystem keeps both spellings apart, the decomposed one is a distinct folder.
  const apart = !fs.existsSync(decomposed);
  if (apart) f.write(path.join(sibling, U, 'scratchpad', 'n.md'));
  for (const name of ['claude-code', 'owasp-baseline']) {
    const value = (grants = []) => {
      const policy = f.policy(name, f.setting());
      policy.dataAccess.readDeny = [...policy.dataAccess.readDeny, `${nfc}/sub/**`, 'nai\u0308ve.md'];
      policy.dataAccess.writeDeny = [...policy.dataAccess.writeDeny, `copy/${nfc}.md`];
      policy.dataAccess.readAllow = [...policy.dataAccess.readAllow, ...grants];
      policy.dataAccess.writeAllow = [...policy.dataAccess.writeAllow, ...grants];
      return policy;
    };
    const readDeny = value().dataAccess.readDeny.length - 2, writeDeny = value().dataAccess.writeDeny.length - 1;
    const g = f.gate(value()), granted = f.gate(value([`${f.T}/**`]));
    // The rule as written decides, with its own pointer, never the profile.
    const denies = (gate, family, index, tool, input) => {
      const record = f.evaluate(gate, tool, input).record;
      assert.deepEqual([record.originalDecision, record.reasonCodes, record.policyPointer],
        ['deny', [`PATH_${family.toUpperCase()}`], `/dataAccess/${family}/${index}`], `${name} ${tool} ${JSON.stringify(input)}`);
    };
    for (const gate of [g, granted]) {
      denies(gate, 'readDeny', readDeny, ...read(stored));
      denies(gate, 'readDeny', readDeny, ...bash(`cat ${quote(stored)}`));
      denies(gate, 'readDeny', readDeny, ...writeFile(path.join(f.scratch, nfd, 'sub', 'new.md')));
      denies(gate, 'readDeny', readDeny, 'Grep', { pattern: 'x', path: path.join(f.scratch, nfd) });
      denies(gate, 'readDeny', readDeny, 'Grep', { pattern: 'x', path: f.scratch });
      // A listing is decided by the denied folder the rule anchors in the typed context.
      denies(gate, 'readDeny', readDeny, 'Glob', { pattern: '**/*', path: path.join(f.scratch, nfd) });
      denies(gate, 'readDeny', readDeny, 'Glob', { pattern: '**/*', path: f.scratch });
      denies(gate, 'readDeny', readDeny + 1, ...read(naive));
      denies(gate, 'readDeny', readDeny + 1, ...read(path.join(f.scratch, 'nai\u0308ve.md')));
      denies(gate, 'writeDeny', writeDeny, ...writeFile(path.join(f.scratch, 'copy', `${nfd}.md`)));
    }
    // A copied folder's names are checked in the typed contexts too.
    denies(granted, 'writeDeny', writeDeny, ...bash(`cp -R ${quote(path.join(f.P, 'src'))} ${quote(path.join(f.scratch, 'copy'))}`));
    assert.equal(f.decide(g, ...bash(`cp -R ${quote(path.join(f.P, 'src'))} ${quote(path.join(f.scratch, 'copy'))}`)).startsWith('allow'), false);
    // Ordinary typed reads and writes, non-ASCII names included, still use the profile.
    assert.equal(f.decide(g, ...writeFile(path.join(f.scratch, 'ok.md'))), 'allow:AGENT_STATE_SCRATCHPAD');
    assert.equal(f.decide(g, ...writeFile(path.join(f.scratch, `${nfc}-notes.md`))), 'allow:AGENT_STATE_SCRATCHPAD');
    // A name stored decomposed is not its NFC policy spelling, and the other
    // spelling is not the canonical path: neither gets profile authority.
    assert.equal(f.decide(g, ...read(resume)), 'PATH_OUTSIDE_SCOPE');
    assert.equal(f.decide(g, ...read(path.join(f.scratch, 'r\u00e9sum\u00e9.md'))), 'PATH_OUTSIDE_SCOPE');
    // A root bound in NFC grants its own folder, never a decomposed spelling or sibling of it.
    const nfcRoot = f.gate(f.policy(name, f.setting({ tasks: bound, projects: false, plans: false })));
    assert.equal(f.decide(nfcRoot, ...read(path.join(bound, U, 'scratchpad', 'n.md'))), 'allow:AGENT_STATE_SCRATCHPAD');
    assert.equal(f.decide(nfcRoot, ...writeFile(path.join(bound, U, 'scratchpad', 'w.md'))), 'allow:AGENT_STATE_SCRATCHPAD');
    for (const [tool, input] of [read(path.join(sibling, U, 'scratchpad', 'n.md')), writeFile(path.join(sibling, U, 'scratchpad', 'w.md')),
      bash(`cat ${quote(path.join(sibling, U, 'scratchpad', 'n.md'))}`), ['Grep', { pattern: 'x', path: path.join(sibling, U, 'scratchpad') }]])
      assert.equal(f.decide(nfcRoot, tool, input), 'PATH_OUTSIDE_SCOPE', `${name} apart=${apart} ${tool} ${JSON.stringify(input)}`);
    assert.throws(() => f.gate(f.policy(name, f.setting({ tasks: sibling, projects: false, plans: false }))), /GATE_POLICY_INVALID/);
  }
});

// ---- AGST-14 ----------------------------------------------------------------------

scenario('AGST-14', () => {
  const f = fixture();
  const zip = f.write(path.join(f.P, 'a.zip'), 'PK\n');
  const nfc = 'r\u00e9serve', nfd = 're\u0301serve';
  // A write-denied folder relative to the typed folder (profile on), to the
  // ordinary grant (profile off) or to the project, the rule and the folder
  // each spelled in ASCII, NFC or NFD. Every row has a task-root grant.
  const rows = [];
  for (const [leaf, spellings] of [['keep', ['keep']], [nfc, [nfc, nfd]], [nfd, [nfc, nfd]]]) {
    rows.push(['typed folder', f.setting(), `out/${leaf}/**`, f.scratch, spellings]);
    rows.push(['grant', undefined, `${U}/scratchpad/out/${leaf}/**`, f.scratch, spellings]);
    rows.push(['project', f.setting(), `out/${leaf}/**`, f.P, spellings]);
  }
  const unzip = (dir, first = true) => bash(first ? `unzip ${quote(zip)} -d ${quote(dir)}` : `unzip -d ${quote(dir)} ${quote(zip)}`);
  for (const name of ['claude-code', 'owasp-baseline']) {
    const built = (agent, rule, grants) => {
      const value = f.policy(name, agent);
      value.dataAccess.writeDeny = [...value.dataAccess.writeDeny, rule];
      value.dataAccess.readAllow = [...value.dataAccess.readAllow, ...grants];
      value.dataAccess.writeAllow = [...value.dataAccess.writeAllow, ...grants];
      const g = f.gate(value);
      const fields = (tool, input) => { const r = f.evaluate(g, tool, input).record; return [r.originalDecision, r.effectiveDecision, r.reasonCodes, r.policyPointer]; };
      return { g, fields, pointer: `/dataAccess/writeDeny/${value.dataAccess.writeDeny.length - 1}` };
    };
    for (const [context, agent, rule, folder, spellings] of rows) {
      const { g, fields, pointer } = built(agent, rule, [`${f.T}/**`]);
      const label = `${name} ${context} ${JSON.stringify(rule)}`;
      // An extraction into the denied folder is refused by that rule, with its
      // own pointer in either mode projection, as a direct Write below it is.
      for (const spelled of spellings) {
        const denied = path.join(folder, 'out', spelled), want = ['deny', 'deny', ['PATH_WRITEDENY'], pointer];
        assert.deepEqual(fields(...unzip(denied)), want, `${label} unzip -d ${JSON.stringify(spelled)}`);
        assert.deepEqual(fields(...unzip(denied, false)), want, `${label} unzip -d first ${JSON.stringify(spelled)}`);
        assert.deepEqual(fields(...writeFile(path.join(denied, 'x'))), want, `${label} Write ${JSON.stringify(spelled)}`);
      }
      // An unrelated folder keeps the template's audit advisory for the archive tool.
      assert.deepEqual(fields(...unzip(path.join(folder, 'other'))), ['deny', 'allow', ['SUBPROCESS_AUDIT'], '/subprocessPolicy'], `${label} unzip -d other`);
      assert.equal(f.decide(g, ...writeFile(path.join(folder, 'other', 'x'))), 'allow:null', `${label} Write other`);
    }
    // Without a grant the profile admits no extraction, denied folder or not,
    // while a direct typed write still uses it and the rule still denies.
    const { g, fields, pointer } = built(f.setting(), 'out/keep/**', []);
    for (const dir of [path.join(f.scratch, 'out', 'keep'), path.join(f.scratch, 'other')])
      assert.deepEqual(fields(...unzip(dir)), ['deny', 'deny', ['PATH_OUTSIDE_SCOPE'], '/dataAccess/writeAllow'], `${name} no grant unzip -d ${dir}`);
    assert.deepEqual(fields(...writeFile(path.join(f.scratch, 'out', 'keep', 'x'))), ['deny', 'deny', ['PATH_WRITEDENY'], pointer], `${name} no grant Write`);
    assert.equal(f.decide(g, ...writeFile(path.join(f.scratch, 'other.md'))), 'allow:AGENT_STATE_SCRATCHPAD', `${name} no grant typed Write`);
  }
});

// ---- AGST-15 ----------------------------------------------------------------------

// Run with the child's own umask set to 0002, a common Linux default, under
// which a plain mkdir is group-writable. Enrollment refuses such a folder, so
// the fixture's folders must not depend on the ambient umask.
scenario('AGST-15', () => {
  const ambient = path.join(process.env.AGST_BASE, 'ambient');
  fs.mkdirSync(ambient);
  assert.equal(fs.statSync(ambient).mode & 0o777, 0o775, 'the scenario runs under umask 0002');
  const f = fixture();
  const nested = f.write(path.join(f.scratch, 'sub', 'deep', 'x.md'));
  // Every folder from each owner anchor to the typed folders is owner-searchable and not group or other writable.
  for (const [anchor, leaf] of [[path.dirname(f.T), path.join(f.T, U, 'tasks')], [path.dirname(f.T), path.dirname(nested)],
    [f.H, path.join(f.C, U, 'tool-results')], [f.H, f.L]]) {
    for (let at = leaf; ; at = path.dirname(at)) {
      const mode = fs.statSync(at).mode & 0o777;
      assert.deepEqual([mode & 0o022, mode & 0o500], [0, 0o500], `${at} ${mode.toString(8)}`);
      if (at === anchor) break;
    }
  }
  // A folder made with the ambient default stays outside the profile.
  const loose = path.join(f.scratch, 'loose');
  fs.mkdirSync(loose); fs.writeFileSync(path.join(loose, 'x.md'), 'x\n');
  for (const name of ['claude-code', 'owasp-baseline']) {
    const g = f.gate(f.policy(name, f.setting()));
    const allow = (rule, tool, input) => assert.equal(f.decide(g, tool, input), `allow:${rule}`, `${name} ${tool} ${JSON.stringify(input)}`);
    allow('AGENT_STATE_TASKS', ...read(f.task));
    allow('AGENT_STATE_TOOL_RESULTS', ...read(f.result));
    allow('AGENT_STATE_PLANS', ...read(f.plan));
    allow('AGENT_STATE_PLANS', ...writeFile(path.join(f.L, 'next.md')));
    allow('AGENT_STATE_SCRATCHPAD', ...writeFile(path.join(f.scratch, 'n.md')));
    allow('AGENT_STATE_SCRATCHPAD', ...read(nested));
    for (const [tool, input] of [read(path.join(loose, 'x.md')), writeFile(path.join(loose, 'y.md'))])
      assert.equal(f.decide(g, tool, input), 'PATH_OUTSIDE_SCOPE', `${name} ${tool} ${JSON.stringify(input)}`);
  }
  // A bound root made group-writable still refuses the policy.
  fs.chmodSync(f.T, 0o775);
  try { assert.throws(() => f.gate(f.policy('claude-code', f.setting())), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/); }
  finally { fs.chmodSync(f.T, 0o755); }
});

// ---- AGST-16 ----------------------------------------------------------------------

// The reader options and the find | xargs reader forms meet the profile. A
// chain is admitted only where a plain read of typed data is: the names the
// walk reaches are checked in the typed deny contexts, a link the reader
// reaches is read through without profile authority, and no new form of a
// runner, repository, working directory, transfer or generated output gains
// any. An ordinary grant decides each form as it does without the profile.
scenario('AGST-16', () => {
  const f = fixture();
  const tasks = path.join(f.T, U, 'tasks'), results = path.join(f.C, U, 'tool-results');
  const session = id => makeFolders(path.join(f.T, id, 'scratchpad'));
  f.write(path.join(f.scratch, 'notes.md')); f.write(path.join(f.scratch, 'secret.txt'));
  const code = f.write(path.join(f.scratch, 'a.js'), 'console.log(1)\n');
  const readme = path.join(f.P, 'README.md'), docs = path.dirname(f.write(path.join(f.P, 'docs', 'a.md'))), projectCode = f.write(path.join(f.P, 'b.js'));
  const outside = f.write(path.join(f.base, 'outside', 'notes.txt'));
  const envLink = session(U2), outsideLink = session('0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'), taskLink = session('3c4d5e6f-7a8b-4c9d-8e0f-2a3b4c5d6e7f');
  fs.symlinkSync(path.join(f.P, '.env'), path.join(envLink, 'env-link'));
  fs.symlinkSync(outside, path.join(outsideLink, 'plain-link'));
  fs.symlinkSync(f.task, path.join(taskLink, 'task-link'));
  const spaced = path.dirname(f.write(path.join(session('2b3c4d5e-6f70-4a8b-9c0d-1e2f3a4b5c6d'), 'a b.md')));
  // A name stored decomposed under an NFC rule; the rule decides wherever the filesystem puts it.
  const decomposed = path.dirname(f.write(path.join(session('4d5e6f7a-8b9c-4d0e-9f1a-3b4c5d6e7f80'), 're\u0301sume\u0301.md')));
  const alias = path.join(f.P, 'typed-alias'), taskAlias = path.join(f.P, 'task-alias');
  fs.symlinkSync(f.scratch, alias); fs.symlinkSync(f.task, taskAlias);
  const OUT = 'PATH_OUTSIDE_SCOPE', READ = 'PATH_READDENY', IND = 'BASH_INDIRECTION', NUL = 'allow:null';
  const kind = rule => [OUT, `allow:AGENT_STATE_${rule}`, NUL, NUL], home = rule => [OUT, `allow:AGENT_STATE_${rule}`, OUT, `allow:AGENT_STATE_${rule}`];
  // [command, [profile off, profile on, task-root grant, grant and profile]]
  const rows = [
    // File commands over typed data, in the forms the reader options add.
    ...[`find ${quote(tasks)} -print0 | xargs -0 cat`, `find ${quote(tasks)} -name '*.output' -print0 | xargs -0 cat`, `find ${quote(tasks)} -newermt 2026-01-01 -print0 | xargs -0 cat`,
      `find ${quote(tasks)} -type f | xargs -I NAME basename NAME`, `cut -c1-40 ${quote(f.task)}`, `grep -o done ${quote(f.task)}`, `ls --time-style=long-iso ${quote(tasks)}`,
      `gtime -v cat ${quote(f.task)}`, `cut -c1-5 ${quote(readme)} ${quote(f.task)}`].map(command => [command, kind('TASKS')]),
    [`find ${quote(results)} -type f -print0 | xargs -0 grep -l result`, home('TOOL_RESULTS')], [`cut -d, -f2 ${quote(f.result)}`, home('TOOL_RESULTS')],
    [`find ${quote(f.L)} -name '*.md' -print0 | xargs -0 head -1`, home('PLANS')], [`find ${quote(spaced)} -print0 | xargs -0 cat`, kind('SCRATCHPAD')],
    // time's report file is a write the typed shape decides like any other.
    [`gtime -o ${quote(path.join(f.scratch, 't.txt'))} cat ${quote(f.task)}`, kind('MULTIPLE')], [`gtime --output=${quote(path.join(f.L, 'r.md'))} cat ${quote(f.plan)}`, home('PLANS')],
    [`gtime -o ${quote(path.join(tasks, 't.output'))} cat ${quote(f.task)}`, [OUT, OUT, NUL, NUL]],
    // Project inputs decide as without the profile.
    ...[`cut -c1-10 ${quote(readme)}`, `find ${quote(docs)} -name '*.md' -print0 | xargs -0 cat`, `node --check ${quote(projectCode)}`].map(command => [command, [NUL, NUL, NUL, NUL]]),
    // A name below a typed folder that a rule relative to it denies, in either
    // root order and Unicode form. The grant root alone gives no such context.
    ...[`find ${quote(f.scratch)} -type f -print0 | xargs -0 wc -l`, `find ${quote(f.scratch)} -print0 | xargs -0 cat`, `find ${quote(tasks)} ${quote(f.scratch)} -print0 | xargs -0 cat`,
      `find ${quote(f.scratch)} ${quote(tasks)} -print0 | xargs -0 cat`, `find ${quote(decomposed)} -type f -print0 | xargs -0 wc -l`].map(command => [command, [OUT, READ, NUL, READ]]),
    // A link the reader reaches is read through, never with profile authority,
    // and a project alias into typed data is not the typed path.
    [`find ${quote(envLink)} -print0 | xargs -0 cat`, [OUT, OUT, READ, READ]], [`find ${quote(outsideLink)} -print0 | xargs -0 cat`, [OUT, OUT, OUT, OUT]],
    [`find ${quote(taskLink)} -print0 | xargs -0 cat`, [OUT, OUT, NUL, NUL]], [`cat ${quote(taskAlias)}`, [OUT, OUT, NUL, NUL]],
    ...[`find ${quote(alias)} -print0 | xargs -0 cat`, `find ${quote(alias)}/ -print0 | xargs -0 cat`].map(command => [command, [OUT, OUT, NUL, READ]]),
    // Split names, other producers, input redirects and readers that write.
    ...[`find ${quote(spaced)} | xargs cat`, `find ${quote(tasks)} 2>&1 -print0 | xargs -0 cat`, `find ${quote(tasks)} -print0 | xargs -0 cat < ${quote(f.task)}`, `find ${quote(tasks)} -print0 | xargs -0 gunzip`,
      `find ${quote(tasks)} -print0 | xargs -0 uniq`, `find ${quote(tasks)} | xargs -I NAME cat NAME`].map(command => [command, [IND, IND, IND, IND]]),
    // Runners, repositories, working directories, transfers and generated output.
    ...[`find ${quote(f.scratch)} -name '*.js' -print0 | xargs -0 node`, `find ${quote(tasks)} -print0 | xargs -0 git log`, `find ${quote(tasks)} -print0 | xargs -0 cat | sh`, `find ${quote(tasks)} -print0 | xargs -0 cp`,
      `find ${quote(tasks)} -print0 | xargs -0 split`].map(command => [command, [IND, IND, IND, IND]]),
    [`cd ${quote(f.scratch)} && find . | xargs cat`, [OUT, OUT, OUT, OUT]], [`node ${quote(code)}`, [OUT, OUT, 'SUBPROCESS_AUDIT', 'SUBPROCESS_AUDIT']],
    // A syntax check reads its file under a grant, but node stays an interpreter for the profile.
    ...[`node --check ${quote(code)}`, `node -c ${quote(code)}`, `nodejs --check ${quote(code)}`, `nice node --check ${quote(code)}`, `gtime -v node --check ${quote(code)}`]
      .map(command => [command, [OUT, OUT, NUL, NUL]]),
    // A syntax check of a project file anywhere in the call, in either order,
    // behind a wrapper or in a substitution, keeps a typed read out of the profile.
    ...[`cat ${quote(f.task)} && node --check ${quote(projectCode)}`, `node --check ${quote(projectCode)} && cat ${quote(f.task)}`, `node -c ${quote(projectCode)}; cat ${quote(f.task)}`,
      `cat ${quote(f.task)}; nodejs --check ${quote(projectCode)}`, `node --check ${quote(projectCode)} | cat ${quote(f.task)}`, `node -c ${quote(projectCode)} | wc -l ${quote(f.task)}`,
      `timeout 5 node --check ${quote(projectCode)} && cat ${quote(f.task)}`, `cat ${quote(f.task)} && nice -n 5 nodejs -c ${quote(projectCode)}`,
      `gtime -v node -c ${quote(projectCode)}; cat ${quote(f.task)}`, `echo "$(node --check ${quote(projectCode)})" && cat ${quote(f.task)}`,
      `echo "$(timeout 5 nodejs -c ${quote(projectCode)})"; cat ${quote(f.task)}`, `node --check ${quote(projectCode)} && cat ${quote(f.task)} > ${quote(path.join(f.scratch, 'c.txt'))}`]
      .map(command => [command, [OUT, OUT, NUL, NUL]]),
    // Project syntax checks beside project reads decide as without the profile.
    ...[`node --check ${quote(projectCode)} && cat ${quote(readme)}`, `node -c ${quote(projectCode)} | cat ${quote(readme)}`, `echo "$(node --check ${quote(projectCode)})"`]
      .map(command => [command, [NUL, NUL, NUL, NUL]]),
    // A pipe into a syntax check, process substitution and an xargs interpreter stay refused.
    ...[`cat ${quote(f.task)} | nodejs -c ${quote(projectCode)}`, `cat <(node --check ${quote(projectCode)}) ${quote(f.task)}`, `node --check <(cat ${quote(f.task)})`, `find ${quote(f.P)} -name 'b.js' -print0 | xargs -0 node --check`]
      .map(command => [command, [IND, IND, IND, IND]]),
    // A version query runs no code: its output into typed data keeps the profile.
    ...[`node --version > ${quote(path.join(f.scratch, 'v.txt'))}`, `node -V > ${quote(path.join(f.scratch, 'v.txt'))}`, `nodejs --version > ${quote(path.join(f.scratch, 'v.txt'))}`]
      .map(command => [command, kind('SCRATCHPAD')]),
    [`node --version && cat ${quote(f.task)}`, kind('TASKS')],
  ];
  // NUL pairs above preserve absolute names even when a parent contains spaces.
  // Keep separate refusal checks for newline-delimited roots and leaf names.
  f.write(path.join(f.P, 'split-names', 'a b.md'));
  const splitNames = [`find ${quote(tasks)} | xargs cat`, `find ${quote(results)} -type f | xargs grep -l result`,
    `find ${quote(f.L)} -name '*.md' | xargs head -1`, 'find split-names | xargs cat'];
  const grant = [`${f.T}/**`];
  for (const name of ['claude-code', 'owasp-baseline']) {
    const built = (agent, grants = [], mode = 'enforce') => {
      const value = f.policy(name, agent, { mode });
      value.dataAccess.readDeny = [...value.dataAccess.readDeny, 'secret.txt', 'r\u00e9sum\u00e9.md'];
      value.dataAccess.readAllow = [...value.dataAccess.readAllow, ...grants];
      value.dataAccess.writeAllow = [...value.dataAccess.writeAllow, ...grants];
      return { gate: f.gate(value), secret: `/dataAccess/readDeny/${value.dataAccess.readDeny.length - 2}`, nfc: `/dataAccess/readDeny/${value.dataAccess.readDeny.length - 1}` };
    };
    const gates = [built(), built(f.setting()), built(undefined, grant), built(f.setting(), grant)];
    for (const command of splitNames)
      assert.deepEqual(gates.map(({ gate }) => f.decide(gate, ...bash(command))), [IND, IND, IND, IND], `${name}: ${command}`);
    for (const [command, want] of rows)
      assert.deepEqual(gates.map(({ gate }) => f.decide(gate, ...bash(command))), want, `${name}: ${command.split(f.base).join('$B')}`);
    // Each deny keeps its own rule and pointer, and audit mode projects it as
    // an advisory. A path rule's id ends in a digest of the rule.
    const fields = (gate, command) => {
      const r = f.evaluate(gate, ...bash(command)).record;
      return [r.originalDecision, r.effectiveDecision, r.reasonCodes, String(r.ruleId).replace(/-[0-9a-f]{32}$/, ''), r.policyPointer];
    };
    const [off, on] = gates, auditOff = built(undefined, [], 'audit'), auditOn = built(f.setting(), [], 'audit');
    const outsideRead = mode => ['deny', mode, [OUT], OUT, '/dataAccess/requireExplicitAllow'];
    for (const [command, pointer] of [[`find ${quote(f.scratch)} -type f -print0 | xargs -0 wc -l`, on.secret], [`find ${quote(f.scratch)} ${quote(tasks)} -print0 | xargs -0 cat`, on.secret],
      [`find ${quote(decomposed)} -type f -print0 | xargs -0 wc -l`, on.nfc]]) {
      assert.deepEqual(fields(on.gate, command), ['deny', 'deny', [READ], 'R-readDeny', pointer], `${name}: ${command}`);
      assert.deepEqual(fields(auditOn.gate, command), ['deny', 'allow', [READ], 'R-readDeny', pointer], `${name}: audit ${command}`);
      assert.deepEqual(fields(off.gate, command), outsideRead('deny'), `${name}: off ${command}`);
      assert.deepEqual(fields(auditOff.gate, command), outsideRead('allow'), `${name}: audit off ${command}`);
    }
    for (const gate of [on.gate, auditOn.gate])
      assert.deepEqual(fields(gate, `find ${quote(tasks)} -print0 | xargs -0 cat`), ['allow', 'allow', [], 'AGENT_STATE_TASKS', '/dataAccess/agentState'], name);
    assert.deepEqual(fields(auditOff.gate, `find ${quote(tasks)} -print0 | xargs -0 cat`), outsideRead('allow'), name);
    for (const gate of [auditOn.gate, auditOff.gate]) assert.deepEqual(fields(gate, `node --check ${quote(code)}`), outsideRead('allow'), name);
    for (const command of [`cat ${quote(f.task)} && node --check ${quote(projectCode)}`, `echo "$(node --check ${quote(projectCode)})" && cat ${quote(f.task)}`]) {
      assert.deepEqual(fields(on.gate, command), outsideRead('deny'), `${name}: ${command}`);
      for (const gate of [auditOn.gate, auditOff.gate]) assert.deepEqual(fields(gate, command), outsideRead('allow'), `${name}: audit ${command}`);
    }
    for (const gate of [on.gate, auditOn.gate])
      assert.deepEqual(fields(gate, `node -V > ${quote(path.join(f.scratch, 'v.txt'))}`), ['allow', 'allow', [], 'AGENT_STATE_SCRATCHPAD', '/dataAccess/agentState'], name);
  }
});

// ---- runner -------------------------------------------------------------------------

function runChild(t, name, extra = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'agst with spaces-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  for (const dir of ['home', 'taskbase', 'temp']) fs.mkdirSync(path.join(base, dir), { mode: 0o700 });
  const env = { ...process.env, HOME: path.join(base, 'home'), CLAUDE_CODE_TMPDIR: path.join(base, 'taskbase'), TMPDIR: path.join(base, 'temp'),
    AGST_SCENARIO: name, AGST_BASE: base, ...extra };
  const child = spawnSync(process.execPath, [__filename], { env, encoding: 'utf8', timeout: 60000 });
  assert.equal(child.status, 0, `${name}\n${child.stdout}\n${child.stderr}`);
  assert.match(child.stdout, new RegExp(`^${name} ok$`, 'm'));
}

if (process.env.AGST_SCENARIO) {
  // The umask is set in the child alone, never in the test process.
  if (process.env.AGST_UMASK) process.umask(Number.parseInt(process.env.AGST_UMASK, 8));
  SCENARIOS.get(process.env.AGST_SCENARIO)();
  process.stdout.write(`${process.env.AGST_SCENARIO} ok\n`);
} else {
  const titles = new Map([
    ['AGST-1', 'absent or false grants nothing anywhere; malformed, mismatched or misplaced settings refuse'],
    ['AGST-2', 'owned native-layout roots allow task, tool-result, scratchpad and plan access with their kind recorded'],
    ['AGST-3', 'only the typed shapes are admitted: wrong roots, sessions, kinds, nesting and traversal stay denied'],
    ['AGST-4', 'roots bind by canonical identity and owner; missing roots wait for a new gate and changed roots fail closed'],
    ['AGST-5', 'links, hard links, same-call links and moves never reach a target through the profile'],
    ['AGST-6', 'the profile promotes no working directory, repository, executable, link, name-only, generated or extraction authority'],
    ['AGST-7', 'every deny comes first, relative to the project, grants and typed folders; audit keeps hard refusals; budget shared'],
    ['AGST-8', 'inheritance narrows only; allow provenance, mixed kinds, advisories and receipt verification'],
    ['AGST-9', 'init grants decide as before and the run tier compiles unchanged rules'],
    ['AGST-11', 'only a Glob pattern in the closed admitted syntax gets profile authority; absolute, parent, hidden-wildcard, extglob, vanishing or nested group, unusual class and other forms decide as with the profile off'],
    ['AGST-13', 'typed reads, writes, searches and copies honor deny rules in either Unicode form with their own pointer; another spelling of a name or root gets no profile authority'],
    ['AGST-14', 'an extraction into a folder denied relative to a typed folder, a grant or the project is refused by that rule, as a direct write is'],
    ['AGST-16', 'reader options and find | xargs readers use the profile only as a plain typed read does; reached names keep typed denies, reached links and project aliases get no profile authority, and a node syntax check anywhere in the call stays an interpreter'],
  ]);
  // Binding these real folders requires an observed UID. Without it Secvelope
  // deliberately leaves the profile unbound, as checked independently below.
  const needsUid = { skip: typeof process.getuid !== 'function' && 'agent-state enrollment requires a POSIX user ID' };
  for (const [name, title] of titles) test(`${name}: ${title}`, needsUid, t => runChild(t, name));
  test('AGST-15: fixture folders have explicit modes, so typed decisions hold under an ambient umask of 0002', needsUid, t => {
    for (const name of ['AGST-15', 'AGST-2', 'AGST-4', 'AGST-13', 'AGST-16']) runChild(t, name, { AGST_UMASK: '0002' });
  });

  test('AGST-10: owner facts are admitted only for owned, private, searchable plain folders', () => {
    const dir = (uid, mode, type = 'directory') => ({ type, deviceId: '1', inodeId: '2', uid, mode: String(mode) });
    const chain = (...owned) => [dir('0', 0o755), dir('0', 0o755), ...owned];
    const admit = (entries, uid = '501') => agentState.admitChain(entries, { uid, ownedFrom: 2 });
    assert.equal(admit(chain(dir('501', 0o700), dir('501', 0o755))), 'ok');
    assert.equal(admit([dir('0', 0o1777), dir('0', 0o755), dir('501', 0o700)]), 'ok');
    assert.equal(admit(chain(dir('501', 0o700), { type: 'missing' })), 'missing');
    assert.equal(admit(chain(dir('502', 0o700), dir('501', 0o755))), 'invalid');
    assert.equal(admit(chain(dir('501', 0o700), dir('0', 0o755))), 'invalid');
    assert.equal(admit(chain(dir('501', 0o700)), '0'), 'invalid');
    for (const mode of [0o720, 0o702, 0o775, 0o777, 0o300, 0o600, 0o100]) assert.equal(admit(chain(dir('501', mode))), 'invalid', mode.toString(8));
    for (const type of ['symlink', 'file', 'other', 'unreadable']) assert.equal(admit(chain(dir('501', 0o700, type))), 'invalid', type);
    assert.equal(admit([dir('0', 0o755), dir('0', 0o755, 'symlink'), { type: 'missing' }]), 'invalid');
    assert.equal(admit([{ type: 'missing' }]), 'invalid');
    for (const uid of [null, '', 'x', '-1', '01', 501]) assert.equal(admit(chain(dir('501', 0o700)), uid), 'invalid', String(uid));
    assert.equal(admit([]), 'invalid');
    // No user id on the host: an enabled setting binds no root.
    const policy = { dataAccess: { agentState: { project: path.resolve('/srv/project'), tasks: path.resolve('/srv/base/claude-0/-srv-project') } } };
    const bound = agentState.bindAgentState({ policy, root: { resolved: path.resolve('/srv/project') }, observe: () => assert.fail('observed'), home: path.resolve('/srv/home'), uid: null });
    assert.deepEqual(bound.roots, []);
    assert.equal(agentState.encodeProject('/srv/work/my.app'), '-srv-work-my-app');
  });

  test('AGST-12: the threat model states that owner and permission bits are observed, and extended ACLs and file flags are not', () => {
    // The owner facts carry only type, identity, owner and mode, so an ACL entry
    // that lets others write into a bound folder is not seen.
    const dir = (mode, extra = {}) => ({ type: 'directory', deviceId: '1', inodeId: '2', uid: '501', mode: String(mode), ...extra });
    assert.equal(agentState.admitChain([dir(0o755), dir(0o700, { acl: 'everyone allow add_file', flags: 'uchg' })], { uid: '501', ownedFrom: 1 }), 'ok');
    const text = fs.readFileSync(path.join(__dirname, '..', '..', 'docs', 'threat-model.md'), 'utf8').replace(/\s+/g, ' ');
    for (const statement of ['Only the owner and the POSIX permission bits are observed.',
      'Extended ACLs (such as a macOS `chmod +a` entry) and file flags are not observed,'])
      assert.equal(text.includes(statement), true, statement);
  });
}
