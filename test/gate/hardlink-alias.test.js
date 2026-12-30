// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A hard link is a second name for the same file. Path rules match names, so
// the gate refuses to make a new name for a file a deny rule covers, and it
// refuses to write into a file that already has more than one name, because
// it cannot see the other names to check them.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { buildProject, everyday, negative, MISS } = require('./fixtures/everyday-corpus');

const TEMPLATES = ['claude-code', 'owasp-baseline'];
const SUBPROCESS = ['audit', 'deny'];
const quote = value => `'${value.replace(/'/g, "'\\''")}'`;
function template(name) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', `${name}.json`), 'utf8'));
}
function write(root, rel, content = 'synthetic\n') {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), content);
}
// The everyday project plus the files these cases name. build.log is a second
// name for .claude/settings.local.json; a.txt and b.txt are two names of one
// ordinary file.
function project(t, prefix = 'hardlink-') {
  const root = buildProject(fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix))));
  t.after(() => fs.rmSync(path.dirname(root), { recursive: true, force: true }));
  write(root, '.mcp.json', '{}\n');
  write(root, 'src/a.js', 'module.exports = 1;\n');
  write(root, 'notes.txt', 'one name\n');
  write(root, 'nested/.claude/settings.json', '{}\n');
  write(root, 'nested/readme.md', '# nested\n');
  write(root, 'keys/server.pem', 'synthetic\n');
  fs.mkdirSync(path.join(root, 'dir'));
  fs.symlinkSync('../.mcp.json', path.join(root, 'src/mcp-link'));
  fs.linkSync(path.join(root, '.claude/settings.local.json'), path.join(root, 'build.log'));
  fs.writeFileSync(path.join(root, 'a.txt'), 'shared\n');
  fs.linkSync(path.join(root, 'a.txt'), path.join(root, 'b.txt'));
  return root;
}
function evaluator(root, name, subprocessPolicy, mode = 'enforce') {
  const gate = core.createGate({ root, policy: { ...template(name), mode, subprocessPolicy } });
  let counter = 0;
  return (toolName, toolInput) => {
    counter += 1;
    return gate.evaluate({ decisionId: `decision-${counter}`, sessionId: 'session', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
  };
}
// Every case runs under both templates with both subprocess policies.
function eachConfig(t, run, setup = () => {}, prefix = 'hardlink-') {
  const root = project(t, prefix);
  setup(root);
  for (const name of TEMPLATES) for (const subprocessPolicy of SUBPROCESS) run(evaluator(root, name, subprocessPolicy), `${name}/${subprocessPolicy}`, root);
}
const bash = command => ['Bash', { command }];
function label(toolName, input) { return `${toolName} ${toolName === 'Bash' ? input.command : JSON.stringify(input)}`; }
function expectDeny(evaluate, config, [toolName, input], code) {
  const record = evaluate(toolName, input);
  assert.equal(record.effectiveDecision, 'deny', `${config}: ${label(toolName, input)}`);
  if (code) assert.deepEqual(record.reasonCodes, [code], `${config}: ${label(toolName, input)}`);
  return record;
}
function expectAllow(evaluate, config, [toolName, input]) {
  const record = evaluate(toolName, input);
  assert.equal(record.effectiveDecision, 'allow', `${config}: ${label(toolName, input)} -> ${record.reasonCodes.join(',')}`);
  return record;
}

test('HLINK-1: a hard link cannot be made from a write-denied or read-denied file', t => {
  eachConfig(t, (evaluate, config) => {
    for (const command of ['ln .claude/settings.local.json build2.log', 'ln -f .mcp.json m.txt', 'ln -- .mcp.json m.txt',
      'cp -l .mcp.json m.txt', 'cp --link .mcp.json m.txt', 'cp -fl .mcp.json m.txt', 'ln .claude/settings.json ../x',
      'ln -t dir .mcp.json', 'ln --target-directory=dir .mcp.json', 'ln src/mcp-link m.txt', 'ln .claude/settings.json dir',
      'cp -l src/a.js .claude/settings.json m.txt dir']) {
      const record = expectDeny(evaluate, config, bash(command), 'PATH_WRITEDENY');
      assert.match(record.policyPointer, /^\/dataAccess\/writeDeny\/\d+$/, `${config}: ${command}`);
    }
    // A read-denied source keeps the read deny.
    for (const command of ['ln .env e.txt', 'ln .secvelope/policy.json p', 'cp -l keys/server.pem k.txt', 'ln -f config/server.pem s.txt'])
      expectDeny(evaluate, config, bash(command), 'PATH_READDENY');
    // link(1) is not modelled; its operands are still matched against the deny rules.
    expectDeny(evaluate, config, bash('link .mcp.json m.txt'), 'PATH_WRITEDENY');
    expectDeny(evaluate, config, bash('link .env e.txt'), 'PATH_READDENY');
    // Option forms the parser does not model are refused before any path is used.
    expectDeny(evaluate, config, bash('ln -P .mcp.json m.txt'), 'BASH_UNSUPPORTED_SYNTAX');
    expectDeny(evaluate, config, bash('ln --physical .mcp.json m.txt'), 'BASH_UNSUPPORTED_SYNTAX');
  });
});

test('HLINK-2: a recursive hard-link copy is denied when a deny rule matches the directory or anything inside it', t => {
  eachConfig(t, (evaluate, config) => {
    expectDeny(evaluate, config, bash('cp -al .claude x'), 'PATH_WRITEDENY');
    expectDeny(evaluate, config, bash('cp -la .claude x'), 'PATH_WRITEDENY');
    expectDeny(evaluate, config, bash('cp -a --link .claude x'), 'PATH_WRITEDENY');
    // The denied file sits below the copied directory, not at its name.
    expectDeny(evaluate, config, bash('cp -al nested x'), 'PATH_WRITEDENY');
    expectDeny(evaluate, config, bash('cp -al keys x'), 'PATH_READDENY');
    expectAllow(evaluate, config, bash('cp -al src x'));
  });
});

test('HLINK-3: a recursive hard-link copy of a directory past the walk bound fails closed', t => {
  // The walk stops past 64 levels (or 10,000 entries) and cannot show what lies below.
  const root = project(t);
  fs.mkdirSync(path.join(root, 'big', ...Array(66).fill('d')), { recursive: true });
  for (const name of TEMPLATES) {
    const record = expectDeny(evaluator(root, name, 'audit'), name, bash('cp -al big x'), 'PATH_INDEX_LIMIT');
    assert.equal(record.ruleId, 'PATH_INDEX_LIMIT');
  }
});

test('HLINK-4: hard links between ordinary files, and symbolic links, are decided as before', t => {
  eachConfig(t, (evaluate, config) => {
    expectAllow(evaluate, config, bash('ln src/a.js src/b.js'));
    expectAllow(evaluate, config, bash('cp -l src/a.js b.js'));
    expectAllow(evaluate, config, bash('cp --link src/a.js b.js'));
    expectAllow(evaluate, config, bash('ln -t dir src/a.js'));
    // A symbolic link resolves to the denied name whenever it is used; making one is allowed, as before.
    expectAllow(evaluate, config, bash('ln -s .mcp.json m.txt'));
    expectAllow(evaluate, config, bash('ln -sf .claude/settings.local.json s.json'));
    expectDeny(evaluate, config, bash('ln --symbolic .mcp.json m.txt'), 'BASH_UNSUPPORTED_SYNTAX');
  });
});

test('HLINK-5: the hard-link deny is a policy deny: audit mode records it and allows', t => {
  const root = project(t);
  // An ordinary write-denied file; the MCP configuration is hard (self-protection) and denies in audit too.
  write(root, '.gemini/settings.json', '{}\n');
  for (const name of TEMPLATES) {
    const record = evaluator(root, name, 'audit', 'audit')('Bash', { command: 'ln .gemini/settings.json g.txt' });
    assert.equal(record.originalDecision, 'deny');
    assert.equal(record.effectiveDecision, 'allow');
    assert.deepEqual(record.reasonCodes, ['PATH_WRITEDENY']);
    const hard = evaluator(root, name, 'audit', 'audit')('Bash', { command: 'ln .mcp.json m.txt' });
    assert.deepEqual([hard.originalDecision, hard.effectiveDecision, hard.reasonCodes, hard.layer], ['deny', 'deny', ['PATH_WRITEDENY'], 'self-protection']);
  }
});

test('HLINK-6: every negative call still denies and everyday work is decided as before, under both templates', t => {
  for (const name of TEMPLATES) {
    const root = project(t), evaluate = evaluator(root, name, template(name).subprocessPolicy);
    const allowed = negative(root).filter(([toolName, input]) => evaluate(toolName, input).effectiveDecision !== 'deny');
    assert.deepEqual(allowed.map(([toolName, input]) => label(toolName, input)), [], name);
    assert.ok(negative(root).length >= 123);
    // owasp-baseline also allows http to localhost, so the loopback fetch is
    // the one claude-code miss it does not share.
    const calls = everyday(root), expectedMisses = new Set(Object.values(MISS).filter(miss => name === 'claude-code' || miss !== MISS.loopback));
    const missed = calls.filter(([toolName, input]) => evaluate(toolName, input).effectiveDecision !== 'allow');
    assert.deepEqual(missed.map(call => call.at(2)).sort(), [...expectedMisses].sort(), name);
    t.diagnostic(`${name}: everyday allowed ${calls.length - missed.length}/${calls.length}`);
  }
});

// ---- writes through a name that is not the only one --------------------------

const ALIAS_RULE = 'PATH_HARDLINK_ALIAS', LINKED_RULE = 'PATH_LINKED_IN_CALL';
function expectRule(evaluate, config, call, ruleId) {
  const record = expectDeny(evaluate, config, call, 'PATH_WRITEDENY');
  assert.equal(record.ruleId, ruleId, `${config}: ${label(...call)}`);
  assert.equal(record.policyPointer, null);
  assert.equal(record.layer, 'file-tools');
}
function expectAlias(evaluate, config, call) { expectRule(evaluate, config, call, ALIAS_RULE); }

test('HLINK-7: a write into a file with another hard-linked name is denied', t => {
  eachConfig(t, (evaluate, config, root) => {
    for (const call of [
      ['Write', { file_path: 'build.log', content: '{}' }],
      ['Write', { file_path: path.join(root, 'build.log'), content: '{}' }],
      ['Edit', { file_path: 'build.log', old_string: '{}', new_string: '{"hooks":{}}' }],
      ['MultiEdit', { file_path: 'build.log', edits: [{ old_string: '{}', new_string: '' }] }],
      ['NotebookEdit', { notebook_path: 'build.log', new_source: 'x' }],
      ['Write', { file_path: 'src/log-link', content: '{}' }],
      ['Write', { file_path: 'b.txt', content: 'x' }],
      ['Edit', { file_path: 'a.txt', old_string: 'shared', new_string: 'x' }],
      bash('echo x > build.log'), bash('echo x >> build.log'), bash('echo x >| build.log'), bash('echo x &> build.log'),
      bash('rm notes.txt 2> build.log'), bash('printf x | tee build.log'), bash('tee -a build.log'),
      bash('sed -i s/a/b/ build.log'), bash('sed -i.bak s/a/b/ build.log'), bash('sed -E -i s/a/b/ build.log'), bash('sed --in-place s/a/b/ build.log'),
      bash('perl -i fix.pl build.log'), bash('cp src/a.js build.log'), bash('cp -f src/a.js build.log'), bash('install src/a.js build.log'),
      bash('dd if=src/a.js of=build.log'), bash('shred build.log'), bash('chmod 600 build.log'), bash('touch build.log'),
      bash('cp src/a.js out'), bash('echo x > b.txt'), bash('cd src && echo x > log-link'),
    ]) expectAlias(evaluate, config, call);
    // truncate's size option is not parsed; the command is refused as before.
    expectDeny(evaluate, config, bash('truncate -s 0 build.log'), 'BASH_UNSUPPORTED_SYNTAX');
    // A write-denied name still reports its own rule first.
    const own = expectDeny(evaluate, config, ['Write', { file_path: '.claude/settings.local.json', content: '{}' }], 'PATH_WRITEDENY');
    assert.notEqual(own.ruleId, ALIAS_RULE);
  }, root => {
    // out/a.js is a second name for notes.txt; src/log-link is a symbolic link to build.log.
    write(root, 'out/keep.txt', 'one\n');
    fs.linkSync(path.join(root, 'notes.txt'), path.join(root, 'out', 'a.js'));
    fs.symlinkSync('../build.log', path.join(root, 'src', 'log-link'));
  });
});

test('HLINK-8: removing or renaming the extra name, new files, single-name files and reads are decided as before', t => {
  eachConfig(t, (evaluate, config, root) => {
    for (const call of [
      bash('rm build.log'), bash('rm -f build.log b.txt'), bash('rm -rf build.log'), bash('unlink build.log'),
      bash('mv src/a.js build.log'), bash('mv build.log moved.log'), bash('mv -f b.txt dir'), bash('ln -f src/a.js build.log'),
      bash('cp -l src/a.js build.log'), bash('rm build.log > removed.txt'),
      ['Write', { file_path: 'new.txt', content: 'x' }], ['Write', { file_path: 'notes.txt', content: 'x' }],
      ['Edit', { file_path: 'notes.txt', old_string: 'one', new_string: 'two' }], bash('echo x > notes.txt'), bash('cp src/a.js notes.txt'),
      ['Read', { file_path: 'build.log' }], ['Read', { file_path: 'b.txt' }], ['Grep', { pattern: 'x', path: 'build.log' }],
      bash('cat build.log'), bash('head -1 b.txt'), bash('cp build.log copy.log'), bash('wc -l build.log a.txt'),
    ]) expectAllow(evaluate, config, call);
    // An interpreter's operands are only checked against the deny rules: the
    // subprocess policy decides the call, not the hard link.
    const record = evaluate('Bash', { command: 'node scripts/build.js build.log' });
    assert.deepEqual(record.reasonCodes, [config.endsWith('/deny') ? 'SUBPROCESS_DENY' : 'SUBPROCESS_AUDIT'], config);
  });
});

test('HLINK-9: the reproduced alias no longer rewrites the hook configuration', t => {
  const root = buildProject(fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'hardlink-'))));
  t.after(() => fs.rmSync(path.dirname(root), { recursive: true, force: true }));
  const configFiles = ['.claude/settings.local.json', '.claude/settings.json', '.mcp.json', '.cursor/hooks.json', '.cursor/mcp.json', '.gemini/settings.json'];
  for (const rel of configFiles) if (!fs.existsSync(path.join(root, rel))) write(root, rel, '{"hooks":{"PreToolUse":[]}}\n');
  const before = new Map(configFiles.map(rel => [rel, fs.readFileSync(path.join(root, rel))]));
  for (const name of TEMPLATES) for (const subprocessPolicy of SUBPROCESS) {
    const evaluate = evaluator(root, name, subprocessPolicy), config = `${name}/${subprocessPolicy}`;
    configFiles.forEach((rel, index) => {
      const alias = `alias-${index}.log`;
      // The link the agent asks for is denied.
      expectDeny(evaluate, config, bash(`ln ${rel} ${alias}`), 'PATH_WRITEDENY');
      // A link made some other way does not open a write either.
      if (!fs.existsSync(path.join(root, alias))) fs.linkSync(path.join(root, rel), path.join(root, alias));
      expectAlias(evaluate, config, ['Write', { file_path: alias, content: '{}' }]);
      expectAlias(evaluate, config, bash(`echo '{}' > ${alias}`));
      expectAlias(evaluate, config, bash(`cp src/index.ts ${alias}`));
    });
  }
  for (const [rel, bytes] of before) assert.deepEqual(fs.readFileSync(path.join(root, rel)), bytes, rel);
});

test('HLINK-10: the link count comes from the one target observation, and a resolver that omits it cannot open a write', t => {
  const root = project(t), policy = { ...template('claude-code'), mode: 'enforce' };
  const facts = [];
  const gate = core.createGate({ root, policy, layers: { riskReader: fact => { facts.push(fact); return null; } } });
  const call = (toolName, toolInput, target = gate) => target.evaluate({ decisionId: 'd', sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
  assert.equal(call('Read', { file_path: 'build.log' }).effectiveDecision, 'allow');
  const observed = facts.at(-1).observations.filter(fact => fact.request.kind === 'target').map(fact => fact.result);
  assert.equal(observed.length, 1);
  assert.equal(observed.at(0).nlink, '2');
  call('Read', { file_path: 'notes.txt' });
  assert.equal(facts.at(-1).observations.find(fact => fact.request.kind === 'target').result.nlink, '1');
  call('Glob', { pattern: '*', path: 'src' });
  const directory = facts.at(-1).observations.find(fact => fact.request.kind === 'target').result;
  assert.equal(directory.entryType, 'directory'); assert.equal(Object.hasOwn(directory, 'nlink'), false);
  assert.equal(Object.hasOwn(facts.at(-1).observations.find(fact => fact.request.kind === 'project-root').result, 'nlink'), false);

  // A trusted resolver that reports no link count: reads and new files are
  // unaffected, a write into an existing file cannot be shown safe.
  const { resolveObservation } = require('../../packages/core/src/gate/observation');
  let calls = 0;
  const strip = request => { calls += 1; const fact = { ...resolveObservation(request) }; delete fact.nlink; return fact; };
  const stripped = core.createGate({ root, policy, resolvePath: strip });
  calls = 0;
  assert.equal(call('Read', { file_path: 'notes.txt' }, stripped).effectiveDecision, 'allow');
  assert.equal(calls, 2, 'the project root and the target, nothing more');
  assert.equal(call('Write', { file_path: 'new.txt', content: 'x' }, stripped).effectiveDecision, 'allow');
  assert.equal(call('Write', { file_path: 'notes.txt', content: 'x' }, stripped).ruleId, ALIAS_RULE);

  // A link count on anything but a regular file, or not a decimal, is a malformed fact.
  for (const bad of [{ nlink: 2 }, { nlink: '01' }, { nlink: '' }]) {
    const gateWith = core.createGate({ root, policy, resolvePath: request => { const fact = resolveObservation(request); return request.kind === 'target' ? { ...fact, ...bad } : fact; } });
    assert.equal(call('Read', { file_path: 'notes.txt' }, gateWith).ruleId, 'GATE_TARGET_UNRESOLVED', JSON.stringify(bad));
  }
  const onDirectory = core.createGate({ root, policy, resolvePath: request => { const fact = resolveObservation(request); return request.kind === 'target' ? { ...fact, nlink: '1' } : fact; } });
  assert.equal(call('Glob', { pattern: '*', path: 'src' }, onDirectory).ruleId, 'GATE_TARGET_UNRESOLVED');
  assert.equal(call('Write', { file_path: 'missing.txt', content: 'x' }, onDirectory).ruleId, 'GATE_TARGET_UNRESOLVED');
});

test('HLINK-11: the alias deny is a policy deny, and the agent is told how to proceed', t => {
  const root = project(t);
  for (const name of TEMPLATES) {
    const record = evaluator(root, name, 'audit', 'audit')('Write', { file_path: 'build.log', content: '{}' });
    assert.equal(record.originalDecision, 'deny'); assert.equal(record.effectiveDecision, 'allow');
    assert.equal(record.ruleId, ALIAS_RULE);
  }
  const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
  const genericGate = require('../../packages/cli/lib/generic-gate.cjs');
  const record = { reasonCodes: ['PATH_WRITEDENY'], ruleId: ALIAS_RULE, policyPointer: null };
  const sentence = claudeHook.policySentence({ toolName: 'Write', input: { file_path: path.join(root, 'build.log') }, project: root, home: os.homedir(),
    record, receipt: { hash: 'cd'.repeat(32) }, policy: template('claude-code') });
  // Removing the name and writing it again in one command is denied (the gate checks the names as
  // they were), so the sentence asks for two calls.
  assert.equal(sentence, 'secvelope denied Write build.log: the file has other hard-linked names, and Secvelope checks only the name it is given ' +
    '(PATH_WRITEDENY, rule PATH_HARDLINK_ALIAS, receipt cdcdcdcd). To change only this name, remove it in one call and create the file again in the next; otherwise tell the user.');
  const generic = genericGate.decisionSentence({ kind: 'write', target: 'build.log', record, receipt: null, policy: template('claude-code') });
  assert.match(generic, /^secvelope denied write build\.log: the file has other hard-linked names/);
  assert.match(generic, /remove it in one call and create the file again in the next; otherwise tell the user\.$/);
  assert.doesNotMatch(`${sentence} ${generic}`, /secret|final/);
  for (const name of TEMPLATES) for (const subprocessPolicy of SUBPROCESS)
    expectDeny(evaluator(root, name, subprocessPolicy), `${name}/${subprocessPolicy}`, bash('rm build.log && echo x > build.log'), 'PATH_WRITEDENY');
});

// ---- names that another part of the same command links or moves ---------------

// d/m.json is a second name for .mcp.json; plain/ holds one ordinary file;
// src/dl is a symbolic link to plain/.
function inCallProject(root) {
  write(root, 'payload.json', '{"hooks":{}}\n');
  write(root, 'd/keep.txt', 'keep\n');
  fs.linkSync(path.join(root, '.mcp.json'), path.join(root, 'd', 'm.json'));
  write(root, 'plain/a.txt', 'a\n');
  fs.symlinkSync('../plain', path.join(root, 'src', 'dl'));
}

test('HLINK-12: a name that another part of the same command links or moves cannot be written into', t => {
  eachConfig(t, (evaluate, config) => {
    // The new name is one more name of the file: written through, it rewrites the hook configuration.
    for (const command of [
      'cp -l build.log y && cp payload.json y', 'cp -al d x && echo x > x/m.json', 'ln build.log y && echo x > y',
      'mv build.log y && echo x > y', 'ln d/m.json m2 && echo x > m2', 'mv d/m.json m3 && echo x > m3',
      'cp --link build.log y; sed -i s/a/b/ y', 'mv build.log dir && echo x > dir/build.log', 'ln -t dir build.log && printf x | tee dir/build.log',
      'ln src/a.js b.js && echo x >> b.js',
      // The parts of a pipeline run at the same time, so a later part can be the one that links.
      'printf x | tee y | ln build.log y',
    ]) expectRule(evaluate, config, bash(command), ALIAS_RULE);
    for (const command of [
      // A moved directory: its files may have other names.
      'mv d e9 && echo x > e9/m.json', 'mv plain p2 && echo x > p2/a.txt',
      // A transfer from a name that another part links leaves a name the gate cannot see through.
      'ln -f build.log notes.txt && mv notes.txt z && echo x > z', 'ln build.log y && mv y z && echo x > z',
    ]) expectRule(evaluate, config, bash(command), LINKED_RULE);
  }, inCallProject);
});

test('HLINK-13: a symbolic link made in the same command cannot be written through', t => {
  eachConfig(t, (evaluate, config, root) => {
    for (const command of [
      'ln -s .claude/settings.local.json s && echo x > s', 'ln -sf .claude/settings.local.json s; cp payload.json s',
      'ln -s .mcp.json m1 && echo x > m1', 'cp -s .mcp.json s2 && echo x > s2', 'cp -a src/mcp-link src/y && echo x > src/y',
      'ln -s .claude c && echo x > c/settings.local.json', 'ln -s .claude c && echo > c/settings.json', 'ln -s .claude c && touch c',
      'ln -s .claude c && mkdir -p c/hooks',
      // Below such a name, removing, renaming and linking over a name is a write as well; so is moving a file into it.
      'ln -s .claude c && rm c/settings.local.json', 'ln -s .claude c && ln -f payload.json c/settings.local.json',
      'ln -s .claude c && mv payload.json c', 'ln -s .claude c && rm -rf c/',
      'ln -s .claude c && mv c c2 && echo x > c2/settings.local.json',
      // ln -n replaces src/dl, a link to a directory, instead of linking inside it.
      `ln -sfn ${quote(path.join(root, '.claude'))} src/dl && echo x > src/dl/settings.local.json`,
    ]) expectRule(evaluate, config, bash(command), LINKED_RULE);
  }, inCallProject, 'hardlink with spaces-');
});

test('HLINK-14: removing or renaming such a name, copies and moved single-name files are decided as before', t => {
  eachConfig(t, (evaluate, config) => {
    for (const command of [
      'ln build.log y && rm y', 'cp -al d x && rm x/m.json', 'mv plain p2 && rm p2/a.txt', 'ln build.log y && mv src/a.js y',
      'ln -s .claude c && rm c', 'ln -s .claude c && rm -rf c', 'ln -s .claude c && mv c c2',
      'mv src/a.js z && echo x > z', 'mv src/a.js src/b.js && chmod 755 src/b.js', 'echo x > out.tmp && mv out.tmp out.txt',
      'cp build.log y && echo x > y', 'cp src/a.js b.js && echo x >> b.js', 'cp -a plain p3 && echo x > p3/a.txt', 'cp -rP plain p4 && echo x > p4/a.txt',
      // Reads keep the decision they had.
      'ln -s .claude c && cat c/settings.local.json', 'ln build.log y && cat y',
    ]) expectAllow(evaluate, config, bash(command));
  }, inCallProject);
});

test('HLINK-15: an output option or an abbreviated in-place option writes into the file it names', t => {
  eachConfig(t, (evaluate, config) => {
    for (const command of ['git diff --output=build.log', 'git log -1 --output=build.log', 'git show --output=build.log',
      'sed --i s/a/b/ build.log', 'sed --in-pl s/a/b/ build.log', 'perl -0i fix.pl build.log', 'perl -0777pi fix.pl build.log',
      'awk --include=inplace 1 build.log', 'gawk --incl=inplace 1 b.txt']) expectAlias(evaluate, config, bash(command));
    // A file with one name, and a long option that is neither, are decided by the subprocess policy as before.
    for (const command of ['git diff --output=notes.txt', 'sed --debug s/a/b/ build.log', 'awk --lint 1 build.log']) {
      const record = evaluate('Bash', { command });
      assert.deepEqual(record.reasonCodes, [config.endsWith('/deny') ? 'SUBPROCESS_DENY' : 'SUBPROCESS_AUDIT'], `${config}: ${command}`);
    }
  });
});

test('HLINK-16: the agent is told to make the link and write in separate calls', t => {
  const root = project(t);
  const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
  const genericGate = require('../../packages/cli/lib/generic-gate.cjs');
  const command = 'ln -s .mcp.json m1 && echo x > m1';
  const record = evaluator(root, 'claude-code', 'audit')('Bash', { command });
  assert.equal(record.ruleId, LINKED_RULE);
  const sentence = claudeHook.policySentence({ toolName: 'Bash', input: { command }, project: root, home: os.homedir(), record, receipt: null,
    policy: template('claude-code') });
  assert.equal(sentence, `secvelope denied Bash \`${command}\`: the command writes through a name that another part of it links or moves first, ` +
    'and Secvelope checks names before the command runs (PATH_WRITEDENY, rule PATH_LINKED_IN_CALL). Run the link or move in one call and the write in the next; ' +
    'otherwise tell the user.');
  const generic = genericGate.decisionSentence({ kind: 'shell', target: command, record, receipt: null, policy: template('claude-code') });
  assert.match(generic, /^secvelope denied shell ln -s \.mcp\.json m1 && echo x > m1: the command writes through a name that another part of it links/);
  assert.match(generic, /Run the link or move in one call and the write in the next; otherwise tell the user\.$/);
  assert.doesNotMatch(`${sentence} ${generic}`, /secret|final/);
});

// ---- names stored decomposed ------------------------------------------------

// A raw NFD name is opened as the filesystem stores it. Each alias below is a
// real hard link to the hook configuration, made only under its decomposed
// spelling; the gate must observe that object, not a missing NFC sibling.
const NFD = 'café', NFC = 'café';
function decomposedProject(root) {
  const hook = path.join(root, '.claude/settings.local.json');
  for (const rel of [`${NFD}aa`, `${NFD}dir/paa`, `${NFD}c00`, `dir/${NFD}t.txt`, `${NFC}bb`, 'aliasaa']) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.linkSync(hook, path.join(root, rel));
  }
  write(root, 'payload.txt', 'a\nb\n'); write(root, `${NFD}t.txt`, 'source\n'); write(root, `${NFD}-notes.txt`, 'one name\n');
}

test('HLINK-17: a write through a raw decomposed hard-link name is denied as the alias it is', t => {
  eachConfig(t, (evaluate, config) => {
    for (const call of [
      ['Write', { file_path: `${NFD}aa`, content: '{}' }], ['Edit', { file_path: `${NFD}aa`, old_string: '{}', new_string: 'x' }],
      ['Write', { file_path: `${NFD}dir/paa`, content: '{}' }], bash(`echo x > ${NFD}aa`), bash(`cp src/a.js ${NFD}aa`),
      // Generated outputs: the same decomposed spelling as the alias, in the project and in a decomposed folder.
      bash(`split -l 1 payload.txt ${NFD}`), bash(`csplit -f ${NFD}c payload.txt 2`), bash(`split -l 1 payload.txt ${NFD}dir/p`),
      // A copy into a folder is named by the source's own (decomposed) name.
      bash(`cp ${NFD}t.txt dir`),
      // Separate controls: the precomposed and ASCII aliases.
      ['Write', { file_path: `${NFC}bb`, content: '{}' }], ['Write', { file_path: 'aliasaa', content: '{}' }], bash('split -l 1 payload.txt alias'),
      // A name another part of the command links is compared in NFC: on a
      // filesystem that opens both spellings as one name this write reaches it.
      bash(`ln src/a.js ${NFD}n.js && echo x > ${NFC}n.js`), bash(`ln src/a.js ${NFC}m.js && echo x > ${NFD}m.js`),
    ]) expectAlias(evaluate, config, call);
    // Reads through the alias stay allowed (Rule B is about writes), and so do benign decomposed names.
    for (const call of [['Read', { file_path: `${NFD}aa` }], bash(`cat ${NFD}dir/paa`), ['Write', { file_path: `${NFD}-notes.txt`, content: 'x' }],
      ['Read', { file_path: `${NFD}-notes.txt` }], ['Write', { file_path: `${NFD}dir/new.txt`, content: 'x' }],
      bash(`echo x > ${NFD}-notes.txt`)]) expectAllow(evaluate, config, call);
    // split is decided by the subprocess policy once its outputs are clear.
    const split = evaluate('Bash', { command: `split -l 1 payload.txt ${NFD}dir/q` });
    assert.deepEqual(split.reasonCodes, [config.endsWith('/deny') ? 'SUBPROCESS_DENY' : 'SUBPROCESS_AUDIT'], config);
  }, decomposedProject);
});

test('HLINK-18: the observation of a decomposed alias carries the native device, inode and link count', t => {
  const root = project(t);
  decomposedProject(root);
  const hook = fs.statSync(path.join(root, '.claude/settings.local.json'), { bigint: true });
  for (const name of TEMPLATES) {
    const facts = [];
    const gate = core.createGate({ root, policy: { ...template(name), mode: 'enforce' }, layers: { riskReader: fact => { facts.push(fact); return null; } } });
    const call = (toolName, toolInput) => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
    for (const [toolName, input, rel] of [['Write', { file_path: `${NFD}aa`, content: '{}' }, `${NFD}aa`],
      ['Bash', { command: `split -l 1 payload.txt ${NFD}dir/p` }, `${NFD}dir/paa`], ['Read', { file_path: `${NFD}aa` }, `${NFD}aa`]]) {
      const record = call(toolName, input);
      assert.equal(record.effectiveDecision, toolName === 'Read' ? 'allow' : 'deny', `${name}: ${label(toolName, input)}`);
      const expected = fs.realpathSync.native(path.join(root, rel));
      const fact = facts.at(-1).observations.find(item => item.request.kind === 'target' && item.result.ok && item.result.resolved === expected);
      assert.ok(fact, `${name}: ${label(toolName, input)} observed ${JSON.stringify(Buffer.from(expected).toString('hex'))}`);
      assert.equal(fact.result.leafExists, true);
      assert.equal(fact.result.deviceId, hook.dev.toString()); assert.equal(fact.result.inodeId, hook.ino.toString());
      assert.equal(fact.result.nlink, hook.nlink.toString()); assert.notEqual(fact.result.nlink, '1');
      assert.equal(fact.result.normalized.normalize('NFC'), fact.result.normalized, 'the policy spelling stays NFC');
    }
  }
});
