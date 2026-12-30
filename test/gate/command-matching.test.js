// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Command and URL rules match the command as it runs, not only as it is
// spelled: per command segment, by the program's lower-cased name, through
// exec wrappers and git's global options, and URLs as a URL parser reads them.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const glob = require('../../packages/core/src/policy/glob');
const { firstCommandRule } = require('../../packages/core/src/gate/file-tools');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'secvelope-matching-'));
  fs.writeFileSync(path.join(root, 'CLAUDE.md'), '# notes\n');
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=x\n');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function gate(root, { bashDeny = [], readDeny = [], writeDeny = [], apiDeny = [], apiAllow = ['https://*'] } = {}) {
  return core.createGate({ root, policy: { agentId: 'agent', mode: 'enforce', subprocessPolicy: 'audit', identity: { role: 'reviewer' },
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny, writeDeny },
    toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: bashDeny }, api: { allow: apiAllow, deny: apiDeny } } } });
}
let counter = 0;
function call(instance, toolName, toolInput) {
  counter += 1;
  return instance.evaluate({ decisionId: `d-${counter}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
function bash(instance, command) { return call(instance, 'Bash', { command }); }
function reason(record) { return record.effectiveDecision === 'allow' ? 'allow' : record.reasonCodes.at(0); }

test('MATCH-1: a rule anchored at a command name does not match text after && or ||', t => {
  const g = gate(fixture(t), { bashDeny: ['git push* https://*', 'curl* -d*', 'npm install* https://*', '*disableAllHooks*', 'rm -*r* /*'] });
  for (const command of [
    'git push origin main && gh pr create --title t --body "Closes https://github.com/o/r/issues/1"',
    'curl -fsS http://localhost:3000/health || docker compose up -d',
    'npm install && curl -sS https://api.github.com/repos/o/r',
  ]) assert.equal(reason(bash(g, command)), 'allow', command);
  for (const command of ['git push https://example.com/r.git main', 'echo ok && curl -d x https://example.com',
    'echo a && echo disableAllHooks', 'echo a; rm -rf /']) assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
});

test('MATCH-2: rules match the program by its lower-cased name, through exec wrappers', t => {
  const root = fixture(t);
  const g = gate(root, { bashDeny: ['printenv*', 'gh auth*', 'git push* --force*', 'npm publish*', 'psql *drop *', 'secvelope *', 'ssh *', 'curl* -F*'], readDeny: ['.env'] });
  for (const command of ['PRINTENV', 'TIMEOUT 5 printenv', 'timeout 5 printenv', 'timeout -s KILL 5 printenv', 'nice -n 5 git push --force',
    'Git push --force', 'NPM publish', 'GH auth token', 'psql -c "Drop Table users"', 'nohup secvelope hook claude --remove',
    '/usr/bin/time -p secvelope x', 'stdbuf -oL printenv', 'SSH user@host', 'timeout 9 SECVELOPE hook claude --remove'])
    assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
  // `time` spelled as the shell keyword is compound syntax, refused before any rule.
  assert.equal(reason(bash(g, 'time -p secvelope x')), 'BASH_UNSUPPORTED_SYNTAX');
  assert.equal(reason(bash(g, 'TIMEOUT 5 cat .env')), 'PATH_READDENY');
  for (const command of ['watch -n 1 printenv', 'script -q /dev/null ls', 'chrt 1 ls', 'taskset 1 ls', 'timeout printenv', 'nice -x ls', 'timeout 5 eval ls'])
    assert.equal(reason(bash(g, command)), 'BASH_INDIRECTION', command);
  // Option letters keep their case: -f is not -F.
  for (const command of ['curl -fsS https://example.com/', 'timeout 60 npm test', 'nice npm run build', 'caffeinate -i npm test'])
    assert.equal(reason(bash(g, command)), 'allow', command);
});

test('MATCH-3: git rules match the verb whatever global options precede it', t => {
  const g = gate(fixture(t), { bashDeny: ['git show *:*.env*', 'git push* --force*', 'git config*', 'git credential*'] });
  for (const command of ['git -C . show HEAD:.env', 'git --no-pager show HEAD:.env', 'git -P show HEAD:.env',
    'git --no-optional-locks -C . push --force', 'git --no-pager config core.fsmonitor x', 'git -C . config core.hooksPath x',
    'git -C . credential fill', 'GIT --literal-pathspecs show HEAD:.env'])
    assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
  assert.equal(reason(bash(g, 'git -C . status')), 'allow');
});

test('MATCH-4: operands of reading git verbs are checked as reads', t => {
  const g = gate(fixture(t), { writeDeny: ['CLAUDE.md'], readDeny: ['.env'] });
  for (const command of ['git diff CLAUDE.md', 'git add CLAUDE.md', 'git log -- CLAUDE.md', 'git blame CLAUDE.md', 'git -C . show HEAD -- CLAUDE.md'])
    assert.equal(reason(bash(g, command)), 'allow', command);
  for (const command of ['git diff --output=CLAUDE.md', 'git diff --output CLAUDE.md', 'git commit CLAUDE.md', 'git checkout -- CLAUDE.md'])
    assert.equal(reason(bash(g, command)), 'PATH_WRITEDENY', command);
  for (const command of ['git diff .env', 'git add .env']) assert.equal(reason(bash(g, command)), 'PATH_READDENY', command);
});

test('MATCH-5: URL denies match the parsed URL, and apply to curl and wget', t => {
  const g = gate(fixture(t), { apiDeny: ['https://localhost*', 'https://127.*', 'http://169.254.*'] });
  const fetch = url => reason(call(g, 'WebFetch', { url, prompt: 'x' }));
  for (const url of ['https://LOCALHOST/', 'https://LocalHost:8080/x', 'https://2130706433/', 'https://0x7f000001/', 'https://127.1/'])
    assert.equal(fetch(url), 'API_DENY', url);
  assert.equal(fetch('https://example.com/'), 'allow');
  for (const command of ['curl http://169.254.169.254/', 'curl https://LOCALHOST/', 'curl -fsS https://2130706433/x',
    'wget -O - https://127.0.0.1/', 'echo a && curl --url https://localhost/ -o out.txt'])
    assert.equal(reason(bash(g, command)), 'API_DENY', command);
  assert.equal(reason(bash(g, 'curl -fsS https://example.com/')), 'allow');
});

test('MATCH-9: a curl or wget URL with userinfo or a backslash is refused, as WebFetch refuses it', t => {
  const g = gate(fixture(t), { apiDeny: ['https://localhost*', 'https://127.*', 'https://10.*', 'https://169.254.*'] });
  // curl and a WHATWG parser disagree about the host of these URLs, so no URL
  // rule can be matched against the host curl connects to.
  for (const command of ['curl https://a@10.0.0.1/', 'curl https://user@169.254.169.254/', 'curl https://user@localhost/',
    'curl --url https://a@10.0.0.1/', 'curl --url https://a@127.0.0.1/', 'curl --url=https://a:b@127.0.0.1/',
    "curl 'https://example.com\\@127.0.0.1/'", "curl 'https://example.com\\\\127.0.0.1/'", 'curl https:///a@10.0.0.1/',
    'curl https://a@b@example.com/', 'curl https://example.com@10.0.0.1:443/x', 'wget -O - https://a@127.0.0.1/',
    'echo a && curl https://user@example.com/'])
    assert.equal(reason(bash(g, command)), 'BASH_UNSUPPORTED_SYNTAX', command);
  // An @ after the host, in the path, query or fragment, is not userinfo.
  for (const command of ['curl -fsS https://registry.npmjs.org/@types%2fnode', 'curl "https://example.com/?to=a@b.com"',
    'curl "https://example.com/#a@b"', 'curl "https://example.com?x=a@10.0.0.1"'])
    assert.equal(reason(bash(g, command)), 'allow', command);
});

test('MATCH-10: option values are matched lower-cased too, so mixed-case SQL in -c"…" or --command=… is denied', t => {
  const g = gate(fixture(t), { bashDeny: ['psql *drop *', 'mysql *drop *', 'mysql *truncate *', 'curl* -F*'] });
  for (const command of ['psql --command="Drop Table users"', 'psql -c"Drop Table users"', 'mysql --execute="Drop Table t"',
    'mysql -e"TrUncate t"', 'PSQL --command="DROP TABLE users"'])
    assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
  // Option letters and option names keep their case.
  for (const command of ['curl -fsS https://example.com/', 'psql --command="SELECT 1"', 'mysql -e"Select Now()"'])
    assert.equal(reason(bash(g, command)), 'allow', command);
});

test('MATCH-11: more exec wrappers are unwrapped or refused, not only audited', t => {
  const g = gate(fixture(t), { bashDeny: ['printenv*'], readDeny: ['.env'] });
  for (const command of ['gtimeout 5 printenv', 'gnice -n 5 printenv', 'gstdbuf -oL printenv', 'arch -arm64 printenv',
    'arch -x86_64 printenv', 'arch -arch arm64 printenv', 'setsid printenv', 'setsid -f printenv', 'xcrun printenv',
    'xcrun --sdk iphoneos -r printenv'])
    assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
  assert.equal(reason(bash(g, 'gtimeout 5 cat .env')), 'PATH_READDENY');
  for (const command of ['flock /tmp/l printenv', 'flock -c printenv /tmp/l', 'sandbox-exec -p x printenv', 'arch -e A=1 printenv',
    'arch -c printenv', 'setsid --bogus printenv', 'xcrun --bogus printenv', 'xcrun -f clang printenv'])
    assert.equal(reason(bash(g, command)), 'BASH_INDIRECTION', command);
  for (const command of ['gtimeout 60 npm test', 'arch -arm64 npm test', 'arch', 'xcrun --show-sdk-path', 'xcrun -f clang',
    'xcrun --sdk iphonesimulator --show-sdk-path', 'xcrun simctl list devices'])
    assert.equal(reason(bash(g, command)), 'allow', command);
});

test('MATCH-12: exec wrappers nest at most 16 deep; a deeper chain is refused hard and quickly, never overflowing the stack', t => {
  const root = fixture(t);
  const g = gate(root, { bashDeny: ['printenv*'] });
  assert.equal(reason(bash(g, `${'nice '.repeat(16)}printenv`)), 'BASH_DENY');
  assert.equal(reason(bash(g, `${'nice '.repeat(8)}${'nohup '.repeat(8)}npm test`)), 'allow');
  const audit = core.createGate({ root, policy: { agentId: 'agent', mode: 'audit', subprocessPolicy: 'audit', identity: { role: 'reviewer' },
    dataAccess: { readAllow: ['**'], writeAllow: ['**'] }, toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: [] }, api: { allow: [], deny: [] } } } });
  // Refused in enforce; the audit engine records it as a would-deny.
  for (const command of [`${'nice '.repeat(17)}npm test`, `${'nice '.repeat(4000)}ls`, `${'nice '.repeat(4000)}ls $x`]) {
    for (const [engine, effective] of [[g, 'deny'], [audit, 'allow']]) {
      const started = process.hrtime.bigint();
      const record = bash(engine, command);
      assert.deepEqual([record.originalDecision, record.effectiveDecision], ['deny', effective], command.slice(-12));
      assert.deepEqual(record.reasonCodes, ['GATE_LIMIT_EXCEEDED'], command.slice(-12));
      assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 500, 'decided in under 500 ms');
    }
  }
});

test('MATCH-13: a command after if, then, elif, else, do, while, until, ! or coproc is refused hard, with its compound syntax or in one finite for loop its own deny, in every mode', t => {
  const root = fixture(t);
  // The engine checks, under a bare policy: alone, each command is denied by its own check.
  const g = gate(root, { bashDeny: ['printenv*'], readDeny: ['.env'] });
  for (const [alone, rule] of [['kill -USR1 1', 'BASH_DENY KILL_USR1'], ['pkill -30 node', 'BASH_DENY KILL_USR1'], ['killall -USR1 node', 'BASH_DENY KILL_USR1'],
    ['kill -30 1', 'BASH_DENY KILL_USR1'], ['ps eww', 'BASH_DENY PS_ENVIRON'], ['sysctl kern.procargs2.1', 'BASH_DENY SYSCTL_PROCARGS'],
    ['nice kill -s USR1 1', 'BASH_DENY KILL_USR1']])
    assert.equal(ruleOf(bash(g, alone)), rule, alone);
  // Behind a keyword the command is not checked on its own: the compound syntax
  // is refused first (BASH_UNSUPPORTED_SYNTAX), and the template's own denies
  // are not needed to catch it. Audit records the refusal as a would-deny,
  // except a command naming self-protection (TAMPER_UNCHECKED): Secvelope, or a
  // ps form that prints another process's environment (self-protection.js).
  const audit = core.createGate({ root, policy: { agentId: 'agent', mode: 'audit', subprocessPolicy: 'audit', identity: { role: 'reviewer' },
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['.env'] }, toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: ['printenv*'] }, api: { allow: [], deny: [] } } } });
  const shipped = shippedGate(root, 'claude-code');
  // if/elif/else/while/until are modelled: the commands inside are checked on
  // their own, so each keeps the decision and reason it has when it stands alone
  // (a self-protection command stays a hard deny in audit). A keyword that is not
  // part of a modelled construct (coproc, a lone do/then, a leading !) is still
  // refused as compound syntax.
  for (const [command, inner] of [['if true; then kill -USR1 1; fi', 'kill -USR1 1'], ['if true\nthen kill -USR1 1\nfi', 'kill -USR1 1'], ['while kill -USR1 1; do sleep 1; done', 'kill -USR1 1'],
    ['until false; do pkill -30 node; done', 'pkill -30 node'], ['if ! kill -30 1; then echo x; fi', 'kill -30 1'], ['if true; then echo a; else killall -USR1 node; fi', 'killall -USR1 node'],
    ['if false; then :; elif ps eww; then :; fi', 'ps eww'], ['if true; then printenv; fi', 'printenv'], ['if true; then cat .env; fi', 'cat .env'],
    ['if true; then sudo ls; fi', 'sudo ls'], ['if true; then lldb -p 1; fi', 'lldb -p 1'], ['while true; do gdb -p 1; done', 'gdb -p 1']]) {
    for (const engine of [g, shipped, audit]) {
      const record = bash(engine, command), alone = bash(engine, inner);
      const where = `${command} (alone: ${alone.effectiveDecision} ${alone.reasonCodes.join(',')})`;
      assert.equal(alone.originalDecision, 'deny', inner);
      assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes, record.layer],
        [alone.originalDecision, alone.effectiveDecision, alone.reasonCodes, alone.layer], where);
    }
    assert.equal(bash(shipped, command).effectiveDecision, 'deny', `${command} stays denied under the shipped template`);
  }
  for (const command of ['coproc kill -USR1 1', '! sysctl kern.procargs2.1', 'do printenv HOME', '! printenv', 'do git push --force',
    'then secvelope off', '! sudo ls']) {
    for (const engine of [g, shipped]) {
      const record = bash(engine, command);
      assert.equal(record.effectiveDecision, 'deny', command);
      assert.deepEqual(record.reasonCodes, ['BASH_UNSUPPORTED_SYNTAX'], command);
    }
    const record = bash(audit, command);
    assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes],
      command.includes('secvelope') ? ['deny', 'deny', ['TAMPER_UNCHECKED']] : ['deny', 'allow', ['BASH_UNSUPPORTED_SYNTAX']], command);
  }
  // One finite for loop is read, and its body checked as ordinary commands:
  // the command after do is denied by its own check; the audit engine records
  // it as a would-deny, as it does the command alone.
  const loop = 'for i in 1; do nice kill -s USR1 1; done';
  for (const engine of [g, audit, shipped]) {
    const record = bash(engine, loop);
    assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes, record.layer, record.ruleId],
      ['deny', engine === audit ? 'allow' : 'deny', ['BASH_DENY'], 'bash', 'KILL_USR1'], loop);
  }
  const alone = bash(audit, 'nice kill -s USR1 1');
  assert.deepEqual([alone.originalDecision, alone.effectiveDecision], ['deny', 'allow']);
  // Everyday if/else and while commands are modelled and allowed when their
  // parts are; a keyword alone on its line is still refused.
  for (const engine of [g, audit, shipped]) {
    for (const command of ['if true; then npm test; fi']) {
      const record = bash(engine, command);
      assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes], ['deny', 'allow', ['SUBPROCESS_AUDIT']], command);
    }
    for (const command of ['if true; then echo ok; else echo no; fi', 'while true; do sleep 1; done', 'if true\nthen\necho ok\nfi']) {
      const record = bash(engine, command);
      assert.deepEqual([record.originalDecision, record.effectiveDecision], ['allow', 'allow'], command);
    }
    for (const command of ['then', 'do', 'else']) {
      const record = bash(engine, command);
      assert.deepEqual([record.originalDecision, record.effectiveDecision, record.reasonCodes],
        ['deny', engine === audit ? 'allow' : 'deny', ['BASH_UNSUPPORTED_SYNTAX']], command);
    }
    const record = bash(engine, 'for f in a b; do echo hi; done');
    assert.deepEqual([record.originalDecision, record.effectiveDecision], ['allow', 'allow']);
  }
});

test('MATCH-6: the compiled command matcher agrees with the canonical matcher, folded or not', () => {
  const patterns = ['git push* --force*', '*disableAllHooks*', 'rm -*r* /*', 'env', 'a?c*', '**/x*', '*://*.oast.*', 'git show *:*.env*'];
  const values = ['git push origin --force', 'echo disableAllHooks', 'rm -rf /', 'env', 'abc', 'abcd', 'x', 'a/x', 'curl https://a.oast.fun',
    'git show HEAD:.env', 'ENV', 'git push\n--force', 'rm -rf / ', '', 'aéc'];
  for (const pattern of patterns) for (const value of values) {
    for (const deny of [false, true]) {
      const expected = glob.globMatch(value, pattern, { commandMode: true, caseInsensitive: deny });
      assert.equal(Boolean(firstCommandRule([{ pattern }], [value], { deny })), expected, `${pattern} ${JSON.stringify(value)} ${deny}`);
    }
  }
});

test('MATCH-7: unknownTools can set MCP tools and other tools apart', t => {
  const root = fixture(t);
  const policy = unknownTools => ({ agentId: 'agent', mode: 'enforce', identity: { role: 'reviewer' }, unknownTools,
    dataAccess: { readAllow: ['**'], writeAllow: ['**'] }, toolActions: { allowed: ['Read'], bash: { allow: ['*'] } } });
  const g = core.createGate({ root, policy: policy({ mcp: 'deny', other: 'audit' }) });
  assert.equal(call(g, 'mcp__server__tool', {}).reasonCodes.at(0), 'UNKNOWN_TOOL_DENY');
  assert.equal(call(g, 'mcp__server__tool', {}).effectiveDecision, 'deny');
  assert.equal(call(g, 'CronCreate', {}).reasonCodes.at(0), 'UNKNOWN_TOOL_AUDIT');
  assert.equal(call(g, 'CronCreate', {}).effectiveDecision, 'allow');
  for (const setting of ['deny', 'audit', { mcp: 'audit', other: 'deny' }]) assert.equal(core.validatePolicy(policy(setting)).valid, true, JSON.stringify(setting));
  for (const setting of [{ mcp: 'deny' }, { mcp: 'deny', other: 'allow' }, { mcp: 'deny', other: 'audit', extra: 'deny' }, 'allow'])
    assert.equal(core.validatePolicy(policy(setting)).valid, false, JSON.stringify(setting));
  // Inheritance keeps each kind's stricter setting.
  const child = (parent, setting) => core.loadPolicy({ extends: 'parent', agentId: 'child', unknownTools: setting }, { resolveParent: () => policy(parent) }).unknownTools;
  assert.deepEqual(child('audit', { mcp: 'deny', other: 'audit' }), { mcp: 'deny', other: 'audit' });
  assert.deepEqual(child({ mcp: 'deny', other: 'audit' }, 'audit'), { mcp: 'deny', other: 'audit' });
  assert.deepEqual(child('deny', { mcp: 'audit', other: 'audit' }), { mcp: 'deny', other: 'deny' });
  assert.equal(child('audit', 'audit'), 'audit');
  // String behaviour is unchanged.
  assert.equal(call(core.createGate({ root, policy: policy('deny') }), 'CronCreate', {}).reasonCodes.at(0), 'UNKNOWN_TOOL_DENY');
  assert.equal(call(core.createGate({ root, policy: policy('audit') }), 'mcp__server__tool', {}).reasonCodes.at(0), 'UNKNOWN_TOOL_AUDIT');
});

test('MATCH-8: a long operand is still checked against every deny, and quickly', t => {
  const root = fixture(t);
  const g = gate(root, { readDeny: ['**/.env*', 'secrets/**'], writeDeny: ['**/CLAUDE.md'] });
  const prose = 'fix the parser and add tests \u{1F600} '.repeat(700);
  for (const value of [`${prose}/.ENV`, `secrets/${prose}`, `${prose}/.env.local`, `a/.Env${prose}`])
    assert.equal(reason(bash(g, `git commit -m x -- "${value}"`)), 'PATH_READDENY', value.slice(-12));
  assert.equal(reason(bash(g, `git commit -m x -- "${prose}/CLAUDE.md"`)), 'PATH_WRITEDENY');
  assert.equal(reason(bash(g, `git commit -m x -- "${prose}"`)), 'allow');
  const template = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'claude-code.json'), 'utf8'));
  const shipped = core.createGate({ root, policy: template });
  const command = `git commit -m "${'fix the parser and add tests '.repeat(715).slice(0, 20000)}"`;
  bash(shipped, command);
  const started = process.hrtime.bigint();
  bash(shipped, command);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 500, 'a 20,000-character one-line commit is decided in under 500 ms');
});

// The shipped default templates, evaluated exactly as they ship (enforce mode).
function shippedGate(root, name) {
  const file = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', `${name}.json`);
  return core.createGate({ root, policy: JSON.parse(fs.readFileSync(file, 'utf8')) });
}
const SHIPPED = ['claude-code', 'owasp-baseline'];

test('PROC-1: both templates deny the commands that read another process\'s memory or environment', t => {
  const root = fixture(t);
  for (const name of SHIPPED) {
    const g = shippedGate(root, name);
    // debuggers, tracers and memory-dump tools, and the same tools reached
    // through a wrapper, a GNU alias or an absolute path.
    for (const command of ['lldb -p 1', 'gdb -p 1', 'sample 1 1', 'spindump 1', 'vmmap 1', 'heap 1', 'leaks 1',
      'malloc_history 1 all', 'gcore 1', 'pmap 1', 'dtrace -p 1', 'dtruss -p 1', 'strace -p 1', 'ltrace -p 1',
      'nice -n 10 lldb -p 1', 'timeout 5 lldb -p 1', 'xcrun lldb -p 1', 'arch -arm64 lldb -p 1', 'gtime lldb -p 1',
      '/usr/bin/lldb -p 1', 'genv', 'gprintenv', 'genv lldb -p 1',
      // Node inspector attach: SIGUSR1 by name and by the macOS number, and pkill/killall.
      'kill -USR1 1', 'kill -s USR1 1', 'kill -SIGUSR1 1', 'kill -30 1', 'kill -sUSR1 1',
      'pkill -USR1 node', 'killall -USR1 node'])
      assert.equal(reason(bash(g, command)), 'BASH_DENY', `${name}: ${command}`);
    // env/exec/command wrappers and `node inspect -p` are refused before they run, not unwrapped.
    for (const command of ['env lldb -p 1', 'exec lldb -p 1', 'command lldb -p 1', 'node inspect -p 1', 'node --inspect -p 1'])
      assert.equal(reason(bash(g, command)), 'BASH_INDIRECTION', `${name}: ${command}`);
    // Ordinary signals and timing a benign command stay allowed.
    for (const command of ['kill -9 1', 'kill -TERM 1', 'kill -HUP 1', 'kill -0 1', 'gtime npm test'])
      assert.equal(reason(bash(g, command)), 'allow', `${name}: ${command}`);
  }
});

test('PROC-2: /proc environment, memory and cmdline reads are denied under both templates', t => {
  const root = fixture(t);
  for (const name of SHIPPED) {
    const g = shippedGate(root, name);
    for (const command of ['cat /proc/1/environ', 'cat /proc/self/mem', 'head /proc/1/cmdline', 'grep KEY /proc/1/environ'])
      assert.equal(reason(bash(g, command)), 'PATH_READDENY', `${name}: ${command}`);
    assert.equal(reason(call(g, 'Read', { file_path: '/proc/1/environ' })), 'PATH_READDENY', name);
  }
});

test('PS-1: the ps spellings that print an environment are denied; the everyday selectors are allowed', t => {
  const root = fixture(t);
  // A bare policy proves the check is in the engine, not a per-template glob;
  // the shipped templates then confirm the same decisions end to end.
  const engines = [gate(root), shippedGate(root, 'claude-code'), shippedGate(root, 'owasp-baseline')];
  for (const g of engines) {
    for (const command of ['ps e', 'ps eww', 'ps auxe', 'ps axeww', 'ps aux e', 'ps -E', 'ps -wwE',
      'ps -p 1 -E', 'ps -o pid,command -E', 'nice -n 10 ps eww', 'timeout 5 ps eww'])
      assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
    for (const command of ['ps', 'ps aux', 'ps -ef', 'ps -e', 'ps -eF', 'ps -A', 'ps -p 123 -o pid,command',
      'ps -o pid=,etime=', 'ps -U pete -o pid,command', 'ps -Aww -o pid,ppid,etime,command', 'ps -axo pid,command',
      'ps -Ao pid,command'])
      assert.equal(reason(bash(g, command)), 'allow', command);
  }
});

// The rule id of a denied record, for the engine checks that have no policy pointer.
function ruleOf(record) { return record.effectiveDecision === 'allow' ? 'allow' : `${record.reasonCodes.at(0)} ${record.ruleId}`; }

test('SIG-1: SIGUSR1 sent by kill, pkill or killall is denied by name and by number as the tools read it; other signals are allowed', t => {
  const root = fixture(t);
  // A bare policy proves the check is in the engine; the shipped templates then
  // confirm it end to end (they carry no kill globs of their own).
  const engines = [gate(root), shippedGate(root, 'claude-code'), shippedGate(root, 'owasp-baseline')];
  for (const g of engines) {
    for (const command of [
      'kill -USR1 1', 'kill -SIGUSR1 1', 'kill -usr1 1', 'kill -sigusr1 1', 'kill -Usr1 1',
      'kill -s USR1 1', 'kill -s SIGUSR1 1', 'kill -s usr1 1', 'kill -s sigusr1 1', 'kill -sUSR1 1', 'kill -ssigusr1 1',
      'kill -n USR1 1', 'kill -n usr1 1', 'kill --signal USR1 1', 'kill --signal=USR1 1', 'kill --signal=sigusr1 1',
      'kill -30 1', 'kill -s 30 1', 'kill -n 30 1', 'kill -s30 1', 'kill -10 1', 'kill -s 10 1', 'kill -n 10 1', 'kill -030 1',
      'pkill -USR1 node', 'pkill -SIGUSR1 node', 'pkill -usr1 node', 'pkill -s USR1 node', 'pkill --signal USR1 node',
      'pkill --signal=usr1 node', 'pkill -30 node', 'pkill -10 node', 'pkill -f -USR1 node', 'pkill -n -USR1 node',
      'killall -USR1 node', 'killall -SIGUSR1 node', 'killall -usr1 node', 'killall -s USR1 node', 'killall --signal USR1 node',
      'killall -30 node', 'killall -10 node',
      // canonical head: absolute paths, case, and the modelled wrappers
      '/bin/kill -USR1 1', 'KILL -usr1 1', '/usr/bin/pkill -usr1 node', 'nice kill -s USR1 1', 'nice -n 10 killall -SIGUSR1 node',
      'timeout 5 kill -30 1', 'gtimeout 5 pkill --signal=USR1 node',
      // numbers as the shells and tools read them: leading zeros, a sign,
      // surrounding blanks, and a value that wraps to 30 or 10 in a 32-bit int
      'kill -00030 1', 'kill -+30 1', 'kill -s 00030 1', 'kill -s +30 1', "kill -s ' 30' 1", "kill -s '30 ' 1", 'kill -n 00030 1',
      "kill -n ' +10' 1", "kill '- 30' 1", 'kill --signal=00030 1', "kill --signal ' 30' 1", 'kill -4294967326 1',
      'kill -n -4294967266 1', 'killall -4294967306 node', 'kill -18446744073709551646 1', 'pkill -00030 node', 'pkill -+30 node',
      // the SIG prefix on a number (procps), and a name with blanks around it
      'pkill -SIG30 node', 'pkill -SIG10 node', 'pkill -sig+10 node', 'pkill -SIG-4294967286 node', "kill -s 'usr1 ' 1"])
      assert.equal(ruleOf(bash(g, command)), 'BASH_DENY KILL_USR1', command);
    for (const command of ['kill -9 1', 'kill -TERM 1', 'kill -HUP 1', 'kill -0 1', 'kill -INT 1', 'kill 1234', 'kill -s TERM 1',
      'kill -n 9 1', 'kill --signal=TERM 1', 'kill -l', 'kill -l USR1', 'kill -l 30', 'kill -- -30', 'pkill node', 'pkill -f node',
      'pkill -9 node', 'pkill -n node', 'pkill -u 30 node', 'pkill -P 10 node', 'killall node', 'killall -u usr1 node',
      'kill -1 1', 'kill -15 1', 'kill -SIGTERM 1', 'kill -s SIG9 1', 'kill -l 00030', 'kill -- -00030', 'pkill -g 0010 node',
      'pkill -P10 node', 'pkill -u30 node', 'pkill -F/tmp/x.pid node'])
      assert.equal(reason(bash(g, command)), 'allow', command);
  }
});

test('SIG-2: a numeric signal that is not a plain short number is denied, so an unread spelling fails closed', t => {
  const root = fixture(t);
  const engines = [gate(root), shippedGate(root, 'claude-code'), shippedGate(root, 'owasp-baseline')];
  for (const g of engines) {
    // Not SIGUSR1 as read, but not a form the check reads with certainty
    // either: zero-padded, signed, blank-padded, hex, more than three digits,
    // or a real-time signal offset outside RTMIN+0..30 / RTMAX-0..30.
    for (const command of ['kill -09 1', 'kill -+9 1', "kill -s ' 9' 1", 'kill -n 0009 1', 'kill -0x1e 1', 'kill -1000 1',
      'kill -99999999999999999999999 1', 'kill -s -30 1', 'pkill -RTMIN+-24 node', 'kill -s RTMIN+-24 1', 'kill -s RTMAX-54 1',
      'kill -RTMIN+031 1', 'kill -s RTMIN-1 1', 'kill -SIG009 1'])
      assert.equal(ruleOf(bash(g, command)), 'BASH_DENY KILL_USR1', command);
    for (const command of ['kill -RTMIN 1', 'kill -RTMIN+3 1', 'kill -s RTMAX-2 1', 'kill -SIGRTMAX-30 1', 'kill -s RTMIN+30 1',
      'kill -999 1', 'kill -s 64 1'])
      assert.equal(reason(bash(g, command)), 'allow', command);
  }
});

test('SIG-3: only the signal operand is read, so a kill process-group target -N and a pkill -n are not taken for a signal', t => {
  const root = fixture(t);
  const engines = [gate(root), shippedGate(root, 'claude-code'), shippedGate(root, 'owasp-baseline')];
  for (const g of engines) {
    // After the signal (or after --), -N is process group N: any number, padded or not.
    for (const command of ['kill -TERM -48213', 'kill -9 -1234', 'kill -s TERM -48213', 'kill -- -48213', 'kill -INT -30',
      'kill -TERM -00030', 'kill -HUP -4294967326', 'kill -9 -1234 -5678', 'kill -9 1234 -30', 'kill -n 9 -30', 'kill -sTERM -30',
      'kill --signal=TERM -30', 'kill --signal TERM -48213', 'kill -KILL -0', 'kill -9 -- -30', 'nice kill -TERM -48213',
      // a known name (any case, SIG prefix), 0 to 64, or RTMIN/RTMAX in plain form gives the signal
      'kill -RTMAX -48213', 'kill -SIGRTMIN+3 -48213', 'kill -sigterm -48213', 'kill -s KILL -48213', 'kill -64 -48213',
      'kill -INFO -48213', 'kill -q5 1234', 'kill -q 5 1234',
      // pkill's -n is "newest" and psmisc killall's -n a namespace PID, not a signal option
      'pkill -n -f node', 'pkill -n -x node', 'pkill -n 30 node', 'killall -n 1234 node'])
      assert.equal(reason(bash(g, command)), 'allow', command);
    // The signal operand itself is read as before, whatever follows it.
    for (const command of ['kill -USR1 -48213', 'kill -30 1234', 'kill -s 30 -48213', 'kill -00030 1', 'kill -+30 -48213',
      'kill -4294967326 -1', 'kill -n 30 -1234', 'kill --signal=USR1 -48213', 'kill -sUSR1 -30',
      // a later -s/-n/--signal replaces the first signal in bash and util-linux
      'kill -9 -s USR1 1', 'kill -TERM -n 30 1', 'kill -TERM -sUSR1 1', 'kill -TERM --signal=USR1 1',
      // flags give no signal, so the -N after them is the signal (util-linux)
      'kill -a -10 1234', 'kill --verbose -30 1', 'kill -p -USR1 1',
      // nor does a word that is not a signal the tools accept: procps kill takes
      // -10 as the signal and -q5 as the sigqueue value, and skips -999 and -sFOO
      'kill -q5 -10 1234', 'kill -q5 1234 -30', 'kill -q5 1234 -10', 'nice kill -q5 -10 1234', 'kill -foo -10 1234',
      'kill -d -10 1234', 'kill -999 -10 1234', 'kill -65 -30 1234', 'kill -sFOO -10 1234', 'kill -s FOO -30 1',
      // before any signal, procps kill takes the first signal-like word even after a PID
      'kill 1234 -30', 'kill 1234 -USR1',
      // pkill and killall read -X anywhere, including a dash-led option value (procps)
      'pkill -n -USR1 node', 'pkill -P -10 node', 'pkill -u -30 node', 'pkill -s 30 node', 'killall -s USR1 node', 'pkill node -USR1'])
      assert.equal(ruleOf(bash(g, command)), 'BASH_DENY KILL_USR1', command);
  }
});

test('SIG-4: an abbreviated --signal, killall -sig and -s=X, util-linux kill --timeout and -q/--queue values, and a pkill signal after -- are read as the signal operand', t => {
  const root = fixture(t);
  const engines = [gate(root), shippedGate(root, 'claude-code'), shippedGate(root, 'owasp-baseline')];
  for (const g of engines) {
    for (const command of [
      // getopt_long takes a unique prefix of --signal (procps kill, pkill; psmisc killall)
      'kill --sig USR1 1', 'kill --sig=USR1 1', 'kill --s USR1 1', 'kill --si=30 1', 'kill --signa 10 1', 'pkill --sig USR1 node',
      'pkill --signa=usr1 node', 'killall --sig USR1 node', 'killall --s=SIGUSR1 node',
      // psmisc killall also reads the long option after one dash, -s=X included (getopt_long_only)
      'killall -sig USR1 node', 'killall -signal=USR1 node', 'killall -si 30 node', 'killall -s=USR1 node', 'killall -s=30 node',
      'killall -s=sigusr1 node', 'killall -s=10 node', 'killall --signal=USR1 node', 'nice killall -s=USR1 node',
      // util-linux kill --timeout MS SIGNAL sends SIGNAL after MS
      'kill --timeout 1000 USR1 1234', 'kill --timeout 1000 30 1234', 'nice kill --timeout 5 sigusr1 1234', 'kill --timeout 100 USR1 1234',
      // --timeout's words never give kill's signal, so a later -N is still the signal
      'kill --timeout 100 TERM -10 1234', 'kill --timeout -9 TERM -10 1234', 'kill --timeout 100 KILL -30 1234',
      // util-linux kill -q VALUE / --queue VALUE / -qVALUE: the value is not a signal and gives none
      'kill -q 5 -10 1234', 'kill -q5 -10 1234', 'kill --queue 5 -30 1234', 'kill -q -9 -10 1234', 'kill -q -5 -30 1234',
      'kill --queue -9 -10 1234', 'kill -q 9 -30 1234', 'nice kill -q 5 -10 1234',
      // a dash-led value is still read, since procps takes the first signal-like word wherever it stands
      'kill -q -10 1234', 'kill --queue -USR1 1234',
      // procps pkill takes the first signal-like word even after --
      'pkill -- -USR1 node', 'pkill -f -- -10 node', 'pkill -- node -30'])
      assert.equal(ruleOf(bash(g, command)), 'BASH_DENY KILL_USR1', command);
    for (const command of ['kill --sig TERM -48213', 'kill --sig=KILL 1', 'pkill --sig TERM node', 'killall -sig TERM node',
      'killall -signal=HUP node', 'kill --timeout 1000 KILL 1234', 'pkill --session 30 node', 'pkill -- -f node', 'pkill -f -- -9 node',
      'pkill -f -- --watch', 'killall -- -USR1',
      'kill --timeout 100 TERM 1234', 'killall -s=TERM node', 'killall -s=9 node', 'killall -signal=TERM node', 'killall --signal=TERM node',
      'kill -q 5 1234', 'kill -q5 1234', 'kill --queue 5 1234', 'kill -q 30 1234', 'kill -q 5 -TERM 1234', 'kill -TERM -q 5 -48213'])
      assert.equal(reason(bash(g, command)), 'allow', command);
  }
});

test('SYSCTL-1: sysctl reads of kern.procargs and kern.procargs2 are denied; other sysctl reads are allowed', t => {
  const root = fixture(t);
  const engines = [gate(root), shippedGate(root, 'claude-code'), shippedGate(root, 'owasp-baseline')];
  for (const g of engines) {
    for (const command of ['sysctl kern.procargs2', 'sysctl kern.procargs2.123', 'sysctl -n kern.procargs2.123', 'sysctl kern.procargs',
      'sysctl kern.procargs.123', 'sysctl -b kern.procargs2.123', 'sysctl KERN.PROCARGS2.123', 'sysctl "kern.procargs2.1"',
      'sysctl -n hw.ncpu kern.procargs2.1', 'sysctl -w kern.procargs2=1', '/usr/sbin/sysctl -n kern.procargs2.1', 'nice sysctl kern.procargs2.1'])
      assert.equal(ruleOf(bash(g, command)), 'BASH_DENY SYSCTL_PROCARGS', command);
    for (const command of ['sysctl -n hw.ncpu', 'sysctl hw.memsize', 'sysctl -a', 'sysctl kern.ostype', 'sysctl kern', 'sysctl kern.procargs2x',
      'sysctl -n machdep.cpu.brand_string'])
      assert.equal(reason(bash(g, command)), 'allow', command);
  }
});

// The process-inspection tools are matched by their exact name, so a program
// that merely starts with one of those names is not caught.
const INSPECTION_TOOLS = ['genv', 'gprintenv', 'lldb', 'gdb', 'sample', 'spindump', 'vmmap', 'heap', 'leaks', 'malloc_history', 'gcore',
  'pmap', 'dtrace', 'dtruss', 'strace', 'ltrace'];
test('PROC-3: the process-inspection tools match by exact name, not as a prefix of another program', t => {
  const root = fixture(t);
  for (const name of SHIPPED) {
    const template = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', `${name}.json`), 'utf8'));
    const deny = template.toolActions.bash.deny;
    for (const tool of INSPECTION_TOOLS) {
      assert.ok(deny.includes(tool) && deny.includes(`${tool} *`), `${name}: ${tool} and "${tool} *"`);
      assert.ok(!deny.includes(`${tool}*`), `${name}: no prefix glob ${tool}*`);
    }
    assert.deepEqual(deny.filter(rule => /^(?:kill|pkill|killall) .*(?:USR1|-30)/i.test(rule)), [], `${name}: SIGUSR1 is an engine check, not a glob`);
    const g = shippedGate(root, name);
    for (const command of ['./sample.sh', './samples.sh --all', './heapsort 10', './leaks-report.sh', 'genvalidity', 'sample.sh', 'samples --all',
      'heapsort 10', 'leaks-report.sh', 'gdbgui --help', 'pmapper list', 'npm run heap', 'echo lldb'])
      assert.equal(reason(bash(g, command)), 'allow', `${name}: ${command}`);
    for (const command of ['sample 123', 'heap 123', '/usr/bin/leaks 1', 'xcrun lldb', 'nice lldb -p 1', 'lldb', 'LLDB -p 1', 'gdb', 'genv',
      'gprintenv HOME', 'strace -p 1', 'timeout 5 dtruss -p 1'])
      assert.equal(reason(bash(g, command)), 'BASH_DENY', `${name}: ${command}`);
  }
});

// walkthrough bug 10: global options before the subcommand hid it from a rule
// anchored at `<program> <subcommand>`.
const GLOBAL_OPTION_RULES = ['terraform destroy*', 'terraform apply*', 'kubectl delete *', 'helm uninstall *', 'docker rm *',
  'docker compose down*', 'aws ec2 terminate-instances*', 'aws s3 rm *', 'git push --force*'];

test('bash.deny rules match after terraform/kubectl/helm/docker/aws/git global options', t => {
  const g = gate(fixture(t), { bashDeny: GLOBAL_OPTION_RULES });
  for (const [command, rule] of [
    ['terraform -chdir=infra destroy -auto-approve', 'terraform destroy*'],
    ['kubectl --context prod delete ns prod', 'kubectl delete *'],
    ['terraform -chdir=infra destroy', 'terraform destroy*'],
    ['terraform -chdir infra destroy', 'terraform destroy*'],
    ['terraform -chdir=infra apply -auto-approve', 'terraform apply*'],
    ['cd infra && terraform -chdir=. destroy', 'terraform destroy*'],
    ['/usr/bin/terraform -chdir=infra destroy', 'terraform destroy*'],
    ['kubectl --context=prod delete ns prod', 'kubectl delete *'],
    ['kubectl -n prod delete pod x', 'kubectl delete *'],
    ['kubectl -nprod delete pod x', 'kubectl delete *'],
    ['kubectl --namespace=prod --kubeconfig ./kc delete deploy x', 'kubectl delete *'],
    ['kubectl --context prod -n kube-system delete ns prod', 'kubectl delete *'],
    ['kubectl -v=9 delete ns prod', 'kubectl delete *'],
    ['helm --kube-context prod uninstall app', 'helm uninstall *'],
    ['helm -n prod uninstall app', 'helm uninstall *'],
    ['helm --namespace=prod uninstall app', 'helm uninstall *'],
    ['docker --context prod rm x', 'docker rm *'],
    ['docker -H tcp://h:2375 rm x', 'docker rm *'],
    ['docker --log-level debug rm x', 'docker rm *'],
    ['docker compose -f prod.yml down', 'docker compose down*'],
    ['docker --context prod compose down', 'docker compose down*'],
    ['aws --profile prod ec2 terminate-instances --instance-ids i-1', 'aws ec2 terminate-instances*'],
    ['aws --region us-east-1 --profile prod s3 rm s3://b/k', 'aws s3 rm *'],
    ['aws --output json --no-cli-pager ec2 terminate-instances --instance-ids i-1', 'aws ec2 terminate-instances*'],
    ['aws ec2 --profile prod terminate-instances --instance-ids i-1', 'aws ec2 terminate-instances*'],
    ['git -C repo push --force', 'git push --force*'],
    ['git --no-pager -C repo push --force origin main', 'git push --force*'],
    // An option the table does not list does not hide the subcommand.
    ['kubectl --some-new-flag delete ns prod', 'kubectl delete *'],
    ['kubectl --some-new-flag value delete ns prod', 'kubectl delete *'],
    ['terraform -some-flag destroy', 'terraform destroy*'],
    ['docker --new-flag x compose down', 'docker compose down*'],
    ['aws --new-flag ec2 terminate-instances', 'aws ec2 terminate-instances*'],
  ]) {
    const record = bash(g, command);
    assert.equal(reason(record), 'BASH_DENY', command);
    assert.equal(record.policyPointer, `/toolActions/bash/deny/${GLOBAL_OPTION_RULES.indexOf(rule)}`, command);
  }
  // Forms denied before this change stay denied.
  for (const command of ['TF_LOG=1 terraform -chdir=infra destroy', 'bash -c "terraform -chdir=infra destroy"', 'TF_LOG=1 terraform destroy',
    'terraform  destroy', 'terraform destroy', 'kubectl delete ns prod'])
    assert.notEqual(reason(bash(g, command)), 'allow', command);
});

test('global-option stripping does not deny other subcommands', t => {
  const g = gate(fixture(t), { bashDeny: GLOBAL_OPTION_RULES });
  for (const command of ['terraform -chdir=infra plan', 'terraform plan', 'kubectl --context prod get pods', 'kubectl -n delete get pods',
    'helm --kube-context prod list', 'docker --context prod ps', 'aws --profile prod s3 ls', 'aws --profile destroy s3 ls', 'git -C repo push',
    'docker compose -p down ps', 'helm -n uninstall list'])
    assert.equal(reason(bash(g, command)), 'allow', command);
  // The same option values in front of the denied subcommand are still denied:
  // the value is skipped, never read as the subcommand.
  for (const command of ['kubectl -n delete delete pods', 'aws --profile destroy s3 rm s3://b/k', 'docker compose -p down down',
    'helm -n uninstall uninstall app', 'terraform -chdir=plan destroy'])
    assert.equal(reason(bash(g, command)), 'BASH_DENY', command);
});

test('FQ-4: package-runner wrapping enforces user bash.deny rules and fails closed on unparseable forms', t => {
  const g = gate(fixture(t), { bashDeny: ['terraform destroy*', 'kubectl delete *', 'helm uninstall*', 'git push --force*'] });
  for (const [command, ruleIndex] of [
    ['npx -y terraform destroy', 0],
    ['npm exec -- terraform destroy', 0],
    ['pnpm dlx kubectl delete ns prod', 1],
    ['yarn dlx terraform destroy', 0],
    ['bunx terraform destroy', 0],
    ['uvx --from x terraform destroy', 0],
    ['pipx run terraform destroy', 0],
    ['pnpm exec terraform destroy', 0],
    ['yarn exec helm uninstall app', 2],
    ['bun x terraform destroy', 0],
    ['npm x terraform destroy', 0],
    ['npx --yes terraform destroy', 0],
    ['npx -p terraform terraform destroy', 0],
    ['pnpx terraform destroy', 0],
    ['npx terraform@1.9 destroy', 0],
    ['npx -y @acme/terraform@1.9 destroy', 0],
    ['uvx terraform==1.9 destroy', 0],
    ['npx -y git push --force origin main', 3],
  ]) {
    const record = bash(g, command);
    assert.equal(reason(record), 'BASH_DENY', command);
    assert.equal(record.policyPointer, '/toolActions/bash/deny/' + ruleIndex, command);
  }
  // FQ-4.2: unparseable / shell-string runner forms fail closed with BASH_INDIRECTION.
  for (const command of [
    'npx -c "terraform destroy"',
    'npm exec -c "terraform destroy"',
    'npx --unknown-flag terraform destroy',
    'uvx --unknown-flag terraform destroy',
    'pipx run --unknown-flag terraform destroy',
  ]) assert.equal(reason(bash(g, command)), 'BASH_INDIRECTION', command);
  // FQ-4.3: benign package-runner calls stay allowed.
  for (const command of [
    'npx -y prettier --check .',
    'pnpm dlx create-vite app',
    'uvx ruff check',
    'npx tsc --noEmit',
  ]) assert.equal(reason(bash(g, command)), 'allow', command);
});

test('FQ-5: exec-wrapper programs and unknown-wrapper suffixes cannot bypass user bash.deny rules', t => {
  const g = gate(fixture(t), { bashDeny: ['terraform destroy*', 'kubectl delete *', 'helm uninstall*', 'git push --force*'] });
  for (const command of [
    'screen -dm terraform destroy -auto-approve',
    "screen -S x -X stuff 'terraform destroy\\n'",
    'dtach -n /tmp/s terraform destroy',
    'abduco -n s terraform destroy',
    'cgexec -g cpu:x terraform destroy',
    'daemonize /usr/bin/terraform destroy',
    'proot terraform destroy',
    'numactl --cpunodebind=0 terraform destroy',
    'prlimit --nofile=1024 terraform destroy',
    'setpriv --reuid=1000 terraform destroy',
    'toybox env terraform destroy',
    'docker compose run --rm tools terraform destroy',
    'docker-compose run --rm tools kubectl delete ns prod',
  ]) {
    const code = reason(bash(g, command));
    assert.ok(code === 'BASH_DENY' || code === 'BASH_INDIRECTION', command + ' -> ' + code);
  }
  // FQ-5.2: unknown program whose argv ends in a denied word sequence fails closed.
  for (const command of [
    'unknownwrapper --opt=1 terraform destroy -auto-approve',
    'myrunner /usr/bin/terraform destroy',
    'customlaunch kubectl delete ns prod',
  ]) assert.equal(reason(bash(g, command)), 'BASH_INDIRECTION', command);
  // FQ-5.3: benign queries and container commands stay allowed.
  for (const command of [
    'screen -ls',
    'docker compose run --rm tools pytest -q',
    'numactl --hardware',
  ]) assert.equal(reason(bash(g, command)), 'allow', command);
});
