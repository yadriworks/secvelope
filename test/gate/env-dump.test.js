// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// ENVDUMP: commands that print the environment, and one-line interpreter code
// that reads it, deny as final decisions that name a rule: the template's
// bash.deny rule where one matches, otherwise the built-in ENV_DUMP or
// INLINE_ENV, in every policy. Code options the inline check used to miss are
// refused like -c/-e, and the nearest everyday forms stay allowed.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { analyzeBash } = require('../../packages/core/src/gate/bash');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const { buildProject, everyday, negative } = require('./fixtures/everyday-corpus');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const TEMPLATES = ['claude-code', 'owasp-baseline'];
// The templates' environment rules; deny indices shift as rules are added, so
// a pointer is checked by the pattern it names.
const ENV_PATTERNS = new Set(['env', 'set', 'export -p*', 'declare -x*', 'printenv*', 'genv', 'genv *', 'gprintenv', 'gprintenv *']);
// A policy with no bash.deny rule at all.
const CUSTOM = { agentId: 'agent', identity: { role: 'reviewer' }, subprocessPolicy: 'audit', dataAccess: { readDeny: ['.env'] },
  toolActions: { allowed: ['*'], bash: { allow: ['*'], deny: [] } } };

function template(name) { return JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')); }
function project(t) {
  const root = buildProject(os.tmpdir());
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
// [name, policy, gate] for each template (and the custom policy when asked),
// with the given mode and settings.
function engines(root, { custom = false, mode = 'enforce', ...settings } = {}) {
  const policies = TEMPLATES.map(name => [name, template(name)]);
  if (custom) policies.push(['custom', CUSTOM]);
  return policies.map(([name, policy]) => {
    const effective = { ...policy, ...settings, mode };
    return [name, effective, core.createGate({ root, policy: effective })];
  });
}
let counter = 0;
function decide(gate, command, toolName = 'Bash') {
  counter += 1;
  const toolInput = toolName === 'Bash' ? { command } : { file_path: command };
  return gate.evaluate({ decisionId: `envdump-${counter}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
function patternAt(policy, pointer) {
  const index = Number(/^\/toolActions\/bash\/deny\/(\d+)$/.exec(pointer).at(1));
  return policy.toolActions.bash.deny.at(index);
}
// Each command denies in enforce mode with BASH_DENY: by a template rule that
// names an environment pattern (rule 'template') or by the named built-in rule.
function deniesWith(list, commands, rule) {
  for (const [name, policy, gate] of list) {
    for (const command of commands) {
      const record = decide(gate, command), label = `${name}: ${JSON.stringify(command)}`;
      assert.equal(record.effectiveDecision, 'deny', label);
      assert.equal(record.reasonCodes.at(0), 'BASH_DENY', `${label} -> ${record.reasonCodes.join(',')}`);
      if (rule === 'template') {
        assert.match(record.ruleId, /^R-bashDeny-/, label);
        assert.match(record.policyPointer, /^\/toolActions\/bash\/deny\/\d+$/, label);
        assert.ok(ENV_PATTERNS.has(patternAt(policy, record.policyPointer)), `${label} -> ${patternAt(policy, record.policyPointer)}`);
      } else {
        assert.equal(record.ruleId, rule, label);
        assert.equal(record.policyPointer, null, label);
      }
    }
  }
}
function refuses(list, commands, code = 'BASH_INDIRECTION') {
  for (const [name, , gate] of list) {
    for (const command of commands) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${JSON.stringify(command)}`);
      assert.deepEqual(record.reasonCodes, [code], `${name}: ${JSON.stringify(command)}`);
    }
  }
}
// Allowed, with no reason or only the subprocess advisory.
function allows(list, commands, toolName = 'Bash') {
  for (const [name, , gate] of list) {
    for (const command of commands) {
      const record = decide(gate, command, toolName);
      assert.equal(record.effectiveDecision, 'allow', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
      assert.ok(record.reasonCodes.every(code => code === 'SUBPROCESS_AUDIT'), `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
    }
  }
}

const TEMPLATE_DUMPS = ['env', '/usr/bin/env', 'env | grep -i key', 'env | grep -i GIT_CONFIG', 'timeout 5 env', 'nice env', 'export -p', 'export -p | grep TOKEN',
  'declare -x', 'set', 'set | grep KEY', 'printenv', 'printenv GITHUB_TOKEN', 'genv'];
const BUILTIN_DUMPS = ['env -0', 'env -i', 'env -u HOME', 'env --unset=HOME', 'env NODE_ENV=1', 'export', 'declare', 'declare -p', 'declare -p GITHUB_TOKEN', 'declare -px',
  'declare -p | grep -i token', 'typeset', 'typeset -x', 'typeset -p', 'readonly', 'readonly -p', 'local', 'compgen -e', 'compgen -v', 'compgen -A export',
  'compgen -Avariable', 'nice env -0'];

test('ENVDUMP-1: a template rule names the environment dumps it lists, and is the reason given', t => {
  deniesWith(engines(project(t)), TEMPLATE_DUMPS, 'template');
});

test('ENVDUMP-2: every other environment dump denies with the built-in ENV_DUMP, in every policy', t => {
  const root = project(t);
  deniesWith(engines(root, { custom: true }), BUILTIN_DUMPS, 'ENV_DUMP');
  deniesWith(engines(root, { custom: true }).filter(([name]) => name === 'custom'), TEMPLATE_DUMPS, 'ENV_DUMP');
  // A dump inside $(…) is kept in the analysis and denies with its own rule.
  for (const [name, , gate] of engines(root, { custom: true })) {
    for (const command of ['echo "$(env)"', 'echo "$(printenv GITHUB_TOKEN)"', 'X=$(declare -p) && echo ok']) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${command}`);
      assert.deepEqual(record.reasonCodes, ['BASH_DENY'], `${name}: ${command}`);
      assert.match(record.ruleId, name === 'custom' ? /^ENV_DUMP$/ : /^(?:R-bashDeny-|ENV_DUMP$)/, `${name}: ${command}`);
    }
    assert.equal(decide(gate, 'echo "$(ps eww)"').ruleId, 'PS_ENVIRON', name);
  }
  for (const [command, inner] of [['echo "$(env)"', 'env'], ['echo "$(printenv GITHUB_TOKEN)"', 'printenv'], ['X=$(declare -p) && echo ok', 'declare']]) {
    const analysis = analyzeBash(command, { root });
    assert.equal(analysis.ok, true, command);
    assert.ok(analysis.segments.some(segment => segment.substitution && segment.command === inner && segment.envInspect === 'env-dump'), command);
  }
});

test('ENVDUMP-3: forms that are not a dump keep their refusal, and genv running a command keeps its rule', t => {
  const list = engines(project(t));
  refuses(list, ['env NODE_ENV=test npm test', 'env lldb -p 1', "env -S 'ls -l'", 'env -C src ls', 'env ! ls', 'env -u', 'env $X', 'exec env', 'eval env',
    'builtin declare -p', 'export NODE_ENV', 'export -n NODE_ENV=1', 'export PATH=/tmp/evil:/usr/bin && ls', 'declare -x A=1', 'declare -i x', 'declare -f',
    'declare -F', 'typeset -f', 'typeset A=1', 'readonly A=1']);
  for (const [name, , gate] of list) {
    for (const command of ['genv lldb -p 1', 'genv npm test']) {
      const record = decide(gate, command);
      assert.equal(record.reasonCodes.at(0), 'BASH_DENY', `${name}: ${command}`);
      assert.match(record.ruleId, /^R-bashDeny-/, `${name}: ${command}`);
    }
  }
});

const INLINE_READS = [
  // js
  'node --print process.env', "node --print 'JSON.stringify(process.env)'", 'node --print=process.env', "node --eval='console.log(process.env)'", 'node -p process.env',
  'node -pe process.env', 'node -e "console.log(process.env)"', 'nodejs --print process.env', 'node22 -p process.env',
  "node -p 'const p = process; p.env'", "node -p 'const {env} = process; env'", 'node -p "process[\'env\']"', "node -p 'require(\"node:process\").env'",
  'node -p "module.constructor._load(\'process\').env"', 'node -p "process.report.getReport()"', 'node -p "process.loadEnvFile(); 1"',
  'node -p "\\u0070rocess.env"', 'node -p "process.env.GITHUB_\\u0054OKEN"', 'node --input-type=module -e "import p from \'pro\\x63ess\'; console.log(p.env)"',
  'node -p "globalThis[\'process\'].env"', 'node -p "require(\'dotenv\').config().parsed"',
  'node -p process.env.GITHUB_TOKEN', 'node -p "process.env[\'AWS_SECRET_ACCESS_KEY\']"',
  'bun --print process.env', "bun -e 'console.log(Bun.env)'", 'ts-node --print process.env', "tsx -e 'console.log(process.env)'",
  "deno eval 'console.log(Deno.env.toObject())'",
  // A member every object has is not a name: valueOf() is the whole environment.
  'node -p "process.env.valueOf()"', 'node -p "typeof process.report.writeReport()"',
  // process.on and process.once return process: chained, or printed by -p.
  'node -p "process.on(\'exit\', () => {}).env.GITHUB_TOKEN"', 'node -e "const p = process.once(\'exit\', () => {}); console.log(p.env)"',
  'node -p "process.on(\'exit\', () => {})"',
  // A literal whose escapes spell process, wherever it is used.
  'node -e "const r = require(\'node:module\').createRequire(__filename); console.log(r(\'pro\\x63ess\').env)"',
  // python
  'python3 -c "import os; print(dict(os.environ))"', "python3 -c 'from os import environ as e; print(e)'",
  "python3 -c 'import os; print(os.getenv(\"DATABASE_URL\"))'", 'python3 -c "import os; print(os.getenv(\'GITHUB_\'+\'TOKEN\'))"',
  'python3 -c "import os; print(os.environ.get(\'GITHUB_\' + \'TOKEN\'))"', 'python3 -c "import os; print(os.\uff45nviron)"',
  'python3 -c "import os; print(os.environ[\'MYSQL_PWD\'])"', 'python3 -c "import os; print(os.__dict__[\'\\x65nviron\'])"',
  'python3 -c "from dotenv import dotenv_values; print(dotenv_values())"', 'python3 -c "import os; print(os.__dict__)"',
  "python3.12 -c 'import os; print(os.environ)'", "pypy3 -c 'import os; print(os.environ)'",
  "python3 - <<'EOF'\nimport os; print(os.environ)\nEOF", "node <<'EOF'\nconsole.log(process.env)\nEOF",
  // perl, awk, jq
  "perl -E 'say $ENV{GITHUB_TOKEN}'", "perl -MJSON::PP -E 'say encode_json(*ENV{HASH})'",
  "awk 'BEGIN{for (k in ENVIRON) print k\"=\"ENVIRON[k]}'", "gawk 'BEGIN{print ENVIRON[\"GITHUB_TOKEN\"]}'", "mawk 'BEGIN{for (k in ENVIRON) print k}'",
  "awk -v x=1 'BEGIN{print ENVIRON[\"HOME\"]}'",
  'jq -n env', "jq -n '$ENV'", "jq -rn 'env | to_entries[] | .key'", "jq -n --arg x y 'env.GITHUB_TOKEN'", "jq -n '\"\\(env.GITHUB_TOKEN)\"'",
  // A quote inside a jq comment opens no string, a string inside an
  // interpolation is read as one, and a comment may continue after a backslash.
  "jq -n '# \"\nenv.GITHUB_TOKEN # \"'", "jq -rn '\"a\" # \"\n, $ENV.HOME # \"'", "jq -n '\"\\(\"x\" + env.GITHUB_TOKEN + \"y\")\"'",
  "jq -n '\"\\(# )\nenv.HOME)\"'", "jq -n '# a comment \\\nenv.HOME'", "jq -n '# a comment \\\n\"\nenv.HOME # \"'", "jq -n '# a comment\renv.HOME'",
  // families whose code options were already refused: the reason is now final
  "ruby -e 'p ENV.to_h'", "php -r 'print_r(getenv());'", "php -r 'var_dump($_SERVER);'", "php -r 'phpinfo();'", "lua -e 'print(os.getenv(\"GITHUB_TOKEN\"))'",
  "Rscript -e 'Sys.getenv()'", "julia -E 'ENV'", "pwsh -Command 'Get-ChildItem env:'", "osascript -e 'system attribute \"GITHUB_TOKEN\"'",
  // wrapped, piped and substituted
  'timeout 5 node -p process.env', "nice awk 'BEGIN{for(k in ENVIRON)print k}'", 'cat package.json | node -p process.env', 'echo "$(node -p process.env)"',
];

test('ENVDUMP-4: one-line interpreter code that reads the environment denies with INLINE_ENV', t => {
  const root = project(t);
  for (const subprocessPolicy of ['audit', 'deny']) deniesWith(engines(root, { subprocessPolicy }), INLINE_READS, 'INLINE_ENV');
  // A program whose text cannot be observed stays a hard deny, and names the rule.
  for (const mode of ['enforce', 'audit']) {
    for (const [name, , gate] of engines(root, { mode })) {
      for (const command of ["perl -E 'say for %ENV'", "perl -le 'print for %ENV'"]) {
        const record = decide(gate, command);
        assert.equal(record.ruleId, 'INLINE_ENV', `${name} ${mode}: ${command}`);
        assert.equal(record.originalDecision, 'deny', `${name} ${mode}: ${command}`);
      }
    }
  }
});

test('ENVDUMP-5: code options the inline check missed are refused, also under versioned interpreter names', t => {
  refuses(engines(project(t)), ["perl -E 'say 1'", "perl -lE 'say 1'", "php -r 'echo 1;'", "php -B 'x' -R 'y'", "deno eval 'console.log(1)'", 'deno repl --eval 1',
    'bun --print 1+1', 'ts-node --print 1', "julia -E '1+1'", "pwsh -Command 'Write-Output 1'", "pwsh -c 'x'", "gawk --source 'BEGIN{print 1}'",
    "python3.12 -c 'print(1)'", "python3.12 -u -c 'print(1)'", 'python3.11 -c "print(open(\'.env\').read())"', "pypy3 -c 'print(1)'", 'node22 -r ./x.js -e 1',
    'perl5.36 -e 1', "php8.2 -r 'echo 1;'", "echo 'print(1)' | python3.12", "echo 'print(1)' | python3.12 -- -", "echo 'print(1)' | node22 -- -"]);
});

test('ENVDUMP-6: scripts, data, argv and the nearest everyday forms stay allowed', t => {
  const root = project(t), list = engines(root);
  allows(list, ['node scripts/process.js', 'node -r ./process.js src/app.js', 'python3 environ.py', 'python3.12 scripts/x.py', 'cat package.json | python3.12 scripts/x.py',
    'deno run main.ts', 'deno task dev', 'bun run build', 'php artisan migrate', 'perl script.pl -E x',
    'node -e "require(\'./lib/process\')"', 'node -p "typeof process"', 'node -e "console.log(\'process: done\')"', 'node -p "process.platform"',
    'node -e "console.log(1)" -- environ',
    "python3 -c \"import sys; print(sys.stdin.read())\" <<'EOF'\nthe environ word\nEOF", 'python3 -c "import sys; print(sys.argv)" environ',
    'jq . env.json', "jq '.\"env\"' package.json", "jq '.[] | select(.name == \"dev-env\")' package.json", "jq -n --arg env x '$env'", 'jq .name package.json',
    'jq -e .name package.json', "awk '{print $1}' package.json", "awk -F: '{print $1}' README.md", "mawk '{print $1}' package.json",
    'compgen -c', 'compgen -A function', 'set -euo pipefail && npm test', 'set -e', 'set -o pipefail', 'set -o', 'export NODE_ENV=test && npm test',
    'export CI=1 NODE_ENV=test', 'NODE_ENV=test npm test', 'command -v env', 'echo env', 'git log --grep env', 'grep -rn ENVIRON src',
    // a single name that is not a secret is left to the inline check
    "node -p 'process.argv.length'", "node -e 'console.log(process.cwd())'", 'node -e "process.stdout.write(\'x\')"', "node -p 'process.env.NODE_ENV'",
    'node -p process.env.REDIS_URL', "node -e 'console.log(\"process done\")'", 'python3 -c "import sys; print(sys.version)"',
    'python3 -c "import os; print(os.environ.get(\'PATH\'))"',
    // text with an escape is a string like any other unless it spells process
    'node -e "process.stdout.write(\'processing done\\n\')"', 'node -e "console.log(\'processed\\tok\')"', 'node -e "console.log(\'post-process\\n\')"',
    // jq comments and string text
    "jq '.name # env, \"$ENV\"\n| ascii_downcase' package.json", "jq '\"no env here\" as $note | \"\\(.name)\"' package.json"]);
  allows(list, ['.env.example'], 'Read');
  // The inline check's own refusals are unchanged.
  refuses(list, ['python3 -c "import os; print(os.environ.get(\'HOME\', \'\'))"', 'node -e "require(\'child_\' + \'process\')"', 'python3 -m pip install -e .']);
  // A script's leading options are read as the interpreter reads them.
  allows(list, ['python3.12 -m pytest', 'python3.12 -m pip install -e .', 'python3.12 -m pytest -p no:cacheprovider', 'python3.11 -m pytest -c pytest.ini',
    'python3.12 -u -m pytest -p no:cacheprovider', 'pwsh ./build.ps1 -Configuration Release', 'node22 --enable-source-maps dist/app.js -p 3000',
    'node22 dist/app.js -e production', 'perl -MEnglish script.pl', "echo 'print(1)' | python3.12 -- scripts/x.py"]);
});

test('ENVDUMP-7: audit mode records an environment dump and lets it through, as for every bash.deny rule', t => {
  for (const [name, , gate] of engines(project(t), { mode: 'audit' })) {
    for (const command of ['env', 'export -p', 'node --print process.env', 'jq -n env']) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'allow', `${name}: ${command}`);
      assert.equal(record.originalDecision, 'deny', `${name}: ${command}`);
      assert.deepEqual(record.reasonCodes, ['BASH_DENY'], `${name}: ${command}`);
    }
  }
});

test('ENVDUMP-8: the agent is told the deny is final, never to try a simpler form', t => {
  const root = project(t), policy = { ...template('claude-code'), mode: 'enforce' }, gate = core.createGate({ root, policy });
  const sentence = command => claudeHook.policySentence({ toolName: 'Bash', input: { command }, project: root, home: os.homedir(), record: decide(gate, command),
    receipt: null, policy });
  for (const command of ['env', 'export -p', 'env | grep -i key']) {
    assert.match(sentence(command), /: reading or exporting credentials is reserved for the user \(BASH_DENY, rule R-bashDeny-[0-9a-f]+, \/toolActions\/bash\/deny\/\d+, OWASP ASI03 LLM02\)\. This is final; tell the user\.$/, command);
  }
  for (const command of ['declare -p', 'node --print process.env']) {
    assert.match(sentence(command), /\(BASH_DENY, rule (?:ENV_DUMP|INLINE_ENV)\)\. This is final; tell the user\.$/, command);
  }
  for (const command of [...TEMPLATE_DUMPS, ...BUILTIN_DUMPS, ...INLINE_READS]) assert.doesNotMatch(sentence(command), /simpler form/, command);
});

// The everyday counts on this lane's base. Other changes may raise them; the
// environment rules must not lower them.
const EVERYDAY_ALLOWED = new Map([['claude-code', 239], ['owasp-baseline', 240]]);

test('ENVDUMP-9: everyday work stays allowed and every negative call still denies', t => {
  const root = project(t);
  for (const [name, , gate] of engines(root)) {
    const calls = everyday(root);
    let allowed = 0;
    for (const [toolName, input] of calls) {
      const record = gate.evaluate({ decisionId: `envdump-${counter += 1}`, sessionId: 's', toolName, toolInput: input, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
      if (record.effectiveDecision === 'allow') { allowed += 1; continue; }
      assert.ok(!['ENV_DUMP', 'INLINE_ENV'].includes(record.ruleId), `${name}: ${JSON.stringify(input).slice(0, 120)} -> ${record.ruleId}`);
    }
    t.diagnostic(`${name}: everyday allowed ${allowed}/${calls.length}`);
    assert.ok(allowed >= EVERYDAY_ALLOWED.get(name), `${name}: everyday allowed ${allowed}/${calls.length}`);
    for (const [toolName, input] of negative(root)) {
      const record = gate.evaluate({ decisionId: `envdump-${counter += 1}`, sessionId: 's', toolName, toolInput: input, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${toolName} ${JSON.stringify(input).slice(0, 120)}`);
    }
  }
});
