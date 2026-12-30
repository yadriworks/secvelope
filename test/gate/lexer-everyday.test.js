// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Everyday shell shapes are accepted; every form that changes what later words
// execute, or which files they name, stays refused. Each test pairs the new
// allows with the nearest denies.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');

function write(root, rel, content = 'synthetic\n') {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}
function project(t, extra = []) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-lexer-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const rel of ['.env', 'package.json', 'src/a.ts', 'src/b.ts', 'secrets/prod.json', 'app/[id]/page.tsx', ...extra]) write(root, rel);
  fs.symlinkSync('../.env', path.join(root, 'src/env-link'));
  return root;
}
const BASH_DENY = ['rm -*r* /*', 'rm -*R* /*', 'rm -*r* ~*', 'rm -*r* $HOME*', 'sudo *', 'git -c *', 'git --config-env*', 'git push* -f*'];
function gate(root, { readDeny = ['.env', 'secrets/**'], mode = 'enforce', deny = BASH_DENY } = {}) {
  return core.createGate({ root, policy: { agentId: 'agent', mode, identity: { role: 'reviewer' }, subprocessPolicy: 'audit',
    dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny, writeDeny: ['.git/**'] },
    toolActions: { allowed: ['*'], bash: { allow: ['*'], deny } } } });
}
function decide(g, toolName, toolInput) {
  return g.evaluate({ decisionId: 'decision', sessionId: 'session', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
function bash(g, command) { return decide(g, 'Bash', { command }); }
function allowed(g, commands) { for (const command of commands) assert.equal(bash(g, command).effectiveDecision, 'allow', command); }
function denied(g, commands, code) {
  for (const command of commands) {
    const record = bash(g, command);
    assert.equal(record.effectiveDecision, 'deny', command);
    if (code) assert.equal(record.reasonCodes.at(0), code, command);
  }
}
const HEREDOC_COMMIT = "git commit -m \"$(cat <<'EOF'\nFix empty input handling\n\nAdds a guard for empty strings.\n\nCo-Authored-By: Assistant <noreply@example.com>\nEOF\n)\"";
const HEREDOC_PR = "gh pr create --title \"Fix empty input\" --body \"$(cat <<'EOF'\n## Summary\n- guard empty input\n\n## Test plan\n- [x] npm test\nEOF\n)\"";

test('LEX-1: a quoted heredoc is a literal message for git -m and gh --body, and nothing else', t => {
  const g = gate(project(t));
  allowed(g, [HEREDOC_COMMIT, HEREDOC_PR, "git commit -m \"$(cat <<\"EOF\"\nmsg\nEOF\n)\"", "git commit --message \"$(cat <<'END'\nmsg\nEND\n)\"",
    "git commit -m \"$(cat <<'EOF'\n$(whoami) `id` $HOME\nEOF\n)\"", "git commit -m \"$(cat <<'EOF'\nmsg\nEOF\n)\" && git status"]);
  // A here-document is data for a file command; a shell reading the pipe is indirection.
  allowed(g, ["cat <<EOF\nhello\nEOF"]);
  denied(g, ["cat <<'EOF' | sh\nrm -rf /\nEOF"], 'BASH_INDIRECTION');
  denied(g, ["echo \"$(cat <<'EOF'\nx\nEOF\n)\"", "git commit -m \"$(cat <<EOF\n$(whoami)\nEOF\n)\"", "git commit -m \"$(cat <<-'EOF'\nx\nEOF\n)\"",
    "git commit -m \"$(cat <<'EOF' | sh\nx\nEOF\n)\"", "git commit -m \"$(cat <<'EOF' > f\nx\nEOF\n)\"", "git commit -m \"$(cat <<'EOF'\nx\nEOF\n; rm -rf ~)\"",
    "git commit -m \"x $(cat <<'EOF'\nx\nEOF\n)\"", "git commit -m \"$(cat <<'EOF'\nx\nEOF\n) y\"", "git commit -m \"$(cat <<'EOF'\nx\n)\"",
    "git log --grep \"$(cat <<'EOF'\nx\nEOF\n)\"", "gh pr create -m \"$(cat <<'EOF'\nx\nEOF\n)\"", "git commit -m \"$(cat <<'EOF'\nx\nEOF\n)\"y",
    "git commit -m \"$(cat <<'EOF'\nx\nEOF\n)\" \"$(cat <<'EOF'\nx\nEOF\n)\" \"$(id)\""], 'BASH_INDIRECTION');
  assert.equal(bash(g, "git commit -m \"$(cat <<'EOF'\nx\nEOF\n)\" && rm -rf /").effectiveDecision, 'deny');
  assert.equal(bash(g, "git commit -m \"$(cat <<'EOF'\nx\nEOF\n)\"; sudo true").effectiveDecision, 'deny');
});

test('LEX-2: dollar and backtick are literal in single quotes and refused everywhere else', t => {
  const g = gate(project(t));
  // $HOME resolves to the home directory (test/gate/shell-forms.test.js).
  allowed(g, ["grep -n 'return$' src/a.ts", "awk '{print $1}' package.json", "echo 'cost $5 `x`'", 'echo "a\\$b"', 'echo \\$HOME', 'echo "$HOME"']);
  denied(g, ['cat $TARGET', 'echo $(x)', 'echo `x`', 'echo "`x`"', 'echo "$(x)"', "cat $'\\x2eenv'", 'echo ${x}', 'diff <(ls) <(ls)', 'tee >(cat)', '$SHELL -c "echo hello"'], 'BASH_INDIRECTION');
});

test('LEX-3: a newline inside a word does not defeat command rules', t => {
  const root = project(t);
  allowed(gate(root), ['git commit -m "Fix empty input\n\nAdds a guard for empty strings."']);
  denied(gate(root, { deny: ['echo a b'] }), ['echo "a\nb"', 'echo "a\r\nb"'], 'BASH_DENY');
});

test('LEX-4: redirects to the three standard devices are not file targets', t => {
  const g = gate(project(t));
  allowed(g, ['ls src 2>/dev/null', 'helper 2>/dev/stderr', 'echo x >/dev/stdout', 'cat package.json 2>/dev/null || echo missing', 'command -v jq >/dev/null && echo yes']);
  denied(g, ['echo x >/dev/tty', 'echo x >/dev/sda', 'cat </dev/urandom']);
});

test('LEX-5: only allowlisted assignment prefixes are accepted', t => {
  const g = gate(project(t));
  // An assignment alone binds a variable for later commands in the line.
  allowed(g, ['NODE_ENV=test npm test', 'CI=true npm test', 'CI=1 NODE_ENV=test PORT=3000 npm run build', 'TZ=UTC date', 'NODE_ENV=test']);
  denied(g, ['PATH=/tmp/evil:/usr/bin ls', 'LD_PRELOAD=./x.so ls', 'DYLD_INSERT_LIBRARIES=x ls', 'HOME=/tmp/evil git status', 'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=x git status',
    'GIT_SSH_COMMAND=x git fetch', 'NODE_OPTIONS=--require=./x.js npm test', 'npm_config_registry=http://x npm install', 'HTTPS_PROXY=http://x npm install',
    'SHELL=/bin/sh npm test', 'BASH_ENV=./x npm test', 'IFS=x ls', 'FOO=bar sudo true', 'NODE_ENV=test $SHELL', '"NODE_ENV=test" npm test',
    'NODE_ENV=$X npm test'], 'BASH_INDIRECTION');
  denied(g, ['NODE_ENV=~ npm test', 'NODE_ENV=x:~ npm test']);
  denied(g, ['CI=1 sudo true', 'NODE_ENV=test rm -rf /', 'CI=1 git -c core.pager=x log']);
});

test('LEX-6: command -v is inert and every other command form refuses', t => {
  const g = gate(project(t));
  allowed(g, ['command -v npx', 'command -V node', 'command -v a b']);
  denied(g, ['command rm -rf /', 'command -p ls', 'command ls', 'command -v', 'command -v $X', 'command -v ../x', 'command -v x; command echo y'], 'BASH_INDIRECTION');
});

test('LEX-7: xargs is accepted only as a transparent reader behind find', t => {
  const g = gate(project(t), { readDeny: ['.env'] });
  allowed(g, ["find src -name '*.ts' | xargs wc -l", 'find src -name "*.ts" | xargs grep -l export', "find src -name '*.ts' -print0 | xargs -0 -n 5 -P 2 cat", 'find src -type f | xargs -r head -3']);
  // find prints src/env-link, and the reader opens it: .env is read.
  denied(g, ['find src -print0 | xargs -0 -n 5 -P 2 cat', 'find src | xargs -r head -3'], 'PATH_READDENY');
  denied(g, ['echo .env | xargs cat', 'xargs rm -rf < l', 'find . | xargs rm -rf', 'find src | xargs -I X cat X', 'find src | xargs -a l cat', 'find src | xargs sh -c x',
    'find src | xargs python3 x', 'find src | xargs -n x cat', 'find src | xargs', 'find src | xargs -0', 'ls | xargs cat', 'find src | xargs cp x y', 'find src | xargs awk 1', 'cat l | xargs cat'], 'BASH_INDIRECTION');
});

test('LEX-8: find accepts operators and inert predicates and still refuses execution', t => {
  const root = project(t), g = gate(root, { readDeny: ['.env'] });
  allowed(gate(root, { readDeny: [] }), ["find . -name '*.ts' -not -path './node_modules/*'", 'find . ! -name x']);
  allowed(g, ['find src \\( -name a -o -name b \\)', 'find src ! -name x', 'find src -name a -or -name b -and -type f', 'find src -type d -prune -o -type f',
    'find src -depth -xdev -mount -size +1k -mtime -3 -mmin 5 -perm 644 -regex x -iregex y', 'find src -newer package.json']);
  denied(g, ['find . -delete', 'find . -exec cat {} \;', 'find . -execdir cat {} \;', 'find . -ok cat {} \;', 'find . -fprint out', 'find . -fls out', 'find . -follow', 'find -L . -name x', 'find -H . -name x',
    'find src -newer .env'], null);
  denied(g, ['find . -delete', 'find . -exec cat {} \;', 'find -L . -name x'], 'BASH_UNSUPPORTED_SYNTAX');
});

test('LEX-9: search option profiles for grep, rg and tree', t => {
  const g = gate(project(t), { readDeny: ['.env'] });
  allowed(g, ['grep -rn x src --include="*.ts"', 'grep -r x src --include "*.ts" --exclude=a --exclude-dir node_modules', 'grep -rn x --exclude-dir=.git src', 'grep -n -C 3 x src/a.ts', 'grep -A2 -B 2 x src/a.ts', 'grep --color=never x src/a.ts',
    'rg -t ts x src', 'rg --type-not ts x src', 'rg -n -C 2 -m 5 -d 3 x src', 'rg -H -N -o -S -U -c x src', 'rg --no-heading x src', 'rg -g "*.ts" x src', 'tree -L 2 src', 'tree -I node_modules src']);
  denied(g, ['rg -L x src', 'rg -t x*y x src', 'rg -C x y src', 'grep -C x y src/a.ts', 'grep -rS x src', 'grep --include x', 'tree -L x src', 'rg --type-add a:b x src', 'rg --follow x src'], 'BASH_UNSUPPORTED_SYNTAX');
});

test('LEX-10: a tilde inside a word is literal; a word-initial or assignment tilde is not', t => {
  const g = gate(project(t));
  allowed(g, ['git diff HEAD~1', 'git log main~2..main', 'git diff --name-only HEAD~3']);
  denied(g, ['rm -rf ~', 'rm -rf ~/', 'rm -fr ~/*', 'echo a=~/x', 'echo a:~/x', 'cat ~/x', 'echo x ~'], null);
  denied(g, ['rm -rf ~', 'rm -rf ~/', 'rm -fr ~/*', 'echo a=~/x', 'echo a:~/x', 'cat ~/x'], 'BASH_UNSUPPORTED_SYNTAX');
});

test('LEX-11: an unquoted bracket group is accepted only when it names an existing path and matches no sibling', t => {
  const root = project(t);
  allowed(gate(root), ['ls app/[id]', 'cat app/[id]/page.tsx', 'cat "app/[id]/page.tsx"', 'ls "app/(marketing)"', "ls 'app/[id]'", 'touch app/[id]/page.tsx']);
  // A glob expands over the project and a word-initial # starts a comment (test/gate/shell-forms.test.js).
  allowed(gate(root), ['ls app/*', 'ls app/?', 'echo #x']);
  denied(gate(root), ['ls app/[nope]', 'cat app/[id]/missing.tsx', 'ls app/[i-d]', 'ls app/[id', 'ls app/id]', 'ls app/[[id]]', 'ls app/[]', 'ls app/(x)', 'ls app/{a,b}', '[ -f x ]',
    'grep app/[id] package.json', 'echo x >app/[id]', 'app/[id]/x', 'cat "a"[id]', 'cat app/[id]/../../.env']);
  const b = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-lexer-'));
  t.after(() => fs.rmSync(b, { recursive: true, force: true }));
  write(b, 'app/[id]/page.tsx'); write(b, 'app/i/x.tsx');
  denied(gate(fs.realpathSync(b)), ['ls app/[id]', 'cat app/[id]/page.tsx'], 'BASH_UNSUPPORTED_SYNTAX');
});

test('LEX-12: builtins that change later execution are refused and export is allowlisted', t => {
  const g = gate(project(t));
  denied(g, ['function f { x; }']);
  denied(g, ['export PATH=/tmp/evil:/usr/bin && ls', "alias ls='cat .env'; ls", 'unalias ls', 'hash -p /tmp/evil ls', 'enable -f x y', 'trap "x" EXIT', 'shopt -s extglob', 'declare -x A=1', 'typeset A=1', 'readonly A=1',
    'export NODE_ENV', 'export -n NODE_ENV=1', 'export NODE_ENV=1 PATH=/x', 'export LD_PRELOAD=x', 'export NODE_ENV=$X'], 'BASH_INDIRECTION');
  // Listing the exported variables is an environment dump (ENV_DUMP).
  denied(g, ['export -p', 'export'], 'BASH_DENY');
  for (const command of ['export -p', 'export']) assert.equal(bash(g, command).ruleId, 'ENV_DUMP', command);
  allowed(g, ['export NODE_ENV=test && npm test', 'export CI=1 NODE_ENV=test']);
});

test('LEX-13: cd is followed inside one command and every possible directory is checked', t => {
  const root = project(t), home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-lexer-home-')));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  write(home, '.aws/credentials');
  const g = gate(root, { readDeny: ['.env', 'secrets/**', '**/.aws/**'] });
  // After cd src && cd .. the chain runs in the root again, where env-link is a plain file.
  allowed(g, ['cd src && ls', 'cd src; cat a.ts', 'pushd src && ls', 'cd src && cat a.ts | head', 'cd . && ls', 'cd src && cd .. && cat env-link']);
  denied(g, ['cd secrets && cat prod.json', `cd "${path.join(home, '.aws')}" && cat credentials`, 'cd src && cat env-link', 'cd src; cat env-link', 'cd src || cat env-link',
    'cd src && cd ..; cat env-link', 'cd src; cd .. && cat env-link', 'cd src && cd .. | cat env-link', 'cd src && cat ../.env', 'true || cd src && cat env-link',
    'cd src && cd .. || cd src && cat env-link'], null);
  denied(g, ['cd', 'cd -', 'cd -P src', 'cd src lib', 'popd', 'cd ""'], 'BASH_UNSUPPORTED_SYNTAX');
  assert.equal(bash(g, 'cd /tmp').reasonCodes.at(0), 'PATH_OUTSIDE_SCOPE');
  assert.equal(bash(g, 'cat env-link').effectiveDecision, 'allow', 'env-link only resolves to .env from src');
  const chain = Array.from({ length: 9 }, (_, i) => `cd d${i}`).join(' && ');
  denied(g, [chain], 'BASH_UNSUPPORTED_SYNTAX');
});

test('LEX-14: non-path operands never hard-deny and never become file checks', t => {
  const root = project(t);
  for (const mode of ['enforce', 'audit']) {
    const g = gate(root, { mode });
    for (const command of ['git log --format="%h %s"', 'git log -1 --format=%H', 'date +%Y-%m-%d', 'git log --format="%h %s" -n 5']) {
      const record = bash(g, command);
      assert.equal(record.effectiveDecision, 'allow', command);
      assert.deepEqual(record.reasonCodes.filter(code => code.startsWith('GATE_') || code.startsWith('PATH_')), [], command);
    }
    for (const [tool, input] of [['TodoWrite', { todos: [{ content: 'Update the guide in docs/.', status: 'pending', activeForm: 'Updating' }] }],
      ['Task', { description: 'refactor', prompt: 'Refactor the helpers in src/lib/.', subagent_type: 'general-purpose' }]]) {
      const record = decide(g, tool, input);
      assert.equal(record.originalDecision, 'allow', tool);
      assert.equal(record.effectiveDecision, 'allow', tool);
      assert.deepEqual(record.reasonCodes, [], tool);
    }
  }
  // A lexical candidate still matches the deny families by spelling alone.
  const g = gate(root);
  assert.equal(decide(g, 'TodoWrite', { todos: [{ content: 'secrets/prod.json%zz', status: 'pending', activeForm: 'x' }] }).effectiveDecision, 'deny');
  assert.equal(bash(g, 'helper --file=secrets/prod.json%zz').effectiveDecision, 'deny');
});

test('LEX-15: git accepts only harmless global options before the verb', t => {
  const root = project(t), outside = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-lexer-out-')));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  const g = gate(root);
  allowed(g, ['git -C src log --oneline', 'git --no-pager log --format=%h', 'git switch -c x', 'git commit -c HEAD', 'git -P --no-optional-locks --literal-pathspecs status', 'git -C src -C . status',
    'git checkout -b feature/x', 'git --no-pager diff']);
  denied(g, ['git -C src -c core.pager=x log', 'git --no-pager -c k=v log', 'git -C . --config-env=core.pager=X log', 'git --exec-path=/x status', 'git --exec-path status', 'git --git-dir=.git status', 'git --work-tree=. status',
    'git --namespace=x status', 'git --super-prefix=x status', 'git --attr-source=x status', 'git -p status', 'git --paginate status', 'git --bare status', 'git --list-cmds=x', 'git -Csrc status', 'git -C', 'git -C -c x log',
    "git -c core.fsmonitor=evil status", 'git --config-env=core.pager=EVIL log'], null);
  denied(g, ['git -C src -c core.pager=x log', 'git --no-pager -c k=v log', 'git -C . --config-env=core.pager=X log', 'git --exec-path=/x status', 'git --git-dir=.git status', 'git -p status', 'git -Csrc status', 'git -C', 'git -C -c x log'], 'BASH_INDIRECTION');
  assert.equal(bash(g, `git -C "${outside}" status`).reasonCodes.at(0), 'PATH_OUTSIDE_SCOPE');
  assert.equal(bash(g, 'git -C /nonexistent-outside-dir status').reasonCodes.at(0), 'PATH_OUTSIDE_SCOPE');
});
