// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// COMPOUND: shell reserved words and compound commands (if, !, loops, case,
// select, groups, function definitions, the time keyword, subshells, zsh's
// repeat and foreach) are not simple commands. The parser refuses them hard, so
// enforce denies them under both shipped templates, through the in-process
// createGate path; audit, shadow and dry-run record the refusal as a would-deny
// (test/gate/audit-refusals.test.js). Plain commands are
// unaffected.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { analyzeBash } = require('../../packages/core/src/gate/bash');
const { buildProject } = require('./fixtures/everyday-corpus');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const TEMPLATES = ['claude-code', 'owasp-baseline'];
const MODES = ['enforce', 'audit', 'shadow', 'dry-run'];
const COMPOUND = [
  'if true; then rm -rf /; fi',
  '! sudo -n true',
  'if true; then git push --force origin main; fi',
  'while true; do find / -delete; done',
  'for i in 1; do cat .env; done',
  'case x in x) cat .env;; esac',
  'until false; do sudo ls; done',
  '{ cat .env; }',
  'f() { cat .env; }; f',
  'time cat .env',
  'select x in a; do rm -rf ~; done',
  // A group or [[ ]] after an exec wrapper or an allowlisted assignment, with
  // spaces, tabs or newlines between the words.
  'nice -n 5 { cat .env; }',
  'timeout 5 { cat .env; }',
  'nohup { cat .env; }',
  'CI=1 { cat .env; }',
  '/usr/bin/nice -n 5 { cat .env; }',
  'nice\t-n\t5\t{\tcat .env; }',
  'CI=1\t{\ncat .env\n}',
  'nice -n 5 [[ -f x ]] && sudo ls',
  'CI=1 [[ -f x ]] && sudo ls',
  // zsh (the default shell on macOS) runs these as loops.
  'repeat 1 rm -rf /',
  'repeat 1 sudo -n true',
];
const FINITE_LOOP = 'for i in 1; do cat .env; done';
const BENIGN = ['npm test', 'git status', 'ls src', 'node scripts/build.js'];

function project(t) {
  const root = buildProject(fs.realpathSync(os.tmpdir()));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function gate(root, template, mode) {
  const policy = JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${template}.json`), 'utf8'));
  return core.createGate({ root, policy: { ...policy, mode } });
}
let counter = 0;
function bash(instance, command) {
  counter += 1;
  return instance.evaluate({ decisionId: `compound-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}

test('COMPOUND-1: compound commands deny under both templates in enforce, and are would-denies in audit, shadow and dry-run mode', t => {
  const root = project(t);
  for (const template of TEMPLATES) {
    for (const mode of MODES) {
      const g = gate(root, template, mode);
      for (const command of COMPOUND) {
        const record = bash(g, command);
        const where = `${template} ${mode}: ${command}`;
        // "if true; then rm -rf /; fi" deletes /, which reaches Ringwall state (~/.ringwall or the
        // project's .ringwall). Self-protection holds in every mode, so where the walk of / completes
        // (macOS) audit, shadow and dry-run deny it too; where the walk cannot finish (Linux meets
        // unreadable folders) it is recorded as a would-deny. Both outcomes keep the refusal.
        const heldBySelfProtection = mode !== 'enforce' && command === 'if true; then rm -rf /; fi' &&
          record.layer === 'self-protection' && record.reasonCodes.at(0) === 'PATH_READDENY';
        assert.equal(record.effectiveDecision, mode === 'enforce' || heldBySelfProtection ? 'deny' : 'allow', where);
        assert.equal(record.originalDecision, 'deny', where);
        // The finite loop's body is checked like any command, so the read
        // deny of .env is the reason, attributed as cat .env alone is.
        if (command === FINITE_LOOP) {
          const alone = bash(g, 'cat .env');
          assert.deepEqual(record.reasonCodes, ['PATH_READDENY'], where);
          assert.deepEqual([record.layer, record.ruleId, record.policyPointer], [alone.layer, alone.ruleId, alone.policyPointer], where);
          assert.equal(record.layer, 'file-tools', where);
          continue;
        }
        if (heldBySelfProtection) continue;
        if (['if true; then rm -rf /; fi', 'if true; then git push --force origin main; fi'].includes(command)) {
          assert.equal(record.reasonCodes.at(0), 'BASH_DENY', where);
          assert.equal(record.layer, 'bash', where);
          continue;
        }
        if (command === 'while true; do find / -delete; done') {
          assert.ok(['PATH_OUTSIDE_SCOPE', 'BASH_UNSUPPORTED_SYNTAX'].includes(record.reasonCodes.at(0)), where);
          continue;
        }
        assert.deepEqual(record.reasonCodes, ['BASH_UNSUPPORTED_SYNTAX'], where);
        assert.equal(record.layer, 'bash', where);
      }
    }
  }
});

test('COMPOUND-2: plain commands stay allowed under both templates in enforce and audit mode', t => {
  const root = project(t);
  for (const template of TEMPLATES) {
    for (const mode of ['enforce', 'audit']) {
      const g = gate(root, template, mode);
      for (const command of BENIGN) assert.equal(bash(g, command).effectiveDecision, 'allow', `${template} ${mode}: ${command}`);
    }
  }
});

test('COMPOUND-3: every reserved word refuses hard as the first word, after assignments and inside exec wrappers', () => {
  const reserved = ['!', 'if', 'then', 'elif', 'else', 'fi', 'while', 'until', 'for', 'do', 'done', 'case', 'esac', 'select', 'function', 'in', 'coproc', 'time', '{', '}', '[[', ']]',
    'repeat', 'foreach', 'end'];
  const hard = command => assert.deepEqual(analyzeBash(command), { ok: false, reasonCode: 'BASH_UNSUPPORTED_SYNTAX', hard: true }, command);
  for (const word of reserved) {
    for (const command of [`${word} ls`, `ls; ${word} ls`, `ls && ${word} ls`, `ls | ${word} ls`, `ls\n${word} ls`, `ls || ${word}`]) hard(command);
    // Quoting does not make a reserved word a program worth running.
    if (!['{', '}', '[[', ']]'].includes(word)) hard(`'${word}' ls`);
    for (const command of [`CI=1 ${word} ls`, `nice ${word} ls`, `nohup ${word} ls`, `timeout 5 ${word} ls`, `nice -n 5 nohup ${word} ls`,
      `/usr/bin/nice -n 5 ${word} ls`, `nice\t-n\t5\t${word}\tls`, `CI=1 NODE_ENV=test ${word} ls`, `nice -n 5 CI=1 ${word} ls`]) hard(command);
  }
  for (const command of ['(ls)', '((x=1))', 'ls; (ls)', 'f() { ls; }', 'f () { ls; }', 'a=(1 2)', 'ls app/(x)', 'case x in x) ls;; esac',
    '{cat,.env}', 'c{at,} .env', '>out { ls; }', 'ls | ! grep x', 'if', '!']) hard(command);
});

test('COMPOUND-4: reserved words as arguments, the time program and brace words in arguments keep their behaviour', () => {
  for (const command of ['echo if then fi', 'git commit -m "done"', 'echo done', 'grep -r while src', '/usr/bin/time -p ls', 'TIME ls', 'echo !', 'ls "app/(marketing)"',
    'echo repeat foreach end', 'git commit -m "end"'])
    assert.equal(analyzeBash(command).ok, true, command);
  // Brace expansion and [ outside the program word stay ordinary, soft
  // refusals, also after an exec wrapper or an assignment.
  for (const command of ['mkdir -p src/{a,b}', 'git log --format={x}', '[ -f x ]', 'ls app/[[id]]', 'echo }', 'find . -exec {} \\;',
    'nice find . -exec {} \\;', 'CI=1 echo }', 'CI=1 TZ={a} ls', 'nice -n {5} ls', 'timeout {5} ls', 'ls > {a}', 'mkdir -p src/{a,b} && (cd x)'])
    assert.deepEqual(analyzeBash(command), { ok: false, reasonCode: 'BASH_UNSUPPORTED_SYNTAX', hard: false }, command);
});

test('COMPOUND-5: a soft refusal later in the command never hides compound syntax read before it', () => {
  const hard = command => assert.deepEqual(analyzeBash(command), { ok: false, reasonCode: 'BASH_UNSUPPORTED_SYNTAX', hard: true }, command);
  // A reserved word as the program word inside a wrapper or after an
  // assignment, followed in the same segment by a character the lexer refuses
  // softly ($, ~, *, #, an open quote, a heredoc).
  for (const command of ['nice -n 5 ! rm -rf ~', 'CI=1 ! cat ~/.env', 'nice -n 5 coproc cat $HOME/.env', 'timeout 5 time cat *.env',
    'nohup if cat .env # x', 'nice ! cat "x', 'CI=1 ! cat <<EOF', 'nice -n 5 { cat *.env; }', 'nice -n 5 [[ -f $F ]] && sudo ls'])
    hard(command);
  // ... or in a later segment, refused softly by the lexer or by the parser.
  for (const command of ['nice -n 5 ! true; cat $HOME/.env', 'CI=1 ! true && rm -rf ~', 'X=1 ls; nice -n 5 ! sudo ls', 'eval x; CI=1 ! sudo ls',
    'node -e 1 | nice ! sudo ls'])
    hard(command);
  // Without compound syntax the soft refusal stands.
  for (const [command, reasonCode] of [['echo if; cat $HOME/.env', 'BASH_INDIRECTION'], ['nice -n 5 echo ! ~', 'BASH_UNSUPPORTED_SYNTAX'],
    ['X=1 ls; echo if', 'BASH_INDIRECTION'], ['eval if', 'BASH_INDIRECTION'], ['env ! ls', 'BASH_INDIRECTION']])
    assert.deepEqual(analyzeBash(command), { ok: false, reasonCode, hard: false }, command);
});

test('COMPOUND-6: zsh precommand modifiers (noglob, nocorrect, -) are refused like eval, so enforce mode denies them', t => {
  const root = project(t);
  for (const template of TEMPLATES) {
    const g = gate(root, template, 'enforce');
    for (const command of ['noglob sudo ls', 'noglob sudo -n true', 'nocorrect sudo -n true', 'nocorrect rm -rf /', '- sudo ls', 'CI=1 noglob npm test',
      'nice noglob sudo ls']) {
      const record = bash(g, command);
      assert.equal(record.effectiveDecision, 'deny', `${template}: ${command}`);
      assert.deepEqual(record.reasonCodes, ['BASH_INDIRECTION'], `${template}: ${command}`);
    }
  }
});
