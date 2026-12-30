// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// OUTPUT-OPERANDS: reader and extractor commands name a file (or a directory of
// files) they write. That output must be checked against the deny lists as a
// write, not read as an input, so a write-denied file (.claude/settings.local.json,
// .mcp.json) cannot be overwritten through a command the gate lets through as a
// reader. The read-only everyday forms keep the decision they had at the base.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { buildProject } = require('./fixtures/everyday-corpus');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const TEMPLATES = ['claude-code', 'owasp-baseline'];

function project(t) {
  const root = buildProject(os.tmpdir());
  // Plain in-project files the readers can take as inputs and benign outputs.
  fs.writeFileSync(path.join(root, 'payload.json'), '{}\n');
  fs.writeFileSync(path.join(root, 'f'), 'a\nb\n');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function engines(root) {
  return TEMPLATES.map(name => {
    const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')), mode: 'enforce' };
    return [name, core.createGate({ root, policy })];
  });
}
let counter = 0;
function decide(gate, command) {
  counter += 1;
  return gate.evaluate({ decisionId: `output-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
// Every command denies in enforce mode under both templates.
function denies(list, commands) {
  for (const [name, gate] of list) {
    for (const command of commands) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
    }
  }
}
// Allowed, with no reason or only the subprocess advisory.
function allows(list, commands) {
  for (const [name, gate] of list) {
    for (const command of commands) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'allow', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
      assert.ok(record.reasonCodes.every(code => code === 'SUBPROCESS_AUDIT'), `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
    }
  }
}

// For each reader/extractor that writes a named file, the write into a
// write-denied file denies under both templates.
const WRITES_INTO_DENIED = [
  // uniq [IN [OUT]]: the second operand is the output file.
  'uniq payload.json .claude/settings.local.json', 'uniq payload.json .mcp.json', 'uniq f .mcp.json',
  // sort -o F / --output=F.
  'sort -o .claude/settings.local.json f', 'sort -o .mcp.json f', 'sort --output=.mcp.json f',
  // split [IN [PREFIX]] and csplit -f PREFIX: output files start with the prefix.
  'split -l 10 f .claude/settings.local.json', 'split f .mcp.json', 'csplit -f .mcp.json f 2', 'csplit --prefix=.mcp.json f 2',
  // shuf -o F, base64 -o F (BSD), iconv -o F.
  'shuf -o .mcp.json f', 'base64 -o .mcp.json f', 'base64 --output=.mcp.json f', 'iconv -o .mcp.json f',
  // diff --output / git diff --output=F.
  'diff --output=.mcp.json f f', 'diff --output .mcp.json f f', 'git diff --output=.mcp.json',
  // patch -o F / -r F.
  'patch -o .mcp.json f', 'patch -r .mcp.json f',
  // xxd IN OUT.
  'xxd f .mcp.json', 'xxd f .claude/settings.local.json',
  // tee is a writer.
  'tee .mcp.json', 'tee -a .claude/settings.local.json',
];
// The sed w command and the sed -i option, and awk print redirection, name an
// output file that cannot be read as an operand: the form is refused.
const REFUSED_WRITERS = [
  "sed 'w .mcp.json' f", "sed 's/a/b/w .mcp.json' f", "sed -e 'w .mcp.json' f", "sed '1,$w out' f",
  'awk \'{print > ".mcp.json"}\' f', 'awk \'{print $1 >> ".claude/settings.local.json"}\' f', 'gawk \'{printf("%s",$0) > ".mcp.json"}\' f',
];
// sed -i edits its named operand in place; a write-denied operand denies.
const SED_IN_PLACE = ['sed -i s/a/b/ .mcp.json', 'sed -i.bak s/a/b/ .claude/settings.local.json'];
// unzip and tar extract arbitrary files into a directory; extraction into a
// write-denied folder denies.
const EXTRACT_INTO_DENIED = ['unzip -d .claude archive.zip', 'tar -xf archive.tar -C .claude'];

test('OUTPUT-1: a reader that writes a named operand denies writing a write-denied file, under both templates', t => {
  denies(engines(project(t)), WRITES_INTO_DENIED);
});

test('OUTPUT-2: sed writes and awk print redirection are refused, and sed -i to a denied operand denies', t => {
  const list = engines(project(t));
  denies(list, REFUSED_WRITERS);
  denies(list, SED_IN_PLACE);
  for (const [name, gate] of list) {
    for (const command of REFUSED_WRITERS) {
      const record = decide(gate, command);
      assert.deepEqual(record.reasonCodes, ['BASH_INDIRECTION'], `${name}: ${JSON.stringify(command)}`);
    }
  }
});

test('OUTPUT-3: extraction into a write-denied folder denies, under both templates', t => {
  denies(engines(project(t)), EXTRACT_INTO_DENIED);
});

test('OUTPUT-4: the read-only everyday forms keep their decision', t => {
  const list = engines(project(t));
  // Plain readers with no output operand: allowed outright.
  allows(list, ['uniq f', 'uniq -c f', 'sort f', 'base64 f', 'diff f f', 'xxd f', "sed -n '1,20p' f", "awk '{print $1}' f"]);
  // A pipeline reader keeps its allow.
  allows(list, ['sort -u f | head']);
  // Readers whose output is a plain in-project file stay allowed.
  allows(list, ['uniq payload.json out.txt', 'sort -o out.txt f', 'xxd f out.hex', 'sed -i.bak s/a/b/ f']);
  // Opaque readers and their explicit prefixes stay allowed as before.
  allows(list, ['split -l 10 f', 'split -l 10 f part', 'csplit -f part f 2', 'shuf -o out.txt f', 'iconv -o out.txt f']);
});

// split/csplit name each output PREFIX + a generated suffix (+ split's
// --additional-suffix, or csplit's --suffix-format): the names they produce
// are checked, so a suffix cannot complete a write-denied name.
const SUFFIXED_OUTPUTS = [
  'split --additional-suffix=.json f .claude/settings', 'split --additional-suffix .json f .claude/settings',
  'split -a 2 --additional-suffix .json f .claude/settings', "csplit -s -b '%02d.local.json' -f .claude/settings f 2",
  'csplit --suffix-format=%d.local.json -f .claude/settings f 2',
];
// A prefix ending in a folder writes new files into it.
const PREFIX_FOLDERS = ['split -l 1 f .claude/hooks/', 'csplit -f .claude/hooks/ f 2', 'split f .claude/helpers/', 'split f .codex/'];
// An attached short-option value names the same output as the spaced form.
const ATTACHED_OUTPUTS = ['shuf -o.mcp.json f', 'iconv -o.mcp.json f', 'patch -o.mcp.json f', 'csplit -f.mcp.json f 2', 'csplit -sf .mcp.json f 2'];

test('OUTPUT-5: split/csplit suffixes, folder prefixes and attached output options deny a write-denied name', t => {
  const root = project(t);
  const list = engines(root);
  denies(list, [...SUFFIXED_OUTPUTS, ...PREFIX_FOLDERS, ...ATTACHED_OUTPUTS]);
  // The prefix folder denies whether or not it already holds a file.
  fs.mkdirSync(path.join(root, '.claude', 'hooks'), { recursive: true });
  fs.writeFileSync(path.join(root, '.claude', 'hooks', 'pre.sh'), '#!/bin/sh\n');
  denies(engines(root), PREFIX_FOLDERS);
  // A suffix format that cannot be read is refused.
  denies(list, ['csplit --suffix-format=.local.json -f .claude/settings f 2', 'split --bogus f part']);
  allows(list, ['split -l 10 -d --additional-suffix=.csv f part_', 'csplit f 2', 'shuf -o out.txt f']);
});

test('OUTPUT-6: extraction into a write-denied folder denies when the folder is empty or absent', t => {
  const root = project(t);
  // The fixture has no .claude/hooks and no .codex; .claude has no settings.local.json.
  fs.rmSync(path.join(root, '.claude', 'settings.local.json'), { force: true });
  const list = engines(root);
  denies(list, ['unzip a.zip -d .claude/hooks', 'unzip -d .claude/hooks a.zip', 'unzip a.zip -x foo -d .claude/hooks',
    'unzip -d .codex a.zip', 'unzip -d.codex a.zip', 'unzip -d .claude a.zip']);
  // Listing, testing and printing modes write nothing.
  allows(list, ['unzip -l a.zip', 'unzip -t a.zip', 'unzip -p a.zip x', 'unzip -d out a.zip', 'unzip -o a.zip -d build']);
});

test('OUTPUT-7: sed w after a mixed address range and awk redirection to an expression are refused', t => {
  const list = engines(project(t));
  const refused = ["sed -n '1,/b/w .mcp.json' f", "sed '1,/b/ w .claude/settings.local.json' f", "sed '/a/,+2w .mcp.json' f",
    "awk -v o=.mcp.json '{print > o}' f", "awk -v o=.claude/settings.local.json '{print > o}' f", 'awk \'BEGIN{o=".mcp.json"}{print > o}\' f'];
  for (const [name, gate] of list) {
    for (const command of refused) assert.deepEqual(decide(gate, command).reasonCodes, ['BASH_INDIRECTION'], `${name}: ${JSON.stringify(command)}`);
  }
  // A comparison in parentheses and a > inside a string are not redirects.
  allows(list, ["awk '{print ($1 > 2)}' f", 'awk \'{print "<" $1 ">"}\' f', "sed 's/a/w/' f"]);
});
