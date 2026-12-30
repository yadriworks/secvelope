// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { glob } = require('@yadriworks/secvelope-core');
const vectors = require('../fixtures/canonical-vectors.json');
const { generateCases, LITERAL_EXPECTATIONS } = require('../fixtures/parity-corpus');
function interpret(program, raw) {
  const text = glob.normalize(raw);
  function closure(states) {
    const out = new Set(states), queue = [...states];
    while (queue.length) for (const next of program.states.at(queue.shift()).epsilon) if (!out.has(next)) { out.add(next); queue.push(next); }
    return out;
  }
  let active = closure([0]);
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i), next = new Set();
    for (const state of active) for (const [low, high, target] of program.states.at(state).edges) if (unit >= low && unit <= high) next.add(target);
    active = closure(next);
  }
  return active.has(program.states.length - 1);
}
test('GLOB-1: all 4720 frozen cases and exact portable programs', t => {
  // The frozen portable programs use POSIX semantics, including one
  // literal backslash pattern. Exercise native separators independently.
  if (process.platform === 'win32') {
    const check = glob.compileGlobProgram('a\\b');
    assert.equal(interpret(check, 'a/b'), true);
    assert.equal(interpret(check, 'a\\b'), true);
    assert.equal(interpret(check, 'a/b/c'), false);
    Object.defineProperty(process, 'platform', { value: 'linux' });
    t.after(() => Object.defineProperty(process, 'platform', { value: 'win32' }));
  }
  assert.equal(vectors.patterns.length, 20); assert.equal(vectors.paths.length, 236);
  for (const [i, pattern] of vectors.patterns.entries()) {
    const program = glob.compileGlobProgram(pattern);
    assert.deepEqual(program, vectors.programs.at(i));
    assert.ok(Object.isFrozen(program) && Object.isFrozen(program.states) && Object.isFrozen(program.states.at(0).epsilon));
    for (const [j, value] of vectors.paths.entries()) {
      const expected = vectors.expected.at(i).at(j) === '1';
      assert.equal(glob.globMatch(value, pattern), expected, JSON.stringify({pattern,value}));
      assert.equal(interpret(program,value), expected);
    }
  }
});
test('GLOB-2: independent literal expectations and deterministic generated corpus', () => {
  for (const [pattern, value, expected] of LITERAL_EXPECTATIONS) assert.equal(glob.globMatch(value,pattern),expected);
  const cases = generateCases(); assert.ok(cases.length >= 30);
  for (const item of cases) for (const sample of item.corpus) assert.equal(glob.globMatch(sample.path,item.pattern),interpret(glob.compileGlobProgram(item.pattern),sample.path));
});
test('GLOB-3: depth zero, separators, normalization and literal regex characters', () => {
  for (const value of ['/.env','.env','a/b/.env']) assert.equal(glob.globMatch(value,'**/.env'),true);
  assert.equal(glob.globMatch('a/b','*'),false);
  assert.equal(glob.globMatch('./a//b/','a/b'),true);
  assert.equal(glob.globMatch('a+b.txt','a+b.txt'),true);
  assert.equal(glob.globMatch('aab.txt','a+b.txt'),false);
  // `**` and `*` must agree about characters that are not `/`. They did not: `*`
  // compiled to [^/] and matched a newline, while `**` compiled to `.` semantics
  // and did not. A review demonstrated the consequence end to end — with
  // readDeny ['secrets/**'] and readAllow ['**/*.txt'], the file
  // secrets/a\u2028b.txt was ALLOWED by the tool gate and granted a read rule in
  // the compiled kernel plan, while secrets/normal.txt was denied by both. A deny
  // that names a subtree now covers every name in it.
  assert.equal(glob.globMatch('a\nb','**'),true);
  assert.equal(glob.globMatch('a\nb','*'),true);
});

test('GLOB-3b: a subtree deny covers every name in the subtree, whatever the bytes', () => {
  // One case per character the old `.` semantics excluded, plus a plain control
  // character and a space, at both wildcard depths and in both engines.
  for (const oddity of ['\n','\r','\u2028','\u2029','\u0001',' ']) {
    const name = `secrets/a${oddity}b.txt`;
    assert.equal(glob.globMatch(name,'secrets/**'),true,JSON.stringify({name,pattern:'secrets/**'}));
    assert.equal(glob.globMatch(name,'**'),true,JSON.stringify({name,pattern:'**'}));
    assert.equal(glob.globMatch(name,'secrets/*'),true,JSON.stringify({name,pattern:'secrets/*'}));
    assert.equal(glob.globMatch(name,'**/*.txt'),true,JSON.stringify({name,pattern:'**/*.txt'}));
    // The NFA and the regex are two independent engines over the same parser.
    assert.equal(glob.globToRegex(glob.normalize('secrets/**')).test(glob.normalize(name)),true);
  }
  // The deny must not have become universal: a sibling subtree is still outside.
  assert.equal(glob.globMatch('public/a\nb.txt','secrets/**'),false);
  assert.equal(glob.globMatch('secrets','secrets/**'),false);
});
test('GLOB-4: supported long patterns match, invalid patterns cannot disappear', () => {
  for (const size of [201,2048]) assert.equal(glob.globMatch('x'.repeat(size),'x'.repeat(size)),true);
  assert.equal(glob.globMatch('😀'.repeat(1024),'😀'.repeat(1024)),true);
  for (const bad of ['x'.repeat(2049),'\ud800','\0',null,3]) {
    assert.throws(()=>glob.globToRegex(bad)); assert.throws(()=>glob.compileGlobProgram(bad));
    assert.throws(()=>glob.matchAny('ok',['ok',bad]));
  }
});
test('GLOB-5: command, DNS, case and unanchored options have explicit semantics', () => {
  assert.equal(glob.globMatch('cat a/b','cat *',{commandMode:true}),true);
  assert.equal(glob.globMatch('cat ./a//b/','cat a/b',{commandMode:true}),false);
  assert.equal(glob.globMatch('A.EXAMPLE','*.example',{dnsMode:true}),false);
  assert.equal(glob.globMatch('A.EXAMPLE','*.example',{dnsMode:true,caseInsensitive:true}),true);
  assert.equal(glob.globMatch('x','**/x',{dnsMode:true}),false);
  assert.equal(glob.globMatch('a/x','**/x',{dnsMode:true}),true);
  assert.equal(glob.globMatch('preFOOpost','foo',{anchored:false,caseInsensitive:true}),true);
  assert.equal(glob.matchAny('a.txt',['*.txt','**']), '*.txt');
  assert.equal(glob.matchAny('a.txt',['*.js']),null);
  assert.throws(()=>glob.globMatch('x','x',{surprise:true}));
  assert.throws(()=>glob.globMatch('x','x',{dnsMode:true,commandMode:true}));
});
test('GLOB-6: separated wildcards use bounded matching and all option forms agree', () => {
  const script = "const {glob}=require('@yadriworks/secvelope-core'); for(const options of [{},{commandMode:true},{dnsMode:true},{anchored:false},{caseInsensitive:true}]) { if(glob.globMatch('b'+'a'.repeat(100),'*a'.repeat(10)+'*b*',options)) process.exit(1); }";
  execFileSync(process.execPath,['-e',script],{cwd:process.cwd(),timeout:3000});
  const patterns=['','*','**','**/x','a?b','*a*b*','A*','ſ','K','Σ','[a]+'];
  const values=['','x','a/x','A/b','aaab','a\nb','a\rb','a\u2028b','abc','ſ','s','K','k','ς','σ','Σ','[a]+'];
  for (const commandMode of [false,true]) for (const dnsMode of [false,true]) {
    if (commandMode && dnsMode) continue;
    for (const anchored of [false,true]) for (const caseInsensitive of [false,true]) {
      const options={commandMode,dnsMode,anchored,caseInsensitive};
      for(const pattern of patterns) for(const value of values) {
        const textMode=commandMode||dnsMode;
        const expected=glob.globToRegex(textMode?pattern:glob.normalize(pattern),options).test(textMode?value:glob.normalize(value));
        assert.equal(glob.globMatch(value,pattern,options),expected,JSON.stringify({pattern,value,options}));
      }
    }
  }
  assert.throws(()=>glob.matchAny('ok',['ok',...Array(1)]));
});
