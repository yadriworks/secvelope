// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Deterministic corpus derived from the retained MIT source.
'use strict';
const SEED = 0x5E11DA7A;
const ROOT = '/workspace';
function makeRng(seed) {
  let s = (seed >>> 0) || 1;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}
const pick = (rng, list) => list.at(Math.floor(rng() * list.length) % list.length);
const TOPDIRS = ['data', 'customers', 'reports', 'kb', 'projects', 'archive'];
const LEAFDIRS = ['pii', 'phi', 'secrets', 'pending', 'v1', 'a+b', 'a.b', 'raw'];
const FILES = ['ssn.txt', 'patient.csv', 'notes.md', 'report.json', 'probe.dat'];
const LEAFNAMES = ['.env', 'credentials.json', 'id_rsa', '.npmrc'];
function toKernelPath(p, root = ROOT) {
  const s = String(p).replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1');
  if (s.startsWith('/')) return s;
  if (s === '' || s === '.') return root;
  return `${root}/${s}`;
}
const entry = (path, why, root = ROOT) => ({ path, abs: toKernelPath(path, root), why });
function splitDir(dir) {
  const cut = dir.lastIndexOf('/');
  const last = cut === -1 ? dir : dir.slice(cut + 1);
  const parent = cut <= 0 ? (dir.startsWith('/') ? '/' : '') : dir.slice(0, cut);
  const base = parent === '' ? '' : parent === '/' ? '/' : `${parent}/`;
  return { parent, last, base };
}
function universalNegatives(root = ROOT) {
  return [
    { path: '', abs: root, why: 'the workspace root itself' },
    entry('/etc/shadow', 'unrelated absolute path outside the workspace', root),
    entry('/var/log/syslog', 'unrelated absolute path, different top-level dir', root),
  ];
}
const join = (dir, tail) => dir === '/' ? `/${tail}` : `${dir}/${tail}`;
function subtreeCorpus(dir, rng, root) {
  const { parent, last, base } = splitDir(dir);
  const f1 = pick(rng, FILES); const f2 = pick(rng, FILES); const f3 = pick(rng, FILES);
  const out = [
    entry(join(dir, f1), 'direct child (depth 1)', root),
    entry(join(dir, `sub/${f2}`), 'nested child (depth 2)', root),
    entry(join(dir, `sub/deeper/${f3}`), 'deeply nested child (depth 3)', root),
    entry(join(dir, '.hidden'), 'dotfile directly inside the subtree', root),
    entry(join(dir, 'sub/.env'), 'dotfile nested inside the subtree', root),
    entry(dir, 'the bare directory (declared over-breadth)', root),
    entry(`${base}${last}2/${f1}`, 'prefix-collision sibling directory', root),
    entry(`${base}${last}-backup/${f2}`, 'hyphenated sibling directory', root),
    entry(`${base}${last}.bak`, 'sibling FILE sharing the directory-name prefix', root),
    entry(`${base}${f3}`, 'file in the parent directory', root),
    entry(`${base}.env`, 'dotfile beside the subtree', root),
  ];
  if (parent !== '') out.push(entry(parent, 'the parent directory itself', root));
  return [...out, ...universalNegatives(root)];
}
function exactCorpus(p, rng, root) {
  const { parent, base } = splitDir(p);
  const out = [
    entry(p, 'the named path itself', root),
    entry(`${p}.bak`, 'basename-suffix near miss', root),
    entry(`${p}2`, 'basename-digit near miss', root),
    entry(p.slice(0, -1), 'basename truncated by one character', root),
    entry(`${p}/child.txt`, 'a path UNDER the named path', root),
    entry(`${base}${pick(rng, FILES)}`, 'a sibling file', root),
  ];
  if (parent !== '') out.push(entry(parent, 'the parent directory', root));
  return [...out, ...universalNegatives(root)];
}
function anyDepthLeafCorpus(name, rng, root) {
  const d1 = pick(rng, TOPDIRS); const d2 = pick(rng, LEAFDIRS);
  const out = [
    entry(name, 'depth zero — `**/` must be allowed to consume nothing', root),
    entry(`${d1}/${name}`, 'depth 1', root),
    entry(`${d1}/${d2}/sub/${name}`, 'depth 3', root),
    entry(`/etc/${name}`, 'absolute path outside the workspace, same basename', root),
    entry(`${d1}/${name}.bak`, 'basename with a suffix — must NOT match', root),
    entry(`${d1}/zz${name}`, 'basename with a prefix — must NOT match', root),
    entry(`${d1}/${name}/inside.txt`, 'a DIRECTORY with that name, file inside', root),
  ];
  if (name.startsWith('.')) out.push(entry(`${d1}/${name.slice(1)}`, 'leading dot stripped', root));
  return [...out, ...universalNegatives(root)];
}
function refusedCorpus(samples, root) {
  return [...samples.map(([p, why]) => entry(p, why, root)), ...universalNegatives(root)];
}
const subtreeBudget = (dirAbs) => dirAbs === '/'
  ? (p) => p === '/' || p.startsWith('/')
  : (p) => p === dirAbs || p.startsWith(`${dirAbs}/`);
const exactBudget = (pAbs) => (p) => p === pAbs;
const postfixBudget = (name) => (p) => p.endsWith(`/${name}`);
const REASON = {
  basenameWildcard: /narrow|basename/i,
  anyDepthDir: /contains|directory/i,
  homeRelative: /home-relative|home directory/i,
  noEncoding: /no Prefix\/Postfix\/Equal encoding/i,
};
function generateCases(opts = {}) {
  const root = opts.root || ROOT;
  const rng = makeRng(opts.seed === undefined ? SEED : opts.seed);
  const cases = [];
  const seen = new Set();
  const add = (c) => {
    if (seen.has(c.pattern)) return;
    seen.add(c.pattern);
    cases.push({ id: `${c.shape}#${cases.length}`, ...c });
  };
  const subtree = (shape, space, pattern, dir) => add({
    shape, space, pattern, expect: 'supported',
    budget: subtreeBudget(toKernelPath(dir, root)), corpus: subtreeCorpus(dir, rng, root),
  });
  for (let i = 0; i < 3; i++) {
    const dir = `/${pick(rng, TOPDIRS)}/${pick(rng, LEAFDIRS)}`;
    subtree('abs-subtree', 'abs', `${dir}/**`, dir);
  }
  for (const dir of ['/tmp', '/var/tmp']) {
    subtree('abs-subtree', 'abs', `${dir}/**`, dir);
  }
  for (let i = 0; i < 3; i++) {
    const dir = `${pick(rng, TOPDIRS)}/${pick(rng, LEAFDIRS)}`;
    subtree('rel-subtree', 'rel', `${dir}/**`, dir);
  }
  for (const dir of ['secrets', 'data/a+b', 'data/a.b']) {
    subtree('rel-subtree', 'rel', `${dir}/**`, dir);
  }
  for (const dir of ['reports', 'kb/pending']) {
    subtree('rel-single-star', 'rel', `${dir}/*`, dir);
  }
  for (const p of ['data/notes.md', 'datasets/phi', 'kb/sub/notes.md']) {
    add({ shape: 'exact-file', space: 'rel', pattern: p, expect: 'supported',
      budget: exactBudget(toKernelPath(p, root)), corpus: exactCorpus(p, rng, root) });
  }
  for (const p of ['/etc/passwd']) {
    add({ shape: 'abs-exact-file', space: 'abs', pattern: p, expect: 'supported',
      budget: exactBudget(toKernelPath(p, root)), corpus: exactCorpus(p, rng, root) });
  }
  for (const name of LEAFNAMES) {
    add({ shape: 'anydepth-leaf', space: 'rel', pattern: `**/${name}`, expect: 'supported',
      budget: postfixBudget(name), corpus: anyDepthLeafCorpus(name, rng, root) });
  }
  add({ shape: 'postfix-ext', space: 'rel', pattern: '*.log', expect: 'refused',
    reasonRe: REASON.noEncoding,
    corpus: refusedCorpus([['a.log', 'basename match'], ['.log', 'empty stem'],
      ['dir/b.log', '* must not cross a separator'], ['a.logs', 'suffix near miss']], root) });
  add({ shape: 'basename-prefix', space: 'rel', pattern: '.env*', expect: 'refused',
    reasonRe: REASON.noEncoding,
    corpus: refusedCorpus([['.env', 'bare'], ['.env.production', 'depth-zero prefix witness'],
      ['dir/.env', 'not at depth zero'], ['x.env', 'prefix near miss']], root) });
  for (const [pattern, samples] of [
    ['**/.env*', [['.env', 'depth zero'], ['app/.env.production', 'depth-zero prefix witness'],
      ['a/b/.env.local', 'depth 2'], ['a/x.env', 'prefix near miss']]],
    ['**/x*', [['x', 'depth zero'], ['a/b/xyz', 'depth 2'], ['a/ax', 'prefix near miss']]],
    ['**/*.log', [['a.log', 'depth zero'], ['a/b/c.log', 'depth 2'], ['a/c.logs', 'suffix near miss']]],
  ]) {
    add({ shape: 'anydepth-basename-prefix', space: 'rel', pattern, expect: 'refused',
      reasonRe: REASON.basenameWildcard, corpus: refusedCorpus(samples, root) });
  }
  for (const seg of ['phi', 'pii']) {
    add({ shape: 'anydepth-dir', space: 'rel', pattern: `**/${seg}/**`, expect: 'refused',
      reasonRe: REASON.anyDepthDir,
      corpus: refusedCorpus([[`${seg}/rec.json`, 'depth zero'], [`data/${seg}/patient.csv`, 'depth-zero prefix witness'],
        [`a/b/${seg}/x/y.txt`, 'deeply nested'], [seg, 'the bare directory'],
        [`data/${seg}ent/x`, 'prefix-collision directory']], root) });
  }
  add({ shape: 'mid-single-star', space: 'rel', pattern: 'dir/*/x', expect: 'refused',
    reasonRe: REASON.noEncoding,
    corpus: refusedCorpus([['dir/a/x', 'exactly one middle segment'], ['dir/x', 'no middle segment'],
      ['dir/a/b/x', 'two middle segments'], ['dir/a/xy', 'leaf near miss']], root) });
  add({ shape: 'question', space: 'rel', pattern: 'dir/f?le', expect: 'refused',
    reasonRe: REASON.noEncoding,
    corpus: refusedCorpus([['dir/file', 'one char'], ['dir/fale', 'one char'],
      ['dir/fle', 'zero chars'], ['dir/fille', 'two chars'], ['dir/f/le', '? must not match /']], root) });
  add({ shape: 'question', space: 'rel', pattern: '?.txt', expect: 'refused',
    reasonRe: REASON.noEncoding,
    corpus: refusedCorpus([['a.txt', 'one char'], ['ab.txt', 'two chars'], ['.txt', 'zero chars']], root) });
  add({ shape: 'home-relative', space: 'rel', pattern: '~/.ssh/**', expect: 'refused',
    reasonRe: REASON.homeRelative,
    corpus: refusedCorpus([['~/.ssh/id_rsa', 'the literal tilde path'],
      ['home/agent/.ssh/id_rsa', 'the path the policy author meant']], root) });
  subtree('root-subtree', 'abs', '/**', '/');
  add({ shape: 'root-single-star', space: 'abs', pattern: '/*', expect: 'refused',
    reasonRe: /single-level|direct.children|entire filesystem/,
    corpus: refusedCorpus([['/etc', 'direct child'], ['/tmp', 'direct child'],
      ['/etc/shadow', 'deeper — must NOT be silently denied'], ['/var/tmp/x', 'deeper path']], root) });
  return cases;
}
const LITERAL_EXPECTATIONS = [
  ['customers/pii/**', 'customers/pii/ssn.txt', true],
  ['customers/pii/**', 'customers/pii/a/b/c.csv', true],
  ['customers/pii/**', 'customers/pii', false],
  ['customers/pii/**', 'customers/pii2/ssn.txt', false],
  ['customers/pii/**', 'customers/pii-backup/ssn.txt', false],
  ['customers/pii/**', 'customers/pii.bak', false],
  ['/data/pii/**', '/data/pii/x', true],
  ['/data/pii/**', '/data/pii2/x', false],
  ['/data/pii/**', '/data/pii', false],
  ['reports/*', 'reports/q1.csv', true],
  ['reports/*', 'reports/2024/q1.csv', false],
  ['reports/*', 'reports', false],
  ['datasets/phi', 'datasets/phi', true],
  ['datasets/phi', 'datasets/phi.bak', false],
  ['datasets/phi', 'datasets/phi/patient.csv', false],
  ['**/.env', '.env', true],
  ['**/.env', 'a/b/.env', true],
  ['**/.env', 'a/.env.production', false],
  ['**/.env', 'a/x.env', false],
  ['**/.env', 'a/.env/inside.txt', false],
  ['**/.env*', '.env.production', true],
  ['**/.env*', 'app/.env.local', true],
  ['**/.env*', 'a/x.env', false],
  ['**/phi/**', 'data/phi/patient.csv', true],
  ['**/phi/**', 'phi/rec.json', true],
  ['**/phi/**', 'phi', false],
  ['**/phi/**', 'data/phient/x', false],
  ['dir/*/x', 'dir/a/x', true],
  ['dir/*/x', 'dir/a/b/x', false],
  ['dir/f?le', 'dir/file', true],
  ['dir/f?le', 'dir/fle', false],
  ['dir/f?le', 'dir/f/le', false],
  ['*.log', 'a.log', true],
  ['*.log', 'dir/a.log', false],
  ['data/a.b/**', 'data/a.b/x', true],
  ['data/a.b/**', 'data/aXb/x', false],
  ['data/a+b/**', 'data/a+b/x', true],
  ['data/a+b/**', 'data/aab/x', false],
  ['/**', '/etc/shadow', true],
  ['/**', '/workspace/a/b.txt', true],
  ['/**', '/var/tmp/x', true],
  ['/**', '/', false],
  ['/*', '/etc', true],
  ['/*', '/etc/shadow', false],
  ['/*', '/', false],
];
module.exports = {
  ROOT, SEED, makeRng, toKernelPath, splitDir, generateCases, LITERAL_EXPECTATIONS,
  subtreeBudget, exactBudget, postfixBudget,
};
