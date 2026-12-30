// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Static admission gate for the supported JavaScript module grammar. Dynamic
// loaders are refused, not treated as a proof of their eventual dependency set.
const path = require('node:path');
const { isBuiltin } = require('node:module');
const fs = require('node:fs');
const { gateFiles, readTextOrFail, opaqueId, sha256Hex, runCli } = require('./lib/scan-utils');
// The single narrow reflection exception: packages/core/src/gate/input.js is
// the ONLY file permitted Object.getOwnPropertyDescriptors, Object.
// getOwnPropertySymbols and Object.getPrototypeOf, as exact direct
// Object.<method>(...) calls, and only after this exact reviewed byte
// identity is authenticated below (never a basename/suffix/comment/boolean).
const GATE_INPUT_HELPER_PATH = 'packages/core/src/gate/input.js';
const GATE_INPUT_HELPER_SHA256 = '035f7b3cd5a51e94fc2b0dea6b2528213a16cff87741b7872e7032fc0887edb4';
const ALLOWED_REFLECTION_MEMBERS = new Set(['getOwnPropertyDescriptors', 'getOwnPropertySymbols', 'getPrototypeOf']);
let parser;
function loadParser() {
  if (parser) return parser;
  const entry = require.resolve('acorn');
  const metadata = require.resolve('acorn/package.json');
  if (sha256Hex(fs.readFileSync(entry)) !== 'fc3ed7b81e58464715d0291402892f22c3d86ea75302645a330390f85d8015c9' ||
      sha256Hex(fs.readFileSync(metadata)) !== '5c1ed7259579a7899b303f514b0194adcb9fe474fc7d136a84c6a45f10eefc84')
    throw new Error('parser-integrity');
  parser = require('acorn');
  return parser;
}
function walk(node, visit, parent = null, key = '') {
  if (!node || typeof node.type !== 'string') return;
  visit(node, parent, key);
  for (const [k, value] of Object.entries(node)) {
    if (Array.isArray(value)) { for (const child of value) walk(child, visit, node, k); }
    else if (value && typeof value.type === 'string') walk(value, visit, node, k);
  }
}
function collectSpecifiers(source, allowReflection = false) {
  const ast = loadParser().parse(source, { ecmaVersion: 2022, sourceType: 'module', allowHashBang: true });
  const found = [];
  const deny = () => found.push({ dynamic: true, reason: 'unsupported-loader' });
  walk(ast, (n, p, key) => {
    if (['ImportDeclaration', 'ExportNamedDeclaration', 'ExportAllDeclaration'].includes(n.type) && n.source)
      found.push({ spec: n.source.value });
    if (n.type === 'ImportExpression') deny();
    if (n.type === 'Identifier' && n.name === 'require') {
      const direct = p && p.type === 'CallExpression' && key === 'callee';
      const main = p && p.type === 'MemberExpression' && key === 'object' && !p.computed && p.property.name === 'main';
      const resolve = p && p.type === 'MemberExpression' && key === 'object' && !p.computed && p.property.name === 'resolve';
      if (!direct && !main && !resolve) deny();
    }
    if (n.type === 'Identifier' && n.name === 'module') {
      const exports = p && p.type === 'MemberExpression' && key === 'object' && !p.computed && p.property.name === 'exports';
      const entryGuard = p && p.type === 'BinaryExpression' && p.operator === '===' &&
        p.left.type === 'MemberExpression' && !p.left.computed && p.left.object.name === 'require' &&
        p.left.property.name === 'main' && p.right === n;
      if (!exports && !entryGuard) deny();
    }
    if (n.type === 'Identifier' && ['eval', 'Function', 'globalThis', 'global', 'Reflect'].includes(n.name)) deny();
    if (n.type === 'MemberExpression') {
      if (n.object.name === 'require' && n.property.name === 'resolve' && (!p || p.type !== 'CallExpression' || key !== 'callee')) deny();
      if (n.computed && n.property.type !== 'Literal') deny();
      const member = n.computed ? n.property.type === 'Literal' ? n.property.value : null : n.property.name;
      const isDirectObjectReflectionCall = allowReflection && !n.computed && n.object.type === 'Identifier' && n.object.name === 'Object' &&
        ALLOWED_REFLECTION_MEMBERS.has(member) && p && p.type === 'CallExpression' && key === 'callee';
      if (!isDirectObjectReflectionCall &&
        ['require', 'createRequire', 'getBuiltinModule', 'mainModule', '_load', 'dlopen', 'constructor', 'eval', 'Function', 'binding', '_linkedBinding', 'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors', 'getOwnPropertyNames', 'getOwnPropertySymbols', 'getPrototypeOf', 'setPrototypeOf', '__proto__'].includes(member)) deny();
    }
    if (['Property', 'MethodDefinition'].includes(n.type)) {
      const property = n.computed ? n.key.type === 'Literal' ? n.key.value : null : n.key.name || n.key.value;
      if (n.computed && n.key.type !== 'Literal') deny();
      if (['constructor', 'eval', 'Function', 'require', 'createRequire', 'getBuiltinModule',
        'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors', 'getOwnPropertyNames',
        'getOwnPropertySymbols', 'getPrototypeOf', 'setPrototypeOf', '__proto__'].includes(property)) deny();
    }
    if (n.type === 'CallExpression' && ((n.callee.type === 'Identifier' && n.callee.name === 'require') ||
      (n.callee.type === 'MemberExpression' && !n.callee.computed && n.callee.object.name === 'require' && n.callee.property.name === 'resolve'))) {
      const arg = n.arguments[0];
      if (n.arguments.length !== 1 || !arg || arg.type !== 'Literal' || typeof arg.value !== 'string') deny();
      else {
        found.push({ spec: arg.value });
        if (['node:module', 'module'].includes(arg.value)) {
          // The gate itself only needs this predicate, never a loader factory.
          if (!p || p.type !== 'VariableDeclarator' || p.id.type !== 'ObjectPattern' ||
              p.id.properties.some(v => v.type !== 'Property' || v.computed || v.key.name !== 'isBuiltin')) deny();
        }
      }
    }
    if (['ExportNamedDeclaration', 'ExportAllDeclaration'].includes(n.type) && n.source && ['node:module', 'module'].includes(n.source.value)) deny();
    if (n.type === 'ImportDeclaration' && ['node:module', 'module'].includes(n.source.value)) {
      if (n.specifiers.some(s => s.type !== 'ImportSpecifier' || s.imported.name !== 'isBuiltin')) deny();
    }
  });
  return found;
}
function resolveRelative(from, spec, files) {
  if (!spec.startsWith('./') && !spec.startsWith('../')) return { ok: false, reason: 'absolute-or-invalid-specifier' };
  if (spec.includes('\\') || spec.includes('\0')) return { ok: false, reason: 'invalid-specifier' };
  const target = path.posix.normalize(path.posix.join(path.posix.dirname(from), spec));
  if (target === '..' || target.startsWith('../')) return { ok: false, reason: 'traversal-escape' };
  if (from.startsWith('packages/core/') && !target.startsWith('packages/core/')) return { ok: false, reason: 'core-boundary-escape' };
  for (const c of [target, `${target}.js`, `${target}.json`, `${target}/index.js`, `${target}/index.json`]) {
    if ((c === `${target}/index.js` || c === `${target}/index.json`) && files.has(`${target}/package.json`)) return { ok: false, reason: 'unsupported-package-resolution' };
    if (files.has(c)) {
      if (!/\.(?:js|mjs|cjs|json)$/.test(c)) return { ok: false, reason: 'unsupported-runtime-extension' };
      return { ok: true, path: c };
    }
  }
  return { ok: false, reason: 'missing-module' };
}
function checkGraph(root) {
  if (loadParser().version !== '8.18.0') throw new Error('parser-version');
  const files = gateFiles(root), set = new Set(files), violations = [];
  const add = (rel, rule) => violations.push({ rule, fileId: opaqueId(rel) });
  for (const rel of files) {
    if (rel.endsWith('package.json')) {
      const pkg = JSON.parse(readTextOrFail(root, rel));
      for (const [field, deps] of Object.entries(pkg)) {
        if (['dependencies', 'optionalDependencies', 'peerDependencies'].includes(field) && Object.keys(deps || {}).length) {
          const cliCore = rel === 'packages/cli/package.json' && field === 'dependencies' &&
            JSON.stringify(deps) === JSON.stringify({ '@yadriworks/secvelope-core': '0.5.1' });
          const launcherCli = rel === 'launcher/package.json' && field === 'dependencies' &&
            JSON.stringify(deps) === JSON.stringify({ '@yadriworks/secvelope-cli': '0.5.1' });
          if (!cliCore && !launcherCli) add(rel, 'external-runtime-dependency');
        }
      }
    }
    if (!/\.(?:js|mjs|cjs)$/.test(rel)) continue;
    let specs;
    try {
      const text = readTextOrFail(root, rel);
      // Authenticate exact complete bytes before granting the narrow
      // reflection exception; never infer authority from basename/suffix.
      const allowReflection = rel === GATE_INPUT_HELPER_PATH && sha256Hex(text) === GATE_INPUT_HELPER_SHA256;
      specs = collectSpecifiers(text, allowReflection);
    } catch (_) { add(rel, 'parse-error'); continue; }
    for (const s of specs) {
      if (s.dynamic) { add(rel, s.reason); continue; }
      if (typeof s.spec !== 'string') { add(rel, 'invalid-specifier'); continue; }
      if (s.spec.startsWith('.') || s.spec.startsWith('/')) {
        const result = resolveRelative(rel, s.spec, set);
        if (!result.ok) add(rel, result.reason);
        else if (result.path.endsWith('.json')) {
          try { JSON.parse(readTextOrFail(root, result.path)); } catch (_) { add(rel, 'invalid-json-module'); }
        }
      } else if (['node:vm', 'vm'].includes(s.spec)) add(rel, 'unsupported-loader');
      else if (isBuiltin(s.spec)) continue;
      else if (['acorn', 'acorn/package.json'].includes(s.spec) && rel === 'scripts/check-require-graph.js') continue;
      else if (s.spec === 'ajv' && rel === 'test/policy/schema.test.js') continue;
      else if (['@yadriworks/secvelope-core', '@yadriworks/secvelope-core/schema.json'].includes(s.spec) &&
          (rel.startsWith('packages/cli/') || ['test/service.test.js', 'test/remote.test.js', 'test/kernel.test.js'].includes(rel) || ['glob', 'canonical-path', 'schema', 'inherit', 'load', 'package'].some(name => rel === `test/policy/${name}.test.js`) ||
           ['contract', 'paths', 'bash', 'layers', 'guardrails', 'compatibility', 'package'].some(name => rel === `test/gate/${name}.test.js`) ||
           ['input', 'chain', 'wire', 'signer', 'keys', 'store', 'writer', 'concurrency', 'verify', 'bundle', 'explain', 'package', 'segments'].some(name => rel === `test/receipts/${name}.test.js`))) {
        const target = s.spec.endsWith('/schema.json') ? 'packages/core/src/policy/schema.json' : 'packages/core/index.js';
        const pkg = JSON.parse(readTextOrFail(root, 'packages/core/package.json'));
        if (pkg.main !== 'index.js' || JSON.stringify(pkg.exports) !== JSON.stringify({ '.': './index.js', './schema.json': './src/policy/schema.json' }) || !set.has(target)) add(rel, 'core-export-contract');
      }

      else if (rel === 'launcher/secvelope.cjs' && s.spec === '@yadriworks/secvelope-cli/bin/secvelope.cjs' &&
        set.has('packages/cli/bin/secvelope.cjs')) continue;
      else add(rel, 'external-dependency');
    }
  }
  return violations;
}
if (require.main === module) runCli('require-graph', checkGraph);
module.exports = { collectSpecifiers, resolveRelative, checkGraph };
