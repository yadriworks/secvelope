// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Derived canonical parser/program; source MIT notice is retained in LICENSES.
function parseGlob(pattern) {
  const p = String(pattern);
  const tokens = [];
  for (let i = 0; i < p.length; i++) {
    const c = p.at(i);
    if (c === '*') {
      if (p.at(i + 1) === '*') {
        // `**/` — allow it to consume nothing, so `**/x` matches a bare `x`.
        if (p.at(i + 2) === '/') { tokens.push(['prefix']); i += 2; }
        else { tokens.push(['any']); i += 1; }
      } else {
        tokens.push(['segment']);
      }
    } else if (c === '?') {
      tokens.push(['character']);
    } else {
      tokens.push(['literal', c.charCodeAt(0)]);
    }
  }
  return tokens;
}

function globToRegex(pattern, options = {}) {
  validatePattern(pattern);
  validateOptions(options);
  const out = parseGlob(pattern).map(([kind, unit]) => {
    // Path mode uses [\s\S] rather than `.`: a JS `.` excludes LF, CR, U+2028 and
    // U+2029, which would make `**` blind to a filename containing any of them
    // while `*` ([^/]) still matched it. A deny naming a subtree must cover the
    // whole subtree. Command and DNS mode keep `.` — there a value spanning a
    // line break is not a single token. This must stay in step with the NFA's
    // ranges.universe, which GLOB-6 checks by comparing the two engines.
    const star = options.commandMode || options.dnsMode ? '.' : '[\\s\\S]';
    if (kind === 'prefix') return options.dnsMode ? `${star}*/` : `(?:${star}*/)?`;
    if (kind === 'any') return `${star}*`;
    if (kind === 'segment') return options.commandMode || options.dnsMode ? '.*' : '[^/]*';
    if (kind === 'character') return options.commandMode || options.dnsMode ? '.' : '[^/]';
    const c = String.fromCharCode(unit);
    return '\\^$.|+()[]{}'.includes(c) ? `\\${c}` : c;
  }).join('');
  return new RegExp(options.anchored === false ? out : `^${out}$`, options.caseInsensitive ? 'i' : '');
}

/** Portable NFA from the SAME parser as the canonical regex. The consumer
 * normalizes paths with secvelope-path-v1 and evaluates UTF-16 code units. Edges are
 * [inclusiveLowUnit, inclusiveHighUnit, destinationState]; epsilon edges consume
 * nothing. Only the final state accepts. Configuration validity is not evidence
 * that any kernel rule was installed or engaged. */
function compileGlobProgram(pattern) {
  validatePattern(pattern);
  return compileTokens(parseGlob(normalize(pattern)), {});
}
function foldUnit(unit) {
  const upper = String.fromCharCode(unit).toUpperCase();
  // ECMAScript's non-Unicode /i canonicalization never folds a non-ASCII
  // character into ASCII, or one code unit into multiple code units.
  return upper.length !== 1 || (unit >= 128 && upper.charCodeAt(0) < 128) ? unit : upper.charCodeAt(0);
}
function compileTokens(tokens, options) {
  const states = [{ epsilon: [], edges: [] }];
  const fresh = () => { states.push({ epsilon: [], edges: [] }); return states.length - 1; };
  // `universe` is every code unit. `any` deliberately omits the four units that
  // ECMAScript's `.` does not match (LF, CR, U+2028, U+2029) and is kept for the
  // command and DNS modes, where a value spanning a line break is not a single
  // token. Path globs must NOT inherit that exclusion: `**` means "any depth,
  // any name", and a file whose name contains one of those units is still inside
  // the subtree. Before this, `readDeny: ["secrets/**"]` silently failed to match
  // `secrets/a\u2028b.txt` at BOTH the tool gate and the compiled kernel plan,
  // while an allow such as `**/*.txt` matched it — the deny a reader would
  // reasonably believe covers the subtree did not cover it.
  const ranges = {
    segment: [[0, 46], [48, 65535]],
    any: [[0, 9], [11, 12], [14, 8231], [8234, 65535]],
    universe: [[0, 65535]],
  };
  const edges = (from, to, values) => values.forEach(([low, high]) => states.at(from).edges.push([low, high, to]));
  let current = 0;
  for (const [kind, unit] of tokens) {
    const segmentRanges = options.commandMode || options.dnsMode ? ranges.any : ranges.segment;
    if (kind === 'prefix') {
      const body = fresh(), next = fresh();
      const prefixRanges = options.commandMode || options.dnsMode ? ranges.any : ranges.universe;
      states.at(current).epsilon.push(body);
      if (!options.dnsMode) states.at(current).epsilon.push(next);
      edges(body, body, prefixRanges);
      edges(body, next, [[47, 47]]);
      current = next;
    } else {
      const next = fresh();
      if (kind === 'segment' || kind === 'any') {
        states.at(current).epsilon.push(next);
        edges(current, current, kind === 'segment' ? segmentRanges
          : (options.commandMode || options.dnsMode ? ranges.any : ranges.universe));
      } else {
        const literal = options.caseInsensitive ? foldUnit(unit) : unit;
        edges(current, next, kind === 'character' ? segmentRanges : [[literal, literal]]);
      }
      current = next;
    }
  }
  states.forEach(state => { state.edges.forEach(Object.freeze); Object.freeze(state.edges); Object.freeze(state.epsilon); Object.freeze(state); });
  return Object.freeze({ version: 1, normalization: 'secvelope-path-v1', representation: 'utf16', states: Object.freeze(states) });
}

function closure(program, active) {
  const pending = [...active];
  for (let i = 0; i < pending.length; i++) {
    for (const next of program.states.at(pending.at(i)).epsilon) {
      if (!active.has(next)) { active.add(next); pending.push(next); }
    }
  }
  return active;
}
function evaluate(program, text, options) {
  let active = closure(program, new Set([0]));
  const accepting = program.states.length - 1;
  if (options.anchored === false && active.has(accepting)) return true;
  for (let i = 0; i < text.length; i++) {
    const raw = text.charCodeAt(i), unit = options.caseInsensitive ? foldUnit(raw) : raw;
    const next = new Set();
    for (const state of active) {
      for (const [low, high, target] of program.states.at(state).edges) if (unit >= low && unit <= high) next.add(target);
    }
    if (options.anchored === false) next.add(0);
    active = closure(program, next);
    if (options.anchored === false && active.has(accepting)) return true;
    if (!active.size) return false;
  }
  return active.has(accepting);
}

function normalize(p) {
  // Only filesystem globs use native separators. Commands and DNS use text mode.
  const raw = String(p);
  const value = process.platform === 'win32' && raw.includes('\\') ? raw.replaceAll('\\', '/') : raw;
  if (!value.startsWith('./') && !value.includes('//') && !value.endsWith('/')) return value;
  return value.replace(/^\.\//, '').replace(/\/+/g, '/').replace(/\/+$/, '');
}

function validatePattern(pattern) {
  if (typeof pattern !== 'string' || pattern.length > 2048 || !pattern.isWellFormed() || pattern.includes('\0'))
    throw new TypeError('Unsupported glob pattern');
}
function validateOptions(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Object.entries(options).some(([key, value]) => !['commandMode', 'dnsMode', 'anchored', 'caseInsensitive'].includes(key) || typeof value !== 'boolean') ||
      (options.commandMode && options.dnsMode)) throw new TypeError('Unsupported glob options');
}
function globMatch(value, pattern, options = {}) {
  validatePattern(pattern);
  validateOptions(options);
  if (typeof value !== 'string' || !value.isWellFormed() || value.includes('\0')) throw new TypeError('Unsupported glob input');
  const textMode = options.commandMode || options.dnsMode;
  const program = compileTokens(parseGlob(textMode ? pattern : normalize(pattern)), options);
  return evaluate(program, textMode ? value : normalize(value), options);
}
function matchAny(value, patterns, options = {}) {
  validateOptions(options);
  if (!Array.isArray(patterns)) throw new TypeError('Expected glob patterns');
  // Admit every pattern before selecting: a later malformed deny must not disappear.
  for (const pattern of patterns) validatePattern(pattern);
  for (const pattern of patterns) if (globMatch(value, pattern, options)) return pattern;
  return null;
}
module.exports = { globMatch, matchAny, globToRegex, compileGlobProgram, normalize };
