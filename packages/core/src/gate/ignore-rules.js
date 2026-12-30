// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The ignore files ripgrep reads (.rgignore, .ignore, .gitignore and
// .git/info/exclude), compiled and matched the way ripgrep's ignore crate
// does, for the subset of the syntax the gate understands, in ripgrep 14.1 and
// 15. Pure: the walk in subtree-index.js reads the files and decides which
// lines apply where, and which spellings of a path ripgrep may match.
//
// The gate may skip less than ripgrep, never more. An ignore line outside the
// subset is dropped; a whitelist line outside it, and a whole file the gate
// cannot read as ripgrep does, match every path. Where releases differ, an
// ignore line skips only what every release skips. Ignore lines match
// case-sensitively; whitelist lines ASCII-case-insensitively, since ripgrep
// may run with --ignore-file-case-insensitive. Paths and lines are matched on
// their UTF-8 bytes, one character per byte. No RegExp is built from a line:
// every line goes to a map of literal names, literal paths, *suffix or prefix*
// lines, or a general list matched by a counted two-pointer scan.

const MAX_LINE = 1024;
const MAX_GLOBSTARS = 2;
const MAX_MATCH_STEPS = 50000000;
const STAR = -2, ANY = -1, CLASS = 1000;
const GLOBSTAR = Object.freeze({ globstar: true });

// Rust's White_Space, which ripgrep trims from the end of a line. Node's
// trimEnd differs (it keeps U+0085 and trims U+FEFF).
function isWhiteSpace(unit) {
  return (unit >= 0x09 && unit <= 0x0d) || unit === 0x20 || unit === 0x85 || unit === 0xa0 || unit === 0x1680 ||
    (unit >= 0x2000 && unit <= 0x200a) || unit === 0x2028 || unit === 0x2029 || unit === 0x202f || unit === 0x205f || unit === 0x3000;
}
// A line ending in an escaped space keeps its trailing characters.
function trimLine(line) {
  if (line.endsWith('\\ ')) return line;
  let end = line.length;
  while (end > 0 && isWhiteSpace(line.charCodeAt(end - 1))) end -= 1;
  return line.slice(0, end);
}
function isPlain(value) { return /^[\x00-\x7f]*$/.test(value); }
// UTF-8 bytes as one character per byte.
function toBytes(value) { return isPlain(value) ? value : Buffer.from(value, 'utf8').toString('latin1'); }
function lowerAscii(value) { return /[A-Z]/.test(value) ? value.replace(/[A-Z]+/g, run => run.toLowerCase()) : value; }

// ---- compiling ---------------------------------------------------------------------

// The members of a class as globset parses them, from just after [ and an
// optional ! or ^: a leading - is a member, a - after a member starts a
// range, a - after a range extends that range ([a-c-e] is a-e), and a
// trailing - is a member. Returns { ranges, close } or null outside the
// subset: an unclosed class, a leading ] (a member in globset), a [, \, / or
// non-ASCII member, or a range that ends below its start (globset rejects the
// line).
function parseClass(segment, start) {
  const ranges = [];
  let inRange = false;
  for (let at = start; at < segment.length; at += 1) {
    const member = segment.charAt(at), code = segment.charCodeAt(at);
    if (code < 0x20 || code > 0x7e || member === '[' || member === '\\' || member === '/') return null;
    if (member === ']') {
      if (at === start) return null;
      if (inRange) ranges.push([45, 45]);
      return { ranges, close: at };
    }
    if (member === '-' && at === start) ranges.push([45, 45]);
    else if (member === '-' && !inRange) inRange = true;
    else if (inRange) {
      const last = ranges.at(-1);
      if (code < last.at(0)) return null;
      last[1] = code;
      inRange = false;
    } else ranges.push([code, code]);
  }
  return null;
}
// One segment of a glob: tokens are a byte (0-255), ANY (?), STAR (*) or
// CLASS + i for a byte table in classes. Returns null outside the subset.
// fold marks a whitelist line, matched ASCII-case-insensitively.
function tokenize(segment, fold) {
  const tokens = [], classes = [];
  const literal = text => { for (const byte of toBytes(text)) tokens.push((fold ? lowerAscii(byte) : byte).charCodeAt(0)); };
  for (let index = 0; index < segment.length; index += 1) {
    const unit = segment.charAt(index);
    if (unit === '*') { if (tokens.at(-1) !== STAR) tokens.push(STAR); continue; }
    if (unit === '?') { tokens.push(ANY); continue; }
    if (unit === '{' || unit === '}') return null;
    if (unit === '\\') {
      if (index + 1 >= segment.length) return null;
      const point = String.fromCodePoint(segment.codePointAt(index + 1));
      literal(point);
      index += point.length;
      continue;
    }
    if (unit === '[') {
      let start = index + 1, negated = false;
      if (segment.charAt(start) === '!' || segment.charAt(start) === '^') { negated = true; start += 1; }
      const parsed = parseClass(segment, start);
      if (!parsed) return null;
      const members = new Uint8Array(256);
      for (const [low, high] of parsed.ranges) members.fill(1, low, high + 1);
      const matches = code => (members.at(code) === 1) !== negated;
      // A whitelist line sees an ASCII-lower-cased path: a letter matches when
      // either of its cases does, as the class reads it case-sensitively
      // ([!a] matches A) or case-insensitively.
      const final = new Uint8Array(256);
      for (let code = 0; code < 256; code += 1) {
        const letter = (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
        if (matches(code) || (fold && letter && matches(code ^ 32))) final.fill(1, code, code + 1);
      }
      // In ripgrep a class may match the / between two path segments (a
      // negated class, or a range over it). The gate matches one segment at a
      // time, so such a whitelist line is outside the subset; an ignore line
      // that matches less only skips less.
      if (fold && final.at(47) === 1) return null;
      classes.push(final);
      tokens.push(CLASS + classes.length - 1);
      index = parsed.close;
      continue;
    }
    const point = String.fromCodePoint(segment.codePointAt(index));
    literal(point);
    index += point.length - 1;
  }
  return { tokens, classes };
}
function literalKey(segment) {
  return segment.tokens.every(token => token >= 0 && token < 256) ? String.fromCharCode(...segment.tokens) : null;
}
// A line, following ripgrep's GitignoreBuilder::add_line. Returns null for a
// comment, a blank line or a line that can match no path; { white,
// unsupported } outside the subset; or the compiled rule.
function parseLine(raw) {
  if (raw.startsWith('#')) return null;
  let line = trimLine(raw);
  if (!line) return null;
  let white = false, anchored = false;
  if (line.startsWith('\\!') || line.startsWith('\\#')) line = line.slice(1);
  else {
    if (line.startsWith('!')) { white = true; line = line.slice(1); }
    if (line.startsWith('/')) { anchored = true; line = line.slice(1); }
  }
  const unsupported = { white, unsupported: true };
  if (line.length > MAX_LINE) return unsupported;
  let directoryOnly = false;
  if (line.endsWith('/')) {
    directoryOnly = true;
    line = line.slice(0, -1);
    if (line.endsWith('\\')) line = line.slice(0, -1);
  }
  if (!line || line.includes('\\/')) return white ? unsupported : null;
  // A line with no slash matches the last path segment (ripgrep adds **/);
  // one ending in /** matches only below the folder (ripgrep adds /*).
  const last = !anchored && !line.includes('/');
  const parts = last ? [line] : `${line}${line.endsWith('/**') ? '/*' : ''}`.split('/');
  if (parts.some(part => !part)) return white ? unsupported : null;
  const segments = [];
  for (const part of parts) {
    if (part === '**') { segments.push(last ? tokenize('*', white) : GLOBSTAR); continue; }
    if (part.includes('**')) return unsupported;
    const segment = tokenize(part, white);
    if (!segment) return unsupported;
    segments.push(segment);
  }
  if (segments.filter(segment => segment === GLOBSTAR).length > MAX_GLOBSTARS) return unsupported;
  // ripgrep before 15.0.0 matches no name against most globs that end in a
  // literal dot (k., *., a/*.), so such an ignore line is dropped.
  const final = segments.at(-1);
  if (!white && final !== GLOBSTAR && final.tokens.at(-1) === 46) return unsupported;
  return { white, last, directoryOnly, segments };
}
function createMatcher() {
  return { names: new Map(), paths: new Map(), pathNames: new Map(), suffixes: new Map(), prefixes: new Map(), anyName: null, general: [],
    everything: -1, size: 0 };
}
function slotOf(map, key) {
  let slot = map.get(key);
  if (!slot) { slot = { any: -1, dir: -1 }; map.set(key, slot); }
  return slot;
}
// *suffix and prefix* lines, keyed by the suffix's last (the prefix's first)
// byte, then by length, then by the literal itself.
function keyedSlot(byEdge, edge, key) {
  if (!byEdge.has(edge)) byEdge.set(edge, new Map());
  const byLength = byEdge.get(edge);
  if (!byLength.has(key.length)) byLength.set(key.length, new Map());
  return slotOf(byLength.get(key.length), key);
}
function addRule(matcher, rule, index) {
  matcher.size += 1;
  let slot = null;
  if (rule.last) {
    const segment = rule.segments.at(0), tokens = segment.tokens;
    const key = literalKey(segment);
    const tail = literalKey({ tokens: tokens.slice(1) }), head = literalKey({ tokens: tokens.slice(0, -1) });
    if (key !== null) slot = slotOf(matcher.names, key);
    else if (tokens.length === 1 && tokens.at(0) === STAR) slot = matcher.anyName || (matcher.anyName = { any: -1, dir: -1 });
    else if (tokens.at(0) === STAR && tail !== null) slot = keyedSlot(matcher.suffixes, tail.charAt(tail.length - 1), tail);
    else if (tokens.at(-1) === STAR && head !== null) slot = keyedSlot(matcher.prefixes, head.charAt(0), head);
  } else if (rule.segments.every(segment => segment !== GLOBSTAR && literalKey(segment) !== null)) {
    slot = slotOf(matcher.paths, rule.segments.map(literalKey).join('/'));
    // The same line by its last segment alone (see bestByName).
    const named = slotOf(matcher.pathNames, literalKey(rule.segments.at(-1)));
    if (rule.directoryOnly) named.dir = Math.max(named.dir, index);
    else named.any = Math.max(named.any, index);
  }
  if (!slot) {
    // A whole-path line's last segment must match the name, and a literal
    // first segment must start the path: both are checked before splitting.
    // A **/name line matches on the name alone, whatever the folders above.
    const first = rule.segments.at(0), final = rule.segments.at(-1);
    const head = rule.last || first === GLOBSTAR ? null : literalKey(first);
    const anyDepth = rule.last || (rule.segments.length === 2 && first === GLOBSTAR && final !== GLOBSTAR);
    matcher.general.push({ ...rule, index, final: rule.last || final === GLOBSTAR ? null : final, head: head === null ? null : `${head}/`, anyDepth });
    return;
  }
  if (rule.directoryOnly) slot.dir = Math.max(slot.dir, index);
  else slot.any = Math.max(slot.any, index);
}
// A file that blocks every skip in its scope: one whitelist line matching
// every path.
const WHITELIST_ALL = Object.freeze({ all: true, ignore: null, white: null });
// An ignore file's text. A file ripgrep may read differently (it stops at
// invalid UTF-8; a byte-order mark is expected only first) is WHITELIST_ALL.
// After a byte-order mark the first line is never an ignore line: ripgrep
// 14.1.0 keeps the mark in it.
function compileIgnoreFile(text) {
  if (/[\ufffd\0]/.test(text) || text.indexOf('\ufeff', 1) !== -1) return WHITELIST_ALL;
  const marked = text.charCodeAt(0) === 0xfeff;
  const ignore = createMatcher(), white = createMatcher();
  (marked ? text.slice(1) : text).split('\n').forEach((raw, index) => {
    const rule = parseLine(raw);
    if (!rule || (marked && index === 0 && !rule.white)) return;
    if (rule.unsupported) { if (rule.white) { white.everything = Math.max(white.everything, index); white.size += 1; } return; }
    addRule(rule.white ? white : ignore, rule, index);
  });
  for (const matcher of [ignore, white]) matcher.general.sort((left, right) => right.index - left.index);
  return Object.freeze({ all: false, ignore, white });
}
// The same file read only for its whitelist lines (a case variant of the name,
// which ripgrep opens only on a case-insensitive file system).
function whitelistOnly(file) {
  return file.all ? file : Object.freeze({ all: false, ignore: createMatcher(), white: file.white });
}

// ---- matching -----------------------------------------------------------------------

// A step budget shared by a walk: one step per map probe, per general line
// and per byte comparison. Past the limit every match fails and over is set.
function createCounter(limit = MAX_MATCH_STEPS) { return { steps: 0, limit, over: false }; }
function spend(counter) {
  counter.steps += 1;
  if (counter.steps > counter.limit) counter.over = true;
  return !counter.over;
}
function unitMatches(token, code, classes) {
  return token === code || token === ANY || (token >= CLASS && classes.at(token - CLASS).at(code) === 1);
}
// A greedy two-pointer scan: * resumes one byte further on a mismatch.
function scanSegment(segment, text, counter) {
  const tokens = segment.tokens, classes = segment.classes, size = tokens.length;
  let at = 0, position = 0, star = -1, resume = 0;
  while (at < text.length) {
    if (!spend(counter)) return false;
    const token = position < size ? tokens.at(position) : null;
    if (token === STAR) { star = position; position += 1; resume = at; continue; }
    if (token !== null && unitMatches(token, text.charCodeAt(at), classes)) { at += 1; position += 1; continue; }
    if (star === -1) return false;
    position = star + 1;
    resume += 1;
    at = resume;
  }
  while (position < size && tokens.at(position) === STAR) position += 1;
  return position === size;
}
// Segments against path parts; a ** segment tries every split.
function matchSegments(segments, parts, segmentIndex, partIndex, counter) {
  if (counter.over) return false;
  if (segmentIndex === segments.length) return partIndex === parts.length;
  const segment = segments.at(segmentIndex);
  if (segment === GLOBSTAR) {
    for (let next = partIndex; next <= parts.length; next += 1) {
      if (!spend(counter)) return false;
      if (matchSegments(segments, parts, segmentIndex + 1, next, counter)) return true;
    }
    return false;
  }
  return partIndex < parts.length && scanSegment(segment, parts.at(partIndex), counter) &&
    matchSegments(segments, parts, segmentIndex + 1, partIndex + 1, counter);
}
// The highest index of a line matching the probe ({ path, name, parts() },
// byte strings relative to the file's folder), or floor when none above it
// does. With byName only the lines that match on the name alone take part
// (no slash, or **/ and one segment): what ripgrep matches them against is
// then known to end in the name and nothing more.
function bestMatch(matcher, probe, directory, floor, counter, byName = false) {
  let best = Math.max(floor, matcher.everything);
  if (!matcher.size) return best;
  const take = slot => {
    if (!slot) return;
    if (slot.any > best) best = slot.any;
    if (directory && slot.dir > best) best = slot.dir;
  };
  const name = probe.name;
  lastSegmentTiers(matcher, name, take, counter);
  if (!byName && matcher.paths.size && spend(counter)) take(matcher.paths.get(probe.path));
  for (const rule of matcher.general) {
    if (rule.index <= best || counter.over) break;
    if ((rule.directoryOnly && !directory) || (byName && !rule.anyDepth)) continue;
    if (!spend(counter)) break;
    const found = rule.anyDepth && (rule.last || byName) ? scanSegment(rule.segments.at(-1), name, counter)
      : (rule.head === null || probe.path.startsWith(rule.head)) && (rule.final === null || scanSegment(rule.final, name, counter)) &&
        matchSegments(rule.segments, partsOf(probe), 0, 0, counter);
    if (found) { best = rule.index; break; }
  }
  return counter.over ? floor : best;
}
// The literal-name, *suffix, prefix* and * tiers, which hold lines without a
// slash, against a name.
function lastSegmentTiers(matcher, name, take, counter) {
  if (matcher.names.size && spend(counter)) take(matcher.names.get(name));
  if (matcher.anyName && spend(counter)) take(matcher.anyName);
  const endings = matcher.suffixes.size ? matcher.suffixes.get(name.charAt(name.length - 1)) : null;
  if (endings) for (const [length, byKey] of endings) if (length <= name.length && spend(counter)) take(byKey.get(name.slice(name.length - length)));
  const beginnings = matcher.prefixes.size ? matcher.prefixes.get(name.charAt(0)) : null;
  if (beginnings) for (const [length, byKey] of beginnings) if (length <= name.length && spend(counter)) take(byKey.get(name.slice(0, length)));
}
// The highest index of a line whose last segment matches the name, whatever
// its other segments say (a line ending in ** matches every name): a bound on
// what the line matches when the folders ripgrep joins the name to are not
// known. Used for whitelist lines only, which may then block more skips.
function bestByName(matcher, name, directory, floor, counter) {
  let best = Math.max(floor, matcher.everything);
  if (!matcher.size) return best;
  const take = slot => {
    if (!slot) return;
    if (slot.any > best) best = slot.any;
    if (directory && slot.dir > best) best = slot.dir;
  };
  lastSegmentTiers(matcher, name, take, counter);
  if (matcher.pathNames.size && spend(counter)) take(matcher.pathNames.get(name));
  for (const rule of matcher.general) {
    if (rule.index <= best || counter.over) break;
    if (rule.directoryOnly && !directory) continue;
    if (!spend(counter)) break;
    const final = rule.segments.at(-1);
    if (final === GLOBSTAR || scanSegment(final, name, counter)) { best = rule.index; break; }
  }
  return counter.over ? floor : best;
}
// What one file says about an entry: 'ignore', 'whitelist' or null; the last
// matching line wins. paths are the byte spellings, relative to the file's
// folder, that ripgrep may match the file against: an ignore line counts only
// when it matches every spelling, a whitelist line when it matches any.
// Whitelist lines see the paths ASCII-lower-cased. ignoreLines false reads
// only the whitelist lines.
function fileVerdict(file, ignoreLines, paths, directory, counter) {
  if (file.all) return 'whitelist';
  let ignored = -1;
  if (ignoreLines && file.ignore.size && paths.length) {
    ignored = Infinity;
    for (const path of paths) {
      ignored = Math.min(ignored, bestMatch(file.ignore, probeOf(path), directory, -1, counter));
      if (ignored < 0) break;
    }
  }
  let whitelisted = ignored;
  if (file.white.size || file.white.everything >= 0) {
    for (const path of paths) whitelisted = bestMatch(file.white, probeOf(lowerAscii(path)), directory, whitelisted, counter);
  }
  if (whitelisted > ignored) return 'whitelist';
  return ignored >= 0 ? 'ignore' : null;
}
// The same for a file whose folder ripgrep may join the entry's name to an
// unknown path: only lines that match on the name alone ignore (ignoreName,
// or null for none), and every line whose last segment matches one of names
// whitelists.
function nameVerdict(file, ignoreName, names, directory, counter) {
  if (file.all) return 'whitelist';
  const ignored = ignoreName !== null && file.ignore.size ? bestMatch(file.ignore, probeOf(ignoreName), directory, -1, counter, true) : -1;
  let whitelisted = ignored;
  if (file.white.size || file.white.everything >= 0) {
    for (const name of names) whitelisted = bestByName(file.white, lowerAscii(name), directory, whitelisted, counter);
  }
  if (whitelisted > ignored) return 'whitelist';
  return ignored >= 0 ? 'ignore' : null;
}
function probeOf(path) { return { path, name: path.slice(path.lastIndexOf('/') + 1), parts: null }; }
function partsOf(probe) { if (!probe.parts) probe.parts = probe.path.split('/'); return probe.parts; }

module.exports = { compileIgnoreFile, whitelistOnly, fileVerdict, nameVerdict, createCounter, trimLine, isWhiteSpace, toBytes, lowerAscii, isPlain,
  WHITELIST_ALL, MAX_MATCH_STEPS };
