// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The strict renderer for text a person reviews before loosening the policy (secvelope allow, the denial
// journal, secvelope observe, secvelope policy accept). A path, command, URL or tool name is attacker-
// influenced: an agent picks it. Shown raw, an ESC sequence could repaint or erase the review, a carriage
// return could overwrite the line, and a bidirectional control could reorder what the eye reads, so the
// person approves something other than what is written. Every such character is shown as a visible
// escape instead: C0 controls (ESC among them), DEL and C1 controls as \xNN, line and paragraph
// separators and the bidirectional controls (ALM, LRM, RLM, LRE..RLO, LRI..PDI) as \uNNNN. Nothing else
// is changed, so a plain target reads exactly as the gate saw it.
//
// exactRefusal says when a target must not become an exact rule at all: a control, bidirectional or
// line-break character (a person cannot see what it would name), or a glob metacharacter (*, ?, [, {),
// which a rule would read as a pattern covering other targets too.
const UNSAFE_CLASS = '[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029\\u061c\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069]';
const UNSAFE = new RegExp(UNSAFE_CLASS, 'g');
const UNSAFE_TEST = new RegExp(UNSAFE_CLASS);
const GLOB_META = /[*?[{]/;

function escapeCharacter(character) {
  const code = character.charCodeAt(0);
  return code <= 0xff ? `\\x${code.toString(16).padStart(2, '0')}` : `\\u${code.toString(16).padStart(4, '0')}`;
}
// The text with every unsafe character escaped, cut to at most `limit` characters (an ellipsis marks the
// cut, and a cut never splits an escape or a surrogate pair).
function renderSafe(value, limit = Infinity) {
  const pieces = Array.from(String(value), character => UNSAFE_TEST.test(character) ? escapeCharacter(character) : character);
  const whole = pieces.join('');
  if (whole.length <= limit) return whole;
  let out = '';
  for (const piece of pieces) { if (out.length + piece.length > limit - 1) break; out += piece; }
  return `${out}…`;
}
// renderSafe in double quotes (no JSON escaping on top, so an escape reads \x1b, not \\x1b).
function quoteSafe(value, limit = 200) { return `"${renderSafe(value, limit)}"`; }
function hasUnsafe(value) { return UNSAFE_TEST.test(String(value)); }
// Why `value` cannot be named by an exact rule, or null when it can.
function exactRefusal(value) {
  const text = String(value);
  if (UNSAFE_TEST.test(text)) return 'it holds control, bidirectional or line-break characters, which a person cannot check on the screen';
  if (GLOB_META.test(text)) return 'it holds a glob character (*, ?, [ or {), which a rule would read as a pattern covering other calls too';
  return null;
}

module.exports = { renderSafe, quoteSafe, hasUnsafe, exactRefusal, UNSAFE, GLOB_META };
