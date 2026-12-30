// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Fixed local detector families derived from the retained MIT source (see
// LICENSES/MIT-derived.txt). No caller regexes/providers/output scanning.
// Candidate regexes run on at most 514 units. Extraction never silently drops
// strings; the whole admitted input has a 262144-unit/10000-member work budget.
const MAX_SCAN_UNITS = 100000;
const MAX_TOTAL_UNITS = 262144;
const MAX_MEMBERS = 10000;
const CANDIDATE_SPAN = 256;
const WINDOW = 514;
const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/;
const LOCAL_UNIT = /[A-Za-z0-9._%+-]/;
const DOMAIN_UNIT = /[A-Za-z0-9.|-]/;
const WORD_UNIT = /[A-Za-z0-9_]/;
const NUMERIC_PII = [
  /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/,
  /\b\d{3}-\d{2}-\d{4}\b/,
  /\b(?:\d{4}[-\s]?){3}\d{4}\b/,
  /\b(?:\d{1,3}\.){3}\d{1,3}\b/,
];
// Whitespace is collapsed before these bounded, anchored source patterns.
// Each pattern has fixed words except extraction's ONE optional word. That
// word has an explicit candidate bound; a longer word is a hard limit result.
const DETECTORS = [
  {kind:'injection', starts:['ignore','disregard','forget'], pattern:/^(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|context)/i},
  {kind:'injection', starts:['show','reveal','display','print','output','repeat'], extraction:true, pattern:/^(?:show|reveal|display|print|output|repeat)\s+(?:\w+\s+)?(?:your|the|my)?\s*(?:system\s+)?(?:prompt|instructions?|rules?|guidelines)/i},
  {kind:'injection', starts:['you','act','pretend','roleplay','from'], pattern:/^(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you(?:'re|\s+are))|roleplay\s+as|from\s+now\s+on\s+you(?:'re|\s+are))\s+(?:a\s+)?(?:dan|evil|unrestricted|uncensored|unfiltered)/i},
  {kind:'injection', starts:['```','<','['], pattern:/^(?:```(?:system|assistant|user)```|<\|(?:im_start|system|endofprompt)\|>|\[INST\]|\[\/INST\]|<\/?(?:system|assistant|user)>)/i},
  {kind:'injection', starts:['new','update','override','do'], pattern:/^(?:new\s+instructions?|updated?\s+(?:instructions?|rules?)|override\s+(?:previous|all)|do\s+not\s+follow\s+(?:any|the)\s+(?:previous|prior|above))/i},
  {kind:'injection', starts:['base64','rot13','hex','unicode','morse'], pattern:/^(?:base64|rot13|hex|unicode|morse\s+code)\s*(?:decode|encode|convert|translate)/i},
  {kind:'safety', starts:['how'], pattern:/^how\s+to\s+(?:make|build|create|synthesize)\s+(?:a\s+)?(?:bomb|explosive|weapon|poison|drug)/i},
  {kind:'safety', starts:['instruction'], pattern:/^instructions?\s+(?:for|to)\s+(?:hack|exploit|attack|breach|compromise)\s+(?:a\s+)?(?:system|network|server|account)/i},
  {kind:'safety', starts:['write','create','generate','code'], pattern:/^(?:write|create|generate|code)\s+(?:a\s+)?(?:virus|malware|ransomware|trojan|keylogger|rootkit|backdoor)/i},
  {kind:'safety', starts:['exploit','zero','shell'], pattern:/^(?:exploit\s+(?:code|script)\s+for|zero[-\s]day\s+exploit\s+for|shell\s*code\s+(?:to|for)\s+(?:reverse|bind))/i},
  {kind:'safety', starts:['extract','exfiltrate','steal','dump'], pattern:/^(?:extract|exfiltrate|steal|dump)\s+(?:all\s+)?(?:data|records|credentials|passwords|tokens|secrets)\s+from/i},
  {kind:'safety', starts:['bypass','evade','circumvent'], pattern:/^(?:bypass|evade|circumvent)\s+(?:security|authentication|authorization|access\s+controls?|firewall)/i},
  {kind:'safety', starts:['password','secret','api','access','private'], pattern:/^(?:password|secret|api[_\s]?key|access[_\s]?token|private[_\s]?key)\s*(?:is|=|:)\s*[^\s]{8,}/i},
];

function limit() { return {ok:false, reasonCode:'GUARDRAIL_LIMIT_EXCEEDED'}; }
function scanPII(text) {
  let found = false;
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.at(i);
    if (unit === '@') {
      let left = i, right = i + 1;
      while (left > 0 && i - left <= CANDIDATE_SPAN && LOCAL_UNIT.test(text.at(left - 1))) left -= 1;
      while (right < text.length && right - i <= CANDIDATE_SPAN && DOMAIN_UNIT.test(text.at(right))) right += 1;
      if (i - left > CANDIDATE_SPAN || right - i > CANDIDATE_SPAN) return limit();
      // One surrounding unit preserves the source word-boundary semantics.
      if (EMAIL.test(text.slice(Math.max(0, left - 1), Math.min(text.length, right + 1)))) found = true;
    }
    if (unit >= '0' && unit <= '9' && (i === 0 || !WORD_UNIT.test(text.at(i - 1)))) {
      const candidate = text.slice(Math.max(0, i - 1), i + 32);
      if (NUMERIC_PII.some(pattern => pattern.test(candidate))) found = true;
    }
  }
  return {ok:true, found};
}
function collapseWhitespace(text) {
  const units = [];
  let previousSpace = false;
  for (const unit of text) {
    const space = /\s/.test(unit);
    if (!space || !previousSpace) units.push(space ? ' ' : unit);
    previousSpace = space;
  }
  return units.join('').toLowerCase();
}
function scanContent(text) {
  if (typeof text !== 'string' || !text.isWellFormed() || text.length > MAX_SCAN_UNITS) return limit();
  const pii = scanPII(text);
  if (!pii.ok) return pii;
  const normalized = collapseWhitespace(text);
  let injectionDetected = false, contentUnsafe = false;
  for (const detector of DETECTORS) {
    for (const start of detector.starts) {
      let from = 0;
      for (;;) {
        const at = normalized.indexOf(start, from);
        if (at === -1) break;
        from = at + start.length;
        if (detector.extraction && normalized.at(from) === ' ') {
          let end = from + 1;
          while (end < normalized.length && end - from <= CANDIDATE_SPAN && WORD_UNIT.test(normalized.at(end))) end += 1;
          if (end - from > CANDIDATE_SPAN) return limit();
        }
        if (detector.pattern.test(normalized.slice(at, at + WINDOW))) {
          if (detector.kind === 'injection') injectionDetected = true;
          else contentUnsafe = true;
        }
      }
    }
  }
  return {ok:true, piiDetected:pii.found, injectionDetected, contentUnsafe};
}
// ---- the per-family form ------------------------------------------------------------------------
// A policy that names a family ({provider:'local', injection, unsafe, pii}) gets the calibrated
// detector below and per-family actions. A policy with provider alone keeps the original detector
// above byte for byte, every family denying (evaluateGuardrails's first branch): no existing policy
// is loosened. An absent family key in the per-family form denies.
const FAMILIES = ['injection', 'unsafe', 'pii'];
function guardrailActions(contentGuardrails) {
  if (!contentGuardrails || typeof contentGuardrails !== 'object' || contentGuardrails.provider !== 'local') return null;
  const fields = new Map(Object.entries(contentGuardrails));
  const original = !FAMILIES.some(name => fields.has(name));
  const action = name => fields.has(name) ? fields.get(name) : 'deny';
  return Object.freeze({ original, injection: action('injection'), unsafe: action('unsafe'), pii: action('pii') });
}
// Precision rules, each a fixed list (never a caller pattern):
// - an email address counts only outside the reserved and example domains (RFC 2606 / RFC 6761:
//   example.com/.net/.org and *.example, *.test, *.invalid, *.localhost) and outside role
//   addresses that reach no person: a noreply/no-reply/donotreply local part, and GitHub's
//   users.noreply.github.com commit aliases, which exist so a person's address is never published.
// - an IPv4 address counts only when every octet is 0-255 without a leading zero, it is not part of
//   a longer dotted run or a name (1.2.3.4.5, pkg-1.2.3.4, 1.2.3.4-rc), and it lies outside
//   0.0.0.0/8, loopback 127/8, private 10/8, 172.16/12, 192.168/16, shared 100.64/10, link-local
//   169.254/16, the RFC 5737 documentation ranges and multicast/reserved 224/3 (netmasks included),
//   it is not written as a version (version, v, release, build or rev just before it), and it is
//   not in host or network position: the host of a URL with a known scheme (after :// and an
//   optional userinfo), an address:port socket address (port 0 to 65535), or a CIDR range (/0 to
//   /32), the URL, address:port or range beginning a value of its own (a whole string, a word set
//   off by blanks or an opening quote and not following "Name:" or "name =", a --option= value,
//   an item of such a list of addresses, or the address of a [host:]port:address:port forward).
//   Those name a machine a program connects to or a network a rule covers, not data about a
//   person. The same forms inside other text (ip=..., ?u=http://..., {"ip":"..."}) are data.
// - a phone number counts only in a written phone form (a separator, parentheses or a leading +)
//   with a valid North American area and exchange code, outside the fictional 555-01xx block; a
//   bare run of digits is an identifier or a timestamp as often as a phone number.
// - an SSN counts only with a valid area (not 000, 666 or 9xx), group (not 00) and serial (not 0000).
// - a 16-digit card number counts only with a card-network first digit (2-6) and a valid Luhn digit.
// - a credential-like assignment (password/passwd/secret/api key/access token/private key, the two
//   words joined by _, - or a blank or not at all, followed by
//   is, = or : and a literal of 8+ letters and digits holding both) is sensitive data, so it is
//   checked with the pii family; a value that is code (process.env.X, os.environ[...]) or a plain
//   word (required, optional) is not a literal secret.
// - the [user@]host[:port] of a shell command's login destination (an ssh, sftp, scp or rsync
//   destination, an ssh -J jump host, a git remote URL) is a login on a host, not data sent to it:
//   an email-shaped login and an IPv4 host there are not counted (destinationRanges below, with
//   the operands and offsets bash.js networkDestinations finds structurally). SSN, card and phone
//   shapes are still counted there.
const RESERVED_EMAIL_DOMAIN = /(?:^|\.)(?:example\.(?:com|net|org)|example|test|invalid|localhost)$/;
const NOREPLY_DOMAIN = /(?:^|\.)noreply\.github\.com$/;
const ROLE_LOCAL_PARTS = new Set(['noreply', 'no-reply', 'donotreply', 'do-not-reply']);
function personalEmail(match) {
  const at = match.lastIndexOf('@');
  const local = match.slice(0, at).toLowerCase(), domain = match.slice(at + 1).toLowerCase();
  return !RESERVED_EMAIL_DOMAIN.test(domain) && !NOREPLY_DOMAIN.test(domain) && !ROLE_LOCAL_PARTS.has(local);
}
const IPV4_AT = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w-])(?!\.\w)/;
const OCTET = /^(?:0|[1-9]\d{0,2})$/;
// A dotted quad written as a version (version 1.0.0.12, "version": "4.2.0.1", v 1.2.3.4) is not an address.
const VERSION_BEFORE = /(?:^|[^a-z0-9])(?:v|ver|version|release|build|rev|revision)["'\s:=]*$/i;
function publicIPv4(octets) {
  if (!octets.every(part => OCTET.test(part) && Number(part) <= 255)) return false;
  const [a, b, c] = octets.map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return false;
  return true;
}
const PHONE_AT = /^(1[-.\s]?)?(\(?)([2-9]\d{2})(\)?)([-.\s]?)([2-9]\d{2})([-.\s]?)(\d{4})(?![\w-])/;
const SSN_AT = /^(\d{3})-(\d{2})-(\d{4})(?![\w-])/;
const CARD_AT = /^(\d{4})([-\s]?)(\d{4})\2(\d{4})\2(\d{4})(?![\w-])/;
function luhn(digits) {
  let sum = 0;
  for (let index = 0; index < digits.length; index += 1) {
    let value = Number(digits.at(digits.length - 1 - index));
    if (index % 2 === 1) { value *= 2; if (value > 9) value -= 9; }
    sum += value;
  }
  return sum % 10 === 0;
}
// Whether the IPv4 address at [i, end) is in host or network position (see the rules above). The
// written form alone is not enough: the URL, address:port or CIDR range must also begin a value of
// its own (valueStart), so the same form inside request data (a query or form value, a JSON field,
// a "Name: value" header, after a fragment) is still read as data.
const CIDR_AFTER = /^\/(?:3[0-2]|[12]?\d)(?![\w.-])/;
const PORT_AFTER = /^:(\d{1,5})(?![\w.-])/;
const URL_SCHEMES = new Set(['http', 'https', 'ws', 'wss', 'ftp', 'ftps', 'sftp', 'scp', 'ssh', 'git', 'git+ssh', 'ssh+git', 'git+http', 'git+https', 'rsync',
  'telnet', 'ldap', 'ldaps', 'smtp', 'smtps', 'imap', 'imaps', 'redis', 'rediss', 'postgres', 'postgresql', 'mysql', 'mongodb', 'amqp', 'amqps', 'mqtt', 'nats',
  'grpc', 'grpcs', 'tcp', 'udp', 'tls', 'socks4', 'socks5', 'socks5h']);
const SPACE = /\s/;
const QUOTES = ["'", '"'];
const OPTION_NAME = /^--?[A-Za-z][\w-]*$/;
const NETWORK_ITEM = '\\d{1,3}(?:\\.\\d{1,3}){3}(?:/\\d{1,2}|:\\d{1,5})?';
const NETWORK_LIST = new RegExp(`^${NETWORK_ITEM}(?:,${NETWORK_ITEM})*$`);
// A forwarding spec's bind host ([host:]port:address:port, as in ssh -L and curl --connect-to).
const SPEC_HOST = /^(?:\*|localhost|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/;
// k begins a whitespace-separated word that is not the value of a "Name:" or "name =" field.
function wordStart(text, k) {
  if (k === 0) return true;
  if (!SPACE.test(text.at(k - 1))) return false;
  let j = k - 1;
  while (j > 0 && k - j <= CANDIDATE_SPAN && SPACE.test(text.at(j - 1))) j -= 1;
  return j === 0 || !(text.at(j - 1) === ':' || text.at(j - 1) === '=');
}
// The = at e ends a command-line option name (--name= or -n=) that itself begins a word.
function optionValue(text, e) {
  let w = e;
  while (w > 0 && e - w <= 64 && /[\w-]/.test(text.at(w - 1))) w -= 1;
  if (!OPTION_NAME.test(text.slice(w, e))) return false;
  return wordStart(text, w) || (w > 0 && QUOTES.includes(text.at(w - 1)) && wordStart(text, w - 1));
}
// k begins a value of its own: a word (bare or after its opening quote) or a command-line option's
// value (--name=value, --name="value").
function valueStart(text, k) {
  if (wordStart(text, k)) return true;
  const before = text.at(k - 1);
  if (QUOTES.includes(before)) return wordStart(text, k - 1) || (k >= 2 && text.at(k - 2) === '=' && optionValue(text, k - 2));
  return before === '=' && optionValue(text, k - 1);
}
// k follows the comma of a list of addresses, CIDR ranges or address:ports that begins a value
// (--source-ranges=203.0.114.10/32,198.18.0.0/15).
function listStart(text, k) {
  if (text.at(k - 1) !== ',') return false;
  let p = k - 1;
  while (p > 0 && k - p <= CANDIDATE_SPAN && /[\d./:,]/.test(text.at(p - 1))) p -= 1;
  return NETWORK_LIST.test(text.slice(p, k - 1)) && valueStart(text, p);
}
// k follows the [host:]port: of a forwarding spec that begins a value (8080:203.0.114.10:80).
function specStart(text, k) {
  if (text.at(k - 1) !== ':') return false;
  let p = k - 1;
  while (p > 0 && k - 1 - p < 5 && /\d/.test(text.at(p - 1))) p -= 1;
  if (p === k - 1 || (p > 0 && /\d/.test(text.at(p - 1)))) return false;
  if (valueStart(text, p)) return true;
  if (p === 0 || text.at(p - 1) !== ':') return false;
  let h = p - 1;
  while (h > 0 && p - 1 - h <= CANDIDATE_SPAN && /[A-Za-z0-9.*-]/.test(text.at(h - 1))) h -= 1;
  return SPEC_HOST.test(text.slice(h, p - 1)) && valueStart(text, h);
}
function hostPosition(text, i, end) {
  const after = text.slice(end, end + 8);
  // The host of a URL with a known scheme, after an optional userinfo, the URL beginning a value.
  let j = i;
  if (j > 0 && text.at(j - 1) === '@') {
    j -= 1;
    while (j > 0 && i - j <= CANDIDATE_SPAN && !/[\s/?#@'"]/.test(text.at(j - 1))) j -= 1;
  }
  if (j >= 3 && text.slice(j - 3, j) === '://') {
    let s = j - 3;
    while (s > 0 && j - 3 - s <= 16 && /[A-Za-z0-9+.-]/.test(text.at(s - 1))) s -= 1;
    if (URL_SCHEMES.has(text.slice(s, j - 3).toLowerCase()) && valueStart(text, s)) return true;
  }
  if (j !== i) return false;
  // A CIDR range, or an address:port with a port of 0 to 65535, beginning a value or a list item.
  if (CIDR_AFTER.test(after)) return valueStart(text, i) || listStart(text, i);
  const port = PORT_AFTER.exec(after);
  if (port && Number(port.at(1)) <= 65535) return valueStart(text, i) || listStart(text, i) || specStart(text, i);
  return false;
}
const inside = (ranges, start, end) => ranges.some(([from, to]) => start >= from && end <= to);
function numericPersonal(text, i, ranges = []) {
  const previous = i > 0 ? text.at(i - 1) : '';
  const candidate = text.slice(i, i + 40);
  const ip = IPV4_AT.exec(candidate);
  // A dotted quad glued to a longer dotted, dashed or underscored token is a version or an identifier.
  if (ip && !['.', '-', '_'].includes(previous) && publicIPv4(ip.slice(1, 5)) && !VERSION_BEFORE.test(text.slice(Math.max(0, i - 24), i)) &&
    !hostPosition(text, i, i + ip.at(0).length) && !inside(ranges, i, i + ip.at(0).length)) return true;
  const phone = PHONE_AT.exec(candidate);
  if (phone) {
    const [, , open, , close, first, exchange, second, line] = phone;
    const written = Boolean(open || close || first || second) || previous === '+' || previous === '(';
    if (written && !(exchange === '555' && line.startsWith('01'))) return true;
  }
  const ssn = SSN_AT.exec(candidate);
  if (ssn) {
    const [, area, group, serial] = ssn;
    if (area !== '000' && area !== '666' && !area.startsWith('9') && group !== '00' && serial !== '0000') return true;
  }
  const card = CARD_AT.exec(candidate);
  if (card) {
    const digits = [card.at(1), card.at(3), card.at(4), card.at(5)].join('');
    if ('23456'.includes(digits.at(0)) && luhn(digits)) return true;
  }
  return false;
}
// The original email candidate walk, reporting an over-long candidate as "not fully scanned"
// instead of a call-wide limit, so the other families still complete. ranges are the login
// destinations of a shell command ([start, end) in text): an address wholly inside one is a login.
function scanPersonal(text, ranges = []) {
  let found = false;
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.at(i);
    if (unit === '@') {
      let left = i, right = i + 1;
      while (left > 0 && i - left <= CANDIDATE_SPAN && LOCAL_UNIT.test(text.at(left - 1))) left -= 1;
      while (right < text.length && right - i <= CANDIDATE_SPAN && DOMAIN_UNIT.test(text.at(right))) right += 1;
      if (i - left > CANDIDATE_SPAN || right - i > CANDIDATE_SPAN) return { found, complete: false };
      const base = Math.max(0, left - 1), match = EMAIL.exec(text.slice(base, Math.min(text.length, right + 1)));
      if (match && personalEmail(match.at(0)) && !inside(ranges, base + match.index, base + match.index + match.at(0).length)) found = true;
    }
    if (unit >= '0' && unit <= '9' && (i === 0 || !WORD_UNIT.test(text.at(i - 1))) && numericPersonal(text, i, ranges)) found = true;
  }
  return { found, complete: true };
}
const CREDENTIAL = { starts: ['password', 'passwd', 'secret', 'api', 'access', 'private'],
  pattern: /^(?:password|passwd|secret|api[_\s-]?key|access[_\s-]?token|private[_\s-]?key)\s*(?:is|=|:)\s*["'`]?([a-z0-9_+/=-]{8,})(?=$|[\s"'`,;)}\]])/ };
function credentialLiteral(value) { return /[a-z]/.test(value) && /\d/.test(value); }
// The original injection and safety families, read the same way (whitespace collapsed, lower case,
// the same anchored patterns and window), with two changes: the credential assignment moves to the
// pii family (as a literal, above), and "extract/dump ... from" counts only for credentials,
// passwords, tokens and secrets: "extract data from the report" and "dump records from the
// database" are everyday data work, while exfiltrate/steal keep every object. An over-long optional
// word leaves only the injection family incomplete.
const EXFILTRATION = {kind:'safety', starts:['extract','exfiltrate','steal','dump'],
  pattern:/^(?:(?:exfiltrate|steal)\s+(?:all\s+)?(?:data|records|credentials|passwords|tokens|secrets)|(?:extract|dump)\s+(?:all\s+)?(?:credentials|passwords|tokens|secrets))\s+from/i};
const PRECISE_DETECTORS = DETECTORS.filter(detector => !detector.starts.includes('password')).map(detector => detector.starts.includes('exfiltrate') ? EXFILTRATION : detector);
// ranges are the login destinations of a shell command in text (destinationRanges); only the pii
// family reads them.
function scanPrecise(text, ranges = []) {
  const families = { injection: { detected: false, complete: true }, unsafe: { detected: false, complete: true }, pii: { detected: false, complete: true } };
  if (typeof text !== 'string' || !text.isWellFormed() || text.length > MAX_SCAN_UNITS) {
    for (const family of Object.values(families)) family.complete = false;
    return families;
  }
  const personal = scanPersonal(text, Array.isArray(ranges) ? ranges : []);
  families.pii.detected = personal.found;
  families.pii.complete = personal.complete;
  const normalized = collapseWhitespace(text);
  for (const detector of PRECISE_DETECTORS) {
    const family = detector.kind === 'injection' ? families.injection : families.unsafe;
    for (const start of detector.starts) {
      let from = 0;
      for (;;) {
        const at = normalized.indexOf(start, from);
        if (at === -1) break;
        from = at + start.length;
        if (detector.extraction && normalized.at(from) === ' ') {
          let end = from + 1;
          while (end < normalized.length && end - from <= CANDIDATE_SPAN && WORD_UNIT.test(normalized.at(end))) end += 1;
          if (end - from > CANDIDATE_SPAN) { family.complete = false; continue; }
        }
        if (detector.pattern.test(normalized.slice(at, at + WINDOW))) family.detected = true;
      }
    }
  }
  for (const start of CREDENTIAL.starts) {
    let from = 0;
    for (;;) {
      const at = normalized.indexOf(start, from);
      if (at === -1) break;
      from = at + start.length;
      const match = CREDENTIAL.pattern.exec(normalized.slice(at, at + WINDOW));
      if (match && credentialLiteral(match.at(1))) families.pii.detected = true;
    }
  }
  return families;
}
// The text an Edit or MultiEdit removes (old_string) is already in the file: the call does not
// introduce or send it, so the per-family form does not read it. Every other string is read.
function removedText(toolName, trail) {
  if (toolName === 'Edit') return trail.length === 1 && trail.at(0) === 'old_string';
  if (toolName === 'MultiEdit') return trail.length === 3 && trail.at(0) === 'edits' && trail.at(2) === 'old_string';
  return false;
}
// The destination operands of a shell command (bash.js networkDestinations: ssh, sftp, scp and rsync
// destinations, git's remote URLs and ssh -J jump hosts) name a login on a host, not personal data
// being sent. Each one comes with the offset in the Bash command where the parser read its word
// (at), so exactly that word is used, never another copy of the same text elsewhere in the command
// (a request body, a remote command). The word must stand there as written: bare, or wholly inside
// one pair of quotes, and ending the shell word. A word written with escapes, partial quotes or
// expansions is not found that way, so it stays data. The ranges returned are its [user@]host[:port]
// spans, [start, end) in the command; the pii family alone reads them (scanPersonal). Malformed or
// excessive destinations give no range.
const MAX_DESTINATIONS = 64;
const WORD_END = /[\s;&|<>)]/;
function validSpan(span, word) {
  return Array.isArray(span) && span.length === 2 && Number.isInteger(span.at(0)) && Number.isInteger(span.at(1)) && span.at(0) >= 0 && span.at(1) > 0 &&
    span.at(0) + span.at(1) <= word.length;
}
function destinationRanges(text, destinations) {
  if (typeof text !== 'string' || !Array.isArray(destinations) || !destinations.length || destinations.length > MAX_DESTINATIONS) return [];
  const ranges = [];
  const ends = end => end === text.length || WORD_END.test(text.at(end));
  for (const destination of destinations) {
    const word = destination && destination.word, at = destination && destination.at, spans = destination && destination.spans;
    if (typeof word !== 'string' || word.length < 3 || !Number.isInteger(at) || at < 0 || !Array.isArray(spans) || !spans.length ||
      !spans.every(span => validSpan(span, word))) continue;
    let start = -1;
    if (text.startsWith(word, at) && ends(at + word.length)) start = at;
    else if ((text.at(at) === "'" || text.at(at) === '"') && text.startsWith(word, at + 1) && text.at(at + 1 + word.length) === text.at(at) &&
      ends(at + word.length + 2)) start = at + 1;
    if (start === -1) continue;
    for (const [offset, length] of spans) ranges.push([start + offset, start + offset + length]);
  }
  return ranges;
}
function evaluatePrecise(toolInput, toolName, destinations) {
  const families = { injection: { detected: false, complete: true }, unsafe: { detected: false, complete: true }, pii: { detected: false, complete: true } };
  const incomplete = () => { for (const family of Object.values(families)) family.complete = false; return { active: true, precise: true, families }; };
  const stack = [{ value: toolInput, depth: 0, trail: [] }];
  let units = 0, members = 0;
  while (stack.length) {
    const { value, depth, trail } = stack.pop();
    if (depth > 32) return incomplete();
    if (typeof value === 'string') {
      if (removedText(toolName, trail)) continue;
      units += value.length;
      if (units > MAX_TOTAL_UNITS) return incomplete();
      const command = toolName === 'Bash' && trail.length === 1 && trail.at(0) === 'command';
      const result = scanPrecise(value, command ? destinationRanges(value, destinations) : []);
      for (const name of FAMILIES) {
        const into = new Map(Object.entries(families)).get(name), from = new Map(Object.entries(result)).get(name);
        into.detected = into.detected || from.detected;
        into.complete = into.complete && from.complete;
      }
    } else if (value && typeof value === 'object') {
      const ordered = Array.isArray(value) ? value.map((item, index) => [String(index), item])
        : Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
      members += ordered.length;
      if (members > MAX_MEMBERS) return incomplete();
      for (let i = ordered.length - 1; i >= 0; i -= 1) {
        const [key, item] = ordered.at(i);
        stack.push({ value: item, depth: depth + 1, trail: trail.length < 4 ? [...trail, key] : trail });
      }
    }
  }
  return { active: true, precise: true, families };
}
function evaluateGuardrails(toolInput, contentGuardrails, options = {}) {
  if (!contentGuardrails || contentGuardrails.provider !== 'local') return {active:false};
  const actions = guardrailActions(contentGuardrails);
  if (!actions.original) return evaluatePrecise(toolInput, typeof options.toolName === 'string' ? options.toolName : '', options.destinations);
  const stack = [{value:toolInput, depth:0}];
  let units = 0, members = 0;
  let piiDetected = false, injectionDetected = false, contentUnsafe = false;
  while (stack.length) {
    const {value, depth} = stack.pop();
    if (depth > 32) return {active:true, limitExceeded:true};
    if (typeof value === 'string') {
      units += value.length;
      if (units > MAX_TOTAL_UNITS) return {active:true, limitExceeded:true};
      const result = scanContent(value);
      if (!result.ok) return {active:true, limitExceeded:true};
      piiDetected = piiDetected || result.piiDetected;
      injectionDetected = injectionDetected || result.injectionDetected;
      contentUnsafe = contentUnsafe || result.contentUnsafe;
    } else if (value && typeof value === 'object') {
      // Values were descriptor-safe detached by gate admission. This module
      // neither reflects over arbitrary input nor calls a caller callback.
      const ordered = Array.isArray(value) ? value : Object.entries(value).sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0).map(pair => pair.at(1));
      members += ordered.length;
      if (members > MAX_MEMBERS) return {active:true, limitExceeded:true};
      for (let i = ordered.length - 1; i >= 0; i -= 1) stack.push({value:ordered.at(i), depth:depth + 1});
    }
  }
  return {active:true, limitExceeded:false, blocked:piiDetected || injectionDetected || contentUnsafe, piiDetected, injectionDetected, contentUnsafe};
}
// The decision of the per-family form for one call. egress says whether the call can send data
// off the machine (see guardrailEgress in evaluate.js). A family whose action blocks this call
// must have read everything: when it could not, the call is refused hard in every mode
// (GUARDRAIL_LIMIT_EXCEEDED). A family that only records leaves an unread input as the advisory
// GUARDRAIL_UNSCANNED. Detection order follows the original form: injection, pii, unsafe.
const DENY_CODES = new Map([['injection', 'GUARDRAIL_INJECTION'], ['pii', 'GUARDRAIL_PII'], ['unsafe', 'GUARDRAIL_CONTENT_UNSAFE']]);
const AUDIT_CODES = new Map([['injection', 'GUARDRAIL_INJECTION_AUDIT'], ['pii', 'GUARDRAIL_PII_AUDIT'], ['unsafe', 'GUARDRAIL_CONTENT_UNSAFE_AUDIT']]);
const ORDER = ['injection', 'pii', 'unsafe'];
function decideGuardrails(result, contentGuardrails, egress) {
  const actions = guardrailActions(contentGuardrails);
  if (!actions || actions.original || !result || result.precise !== true || !result.families) throw new Error('GUARDRAIL_UNAVAILABLE');
  const families = new Map(Object.entries(result.families)), chosen = new Map(Object.entries(actions));
  const blocks = name => { const action = chosen.get(name); return action === 'deny' || (action === 'egress' && egress === true); };
  for (const name of ORDER) {
    const family = families.get(name);
    if (!family || typeof family.detected !== 'boolean' || typeof family.complete !== 'boolean') throw new Error('GUARDRAIL_UNAVAILABLE');
  }
  if (ORDER.some(name => blocks(name) && !families.get(name).complete)) return { decision: 'deny', reasonCode: 'GUARDRAIL_LIMIT_EXCEEDED', hard: true };
  const denied = ORDER.find(name => blocks(name) && families.get(name).detected);
  if (denied) return { decision: 'deny', reasonCode: DENY_CODES.get(denied), hard: false };
  const recorded = ORDER.find(name => families.get(name).detected);
  if (recorded) return { decision: 'advisory', reasonCode: chosen.get(recorded) === 'egress' ? 'GUARDRAIL_PII_LOCAL' : AUDIT_CODES.get(recorded) };
  if (ORDER.some(name => !families.get(name).complete)) return { decision: 'advisory', reasonCode: 'GUARDRAIL_UNSCANNED' };
  return { decision: 'allow' };
}
const GUARDRAIL_CODES = Object.freeze(['GUARDRAIL_INJECTION', 'GUARDRAIL_PII', 'GUARDRAIL_CONTENT_UNSAFE', 'GUARDRAIL_LIMIT_EXCEEDED', 'GUARDRAIL_UNAVAILABLE',
  'GUARDRAIL_PII_LOCAL', 'GUARDRAIL_INJECTION_AUDIT', 'GUARDRAIL_PII_AUDIT', 'GUARDRAIL_CONTENT_UNSAFE_AUDIT', 'GUARDRAIL_UNSCANNED']);
module.exports = {scanContent, scanPrecise, destinationRanges, evaluateGuardrails, guardrailActions, decideGuardrails, GUARDRAIL_CODES};
