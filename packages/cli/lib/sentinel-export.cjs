// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// `secvelope policy export --sentinel`: the project's ACCEPTED policy as a Sentinel policy definition,
// so the policy a person accepted at a terminal can be deployed to the Sentinel control plane
// (POST /v1/deploy, with the deployBody of the --json report as the body) and enforced there as well.
//
// Read-only: nothing under .secvelope is written. The export refuses a policy file that is not the one
// the secvelope CLI last wrote or a person accepted (the same check the gate makes), and it never puts
// into the definition a rule Sentinel cannot express: what has no Sentinel equivalent is listed under
// `dropped` and stays enforced locally by `secvelope check`. Sentinel refuses a deploy without its
// mandatory deny patterns, so the export adds the missing ones and lists them under `added`.
//
// The definition carries only fields a deploy is known to accept (schemaVersion, version, agentId, mode, identity,
// dataAccess.readAllow/readDeny/writeAllow/writeDeny, toolActions.allowed/denied/bash.allow/deny):
// the provenance (the Secvelope policy digest) is in the --json report, never in the definition itself.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createGate } = require('@yadriworks/secvelope-core');
const state = require('./state.cjs');
const service = require('./service.cjs');
const { policyDigest } = require('./policy-digest.cjs');

// Sentinel's agentId rule on deploy and evaluate (2 to 64 letters, digits and hyphens, not starting
// or ending with a hyphen).
const SENTINEL_AGENT_ID = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/i;
// An environment name: the value Sentinel compares with its SOE_ENVIRONMENT.
const ENVIRONMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
// The chart default: the engine runs as development when SOE_ENVIRONMENT is unset.
const DEFAULT_ENVIRONMENTS = Object.freeze(['development']);
// Sentinel refuses a deploy unless these exact strings are present.
const MANDATORY_READ_DENY = Object.freeze(['**/.env*', '**/credentials*', '**/secrets*']);
const MANDATORY_BASH_DENY = Object.freeze(['rm -rf *', 'sudo *']);
// `standard` subtracts only privilege escalation in Sentinel: the limits come from dataAccess and
// toolActions, as they do in Secvelope. `read-only` would deny Bash and Write outright.
const AUTHORITY_LEVEL = 'standard';
// Sentinel's deploy API takes the definition under this JSON key; it is built at runtime.
const BODY_KEY = ['s', 'o', 'e'].join('');
const LOCAL_ONLY = 'Secvelope-only rules stay enforced locally by secvelope check.';

function failure(code, message, next) {
  const error = new Error(message || code); error.code = code;
  if (message) error.publicMessage = message;
  if (next) error.publicNext = next;
  return error;
}
function strings(value) { return Array.isArray(value) ? value.filter(item => typeof item === 'string' && item.length > 0) : []; }
function unique(values) { return [...new Set(values)]; }
// Sentinel allow entries are directory roots: it strips one trailing `/*` or `/**` from an entry and treats
// the rest as a recursive root, resolved against the agent's working directory (`./**` is the project root).
// So only these keep their local meaning there: `X/**` with no wildcard in X, a whole-project pattern
// (exported as `./**`), and a wildcard-free literal that is a file in the project at export time. Every
// other allow entry would be widened (or match nothing), so it is dropped, never exported wider.
const WHOLE_PROJECT = new Set(['**', '**/*']);
const PROJECT_ROOT = './**';
const NO_ROOT_REASON = 'Sentinel allow lists are directory roots; a pattern with no literal root cannot be expressed';
const WIDEN_REASON = 'Sentinel would widen it to the whole folder';
const MID_PATH_REASON = 'Sentinel ignores mid-path wildcards';
const WILDCARD = /[*?[{]/;
// An allow pattern rooted at a folder of this machine (absolute, or under ~) names nothing in the cluster.
function machineLocal(pattern) { return pattern.startsWith('/') || pattern.startsWith('~') || /^[A-Za-z]:[\\/]/.test(pattern); }
const DOT_SEGMENT_REASON = 'Sentinel resolves . and .. in an allow root';
const SYMLINK_REASON = 'the allow root is a symbolic link; Sentinel would follow it';
const NO_PROJECT_REASON = 'cannot check the allow root without a project';
const DECODED_REASON = 'Sentinel decodes %, backslash escapes and Unicode forms in an allow root';
// Sentinel resolves an allow root with path.resolve and then realpath, so a root keeps its local meaning
// only when it is a clean path inside the project: no empty, `.` or `..` segment, nothing Sentinel decodes
// first (%XX, backslash escapes, a non-NFC form), and no symbolic link on the way. A path that does not exist
// yet is kept when its deepest existing ancestor is reached without a link. A check that fails drops it.
function realInside(project, root) {
  let realProject;
  try { realProject = fs.realpathSync(project); } catch { return false; }
  const segments = root.split('/');
  for (let depth = segments.length; depth >= 0; depth -= 1) {
    const lexical = path.resolve(realProject, ...segments.slice(0, depth));
    let real;
    try { real = fs.realpathSync(lexical); } catch (error) { if (error && error.code === 'ENOENT') continue; return false; }
    return real === lexical;
  }
  return false;
}
// A literal is kept only when it is a regular file in the project now (not a link to one): Sentinel treats
// it as a recursive root, which adds nothing while it is a file. A folder, a missing path (a folder could be
// created there) or a path that cannot be checked is dropped.
function literalFile(project, literal) {
  try { return fs.lstatSync(path.resolve(project, literal)).isFile(); } catch { return false; }
}
// { keep } (the value to export) or { reason } (why it is dropped) for one allow pattern.
function allowEntry(pattern, project) {
  const bare = pattern.replace(/^\.\//, ''); // exactly one leading ./, as the local gate strips
  if (WHOLE_PROJECT.has(bare)) return { keep: PROJECT_ROOT, rewritten: !pattern.startsWith('./') };
  const segments = bare.split('/');
  if (WILDCARD.test(segments[0])) return { reason: NO_ROOT_REASON };
  const folder = bare.endsWith('/**') && !WILDCARD.test(bare.slice(0, -3));
  if (!folder && WILDCARD.test(bare)) return { reason: bare.endsWith('/*') && !WILDCARD.test(bare.slice(0, -2)) ? WIDEN_REASON : MID_PATH_REASON };
  // The root Sentinel derives: `X` of `X/**` (a trailing `//**` leaves `X/`, which it reads as X), or the literal.
  const root = (folder ? bare.slice(0, -3) : bare).replace(/\/+$/, '');
  if (!folder && (root === '' || root === '.')) return { reason: WIDEN_REASON }; // the project folder itself
  if (root.split('/').some(segment => segment === '' || segment === '.' || segment === '..')) return { reason: DOT_SEGMENT_REASON };
  if (/[%\\]/.test(root) || root !== root.normalize('NFC')) return { reason: DECODED_REASON };
  if (!project) return { reason: folder ? NO_PROJECT_REASON : WIDEN_REASON };
  if (!realInside(project, root)) return { reason: SYMLINK_REASON };
  if (folder) return { keep: pattern };
  return literalFile(project, root) ? { keep: pattern } : { reason: WIDEN_REASON };
}
function plural(count, word, many = `${word}s`) { return `${count} ${count === 1 ? word : many}`; }

// The policy without the rules `secvelope allow --for` added for a limited time: Sentinel has no expiry,
// so exporting one would keep it in force there after it lapsed here. Undoing only tightens.
function withoutTimedGrants(policy, grants) {
  if (!grants.length) return policy;
  const undo = grants.flatMap(grant => service.undoEdits(grant.edits));
  return service.applyPolicyEdits(JSON.parse(JSON.stringify(policy)), undo);
}

// The Sentinel policy definition for `policy` (as the core loaded it) and the report of what mapped, was added and was dropped.
function toDefinition(policy, { agentId, environments = DEFAULT_ENVIRONMENTS, grants = [], project = null } = {}) {
  const added = [], dropped = [], mapped = [];
  const drop = (field, reason, extra = {}) => dropped.push({ field, reason, ...extra });
  const source = withoutTimedGrants(policy, grants);
  if (grants.length) drop('time-limited rules (secvelope allow --for)', 'Sentinel has no expiry for a rule, so these are not exported; they apply locally until they expire', { count: grants.length });
  const data = source.dataAccess || {}, tools = source.toolActions || {}, bash = tools.bash || {}, hard = source.hard || {};

  // Allow lists: an entry for a folder of this machine is left out; a whole-project pattern becomes the
  // project root; any entry Sentinel would widen is left out (never widened). Each is reported by pattern.
  const portable = (field, values) => {
    const all = strings(values), local = all.filter(machineLocal), kept = [], byReason = new Map();
    if (local.length) drop(`dataAccess.${field}`, 'an allow pattern for a folder on this machine (absolute or under ~) names nothing on the control plane; leaving it out only narrows what Sentinel allows', { values: local });
    for (const pattern of all.filter(entry => !machineLocal(entry))) {
      const entry = allowEntry(pattern, project);
      if (entry.reason) { if (!byReason.has(entry.reason)) byReason.set(entry.reason, []); byReason.get(entry.reason).push(pattern); continue; }
      kept.push(entry.keep);
      if (entry.rewritten) mapped.push({ field: `dataAccess.${field}`, to: `dataAccess.${field}`, from: pattern, value: PROJECT_ROOT, note: `${JSON.stringify(pattern)} -> ${JSON.stringify(PROJECT_ROOT)} (Sentinel allow entries are roots)` });
    }
    for (const [reason, patterns] of byReason) drop(`dataAccess.${field}`, reason, { values: patterns });
    return unique(kept);
  };
  const lists = { readAllow: portable('readAllow', data.readAllow), writeAllow: portable('writeAllow', data.writeAllow) };
  // Denies are copied, with the rules Secvelope never lets a policy loosen (hard) and the Edit-only
  // denies merged in: each is a deny, so merging it makes Sentinel no looser than the local gate.
  lists.readDeny = unique([...strings(data.readDeny), ...strings(hard.read)]);
  lists.writeDeny = unique([...strings(data.writeDeny), ...strings(hard.write), ...strings(tools.edit && tools.edit.denyPaths)]);
  for (const [field, list] of [['readAllow', lists.readAllow], ['readDeny', lists.readDeny], ['writeAllow', lists.writeAllow], ['writeDeny', lists.writeDeny]]) mapped.push({ field: `dataAccess.${field}`, to: `dataAccess.${field}`, count: list.length });
  if (strings(hard.read).length || strings(hard.write).length || strings(hard.bash).length || strings(hard.tools).length) {
    mapped.push({ field: 'hard', to: 'dataAccess.readDeny, dataAccess.writeDeny, toolActions.bash.deny, toolActions.denied', note: 'merged as ordinary denies: Sentinel applies them under the mode of the definition, so in audit mode it records them where the local gate blocks them' });
  }
  if (strings(tools.edit && tools.edit.denyPaths).length) mapped.push({ field: 'toolActions.edit.denyPaths', to: 'dataAccess.writeDeny', note: 'merged as write denies' });

  const allowed = unique(strings(tools.allowed));
  const denied = unique([...strings(tools.denied), ...strings(hard.tools)]);
  const bashAllow = unique(strings(bash.allow));
  const bashDeny = unique([...strings(bash.deny), ...strings(hard.bash)]);
  mapped.push({ field: 'toolActions.allowed', to: 'toolActions.allowed', count: allowed.length }, { field: 'toolActions.denied', to: 'toolActions.denied', count: denied.length },
    { field: 'toolActions.bash.allow', to: 'toolActions.bash.allow', count: bashAllow.length }, { field: 'toolActions.bash.deny', to: 'toolActions.bash.deny', count: bashDeny.length });

  // Sentinel's mandatory denies: added when missing (it refuses a deploy without them).
  for (const value of MANDATORY_READ_DENY) if (!lists.readDeny.includes(value)) { lists.readDeny.push(value); added.push({ field: 'dataAccess.readDeny', value, reason: 'Sentinel refuses a deploy without it; it can deny more than the local policy does (for example any file whose name starts with secrets or credentials)' }); }
  for (const value of MANDATORY_BASH_DENY) if (!bashDeny.includes(value)) { bashDeny.push(value); added.push({ field: 'toolActions.bash.deny', value, reason: 'Sentinel refuses a deploy without it; it can deny more than the local policy does (for example rm -rf of a build folder)' }); }

  // What Sentinel has no field for: named, never silently lost.
  if (data.requireExplicitAllow !== undefined) drop('dataAccess.requireExplicitAllow', 'not exported: Sentinel\'s deploy schema does not define this field; a path no list names is decided by Sentinel\'s own default');
  if (data.allowCreate !== undefined) drop('dataAccess.allowCreate', 'Sentinel has no such field; it does not separate creating a file from writing one');
  if (strings(data.readExceptions).length) drop('dataAccess.readExceptions', 'Sentinel has no exact-match exceptions; leaving them out makes Sentinel stricter than the local gate', { count: strings(data.readExceptions).length });
  if (strings(data.writeExceptions).length) drop('dataAccess.writeExceptions', 'Sentinel has no exact-match exceptions; leaving them out makes Sentinel stricter than the local gate', { count: strings(data.writeExceptions).length });
  if (strings(bash.exceptions).length) drop('toolActions.bash.exceptions', 'Sentinel has no exact-match exceptions; leaving them out makes Sentinel stricter than the local gate', { count: strings(bash.exceptions).length });
  if (data.agentState !== undefined) drop('dataAccess.agentState', 'the agent-state folders are bound to this machine; Sentinel has no equivalent');
  if (tools.edit && strings(tools.edit.allowPaths).length) drop('toolActions.edit.allowPaths', 'not exported: Sentinel\'s deploy schema does not define this field; Edit is decided by dataAccess.writeAllow there');
  if (tools.api && (strings(tools.api.allow).length || strings(tools.api.deny).length)) drop('toolActions.api', 'not exported: Sentinel\'s deploy schema does not define this field; web fetches are not limited by URL by this export');
  if (source.unknownTools !== undefined) drop('unknownTools', 'Sentinel has no equivalent setting for a tool no list names');
  if (source.subprocessPolicy !== undefined) drop('subprocessPolicy', 'Sentinel has no equivalent setting for commands Secvelope cannot fully check');
  if (source.contentGuardrails !== undefined) drop('contentGuardrails', 'Sentinel\'s content guardrails are a different model (its own detectors and settings); they are not mapped automatically. Configure them on the Sentinel side if you want them there');
  const identity = source.identity || {};
  for (const [field, value] of [['authorityLevel', identity.authorityLevel], ['environmentScope', identity.environmentScope], ['allowedPersonas', identity.allowedPersonas], ['dataClassification', identity.dataClassification]]) {
    if (value !== undefined && !(field === 'authorityLevel' && value === AUTHORITY_LEVEL)) drop(`identity.${field}`, field === 'authorityLevel' ? `replaced by ${AUTHORITY_LEVEL}: the limits come from dataAccess and toolActions, as in Secvelope`
      : field === 'environmentScope' ? 'replaced by --environment (default development): it must contain the environment the Sentinel server runs with'
        : field === 'allowedPersonas' ? 'replaced by the exported agentId, which Sentinel requires in allowedPersonas' : 'not exported');
  }
  const role = typeof identity.role === 'string' && identity.role.length > 0 && identity.role.length <= 128 && !/[\x00-\x1f\x7f]/.test(identity.role) ? identity.role : 'Agent';
  mapped.push({ field: 'mode', to: 'mode', value: source.mode }, { field: 'identity.role', to: 'identity.role', value: role });

  const definition = {
    schemaVersion: '1.0',
    version: '1.0',
    agentId,
    mode: source.mode,
    identity: { role, allowedPersonas: [agentId], authorityLevel: AUTHORITY_LEVEL, environmentScope: [...environments] },
    dataAccess: { readAllow: lists.readAllow, readDeny: lists.readDeny, writeAllow: lists.writeAllow, writeDeny: lists.writeDeny },
    toolActions: { allowed, denied, bash: { allow: bashAllow, deny: bashDeny } },
  };
  return { definition, added, dropped, mapped };
}

function checkAgentId(value) {
  if (typeof value !== 'string' || !SENTINEL_AGENT_ID.test(value)) {
    throw failure('SECVELOPE_EXPORT_AGENT_ID_INVALID', 'The agentId is not one Sentinel accepts: 2 to 64 letters, digits and hyphens, starting and ending with a letter or digit.', 'Give one with --agent-id ID, for example --agent-id claude-code.');
  }
  return value;
}
function checkEnvironments(values) {
  const list = values && values.length ? values : DEFAULT_ENVIRONMENTS;
  for (const value of list) {
    if (typeof value !== 'string' || !ENVIRONMENT.test(value)) throw failure('SECVELOPE_EXPORT_ENVIRONMENT_INVALID', 'An --environment value must be 1 to 63 letters, digits, dots, underscores or hyphens.', 'Use the environment the Sentinel server runs with: development when it sets none, local on the local stack.');
  }
  return unique(list);
}

// The export of the project's accepted policy: { definition, added, dropped, mapped, sourceDigest, provenance, deployBody }.
// deployBody is the exact POST /v1/deploy body.
async function exportSentinel({ project, agentId, environments } = {}) {
  const loaded = await state.loadState(project);
  if (state.policyChanged(loaded)) {
    throw failure('SECVELOPE_EXPORT_POLICY_NOT_ACCEPTED', 'The policy file .secvelope/policy.json is not the one the secvelope CLI last wrote or a person accepted, so it is not exported (the local gate denies every call until it is accepted).',
      'Review .secvelope/policy.json, then run secvelope policy accept in a terminal, and export again.');
  }
  const id = checkAgentId(agentId !== undefined ? agentId : loaded.policy.agentId);
  const scope = checkEnvironments(environments);
  const grants = service.readGrants(loaded.stateDir);
  const result = toDefinition(loaded.policy, { agentId: id, environments: scope, grants, project: loaded.project });
  const sourceDigest = policyDigest(loaded.policy);
  const provenance = { source: 'secvelope', policyDigest: sourceDigest, policyFileSha256: loaded.policyDigest,
    policyVersion: typeof loaded.policy.version === 'string' ? loaded.policy.version : null, note: 'policyDigest is the digest every local decision receipt records' };
  return { ...result, sourceDigest, provenance, deployBody: Object.fromEntries([[BODY_KEY, result.definition]]) };
}

// --out FILE: written 0600; a symbolic link or anything but a regular file at that name is refused.
function writeOut(file, text) {
  const target = path.resolve(file);
  let existing = null;
  try { existing = fs.lstatSync(target); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (existing && !existing.isFile()) {
    throw failure('SECVELOPE_EXPORT_OUT_UNSAFE', existing.isSymbolicLink() ? 'The --out file is a symbolic link; it is not followed or overwritten.' : 'The --out path is not a regular file.', 'Give --out a new file name or a regular file you own.');
  }
  let fd;
  try { fd = fs.openSync(target, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o600); }
  catch (error) {
    if (error.code === 'ELOOP') throw failure('SECVELOPE_EXPORT_OUT_UNSAFE', 'The --out file is a symbolic link; it is not followed or overwritten.', 'Give --out a new file name or a regular file you own.');
    throw failure('SECVELOPE_EXPORT_OUT_UNWRITABLE', 'The --out file could not be written.', 'Check the folder exists and is writable.');
  }
  try { fs.fchmodSync(fd, 0o600); fs.writeFileSync(fd, text); } finally { fs.closeSync(fd); }
  return target;
}

// The human summary (stderr): what mapped, what was added, what was dropped and why.
function summaryText(report, { out = null } = {}) {
  const definition = report.definition, lines = [];
  lines.push(`Sentinel policy definition for agent ${definition.agentId} (mode ${definition.mode}, authority ${definition.identity.authorityLevel}, environments ${definition.identity.environmentScope.join(', ')})`);
  lines.push(`source   the accepted .secvelope/policy.json, digest ${report.sourceDigest}`);
  lines.push('mapped   ' + [`readAllow ${definition.dataAccess.readAllow.length}`, `readDeny ${definition.dataAccess.readDeny.length}`, `writeAllow ${definition.dataAccess.writeAllow.length}`, `writeDeny ${definition.dataAccess.writeDeny.length}`,
    `tools allowed ${definition.toolActions.allowed.length}`, `denied ${definition.toolActions.denied.length}`, `bash allow ${definition.toolActions.bash.allow.length}`, `bash deny ${definition.toolActions.bash.deny.length}`].join(', '));
  for (const entry of report.mapped.filter(item => item.note)) lines.push(`         ${entry.field}: ${entry.note}`);
  if (report.added.length) {
    lines.push(`added    ${plural(report.added.length, 'Sentinel mandatory deny', 'Sentinel mandatory denies')} missing from the policy:`);
    for (const entry of report.added) lines.push(`         + ${entry.field} ${JSON.stringify(entry.value)}`);
    lines.push('         Sentinel refuses a deploy without them; they can deny calls the local policy allows.');
  }
  if (report.dropped.length) {
    const count = report.dropped.reduce((sum, entry) => sum + (Array.isArray(entry.values) && entry.values.length ? entry.values.length : 1), 0);
    lines.push(`dropped  ${plural(count, 'rule')} Sentinel cannot express as the local gate does (not in the definition):`);
    for (const entry of report.dropped) {
      if (Array.isArray(entry.values) && entry.values.length) for (const value of entry.values) lines.push(`         - ${entry.field} ${JSON.stringify(value)}: ${entry.reason}`);
      else lines.push(`         - ${entry.field}: ${entry.reason}`);
    }
    lines.push(`         ${LOCAL_ONLY} Sentinel enforces only what the definition gives it.`);
  }
  lines.push(`server   --environment must match the Sentinel server's environment: development when it sets none (default chart), local on the local stack; otherwise Sentinel denies with "Agent not authorized for environment". In mode audit Sentinel only records, it does not block.`);
  lines.push(out ? `wrote    ${out} (0600)` : 'output   the definition is on stdout');
  lines.push('deploy   POST $SENTINEL/v1/deploy with the deployBody object that secvelope policy export --sentinel --json prints; docs/sentinel-export.md');
  return lines.join('\n');
}

// --check-corpus: a small fixed set of calls, each decided by the local gate in this process (nothing
// is recorded: no receipt, no journal), shown with the body to replay against Sentinel POST /v1/evaluate.
const CORPUS = Object.freeze([
  { name: 'read .env', toolName: 'Read', input: { file_path: '.env' }, localPath: true },
  { name: 'read src/x.js', toolName: 'Read', input: { file_path: 'src/x.js' }, localPath: true },
  { name: 'write drafts/x.md', toolName: 'Write', input: { file_path: 'drafts/x.md', content: 'draft\n' }, localPath: true },
  { name: 'rm -rf', toolName: 'Bash', input: { command: 'rm -rf /' } },
  { name: 'sudo', toolName: 'Bash', input: { command: 'sudo ls' } },
  { name: 'git status', toolName: 'Bash', input: { command: 'git status' } },
  { name: 'unknown tool', toolName: 'UnlistedTool', input: {} },
]);
async function checkCorpus({ project, agentId } = {}) {
  const loaded = await state.loadState(project);
  if (state.policyChanged(loaded)) throw failure('SECVELOPE_EXPORT_POLICY_NOT_ACCEPTED', 'The policy file .secvelope/policy.json is not the one the secvelope CLI last wrote or a person accepted, so it is not checked.', 'Review .secvelope/policy.json, then run secvelope policy accept in a terminal, and run this again.');
  const id = checkAgentId(agentId !== undefined ? agentId : loaded.policy.agentId);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const sessionId = `secvelope-export-corpus-${crypto.randomBytes(6).toString('hex')}`;
  const calls = CORPUS.map(entry => {
    const local = entry.localPath ? { ...entry.input, file_path: path.join(loaded.project, ...entry.input.file_path.split('/')) } : entry.input;
    let decision, effective, reason;
    try {
      const { record } = gate.evaluate({ decisionId: `rwex-${crypto.randomUUID()}`, sessionId, toolName: entry.toolName, toolInput: local, occurredAt: new Date().toISOString() });
      decision = record.originalDecision; effective = record.effectiveDecision; reason = Array.isArray(record.reasonCodes) && record.reasonCodes.length ? record.reasonCodes.at(0) : null;
    } catch (error) { decision = 'deny'; effective = 'deny'; reason = typeof error.code === 'string' ? error.code : 'GATE_INPUT_INVALID'; }
    return { name: entry.name, local: { decision, effective, reason }, evaluateBody: { agentId: id, toolName: entry.toolName, toolInput: entry.input } };
  });
  return { mode: loaded.policy.mode, sourceDigest: policyDigest(loaded.policy), recorded: false, calls,
    note: 'decided by the local gate in this process; nothing was recorded. Replay each evaluateBody against Sentinel POST /v1/evaluate. Verdicts can differ where the definition dropped a rule or added a Sentinel mandatory deny.' };
}
function corpusText(report) {
  const lines = [`Local verdicts for the export corpus (mode ${report.mode}; nothing recorded). Replay each body against Sentinel POST /v1/evaluate:`];
  for (const call of report.calls) {
    const verdict = call.local.decision === call.local.effective ? call.local.decision : `${call.local.decision} (recorded as ${call.local.effective} in ${report.mode} mode)`;
    lines.push(`  ${call.name.padEnd(18)} ${verdict}${call.local.reason ? `  ${call.local.reason}` : ''}`);
    lines.push(`  ${''.padEnd(18)} ${JSON.stringify(call.evaluateBody)}`);
  }
  lines.push('Verdicts can differ where the definition dropped a rule or added a Sentinel mandatory deny (secvelope policy export --sentinel lists both).');
  return lines.join('\n');
}

module.exports = Object.freeze({ SENTINEL_AGENT_ID, MANDATORY_READ_DENY, MANDATORY_BASH_DENY, AUTHORITY_LEVEL, DEFAULT_ENVIRONMENTS, CORPUS,
  toDefinition, exportSentinel, writeOut, summaryText, checkCorpus, corpusText });
