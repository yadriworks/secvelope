// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { loadPolicy, createGate, receipts } = require('@yadriworks/secvelope-core');
const lockHolder = require('./lock-holder.cjs');
const { createKernelHistory, observeVerifiedKernelEvent, finishKernelHistory } = require('../bin/secvelope-verify-standalone.cjs');
const policyDirection = require('./policy-direction.cjs');
const OWNER = 'secvelope-cli';
// policy-accepted.json records the SHA-256 (and a copy) of the policy file as the secvelope CLI last
// wrote or accepted it: init, enforce and other mode changes, and `secvelope policy accept`.
const ACCEPTED = 'policy-accepted.json';
// mcp holds the records of `secvelope mcp protect` (lib/mcp-config.cjs), one <server>.json each.
// upload: the decision uploader's private directory (lib/upload.cjs: checkpoint, parked events, flush lock).
// tally.json: per-session decision counts the service writes after each receipt commits (the Stop
// line reads them); tally-shown.json: what the last Stop line of each session showed. Both are
// counters derived from the receipts, which stay the source of truth.
const TALLY = 'tally.json', TALLY_SHOWN = 'tally-shown.json';
const NAMES = new Set(['config.json', 'policy.json', 'store', 'workflows', 'runtime.json', 'service.lock', 'service.log', 'remote.json', 'policy.lock', 'runs', 'reports', '.gitignore', '.ignore', 'agent-hooks.json', 'upload', 'mcp', 'approvals.json', 'remote-credential', 'fleet-baseline.json', 'key-continuity.json', ACCEPTED, TALLY, TALLY_SHOWN]);
const DIRECTORY_NAMES = new Set(['store', 'workflows', 'runs', 'reports', 'upload', 'mcp']);
const VOLATILE_NAMES = new Set(['runtime.json', 'service.lock', 'policy.lock', 'approvals.json']);
// replaceJSON (below) writes its replacement next to the file it is updating, as `<name>.<uuid>.tmp`,
// then renames it over the original. A concurrent loadState can list the directory in the instant that
// temp file exists (recordAgentHook races SessionStart calls from concurrently starting Claude Code
// sessions the hardest: every session writes agent-hooks.json on load). Recognizing Secvelope's own
// in-flight temp names here, instead of treating them as an unknown foreign file, closes that race at
// its root: a genuinely unrecognized file still fails loudly.
const TEMP_SUFFIX = /\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/i;
function isOwnTempName(name) {
  const match = TEMP_SUFFIX.exec(name);
  return Boolean(match) && NAMES.has(name.slice(0, match.index));
}
function failure(code) { const error = new Error(code); error.code = code; return error; }
// Secvelope replaces its own state files atomically (replaceJSON below: write `<name>.<uuid>.tmp`, then
// rename it over the original), and concurrently starting Claude Code sessions replace
// agent-hooks.json on every SessionStart while other hook processes read the same directory. A reader
// can land inside that rename in exactly two ways: its lstat resolves the name to the inode being
// replaced, which APFS briefly reports with nlink 0; or the name moves to the new inode between its
// lstat and its open, so the fd's dev/ino differ from the lstat's. Both are a replace in flight, not
// tampering, and the name settles on a fresh owned 0600 file with nlink 1 within microseconds. Only
// those two shapes are retried, a few times with a short synchronous backoff; every other anomaly
// (a symlink, a wrong owner or mode, nlink > 1, not a regular file) still fails SECVELOPE_STATE_UNSAFE
// at once, and a replace that never settles fails the same way after the last attempt.
const REPLACE_ATTEMPTS = 5;
function pause(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
// On Windows a service removing these files during shutdown can briefly
// block lstat or open. Repeat the complete ownership-checked read. Only
// an actual ENOENT may signal disappearance to the caller.
function readServiceMetadata(name, read) {
  if (process.platform !== 'win32' || (name !== 'runtime.json' && name !== 'service.lock')) return read();
  for (let attempt = 1; ; attempt++) {
    try { return read(); }
    catch (error) {
      if (attempt >= REPLACE_ATTEMPTS || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error;
      pause(10 * attempt);
    }
  }
}
// 'owned', 'replacing' (the only anomaly is nlink 0 on an otherwise owned regular file) or 'unsafe'.
function ownership(stat, directory) {
  if (stat.isSymbolicLink() || (directory ? !stat.isDirectory() : !stat.isFile()) ||
      !privateFs.privateMode(stat, directory)) return 'unsafe';
  if (directory || stat.nlink === 1) return 'owned';
  return stat.nlink === 0 ? 'replacing' : 'unsafe';
}
function owned(file, directory = false) {
  for (let attempt = 1; ; attempt += 1) {
    const stat = fs.lstatSync(file), verdict = ownership(stat, directory);
    if (verdict === 'owned') return stat;
    if (verdict === 'unsafe' || attempt >= REPLACE_ATTEMPTS) throw failure('SECVELOPE_STATE_UNSAFE');
    pause(10 * attempt);
  }
}
function readJSON(file, maximum = 1048576) {
  const bytes = readOwnedBytes(file, maximum);
  if (!Buffer.from(bytes.toString('utf8')).equals(bytes)) throw failure('SECVELOPE_STATE_INVALID');
  try { return JSON.parse(bytes.toString('utf8')); } catch (_) { throw failure('SECVELOPE_STATE_INVALID'); }
}
function readOwnedBytes(file, maximum = 1048576) {
  for (let attempt = 1; ; attempt += 1) {
    const before = owned(file);
    if (before.size > maximum) throw failure('SECVELOPE_STATE_INVALID');
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    let replaced = false;
    try {
      const after = fs.fstatSync(fd);
      if (after.dev !== before.dev || after.ino !== before.ino) {
        // The name moved between lstat and open. Retry the whole read only while the name itself
        // still resolves to an owned 0600 regular file with nlink 1 (owned throws otherwise).
        owned(file);
        if (attempt >= REPLACE_ATTEMPTS) throw failure('SECVELOPE_STATE_UNSAFE');
        replaced = true;
      } else {
        if (after.size > maximum) throw failure('SECVELOPE_STATE_UNSAFE');
        const buffer = Buffer.alloc(maximum + 1); let length = 0;
        for (;;) {
          const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
          length += count;
          if (length > maximum) throw failure('SECVELOPE_STATE_INVALID');
          if (count === 0) break;
        }
        return Buffer.from(buffer.subarray(0, length));
      }
    } finally { fs.closeSync(fd); }
    if (replaced) pause(10 * attempt);
  }
}
function sha256(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function parsePolicyBytes(bytes) {
  if (!Buffer.from(bytes.toString('utf8')).equals(bytes)) throw failure('SECVELOPE_STATE_INVALID');
  try { return JSON.parse(bytes.toString('utf8')); } catch (_) { throw failure('SECVELOPE_STATE_INVALID'); }
}
const syncDirectory = privateFs.syncDirectory;
// removeOnFailure: a write or sync that fails (a full disk) removes the file this call created.
function writeNew(file, value, { removeOnFailure = false } = {}) {
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, typeof value === 'string' ? value : `${JSON.stringify(value, null, 2)}\n`); fs.fsyncSync(fd); }
  catch (error) { if (removeOnFailure) lockHolder.removeOwnFile(fd, file); throw error; }
  finally { fs.closeSync(fd); }
  syncDirectory(path.dirname(file));
}
function replaceJSON(file, value, expected) {
  const before = owned(file);
  const previous = fs.readFileSync(file);
  if (expected !== undefined && !previous.equals(expected)) throw failure('SECVELOPE_STATE_CONFLICT');
  const temporary = `${file}.${crypto.randomUUID()}.tmp`;
  writeNew(temporary, value);
  try {
    const current = owned(file);
    if (current.dev !== before.dev || current.ino !== before.ino || !fs.readFileSync(file).equals(previous)) throw failure('SECVELOPE_STATE_CONFLICT');
    fs.renameSync(temporary, file); syncDirectory(path.dirname(file));
  } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}
// The tally files are replaced atomically (a private temp file renamed over the name) but not
// synced: a crash can leave the previous counts or no file, and a reader then counts from the
// receipts. Reads keep the state-file checks (owned, 0600, one link).
const TALLY_FILES = new Set([TALLY, TALLY_SHOWN]);
const TALLY_MAX_BYTES = 524288;
function writeTallyFile(stateDir, name, value) {
  if (!TALLY_FILES.has(name)) throw failure('SECVELOPE_STATE_INVALID');
  const file = path.join(stateDir, name), temporary = `${file}.${crypto.randomUUID()}.tmp`;
  const text = `${JSON.stringify(value)}\n`;
  if (Buffer.byteLength(text) > TALLY_MAX_BYTES) throw failure('SECVELOPE_STATE_INVALID');
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, text); } catch (error) { fs.closeSync(fd); fs.rmSync(temporary, { force: true }); throw error; }
  fs.closeSync(fd);
  try { fs.renameSync(temporary, file); } catch (error) { fs.rmSync(temporary, { force: true }); throw error; }
}
// null when the file does not exist; SECVELOPE_STATE_* when it is not one Secvelope wrote.
function readTallyFile(stateDir, name) {
  if (!TALLY_FILES.has(name)) throw failure('SECVELOPE_STATE_INVALID');
  try { return readJSON(path.join(stateDir, name), TALLY_MAX_BYTES); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}
function removeTallyFile(stateDir, name) {
  if (!TALLY_FILES.has(name)) throw failure('SECVELOPE_STATE_INVALID');
  fs.rmSync(path.join(stateDir, name), { force: true });
}
function projectPath(project) {
  const resolved = fs.realpathSync.native(path.resolve(project));
  if (!fs.statSync(resolved).isDirectory()) throw failure('SECVELOPE_PROJECT_INVALID');
  return resolved;
}
function defaultPolicy(mode) {
  const secretReadDeny = [
    '**/.env', '.env', '.env.*', '**/.env.*',
    '**/secrets/**', '**/credentials/**', '**/credentials.json', '**/service-account*.json',
    '**/*.pem', '**/*.key', '**/*.p8', '**/*.p12', '**/*.pfx', '**/*.jks', '**/*.keystore',
    '**/id_rsa*', '**/id_ecdsa*', '**/id_ed25519*', '**/id_dsa*',
    '**/.ssh/**', '**/.aws/**', '**/.azure/**', '**/.config/gcloud/**', '**/.kube/**',
    '**/.docker/config.json', '**/.gnupg/**', '**/.netrc', '**/.git-credentials',
    '**/.npmrc', '**/.pypirc', '**/.pgpass', '**/*.tfstate', '**/*.tfstate.*', '**/*.tfvars',
    '**/.git/config', '.secvelope/**', '**/.secvelope/**',
  ];
  const protectedWriteDeny = [
    '.env', '**/.env', '.env.*', '**/.env.*',
    '**/secrets/**', '**/credentials/**',
    '.secvelope/**', '**/.secvelope/**',
    'secvelope.policy.json', '.mcp.json',
    '.git/config', '.git/hooks/**', '**/.git/**',
    '**/.claude/settings*.json', '**/.claude/helpers/**', '**/.claude/hooks/**',
    '**/.cursor/hooks.json', '**/.cursor/mcp.json', '**/.codex/**', '**/.gemini/settings.json',
  ];
  return {
    schemaVersion: '1.0', agentId: 'local-agent', mode, identity: { role: 'developer' },
    dataAccess: {
      readAllow: ['**'],
      readDeny: secretReadDeny,
      writeAllow: ['**', 'drafts/**'],
      writeDeny: protectedWriteDeny,
      requireExplicitAllow: true, allowCreate: true,
    },
    toolActions: {
      allowed: ['Read', 'Write', 'Edit', 'MultiEdit', 'Grep', 'Glob', 'LS', 'Bash', 'WebFetch', 'WebSearch'],
      bash: {
        allow: ['*'],
        deny: [
          'rm -*r* /*', 'rm -*R* /*', 'rm -*r* ..*', 'rm -*R* ..*', 'rm -*r* ~*', 'rm -*R* ~*',
          'rm -*r* $HOME*', 'rm -*R* $HOME*', 'rm -*r* "$HOME*', 'rm -*R* "$HOME*',
          'sudo *', 'su *', 'doas *',
          'git push* --force*', 'git push* -f*', 'git push* +*', 'git reset --hard*', 'git clean *-*f*',
          'docker run* --privileged*', 'docker run* -v /:*',
          'crontab *', 'launchctl *', 'nohup *', 'setsid *', 'disown*',
          'curl* -T*', 'curl* --upload-file*', 'curl* -d @*', 'curl* -d@*', 'curl* --data*@*', 'curl* -F *@*', 'curl* --form*@*',
          'wget* --post-file*', 'wget* --post-data*@*',
          'scp *', 'sftp *', 'ftp *', 'nc *', 'ncat *', 'netcat *', 'socat *', 'telnet *',
          'gh auth*', 'git credential*', 'security *', 'printenv*', 'env', 'env *',
          'secvelope *', '*/secvelope *', 'node */secvelope.cjs *', 'npx *secvelope*',
        ],
      },
    },
    unknownTools: 'deny', subprocessPolicy: 'audit',
    // Content guardrails, as in the shipped templates: injection and unsafe phrasings denied, personal
    // data denied where the call can send it off the machine and recorded elsewhere.
    contentGuardrails: { provider: 'local', injection: 'deny', unsafe: 'deny', pii: 'egress' },
  };
}
// Walks parent directories from startDir upward looking for an initialized .secvelope/ project root
// (holding config.json or policy.json), stopping strictly before $HOME and filesystem root (/).
// Returns the discovered project root, or path.resolve(startDir) when none is found.
function discoverProjectRoot(startDir = process.cwd(), homeDir = os.homedir()) {
  const fallback = path.resolve(startDir);
  let current;
  try { current = fs.realpathSync.native(fallback); } catch { return fallback; }
  let homeReal = null;
  if (typeof homeDir === 'string' && homeDir) {
    try { homeReal = fs.realpathSync.native(path.resolve(homeDir)); } catch { homeReal = path.resolve(homeDir); }
  }
  while (true) {
    const parent = path.dirname(current);
    if (parent === current) return fallback; // stop before filesystem root /
    if (homeReal && current === homeReal) return fallback; // stop before $HOME
    const candidate = path.join(current, '.secvelope');
    try {
      if (fs.lstatSync(candidate).isDirectory() &&
          (fs.existsSync(path.join(candidate, 'config.json')) || fs.existsSync(path.join(candidate, 'policy.json')))) {
        return current;
      }
    } catch { /* ignore unreadable/missing .secvelope */ }
    current = parent;
  }
}
function checkMode(mode) { if (!['audit', 'enforce', 'frozen'].includes(mode)) throw failure('SECVELOPE_MODE_INVALID'); }
// The folder config.json names: an absolute path of at most 4096 characters, without NUL. A different
// folder than the one opened is SECVELOPE_PROJECT_MOVED (detail { recorded, current }); only verify and
// relocate pass allowMoved, which loads the state anyway and returns the recorded folder as recordedProject.
function recordedPath(value) { return typeof value === 'string' && path.isAbsolute(value) && value.length <= 4096 && !value.includes('\0'); }
async function loadState(project, { requirePolicy = true, allowMoved = false } = {}) {
  const root = projectPath(project), stateDir = path.join(root, '.secvelope');
  try {
    owned(stateDir, true);
    for (const name of fs.readdirSync(stateDir)) {
      if (!NAMES.has(name)) {
        if (isOwnTempName(name)) continue;
        const error = failure('SECVELOPE_STATE_UNKNOWN'); error.detail = { name }; throw error;
      }
      // An unsafe or unreadable record is read as no record: the gate denies every call until it is re-recorded.
      if (name === ACCEPTED) continue;
      try { readServiceMetadata(name, () => owned(path.join(stateDir, name), DIRECTORY_NAMES.has(name))); }
      catch (error) {
        // A cooperating service or policy update can remove its lifecycle
        // metadata after the inventory. Required state and unsafe files fail.
        if (error.code !== 'ENOENT' || !VOLATILE_NAMES.has(name)) throw error;
      }
    }
    const config = readJSON(path.join(stateDir, 'config.json'), 16384);
    if (!config || config.version !== 1 || config.owner !== OWNER || !recordedPath(config.project) ||
        typeof config.enrollmentId !== 'string' || !/^[0-9a-f-]{36}$/.test(config.enrollmentId) ||
        config.streamId !== `local-${config.enrollmentId}` || typeof config.createdAt !== 'string' ||
        Object.keys(config).some(key => !['version', 'owner', 'project', 'enrollmentId', 'streamId', 'createdAt'].includes(key))) throw failure('SECVELOPE_STATE_INVALID');
    const moved = config.project !== root;
    if (moved && !allowMoved) { const error = failure('SECVELOPE_PROJECT_MOVED'); error.detail = { recorded: config.project, current: root }; throw error; }
    const policyFile = path.join(stateDir, 'policy.json');
    const policyBytes = requirePolicy ? readOwnedBytes(policyFile) : null;
    const policy = requirePolicy ? loadPolicy(parsePolicyBytes(policyBytes)) : null;
    const storeDir = path.join(stateDir, 'store'); owned(storeDir, true);
    // policyDigest is the SHA-256 of the exact bytes `policy` was parsed from; acceptedDigest is the
    // digest the secvelope CLI last recorded for this enrollment, or null when there is no usable record.
    const accepted = requirePolicy ? readAccepted(stateDir, config) : null;
    return { project: root, stateDir, storeDir, config, policy, policyDigest: policyBytes ? sha256(policyBytes) : null, acceptedDigest: accepted ? accepted.sha256 : null,
      ...(moved ? { recordedProject: config.project } : {}) };
  } catch (error) {
    if (error.code === 'ENOENT') throw failure('SECVELOPE_STATE_INCOMPLETE');
    if (error.code && /^(SECVELOPE_|POLICY_)/.test(error.code)) throw error;
    throw failure('SECVELOPE_STATE_INVALID');
  }
}
// Bounded: the latest segment's records, anchored by its signed predecessor
// seal. Every seal's signature and linkage is also checked (the same check a
// writer's first commit makes) so status and health cannot be green while a
// commit would be refused. `check` lets a long-lived service reuse its cache.
async function verifyStore(state, check) {
  const authority = await receipts.keys.open({ root: state.storeDir, streamId: state.config.streamId });
  await (check || receipts.createStoreCheck(authority))();
  const bundle = await receipts.exportSegment(authority);
  const verification = receipts.verifySegmentBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId: authority.streamId } });
  if (!verification.valid || !verification.chainVerified) throw failure('SECVELOPE_RECEIPTS_INVALID');
  return { authority, bundle, verification };
}
const SEGMENT_REPORT = new Set(['valid', 'signaturesVerified', 'structuralLinksVerified', 'chainVerified', 'chainStatus', 'hmacVerified',
  'externalCutVerified', 'completeness', 'errorCode', 'reason', 'brokenEventId', 'brokenOrdinal']);
function reportFields(report) { return Object.fromEntries(Object.entries(report).filter(([key]) => SEGMENT_REPORT.has(key))); }
function segmentFailure(fields, recordCount, segment) {
  return { valid: false, recordCount, segmentCount: segment, signaturesVerified: false, structuralLinksVerified: false, chainVerified: false,
    chainStatus: 'invalid', hmacVerified: false, externalCutVerified: false,
    completeness: 'unanchored', errorCode: 'RECEIPT_INPUT_INVALID', reason: 'segment', brokenEventId: null, brokenOrdinal: null,
    brokenSegment: segment, ...fields };
}
function samePosition(position, candidate) {
  return position.fileKey === candidate.fileKey && position.ordinal === candidate.ordinal &&
    position.eventId === candidate.eventId && position.hash === candidate.hash;
}
// Complete: every segment in order, each anchored to the previous verified one.
// `expectedCut` (when given by the caller, already validated as a closed
// {tip, streamRecordCount}) is extension semantics, not equality: it names one
// stream position by its 1-based ordinal, and passes as long as that exact
// position still holds that exact record — the store may since have grown
// past it (an equal cut or a later one that still contains it, 'extends'), or
// it may already be the tip ('equal'). It fails only when that position no
// longer exists (the stream is shorter now: truncation/rollback) or the
// record living there has changed (fork/rewrite) — both named 'cut-not-prefix'.
// A failed walk reports the store's current tip as `observedCut`, never as
// `cut`, so a failed run's output can never be fed back as a trusted cut.
// Exact-tip equality remains the only semantics for the single-bundle,
// single-segment `verifySegmentBundle`/`verifyReceipts` cut option; this walk
// is what lets a CLI cut recorded on an old tip keep verifying as the store
// legitimately grows.
async function verifySegments(state, { expectedCut, visitDecision } = {}) {
  let authority;
  try { authority = await receipts.keys.open({ root: state.storeDir, streamId: state.config.streamId }); }
  catch (error) {
    if (typeof error.code !== 'string' || !error.code.startsWith('RECEIPT_')) throw error;
    // The head cannot be opened: walk the store to name the first bad segment or seal.
    let fault = null;
    try { fault = await receipts.diagnoseStore({ root: state.storeDir, streamId: state.config.streamId }); } catch (_) { fault = null; }
    return segmentFailure({ errorCode: fault ? fault.errorCode : error.code, reason: fault ? fault.reason : 'head' }, 0, fault ? fault.segment : 0);
  }
  const seen = new Set(), kernel = createKernelHistory();
  let previous = null, recordCount = 0, cutRecord = null, cutSegment = null;
  for (let index = 1; ; index += 1) {
    let bundle;
    try { bundle = await receipts.exportSegment(authority, index); }
    catch (error) {
      if (typeof error.code !== 'string' || !error.code.startsWith('RECEIPT_')) throw error;
      return segmentFailure({ errorCode: error.code, reason: 'segment-export' }, recordCount, index);
    }
    const report = receipts.verifySegmentBundle(bundle, { publicKeys: authority.publicKeys,
      expectedContext: previous ? { streamId: authority.streamId, previous } : { streamId: authority.streamId } });
    if (!report.valid || report.chainStatus !== (index === 1 ? 'genesis-verified' : 'anchored-verified'))
      return segmentFailure(reportFields(report), recordCount, index);
    const kernelIds = new Set();
    for (const event of report.kernelEvents || []) {
      const errorCode = observeVerifiedKernelEvent(kernel, event);
      if (errorCode) return segmentFailure({ errorCode, reason: 'kernel', brokenEventId: event.eventId }, recordCount, index);
      kernelIds.add(event.eventId);
    }
    for (const file of JSON.parse(bundle.toString('utf8')).manifest.files) {
      for (const record of file.records) {
        if (seen.has(record.eventId)) return segmentFailure({ reason: 'duplicate', brokenEventId: record.eventId }, recordCount, index);
        seen.add(record.eventId);
        // Aggregate from the same bytes we verified. Callers must discard all
        // provisional results unless the entire walk and optional cut pass.
        if (visitDecision && !kernelIds.has(record.eventId)) {
          const explained = receipts.explain(Buffer.from(record.rawBytes, 'base64'),
            { publicKeys: authority.publicKeys, expectedStreamId: authority.streamId });
          if (!explained?.valid || !explained.record) return segmentFailure({ reason: 'decision' }, recordCount, index);
          visitDecision(explained.record);
        }
        recordCount += 1;
        if (expectedCut && cutRecord === null && recordCount === expectedCut.streamRecordCount) {
          cutRecord = { fileKey: file.key, ordinal: record.ordinal, eventId: record.eventId, hash: record.hash };
          cutSegment = index;
        }
      }
    }
    previous = report.segment;
    if (report.segment.latest) {
      const cut = { tip: report.segment.tip, streamRecordCount: report.segment.streamRecordCount };
      if (expectedCut) {
        // Beyond the current stream: the position the caller trusted no longer exists.
        if (cutRecord === null) return segmentFailure({ errorCode: 'RECEIPT_CUT_MISMATCH', reason: 'cut-not-prefix', brokenSegment: null, observedCut: cut }, recordCount, index);
        if (!samePosition(expectedCut.tip, cutRecord))
          return segmentFailure({ errorCode: 'RECEIPT_CUT_MISMATCH', reason: 'cut-not-prefix', brokenSegment: cutSegment, observedCut: cut }, recordCount, index);
      }
      const history = finishKernelHistory(kernel);
      if (!history.valid) return segmentFailure({ errorCode: history.error, reason: 'kernel' }, recordCount, index);
      return { ...reportFields(report), ...(history.kernel ? { kernel: history.kernel } : {}),
        ...(expectedCut ? { externalCutVerified: true, completeness: 'trusted-cut',
          cutRelation: recordCount === expectedCut.streamRecordCount ? 'equal' : 'extends' } : {}),
        chainStatus: 'genesis-verified', recordCount, segmentCount: index, brokenSegment: null, segment: report.segment, cut };
    }
  }
}
// The signed decision record the gate committed for one decisionId, or null when the store has none.
// secvelope init's audit-mode self-test needs it: that hook exits 0 silently whether or not the probe
// ever reached the gate, so only the verified receipt for the probe's own id shows it was checked.
// verifyStore verifies the latest receipt segment, which holds the probe's just-committed receipt.
async function findDecision(project, decisionId) {
  const state = await loadState(project, { requirePolicy: false }), { bundle } = await verifyStore(state);
  for (const file of JSON.parse(bundle.toString('utf8')).manifest.files) {
    const row = file.records.find(entry => entry.eventId === decisionId);
    if (!row) continue;
    const envelope = JSON.parse(Buffer.from(row.rawBytes, 'base64').toString('utf8'));
    return JSON.parse(Buffer.from(envelope.eventBytes, 'base64').toString('utf8'));
  }
  return null;
}
async function status(project, { check } = {}) {
  const state = await loadState(project), verified = await verifyStore(state, check);
  const segment = verified.verification.segment;
  const runtime = await readRuntime(project);
  return { initialized: true, project: state.project, enrollmentId: state.config.enrollmentId, streamId: state.config.streamId,
    mode: state.policy.mode, policyPath: path.join(state.stateDir, 'policy.json'),
    // status re-verifies the latest segment's records and every seal's signature and
    // linkage. The stream total is attested by the latest seal, not re-verified.
    receiptVerification: { scope: 'latest-segment', segment: segment.index, sealed: segment.sealed, verifiedRecordCount: segment.recordCount,
      streamRecordCount: segment.streamRecordCount, chainStatus: verified.verification.chainStatus, sealChainChecked: true,
      tip: segment.tip, fullVerification: 'secvelope verify' },
    service: runtime ? { address: `http://127.0.0.1:${runtime.port}`, bootId: runtime.bootId, pid: runtime.pid } : null,
    kernelIsolation: 'requires-protected-launch' };
}
// The mode `secvelope init` uses for a new project when none is given: enforce, so a first install
// blocks what the policy denies (--mode audit records those denies instead, as a trial). An existing
// project keeps its mode, audit included; only an explicit --mode changes it. The library default of
// initialize() stays 'audit': the CLI always passes a mode, so only direct library callers see it.
const DEFAULT_INIT_MODE = 'enforce';
const TEMPLATES = new Set(['default', 'claude-code', 'daily-developer', 'claude-default', 'codex-default', 'owasp-baseline']);
function templatePolicy(template, mode) {
  if (template === 'default') return defaultPolicy(mode);
  const policy = JSON.parse(fs.readFileSync(path.join(__dirname, 'templates', template === 'owasp-baseline' ? 'owasp-baseline.json' : 'claude-code.json'), 'utf8'));
  if (template === 'daily-developer') return require('./daily-developer.cjs').dailyDeveloper({ ...policy, mode });
  if (template === 'claude-default') return require('./agent-defaults.cjs').claudeDefault({ ...policy, mode });
  if (template === 'codex-default') return require('./agent-defaults.cjs').codexDefault({ ...policy, mode });
  return { ...policy, mode };
}
function templateVersion(template) { return TEMPLATES.has(template) ? templatePolicy(template, 'audit').version : null; }
// ---- init grants -------------------------------------------------------------
// The external grants secvelope init writes, visibly, into a new claude-code or owasp-baseline policy:
// Claude Code's task folder for this project (<base>/claude-<uid>/<the project path with every character
// outside A-Z, a-z and 0-9 replaced by a hyphen>, base = CLAUDE_CODE_TMPDIR or /tmp), the OS temp folder
// and ~/.claude/plans when it exists, each as <real path>/** in readAllow and writeAllow. The deny lists
// still apply inside them, and the gate never takes a working directory or a git repository from them.
// Nothing is created here: Claude Code makes its task folder itself (0700) and refuses a per-user folder
// another user made, so the task folder is skipped when that per-user folder is a link, is owned by
// another user or is writable by group or others. A task or plans folder that is itself a link could name
// any folder and is skipped. A root that holds the project or lies inside it would widen in-project
// access, and one that holds the home folder would grant all of it; both are skipped. Every skip is
// reported, never thrown. Delete a grant line from .secvelope/policy.json to opt out.
function insideOrSame(child, parent) {
  const rel = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
}
// The gate's external-grant rule (an absolute, wildcard-free prefix that is not the filesystem root),
// plus a spelling the gate reads back unchanged: no percent or backslash escape, no control or
// bidirectional-control character, NFC and already normal.
function grantableRoot(root) {
  // Store drive-letter paths with policy separators. Do not reinterpret UNC
  // shares or device namespaces as a grant on the current drive.
  if (process.platform === 'win32' && !/^[A-Za-z]:[\\/]/.test(root)) return false;
  return typeof root === 'string' && path.isAbsolute(root) && root !== path.parse(root).root && !root.includes('*') && !root.includes('?') &&
    root.length <= 4096 && root.isWellFormed() && root.normalize('NFC') === root && path.normalize(root) === root &&
    !/[%\\\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(root.split(path.sep).join('/'));
}
// The real path of the longest existing ancestor joined with the missing rest; null when an existing
// part is not a directory, is a link that leads nowhere, or cannot be read.
function realGrantRoot(candidate) {
  const missing = [];
  for (let current = candidate; ;) {
    let real = null;
    try { real = fs.realpathSync.native(current); }
    catch (error) {
      if (error.code !== 'ENOENT') return null;
      try { fs.lstatSync(current); return null; } catch (_) { /* missing: try the parent */ }
      const parent = path.dirname(current);
      if (parent === current) return null;
      missing.unshift(path.basename(current));
      current = parent;
      continue;
    }
    try { return fs.statSync(real).isDirectory() ? path.join(real, ...missing) : null; } catch (_) { return null; }
  }
}
function userFolderProblem(folder, uid) {
  let stat;
  try { stat = fs.lstatSync(folder); } catch (error) { return error.code === 'ENOENT' ? null : 'unreadable'; }
  if (stat.isSymbolicLink()) return 'symlink';
  if (!stat.isDirectory()) return 'not-a-directory';
  if (stat.uid !== uid) return 'other-owner';
  return stat.mode & 0o022 ? 'group-or-other-writable' : null;
}
// The system temp folder (/tmp) as a grant root: its real path when it is a directory owned by root
// with the sticky bit, reached directly or through exactly the macOS link /tmp -> /private/tmp;
// otherwise { why } naming the reason it is skipped. fsApi is injectable so tests need not be root.
function systemTempRoot(folder, fsApi = fs) {
  let stat;
  try { stat = fsApi.lstatSync(folder); } catch (error) { return { why: error && error.code === 'ENOENT' ? 'missing' : 'unreadable' }; }
  let real = folder;
  if (stat.isSymbolicLink()) {
    let target;
    try { target = path.resolve(path.dirname(folder), fsApi.readlinkSync(folder)); } catch (_) { return { why: 'unreadable' }; }
    if (folder !== '/tmp' || target !== '/private/tmp') return { why: 'symlink' };
    try { stat = fsApi.lstatSync(target); } catch (error) { return { why: error && error.code === 'ENOENT' ? 'missing' : 'unreadable' }; }
    if (stat.isSymbolicLink()) return { why: 'symlink' };
    real = target;
  }
  if (!stat.isDirectory()) return { why: 'not-a-directory' };
  if (stat.uid !== 0) return { why: 'other-owner' };
  if (!(stat.mode & 0o1000)) return { why: 'not-sticky' };
  return { real };
}
function initGrants({ project, template, uid = typeof process.getuid === 'function' ? process.getuid() : null,
  env = process.env, tmpdir = os.tmpdir(), home = os.homedir(),
  systemTemp = process.platform === 'win32' ? null : '/tmp', systemTempFs = fs } = {}) {
  const grants = [], skipped = [];
  if (template !== 'claude-code' && template !== 'owasp-baseline') return { grants, skipped };
  const homes = [home];
  try { homes.push(fs.realpathSync.native(home)); } catch (_) { /* a missing home is matched as written */ }
  const isLink = folder => { try { return fs.lstatSync(folder).isSymbolicLink(); } catch (_) { return false; } };
  const consider = (spelled, root) => {
    if (root === null) skipped.push({ root: spelled, why: 'unusable' });
    else if (!grantableRoot(root)) skipped.push({ root, why: 'unsupported-path' });
    else if (insideOrSame(project, root)) skipped.push({ root, why: 'contains-project' });
    else if (insideOrSame(root, project)) skipped.push({ root, why: 'inside-project' });
    else if (homes.some(folder => typeof folder === 'string' && path.isAbsolute(folder) && insideOrSame(folder, root))) skipped.push({ root, why: 'contains-home' });
    else {
      const grant = root.split(path.sep).join('/') + '/**';
      if (!grants.includes(grant)) grants.push(grant);
    }
  };
  const base = (env && env.CLAUDE_CODE_TMPDIR) || '/tmp';
  if (!Number.isInteger(uid)) skipped.push({ root: base, why: 'no-user-id' });
  else if (!path.isAbsolute(base)) skipped.push({ root: base, why: 'unsupported-path' });
  else {
    const userFolder = path.join(base, `claude-${uid}`), problem = userFolderProblem(userFolder, uid);
    const taskFolder = path.join(userFolder, project.replace(/[^A-Za-z0-9]/g, '-'));
    if (problem) skipped.push({ root: userFolder, why: problem });
    else if (isLink(taskFolder)) skipped.push({ root: taskFolder, why: 'symlink' });
    else consider(taskFolder, realGrantRoot(taskFolder));
  }
  let temp = null;
  try { temp = fs.realpathSync.native(tmpdir); if (!fs.statSync(temp).isDirectory()) temp = null; } catch (_) { temp = null; }
  if (temp === null) skipped.push({ root: tmpdir, why: 'missing' }); else consider(tmpdir, temp);
  if (typeof systemTemp === 'string') {
    const found = systemTempRoot(systemTemp, systemTempFs);
    if (found.why) skipped.push({ root: systemTemp, why: found.why }); else consider(systemTemp, found.real);
  }
  const plans = path.join(home, '.claude', 'plans');
  let realPlans = null;
  try { realPlans = fs.realpathSync.native(plans); if (!fs.statSync(realPlans).isDirectory()) realPlans = null; } catch (_) { realPlans = null; }
  if (isLink(plans)) skipped.push({ root: plans, why: 'symlink' });
  else if (realPlans === null) skipped.push({ root: plans, why: 'missing' }); else consider(plans, realPlans);
  return { grants, skipped };
}
async function initialize(project, { mode = 'audit', template = 'default', allowedTools = [] } = {}) {
  checkMode(mode);
  if (!TEMPLATES.has(template)) throw failure('SECVELOPE_TEMPLATE_UNKNOWN');
  const root = projectPath(project), stateDir = path.join(root, '.secvelope');
  const policy = templatePolicy(template, mode);
  // Extra allowed tool names (the project's configured MCP servers) are added once, at first init.
  for (const name of allowedTools) if (!policy.toolActions.allowed.includes(name)) policy.toolActions.allowed.push(name);
  // Visible external grants (initGrants above), appended after the template's own entries.
  for (const grant of initGrants({ project: root, template }).grants)
    for (const list of [policy.dataAccess.readAllow, policy.dataAccess.writeAllow]) if (!list.includes(grant)) list.push(grant);
  loadPolicy(policy);
  // The template grants creation under drafts/ and the kernel requires that root
  // to be a directory. A project that already has a plain file called drafts is
  // refused before any state is written, so a retry after renaming it works.
  const draftsRoot = path.join(root, 'drafts');
  if (template === 'default' && fs.existsSync(draftsRoot) && !fs.lstatSync(draftsRoot).isDirectory()) {
    throw failure('SECVELOPE_PROJECT_LAYOUT');
  }
  try { fs.mkdirSync(stateDir, { mode: 0o700 }); } catch (error) { if (error.code === 'EEXIST') return status(root); throw error; }
  const enrollmentId = crypto.randomUUID(), streamId = `local-${enrollmentId}`, createdAt = new Date().toISOString();
  writeNew(path.join(stateDir, '.gitignore'), '*\n');
  writeNew(path.join(stateDir, '.ignore'), '*\n');
  const storeDir = path.join(stateDir, 'store'); fs.mkdirSync(storeDir, { mode: 0o700 });
  if (template === 'default') fs.mkdirSync(draftsRoot, { recursive: true });
  writeNew(path.join(stateDir, 'policy.json'), policy);
  writeAccepted(stateDir, enrollmentId, readOwnedBytes(path.join(stateDir, 'policy.json')), 'init');
  const authority = await receipts.keys.enroll({ root: storeDir, streamId }), writer = receipts.createWriter(authority);
  try {
    const gate = createGate({ policy, root });
    const probes = [{ toolName: 'Read', toolInput: { file_path: 'README.md' } },
      { toolName: 'Read', toolInput: { file_path: '.env' } }, { toolName: 'Bash', toolInput: { command: 'rm -rf /' } }];
    let index = 0;
    for (const probe of probes) {
      const result = gate.evaluate({ ...probe, decisionId: `self-test-${enrollmentId}-${index++}`, sessionId: 'secvelope-synthetic-self-test', occurredAt: createdAt });
      const ack = await writer.writeDecision(result.record);
      if (!ack.committed || ack.eventId !== result.record.decisionId) throw failure('SECVELOPE_COMMIT_FAILED');
    }
    const bundle = await receipts.exportBundle(authority);
    const report = receipts.verifyBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId } });
    if (!report.valid || !report.chainVerified) throw failure('SECVELOPE_RECEIPTS_INVALID');
  } finally { await writer.close(); }
  writeNew(path.join(stateDir, 'config.json'), { version: 1, owner: OWNER, project: root, enrollmentId, streamId, createdAt });
  syncDirectory(root);
  return status(root);
}
// The record is replaced by rename, so an unsafe file or link at its name is replaced, never followed.
function readAccepted(stateDir, config) {
  try {
    const record = readJSON(path.join(stateDir, ACCEPTED), 4194304);
    if (!record || typeof record !== 'object' || record.version !== 1 || record.owner !== OWNER || record.enrollmentId !== config.enrollmentId ||
        typeof record.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(record.sha256)) return null;
    return record;
  } catch (_) { return null; }
}
// `extra` adds facts about the switch (setMode: weakerThanTemplate, the template claims the policy no
// longer holds when a person confirmed enforce anyway). Like the rest of the record they are not
// authenticated: the record detects drift, nothing more.
function writeAccepted(stateDir, enrollmentId, bytes, by, extra = {}) {
  const file = path.join(stateDir, ACCEPTED), temporary = `${file}.${crypto.randomUUID()}.tmp`;
  const record = { version: 1, owner: OWNER, enrollmentId, sha256: sha256(bytes), recordedAt: new Date().toISOString(), by, policy: parsePolicyBytes(bytes), ...extra };
  writeNew(temporary, record);
  try { fs.renameSync(temporary, file); syncDirectory(stateDir); } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
  return record;
}
function policyChanged(state) { return !state.acceptedDigest || state.acceptedDigest !== state.policyDigest; }
// One secvelope command changes the policy at a time. A policy.lock whose holder is gone (an
// interrupted command; lib/lock-holder.cjs) is removed once, after rereading the same inode and
// bytes; a held lock, or one this installation did not write, is SECVELOPE_POLICY_LOCK_BUSY.
function withPolicyLock(state, fn) {
  const lock = path.join(state.stateDir, 'policy.lock'), record = { owner: OWNER, pid: process.pid, ...lockHolder.holderFields() };
  const busy = pid => { const error = failure('SECVELOPE_POLICY_LOCK_BUSY'); if (pid !== undefined) error.detail = { pid }; return error; };
  for (let attempt = 0; ; attempt += 1) {
    try { writeNew(lock, record, { removeOnFailure: true }); break; }
    catch (error) { if (error.code !== 'EEXIST') throw error; if (attempt > 0) throw busy(); }
    let before, bytes;
    try { before = owned(lock); bytes = readOwnedBytes(lock, 4096); }
    catch (error) {
      if (error.code === 'ENOENT') continue;
      throw error.code === 'SECVELOPE_STATE_INVALID' ? busy() : error;
    }
    const holder = lockHolder.policyLockValue(bytes, OWNER);
    if (!holder) throw busy();
    if (!lockHolder.holderGone(holder)) throw busy(holder.pid);
    let current;
    try { current = owned(lock); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    if (current.dev !== before.dev || current.ino !== before.ino || !readOwnedBytes(lock, 4096).equals(bytes)) throw busy();
    fs.unlinkSync(lock); syncDirectory(state.stateDir);
  }
  try { return fn(); } finally { fs.unlinkSync(lock); syncDirectory(state.stateDir); }
}
// A mode change rewrites the policy file, so it records the new digest; it refuses a policy that was
// changed outside Secvelope, which must be reviewed and accepted first (secvelope policy accept).
async function setMode(project, mode, { weakerThanTemplate = null } = {}) {
  checkMode(mode);
  const state = await loadState(project);
  withPolicyLock(state, () => {
    const file = path.join(state.stateDir, 'policy.json'), original = readOwnedBytes(file);
    if (!state.acceptedDigest || sha256(original) !== state.acceptedDigest) throw failure('POLICY_CHANGED_OUTSIDE_SECVELOPE');
    const updated = { ...parsePolicyBytes(original), mode }; loadPolicy(updated);
    replaceJSON(file, updated, original);
    writeAccepted(state.stateDir, state.config.enrollmentId, readOwnedBytes(file), mode,
      Array.isArray(weakerThanTemplate) && weakerThanTemplate.length ? { weakerThanTemplate: weakerThanTemplate.slice() } : {});
  });
  return status(project);
}
// A Secvelope-made edit of the policy file (secvelope relocate moves init's path-derived grants), built like
// setMode: edit(parsed) returns the new policy, or null for no change. An accepted file stays accepted
// (the new digest is recorded, by `by`, and returned as sha256); a file nobody accepted is rewritten but
// never recorded as accepted, so the gate keeps denying until a person reviews it (secvelope policy
// accept). sha256 is the digest of the bytes this rewrite wrote, read under the lock: once the lock is
// released another writer (the service undoing an expired allow --for grant) can replace the file, so a
// caller that shows the result shows this, not a later read.
function rewritePolicy(loaded, edit, by) {
  return withPolicyLock(loaded, () => {
    const file = path.join(loaded.stateDir, 'policy.json'), original = readOwnedBytes(file);
    const next = edit(parsePolicyBytes(original));
    if (next === null) return { changed: false };
    loadPolicy(next);
    replaceJSON(file, next, original);
    if (loaded.acceptedDigest !== sha256(original)) return { changed: true, accepted: false };
    const record = writeAccepted(loaded.stateDir, loaded.config.enrollmentId, readOwnedBytes(file), by);
    return { changed: true, accepted: true, sha256: record.sha256 };
  });
}
// Commit only the version a person reviewed. Never accept a different file
// if an external editor changes policy.json during the review or replacement.
function applyPolicyDraft(loaded, baseDigest, policy, beforeWrite) {
  const expected = Buffer.from(JSON.stringify(policy, null, 2) + '\n');
  if (expected.length > 1048576) throw failure('SECVELOPE_STATE_INVALID');
  const next = parsePolicyBytes(expected);
  loadPolicy(next);
  return withPolicyLock(loaded, () => {
    const conflict = () => { throw failure('SECVELOPE_STATE_CONFLICT'); };
    const file = path.join(loaded.stateDir, 'policy.json');
    const original = readOwnedBytes(file);
    const current = readJSON(path.join(loaded.stateDir, 'config.json'), 16384);
    const accepted = readAccepted(loaded.stateDir, current);
    if (!isDeepStrictEqual(current, loaded.config) || !accepted || accepted.sha256 !== baseDigest ||
        loaded.acceptedDigest !== baseDigest || sha256(original) !== baseDigest ||
        next.mode !== parsePolicyBytes(original).mode || typeof beforeWrite !== 'function') conflict();
    const result = beforeWrite();
    if (result === false || (result && typeof result.then === 'function')) conflict();
    if (!readOwnedBytes(file).equals(original) || readAccepted(loaded.stateDir, current)?.sha256 !== baseDigest) conflict();
    if (expected.equals(original)) return { changed: false, accepted: true, sha256: baseDigest };
    replaceJSON(file, next, original);
    if (!readOwnedBytes(file).equals(expected)) conflict();
    const record = writeAccepted(loaded.stateDir, current.enrollmentId, expected, 'policy apply');
    return { changed: true, accepted: true, sha256: record.sha256 };
  });
}
// secvelope relocate: config.json names `root` from now on. `loaded` comes from loadState(root, { allowMoved: true });
// the file is compare-and-swapped only while it still holds exactly the config that was loaded, and it keeps
// init's six keys in init's order, so its format (version 1) is unchanged and an older CLI reads it at `root`.
function rebindProject(loaded, root) {
  const file = path.join(loaded.stateDir, 'config.json'), bytes = readOwnedBytes(file, 16384), config = parsePolicyBytes(bytes);
  if (!loaded.recordedProject || !isDeepStrictEqual(config, loaded.config) || config.project !== loaded.recordedProject ||
      config.enrollmentId !== loaded.config.enrollmentId) throw failure('SECVELOPE_STATE_CONFLICT');
  replaceJSON(file, { version: config.version, owner: config.owner, project: root, enrollmentId: config.enrollmentId, streamId: config.streamId, createdAt: config.createdAt }, bytes);
}
// What changed between two policies, for a person to review: each setting whose value changed, and
// for each list of rule strings the entries added and removed.
function policyChanges(before, after) {
  const changes = [];
  const isRuleList = value => Array.isArray(value) && value.every(item => typeof item === 'string');
  const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  function walk(a, b, at) {
    if (isObject(a) && isObject(b)) {
      const left = new Map(Object.entries(a)), right = new Map(Object.entries(b));
      for (const key of [...new Set([...left.keys(), ...right.keys()])].sort()) walk(left.get(key), right.get(key), at ? `${at}.${key}` : key);
      return;
    }
    if ((isRuleList(a) || a === undefined) && (isRuleList(b) || b === undefined) && (a !== undefined || b !== undefined)) {
      const was = new Set(a || []), now = new Set(b || []);
      const added = [...now].filter(item => !was.has(item)), removed = [...was].filter(item => !now.has(item));
      if (added.length || removed.length) changes.push({ path: at, added, removed });
      return;
    }
    if (JSON.stringify(a) !== JSON.stringify(b)) changes.push({ path: at, from: a, to: b });
  }
  walk(before, after, '');
  return changes;
}
// `secvelope policy accept`, first step: the current file, the recorded digest and what changed.
// Both sides are compared as written in the file, before the loader fills in defaults.
async function reviewPolicy(project) {
  const state = await loadState(project), file = path.join(state.stateDir, 'policy.json'), bytes = readOwnedBytes(file);
  const accepted = readAccepted(state.stateDir, state.config), digest = sha256(bytes);
  const now = accepted && isPolicyObject(accepted.policy) ? parsePolicyBytes(bytes) : null;
  const changes = now ? policyChanges(accepted.policy, now) : null;
  // direction (lib/policy-direction.cjs): 'tighten' only when every change makes the policy stricter.
  return { policyPath: file, sha256: digest, recordedSha256: accepted ? accepted.sha256 : null,
    unchanged: Boolean(accepted) && accepted.sha256 === digest, changes, direction: policyDirection.classifyChanges(changes, now) };
}
function isPolicyObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
// Second step: record the file as reviewed, only if it is still the file that was reviewed.
async function acceptPolicy(project, expectedSha256, { direction } = {}) {
  const state = await loadState(project);
  return withPolicyLock(state, () => {
    const bytes = readOwnedBytes(path.join(state.stateDir, 'policy.json'));
    if (typeof expectedSha256 === 'string' && sha256(bytes) !== expectedSha256) throw failure('SECVELOPE_STATE_CONFLICT');
    loadPolicy(parsePolicyBytes(bytes));
    const extra = direction === 'tighten' || direction === 'loosen' ? { direction } : {};
    const record = writeAccepted(state.stateDir, state.config.enrollmentId, bytes, 'accept', extra);
    return { accepted: true, sha256: record.sha256, recordedAt: record.recordedAt, ...extra };
  });
}
// runtime.json format 2 adds `build` (lib/build-id.cjs): the build of the service that wrote it. A
// format 1 file, written by a service from before builds were reported, still reads, with build null
// ("unknown"), so a client can find that old service and replace it; it is not reported as corrupt.
// Each format is still a closed set of keys.
const buildIdentity = require('./build-id.cjs');
const RUNTIME_KEYS = ['version', 'owner', 'enrollmentId', 'port', 'pid', 'bootId', 'token'];
async function readRuntime(project) {
  const state = await loadState(project, { requirePolicy: false }), file = path.join(state.stateDir, 'runtime.json');
  let runtime;
  try { runtime = readServiceMetadata('runtime.json', () => readJSON(file, 16384)); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  const current = Boolean(runtime) && runtime.version === 2;
  if (!runtime || (runtime.version !== 1 && !current) || runtime.owner !== OWNER || runtime.enrollmentId !== state.config.enrollmentId ||
      !Number.isInteger(runtime.port) || runtime.port < 1 || runtime.port > 65535 ||
      !Number.isInteger(runtime.pid) || runtime.pid < 1 || typeof runtime.bootId !== 'string' || !/^[0-9a-f-]{36}$/.test(runtime.bootId) ||
      typeof runtime.token !== 'string' || !/^[0-9a-f]{64}$/.test(runtime.token) ||
      (current && (typeof runtime.build !== 'string' || !buildIdentity.BUILD_PATTERN.test(runtime.build))) ||
      Object.keys(runtime).some(key => !RUNTIME_KEYS.includes(key) && !(current && key === 'build'))) throw failure('SECVELOPE_RUNTIME_INVALID');
  return current ? runtime : { ...runtime, build: null };
}
// The service passes its build; a record without one gets this process's build.
async function writeRuntime(project, record) {
  const state = await loadState(project, { requirePolicy: false }), file = path.join(state.stateDir, 'runtime.json');
  const build = Object.hasOwn(record, 'build') ? record.build : buildIdentity.buildId();
  const runtime = { version: 2, owner: OWNER, enrollmentId: state.config.enrollmentId, build, ...record };
  if (fs.existsSync(file)) replaceJSON(file, runtime);
  else {
    // The first write goes through a temporary and a rename too: a full disk or a kill never leaves a partial runtime.json.
    const temporary = `${file}.${crypto.randomUUID()}.tmp`;
    writeNew(temporary, runtime, { removeOnFailure: true });
    try { fs.renameSync(temporary, file); syncDirectory(path.dirname(file)); } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
  }
  return readRuntime(project);
}
async function clearRuntime(project, bootId) {
  const state = await loadState(project, { requirePolicy: false }), runtime = await readRuntime(project);
  if (runtime && runtime.bootId === bootId) { fs.unlinkSync(path.join(state.stateDir, 'runtime.json')); syncDirectory(state.stateDir); }
}
// Private per-agent facts the hooks record, for example when a Claude Code session loaded Tier 1.
// Writers race each other as well: every concurrently starting session replaces this file, and
// replaceJSON's compare-and-swap refuses (SECVELOPE_STATE_CONFLICT) whenever another writer renamed
// first. Under sustained contention a loser loses again about half the time, so a fixed handful of
// attempts is not enough; the loop instead retries for a bounded time with a short random backoff,
// which keeps the losers out of lockstep and still ends well inside the SessionStart hook deadline.
const RECORD_BUDGET_MS = 2000;
async function recordAgentHook(project, agent, record) {
  const state = await loadState(project, { requirePolicy: false }), file = path.join(state.stateDir, 'agent-hooks.json');
  const started = Date.now();
  for (let attempt = 1; ; attempt += 1) {
    try {
      if (fs.existsSync(file)) {
        const previous = fs.readFileSync(file), raw = readJSON(file, 16384);
        const kept = Object.entries(raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}).filter(entry => entry[0] !== agent);
        replaceJSON(file, Object.fromEntries([...kept, [agent, record]]), previous);
      } else writeNew(file, Object.fromEntries([[agent, record]]));
      return;
    } catch (error) {
      // Windows can temporarily refuse atomic replacement while another reader
      // has the file open. Retry the complete read/compare/replace within budget.
      const sharing = process.platform === 'win32' && ['EPERM', 'EBUSY', 'EACCES'].includes(error.code);
      if (!sharing && error.code !== 'SECVELOPE_STATE_CONFLICT' && error.code !== 'EEXIST') throw error;
    }
    if (attempt >= 3 && Date.now() - started >= RECORD_BUDGET_MS) throw failure('SECVELOPE_STATE_CONFLICT');
    pause(crypto.randomInt(1, Math.min(25, 5 * attempt) + 1));
  }
}
module.exports = { discoverProjectRoot, TALLY, TALLY_SHOWN, writeTallyFile, readTallyFile, removeTallyFile, policyChanged, reviewPolicy, acceptPolicy, policyChanges, DEFAULT_INIT_MODE, templatePolicy, templateVersion, recordAgentHook, findDecision, initialize, initGrants, systemTempRoot, status, setMode, loadState, readRuntime, writeRuntime, clearRuntime, verifySegments, rebindProject, rewritePolicy, applyPolicyDraft, withPolicyLock, readOwnedBytes, readAccepted, writeNew, replaceJSON };
