// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
// secvelope local up|status|stop|demo --bundle DIR: runs a Secvelope local bundle that is already on
// this machine. The CLI only checks the bundle's manifest and the containment of its entrypoint, then
// runs that entrypoint with this Node.js, in DIR, without a shell. It never downloads a bundle,
// discovers one remotely or falls back to a remote service. What the stack does is the bundle's job.
//
// Refusal codes here start with LOCAL_ and always carry their own sentence and next step.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawn} = require('node:child_process');
const {TextDecoder} = require('node:util');
const { MIN_NODE_VERSION } = require('./version.cjs');
const ACTIONS = ['up', 'status', 'stop', 'demo', 'bootstrap-code'];
const OPTIONS = ['--bundle', '--project', '--app-image', '--json', '--help'];
const VALUE_HINT = new Map([['--bundle', 'DIR'], ['--project', 'NAME'], ['--app-image', 'IMAGE']]);
const MANIFEST = 'bundle.json';
const MANIFEST_KIND = 'secvelope-local-bundle';
const MANIFEST_SCHEMA = 1;
const MANIFEST_LIMIT = 65536;
const VALUE_LIMIT = 256;
// Signals sent to this process are passed to the bundle, which decides how to stop.
const FORWARDED_SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'];
const SYNOPSIS = 'secvelope local up|status|stop|demo --bundle DIR [--project NAME] [--app-image IMAGE] [--json]';

const HELP = [SYNOPSIS,
  'secvelope local bootstrap-code --bundle DIR [--project NAME]',
  '',
  'Runs a Secvelope local bundle that is already on this machine. DIR holds bundle.json',
  '(schemaVersion 1, kind secvelope-local-bundle) and the entrypoint file it names.',
  'Secvelope checks the manifest and that the entrypoint is a regular file inside DIR (no symbolic',
  'links, no ..), then runs it with this Node.js, in DIR, without a shell:',
  '  node ENTRYPOINT ACTION [--project NAME] [--app-image IMAGE] [--json]',
  '',
  '  up      start the local stack the bundle describes',
  '  status  ask the bundle for the state of that stack',
  '  bootstrap-code  display the one-time code for local owner setup (keep it private; no --json)',
  '  stop    stop it',
  '  demo    run the bundle\'s demo',
  '',
  'Trusted local bundles only: the bundle is code that runs as you, with your environment.',
  'Point --bundle only at a bundle you trust. Secvelope never downloads a bundle, discovers one',
  'in the cloud or falls back to a remote service.',
  '--project and --app-image are passed to the bundle unchanged; without them the bundle\'s own',
  'defaults apply. The exit status (or signal) is the bundle\'s: a failed bundle is a failure.',
  '',
  'Crawl, not protection: starting the local stack or running its demo does not put an agent',
  'under Secvelope protection. A successful up means the bundle reported its stack started.',
  'An app is protected only when its own tool calls reach a Secvelope gate (secvelope init,',
  'secvelope check) or its traffic passes an enforcing sidecar, and that enforcement is observed.'].join('\n');

function fail(code, message, next) {
  const error = new Error(message); error.code = code; error.publicMessage = message; error.publicNext = next; throw error;
}
function usage(message, next) { fail('E_USAGE', message, next || `Run secvelope local --help. Usage: ${SYNOPSIS}`); }
// Only option-shaped or word-shaped tokens are echoed back: any other value could be a credential.
function optionName(token) { const name = token.includes('=') ? token.slice(0, token.indexOf('=')) : token; return /^--?[A-Za-z][A-Za-z0-9-]{0,40}$/.test(name) ? name : null; }
function wordName(token) { return /^[a-z][a-z0-9-]{0,31}$/.test(token) ? token : null; }
function form(option) { return VALUE_HINT.has(option) ? `${option} ${VALUE_HINT.get(option)}` : option; }

// Parses the arguments after `secvelope local`. It never starts anything: --help returns help:true.
function parseLocal(argv) {
  const args = argv.slice();
  const first = args.shift();
  if (first === undefined) usage('secvelope local needs an action: up, status, stop, demo or bootstrap-code.');
  if (first === '--help' || first === '-h') {
    if (args.length) usage('secvelope local --help takes nothing after it.');
    return {help: true};
  }
  if (first.startsWith('-')) {
    const name = optionName(first);
    usage(`${name && OPTIONS.includes(name) ? `${name} must follow the action` : `${name || 'That option'} is not an option of secvelope local`}; the action comes first: secvelope local up --bundle DIR.`);
  }
  if (!ACTIONS.includes(first)) usage(`${wordName(first) || 'That'} is not a secvelope local action; the actions are up, status, stop, demo and bootstrap-code.`);
  const options = {action: first, json: false, help: false};
  const seen = new Set();
  while (args.length) {
    const token = args.shift();
    if (!token.startsWith('-')) usage(`secvelope local ${first} got an unexpected value (not shown, in case it is a credential); a value only follows its option.`);
    const name = optionName(token);
    if (name && token.includes('=') && OPTIONS.includes(name)) usage(VALUE_HINT.has(name) ? `${name} takes its value after a space: secvelope local ${first} ${form(name)}` : `${name} takes no value: secvelope local ${first} ${name}`);
    if (!name || !OPTIONS.includes(token)) usage(`${name || 'That option'} is not an option of secvelope local; its options are ${OPTIONS.map(form).join(', ')}.`);
    if (seen.has(token)) usage(`${token} is given more than once; give it once.`);
    seen.add(token);
    if (token === '--json') { options.json = true; continue; }
    if (token === '--help') { options.help = true; continue; }
    const value = args.shift();
    if (value === undefined || value === '' || value.startsWith('-')) usage(`${token} needs a value that does not start with -: secvelope local ${first} ${form(token)}`);
    // The value reaches the bundle as one argv entry; control characters (and NUL, which
    // cannot be passed at all) are refused rather than altered.
    if (value.length > VALUE_LIMIT || /[\u0000-\u001f\u007f]/.test(value)) usage(`The value of ${token} must be at most ${VALUE_LIMIT} characters with no control characters (not shown).`);
    if (token === '--bundle') options.bundle = value;
    if (token === '--project') options.project = value;
    if (token === '--app-image') options.appImage = value;
  }
  if (options.help) return {help: true};
  if (first === 'bootstrap-code' && options.json) usage('bootstrap-code displays a private one-time setup code; --json is not supported.');
  if (options.bundle === undefined) usage(`secvelope local ${first} needs --bundle DIR, the folder of a Secvelope local bundle on this machine.`,
    'Secvelope does not download or discover bundles: give the folder that holds bundle.json, for example secvelope local up --bundle ./secvelope-local.');
  return options;
}

function bundleInvalid(message, next) { fail('LOCAL_BUNDLE_INVALID', message, next || 'Use the bundle folder exactly as it was released; Secvelope runs only a bundle whose bundle.json and entrypoint pass these checks.'); }
function worldWritable(stat) { return !privateFs.matchesMode(stat, 0, 0o002); }
function readManifest(root) {
  const file = path.join(root, MANIFEST);
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) {
    if (error.code === 'ENOENT') bundleInvalid(`The bundle folder ${JSON.stringify(root)} has no ${MANIFEST}.`, 'Give --bundle the folder that holds bundle.json (the unpacked Secvelope local bundle).');
    if (error.code === 'ELOOP' || error.code === 'EMLINK') bundleInvalid(`${MANIFEST} in the bundle folder is a symbolic link; Secvelope reads only a regular file.`);
    bundleInvalid(`${MANIFEST} in the bundle folder could not be opened (${String(error.code || 'error').replace(/[^A-Z0-9_]/g, '')}).`, 'Check that the file is readable by you, then retry.');
  }
  let raw;
  try {
    const stat = fs.fstatSync(fd);
    // O_NOFOLLOW is unavailable on Windows. Compare the opened file with
    // the directory entry before reading any manifest bytes.
    const entry = fs.lstatSync(file);
    if (entry.isSymbolicLink()) bundleInvalid(`${MANIFEST} in the bundle folder is a symbolic link; Secvelope reads only a regular file.`);
    if (entry.dev !== stat.dev || entry.ino !== stat.ino) bundleInvalid('The manifest changed while opening the bundle.');
    if (!stat.isFile()) bundleInvalid(`${MANIFEST} in the bundle folder is not a regular file.`);
    if (worldWritable(stat)) bundleInvalid(`${MANIFEST} in the bundle folder can be changed by any user, so it is not trusted.`, `Remove write access for other users (chmod o-w ${MANIFEST}) if you trust its contents, then retry.`);
    const data = Buffer.alloc(MANIFEST_LIMIT + 1); let length = 0;
    while (length < data.length) { const count = fs.readSync(fd, data, length, data.length - length, null); if (count === 0) break; length += count; }
    if (length > MANIFEST_LIMIT) bundleInvalid(`${MANIFEST} is larger than ${MANIFEST_LIMIT} bytes.`);
    try { raw = new TextDecoder('utf-8', {fatal: true}).decode(data.subarray(0, length)); }
    catch { bundleInvalid(`${MANIFEST} is not valid UTF-8 text.`); }
  } finally { fs.closeSync(fd); }
  let manifest;
  try { manifest = JSON.parse(raw); } catch { bundleInvalid(`${MANIFEST} is not valid JSON.`); }
  if (manifest === null || typeof manifest !== 'object' || Array.isArray(manifest)) bundleInvalid(`${MANIFEST} must be a JSON object.`);
  if (manifest.schemaVersion !== MANIFEST_SCHEMA) bundleInvalid(`${MANIFEST} has schemaVersion ${Number.isSafeInteger(manifest.schemaVersion) ? manifest.schemaVersion : '(missing or not a number)'}; this secvelope supports schemaVersion ${MANIFEST_SCHEMA}.`,
    'Use a bundle released for this version of secvelope, or update secvelope.');
  if (manifest.kind !== MANIFEST_KIND) bundleInvalid(`${MANIFEST} is not a Secvelope local bundle manifest (kind must be ${MANIFEST_KIND}).`, 'Give --bundle the folder of a Secvelope local bundle.');
  if (typeof manifest.entrypoint !== 'string') bundleInvalid(`${MANIFEST} must name its entrypoint as a string, for example "entrypoint": "cli.cjs".`);
  return manifest;
}
// The entrypoint is a relative path inside the bundle folder: every component is checked with
// lstat, none may be a symbolic link, and the real path must stay inside the folder.
function resolveEntrypoint(root, entrypoint) {
  const segments = entrypoint.split('/');
  if (!entrypoint || entrypoint.length > VALUE_LIMIT || /[\u0000-\u001f\u007f\\]/.test(entrypoint) || path.isAbsolute(entrypoint) ||
      segments.some(segment => segment === '' || segment === '.' || segment === '..'))
    bundleInvalid('The bundle entrypoint must be a plain relative path inside the bundle folder (no leading /, no . or .. parts).');
  if (!/\.(?:c|m)?js$/.test(entrypoint)) bundleInvalid('The bundle entrypoint must be a .cjs, .mjs or .js file.');
  let current = root;
  for (const [index, segment] of segments.entries()) {
    current = path.join(current, segment);
    let stat;
    try { stat = fs.lstatSync(current); }
    catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR') fail('LOCAL_BUNDLE_ENTRYPOINT_MISSING', 'The entrypoint named in bundle.json is not in the bundle folder.', 'The bundle is incomplete: unpack it again from its release, then retry.');
      throw error;
    }
    if (stat.isSymbolicLink()) bundleInvalid('The bundle entrypoint, or a folder on its path, is a symbolic link; Secvelope runs only a regular file inside the bundle folder.');
    const last = index === segments.length - 1;
    if (last ? !stat.isFile() : !stat.isDirectory()) bundleInvalid(last ? 'The bundle entrypoint is not a regular file.' : 'A part of the bundle entrypoint path is not a folder.');
    if (worldWritable(stat)) bundleInvalid('The bundle entrypoint, or a folder on its path, can be changed by any user, so it is not trusted.', 'Remove write access for other users (chmod o-w) if you trust the bundle, then retry.');
  }
  const real = fs.realpathSync.native(current);
  if (!real.startsWith(root + path.sep)) bundleInvalid('The bundle entrypoint resolves outside the bundle folder.');
  return real;
}
// Checks an explicitly given bundle folder. Returns {root, entrypoint} with real absolute paths.
function resolveBundle(dir, {cwd = process.cwd()} = {}) {
  const given = path.resolve(cwd, dir);
  let stat;
  try { stat = fs.statSync(given); }
  catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') fail('LOCAL_BUNDLE_NOT_FOUND', `There is no bundle folder at ${JSON.stringify(given)}.`, 'Check the --bundle path. Secvelope does not download or discover bundles; unpack the Secvelope local bundle first and give its folder.');
    throw error;
  }
  if (!stat.isDirectory()) fail('LOCAL_BUNDLE_NOT_FOUND', `${JSON.stringify(given)} is not a folder.`, 'Give --bundle the folder that holds bundle.json, not a file inside it or an archive.');
  const root = fs.realpathSync.native(given);
  if (worldWritable(fs.statSync(root))) bundleInvalid('The bundle folder can be changed by any user, so it is not trusted.', 'Move the bundle to a folder only you can write, or remove write access for other users (chmod o-w), then retry.');
  const manifest = readManifest(root);
  return {root, entrypoint: resolveEntrypoint(root, manifest.entrypoint)};
}
function bundleArgv(entrypoint, options) {
  return [entrypoint, options.action,
    ...(options.project !== undefined ? ['--project', options.project] : []),
    ...(options.appImage !== undefined ? ['--app-image', options.appImage] : []),
    ...(options.json ? ['--json'] : [])];
}
function signalNumber(signal) { const number = new Map(Object.entries(os.constants.signals)).get(signal); return Number.isInteger(number) ? number : 0; }
function report(options, stderr, outcome, done) {
  const what = outcome.signal ? `was stopped by ${outcome.signal}` : `exited with status ${outcome.exitCode}`;
  const message = `The local bundle's ${options.action} ${what}; secvelope local ${options.action} did not succeed.`;
  const next = 'Read the bundle\'s own output above for the cause, fix it, then run the action again.';
  const line = options.json ? JSON.stringify({error: 'LOCAL_BUNDLE_FAILED', message, next, action: options.action, exitCode: outcome.exitCode, signal: outcome.signal}) : `secvelope local: ${message} ${next}`;
  stderr.write(`${line}\n`, () => done());
}
// Runs `secvelope local ...`. Resolves after the bundle has ended; the exit status is the bundle's,
// and a bundle ended by a signal ends this process with the same signal.
async function runLocal({argv, stdout = process.stdout, stderr = process.stderr, cwd = process.cwd(), execPath = process.execPath, env = process.env} = {}) {
  const options = parseLocal(argv);
  if (options.help) { stdout.write(`${HELP}\n`); return {help: true}; }
  const bundle = resolveBundle(options.bundle, {cwd});
  const outcome = await new Promise((resolve, reject) => {
    let child;
    const forwarders = new Map(FORWARDED_SIGNALS.map(signal => [signal, () => { try { child.kill(signal); } catch { /* the bundle already ended */ } }]));
    const detach = () => { for (const [signal, handler] of forwarders) process.removeListener(signal, handler); };
    try { child = spawn(execPath, bundleArgv(bundle.entrypoint, options), {cwd: bundle.root, env, stdio: 'inherit', shell: false, windowsHide: true}); }
    catch (error) { reject(error); return; }
    for (const [signal, handler] of forwarders) process.on(signal, handler);
    child.once('error', error => { detach(); reject(error.code === 'ENOENT' || error.code === 'EACCES'
      ? Object.assign(new Error('runtime'), {code: 'LOCAL_RUNTIME_UNAVAILABLE', publicMessage: 'The Node.js runtime running secvelope could not start the local bundle.', publicNext: 'Reinstall secvelope or Node.js ' + MIN_NODE_VERSION + ' or newer, then retry.'})
      : error); });
    child.once('close', (exitCode, signal) => { detach(); resolve({exitCode, signal}); });
  });
  if (outcome.exitCode === 0) { process.exitCode = 0; return outcome; }
  await new Promise(resolve => report(options, stderr, outcome, resolve));
  if (outcome.signal) {
    process.exitCode = 128 + signalNumber(outcome.signal);
    // End with the bundle's own signal, so a parent shell sees the same termination.
    try { process.kill(process.pid, outcome.signal); } catch { /* the exit code above stands */ }
    return outcome;
  }
  process.exitCode = Number.isInteger(outcome.exitCode) && outcome.exitCode > 0 ? outcome.exitCode : 1;
  return outcome;
}

module.exports = {ACTIONS, HELP, SYNOPSIS, OPTIONS, parseLocal, resolveBundle, bundleArgv, runLocal};
