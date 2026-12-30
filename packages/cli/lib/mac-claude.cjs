// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { setTimeout: delay } = require('node:timers/promises');
const state = require('./state.cjs');
const { editWorkspace } = require('./mac-edits.cjs');
const { projectGrants, profile } = require('./mac-profile.cjs');
const { readSubscription, subscriptionOptions } = require('./mac-subscription.cjs');
const { browserSubscription, verifyClient, keychain } = require('./mac-broker.cjs');
const { monitor } = require('./mac-monitor.cjs');
const { proxyBridge, hookBridge } = require('./agent-bridge.cjs');

const { privateDirectory, eventSink } = require('./agent-session.cjs');
function ttyPath() {
  if (!process.stdin.isTTY) return '';
  return spawnSync('/usr/bin/tty', [], {
    stdio: ['inherit', 'pipe', 'ignore'],
    encoding: 'utf8',
    timeout: 2000
  }).stdout.trim();
}
async function session(
  { root, executable, storage, approved, protectEdits = false, cli = path.resolve(__dirname, '../bin/secvelope.cjs') },
  task
) {
  if (process.platform !== 'darwin') throw Error('macOS kernel required');
  const loaded = approved || (await state.loadState(root));
  if (state.policyChanged(loaded)) throw Error('Unaccepted policy. Review secvelope status.');
  root = loaded.project;
  const managed = require('./managed-settings.cjs').inspectManaged({ project: root });
  if (managed.blocksProjectHooks || managed.allowManagedHooksOnly || managed.unreadable.length)
    throw Error('Cannot verify managed hooks. Refusing to launch.');
  const id = crypto.randomBytes(16).toString('hex');
  const marker = 'sv-' + id;
  const node = fs.realpathSync.native(process.execPath);
  if (!path.isAbsolute(executable)) throw Error('Use an absolute path to Claude Code.');
  executable = fs.realpathSync.native(executable);
  if (executable === root || executable.startsWith(root + '/'))
    throw Error('Agent executable inside project.');
  fs.accessSync(executable, fs.constants.X_OK);
  if (!fs.statSync(executable).isFile()) throw Error('Missing native Claude Code executable');
  if (
    !path.isAbsolute(storage) ||
    storage === root ||
    storage.startsWith(root + '/') ||
    root.startsWith(storage + '/') ||
    executable.startsWith(storage + '/')
  )
    throw Error('Private storage must be outside the project');
  privateDirectory(storage);
  const perProject = path.join(storage, crypto.createHash('sha256').update(root).digest('hex').slice(0, 32));
  privateDirectory(perProject);
  const home = path.join(perProject, 'home');
  privateDirectory(home);
  const temp = path.join(home, 'tmp');
  privateDirectory(temp);
  const dir = fs.mkdtempSync(path.join(perProject, 'run-'));
  let events;
  try {
    events = eventSink(loaded, id);
  } catch (error) {
    fs.rmdirSync(dir);
    throw error;
  }
  let workspace;
  const canary = path.join(dir, 'health');
  const sandbox = path.join(dir, 'runtime.sb');
  // A private process group lets the supervisor stop ordinary descendants too.
  // Never signal the host terminal's own process group.
  const children = new Set();
  const cancellation = new AbortController();
  function stopGroup(proc) {
    if (!Number.isSafeInteger(proc.pid) || proc.pid < 2) return;
    try {
      process.kill(-proc.pid, 'SIGKILL');
    } catch (error) {
      if (error.code !== 'ESRCH') proc.kill('SIGKILL');
    }
  }
  let log,
    bridge,
    proxy,
    closing = false,
    reason,
    timer,
    busy = false,
    started = false;
  const fail = (why) => {
    if (closing || reason) return;
    reason = why;
    cancellation.abort();
    for (const proc of children) stopGroup(proc);
  };
  function record(type, fields) {
    try {
      events.record(type, fields);
    } catch {
      fail('Event write failed');
    }
  }
  async function check() {
    if (reason || closing) return false;
    try {
      events.intact();
      const latest = await state.loadState(root);
      if (
        !state.policyChanged(latest) &&
        latest.config.enrollmentId === loaded.config.enrollmentId &&
        latest.policyDigest === loaded.policyDigest
      )
        return true;
    } catch {}
    fail('Policy changed or unavailable. Restart Claude Code.');
    return false;
  }
  const signals = ['SIGTERM', 'SIGHUP', 'SIGINT'];
  const interrupt = () => fail('Launch interrupted');
  for (const signal of signals) process.on(signal, interrupt);
  try {
    if (protectEdits) workspace = editWorkspace(root, dir);
    const grants = projectGrants(root, loaded.policy, workspace);
    const cwd = workspace ? workspace.view : root;
    fs.writeFileSync(canary, 'test', { flag: 'wx', mode: 0o600 });
    log = await monitor({ marker, root: cwd, canary, record, fail });
    proxy = await proxyBridge(record, fail);
    bridge = await hookBridge({ root, dir, cli, fail, check, workspace, record });
    const sb = profile({
      root,
      grants,
      executable,
      node,
      home,
      marker,
      tty: ttyPath(),
      ports: [proxy.port, bridge.port],
      ...bridge
    });
    fs.writeFileSync(sandbox, sb, { flag: 'wx', mode: 0o600 });
    const env = {
      HOME: home,
      TMPDIR: temp,
      CLAUDE_CODE_TMPDIR: temp,
      CLAUDE_CONFIG_DIR: path.join(home, '.claude'),
      PATH: '/usr/bin:/bin',
      SHELL: '/bin/bash',
      LANG: 'en_US.UTF-8',
      TERM: 'xterm-256color',
      DISABLE_AUTOUPDATER: '1',
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
      HTTPS_PROXY: proxy.url,
      HTTP_PROXY: proxy.url,
      https_proxy: proxy.url,
      http_proxy: proxy.url,
      NO_PROXY: '127.0.0.1,localhost',
      no_proxy: '127.0.0.1,localhost'
    };
    function run(program, args, { input = '', interactive = false, timeout = 15000, subscription } = {}) {
      if (reason) throw Error(reason);
      if (subscription && (program !== executable || !interactive)) throw Error('Invalid sign-in target.');
      return new Promise((resolve, reject) => {
        const proc = spawn('/usr/bin/sandbox-exec', ['-f', sandbox, program, ...args], {
          cwd,
          ...(subscription ? subscriptionOptions(env) : { env, stdio: interactive ? 'inherit' : 'pipe' }),
          detached: true,
          timeout: interactive ? 0 : timeout,
          killSignal: 'SIGKILL'
        });
        children.add(proc);
        if (subscription) {
          const pipe = proc.stdio[3];
          pipe.once('error', () => fail('Could not deliver subscription sign-in.'));
          pipe.end(subscription, () => subscription.fill(0));
        }
        let stdout = '',
          stderr = '';
        if (!interactive) {
          const read = (data, out) => {
            if (out) stdout += data;
            else stderr += data;
            if (stdout.length + stderr.length > 262144) proc.kill('SIGKILL');
          };
          proc.stdout.setEncoding('utf8').on('data', (s) => read(s, true));
          proc.stderr.setEncoding('utf8').on('data', (s) => read(s, false));
          proc.stdin.on('error', () => {});
          proc.stdin.end(input);
        }
        proc.once('exit', () => {
          stopGroup(proc);
          children.delete(proc);
        });
        proc.on('error', reject);
        proc.on('close', (code, signal) => {
          children.delete(proc);
          if (reason) reject(Error(reason));
          else resolve({ code, signal, stdout, stderr });
        });
      });
    }
    const test =
      'const fs=require("node:fs");try{fs.closeSync(fs.openSync(process.argv[1],"r"));process.exitCode=1}catch(e){if(e.code!=="EPERM")process.exitCode=2}';
    for (let i = 0; i < 5 && !log.ready(); i++) {
      await delay(225);
      const probe = await run(node, ['-e', test, canary]);
      if (probe.code !== 0) throw Error('macOS kernel probe failed. Refusing to launch.');
      for (let n = 0; n < 6 && !log.ready(); n++) await delay(90);
    }
    if (!log.ready()) throw Error('No matching macOS kernel report. Refusing to launch.');
    if (!(await check())) throw Error(reason);
    timer = setInterval(async () => {
      if (busy) return;
      busy = true;
      try {
        await check();
      } finally {
        busy = false;
      }
    }, 1500);

    const runHook = (payload) => run(node, [bridge.hook, bridge.config], { input: JSON.stringify(payload) });
    const probe = await runHook({
      session_id: 'secvelope-init-self-test',
      transcript_path: '',
      cwd,
      permission_mode: 'default',
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      tool_input: { file_path: path.join(cwd, '.env') },
      tool_use_id: 'toolu-init-selftest-' + crypto.randomBytes(6).toString('hex')
    });
    let denied = false;
    try {
      denied = JSON.parse(probe.stdout).hookSpecificOutput.permissionDecision === 'deny';
    } catch {}
    if (probe.code !== 2 || !denied || !probe.stderr.includes('PATH_READDENY'))
      throw Error('Hook did not verify a protected file denial. Refusing to launch.');
    record('kernel.macos.ready', { target: 'Seatbelt', code: 'MONITOR_VERIFIED' });
    if (reason) throw Error(reason);
    started = true;
    // Only the launcher settings may supply command hooks.
    const args = ['--setting-sources', '', '--settings', bridge.settings, '--strict-mcp-config'];
    const value = await task({
      dir,
      signal: cancellation.signal,
      run,
      runHook,
      node,
      executable,
      args,
      id,
      file: events.file,
      root,
      home,
      record
    });
    await delay(475);
    if (!(await check())) throw Error(reason);
    if (reason) throw Error(reason);
    return value;
  } catch (error) {
    fail('Session stopped');
    throw error;
  } finally {
    closing = true;
    clearInterval(timer);
    for (const signal of signals) process.off(signal, interrupt);
    for (const child of children) stopGroup(child);
    if (log) log.close();
    if (bridge) bridge.close();
    try {
      if (proxy) await proxy.close();
    } finally {
      try {
        events.record(started ? 'kernel.macos.closed' : 'kernel.macos.refused', {
          code: reason ? 'STOPPED' : 'END'
        });
      } finally {
        events.close();
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  }
}
async function launch(selection, { executable, storage, auth }) {
  const { loaded: approved } = selection;
  const root = approved.project;
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw Error('Open an interactive terminal.');
  if (auth === 'forget') {
    keychain(root, approved.config.enrollmentId).forget();
    console.error('Removed the saved Secvelope login for this project. Active sessions are unchanged.');
    return 0;
  }
  const check = verifyClient(executable);
  const manual = auth === 'subscription';
  let subscription = manual ? await readSubscription() : undefined;
  try {
    return await session({ root, executable, storage, approved, protectEdits: true }, async ({ run, args, id, dir, signal }) => {
      if (!manual) {
        subscription = await browserSubscription({
          root, enrollmentId: approved.config.enrollmentId, executable, dir, signal, renew: auth === 'renew', check
        });
      }
      const child = selection.start(() => {
        check();
        return run(executable, args, { interactive: true, subscription });
      });
      console.error('Secvelope preview · macOS kernel + Claude tool hook · run ' + id.slice(0, 8));
      console.error('Private project copy. Only verified Edit and Write changes to existing text files sync back.');
      console.error('Separate Claude home. Only approved provider HTTPS endpoints. Follow with secvelope trustview.');
      if (!manual) console.error('If Claude reports an expired login, exit and run SECVELOPE_MAC_AUTH=renew secvelope run claude.');
      const result = await child;
      return result.code ?? 1;
    });
  } finally {
    subscription?.fill(0);
  }
}
// Never search the project or use a shell to resolve an agent executable.
function defaults(home, env) {
  const candidates = env.SECVELOPE_MAC_CLAUDE
    ? [env.SECVELOPE_MAC_CLAUDE]
    : [path.join(home, '.local/bin/claude'), '/opt/homebrew/bin/claude', '/usr/local/bin/claude'];
  const executable = candidates.find((file) => path.isAbsolute(file) && fs.existsSync(file));
  if (!executable)
    throw Error('Install Claude Code or set SECVELOPE_MAC_CLAUDE to its absolute executable path.');
  const real = fs.realpathSync.native(executable);
  const info = fs.statSync(real);
  if (!info.isFile() || ![0, process.getuid()].includes(info.uid) || (info.mode & 0o022) !== 0)
    throw Error('Expected a trusted Claude Code executable without group or other write access.');
  const auth = env.SECVELOPE_MAC_AUTH ?? 'browser';
  if (!['browser', 'renew', 'forget', 'subscription'].includes(auth))
    throw Error('Expected SECVELOPE_MAC_AUTH to be browser, renew, forget or subscription.');
  return { executable: real, auth, storage: env.SECVELOPE_MAC_STORAGE || path.join(home, '.secvelope-macos') };
}
module.exports = { session, launch, defaults };
