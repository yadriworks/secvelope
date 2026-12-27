// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Keep the interactive client inside the same pinned image, mount plan, seccomp
// filter and Landlock launcher as other workloads. Only the supervisor holds keys.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const state = require('./state.cjs');
const backend = require('./kernel-backend.cjs');
const native = require('./kernel-native.cjs');
const launchLib = require('./kernel-launch.cjs');
const kernel = require('./kernel.cjs');
const { readReport } = require('./kernel-report.cjs');
const { hookBridge, PROVIDERS } = require('./agent-bridge.cjs');
const { startEgressProxy } = require('./kernel-egress-proxy.cjs');
const { eventSink } = require('./agent-session.cjs');

function defaults(home, env) {
  const candidates = env.SECVELOPE_LINUX_CLAUDE
    ? [env.SECVELOPE_LINUX_CLAUDE]
    : [path.join(home, '.local/bin/claude'), '/usr/local/bin/claude', '/usr/bin/claude'];
  const file = candidates.find((f) => path.isAbsolute(f) && fs.existsSync(f));
  if (!file)
    throw Error(
      'Install native Claude Code for Linux musl or set SECVELOPE_LINUX_CLAUDE to its absolute path.'
    );
  const executable = fs.realpathSync.native(file);
  const s = fs.statSync(executable);
  fs.accessSync(executable, fs.constants.X_OK);
  if (!s.isFile() || ![0, process.getuid()].includes(s.uid) || s.mode & 0o022 || /[,\n\r]/.test(executable))
    throw Error('Expected a trusted native Linux executable.');
  const engine =
    env.SECVELOPE_LINUX_RUNTIME ||
    ['docker', 'nerdctl'].find((name) =>
      ['/usr/local/bin', '/usr/bin'].some((dir) => fs.existsSync(path.join(dir, name)))
    ) ||
    'docker';
  if (!['docker', 'nerdctl'].includes(engine)) throw Error('Unsupported Linux container runtime.');
  return { executable, engine };
}
function invoke(tool, args) {
  try {
    return execFileSync(tool, args, { timeout: 12000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch {
    throw Error('Check ' + tool + ' and the local pinned Node image before launching Claude Code.');
  }
}
function bind(src, dest) {
  if (!path.isAbsolute(src) || /[,\r\n]/.test(src)) throw Error('Unsupported runtime path.');
  return ['--mount', 'type=bind,src=' + src + ',dst=' + dest + ',ro=true'];
}
function stageRuntime(built, dir, info, proxy, engine) {
  const file = (name) => path.join(dir, name);
  fs.copyFileSync(path.join(__dirname, 'agent-hook.cjs'), file('hook.cjs'));
  fs.copyFileSync(path.join(__dirname, 'linux-agent-entry.cjs'), file('entry.cjs'));
  fs.writeFileSync(path.join(built.state, 'denied'), 'probe', { mode: 0o444 });
  fs.chmodSync(path.join(built.state, 'denied'), 0o444);
  fs.chmodSync(file('gate.sock'), 0o600);
  if (engine !== 'nerdctl') return 'secvelope-runc';
  // Rootless containerd maps the non-root workload UID into a subordinate
  // range. Only the two private sockets and report pipe need that owner.
  const adapter = path.join(built.state, 'secvelope-runc');
  fs.copyFileSync(path.join(__dirname, 'secvelope-runc.py'), adapter);
  fs.chmodSync(adapter, 0o700);
  for (const d of [built.state, dir, path.dirname(proxy.socketPath)]) fs.chmodSync(d, 0o711);
  for (const f of [built.binary, built.bridge.binary]) fs.chmodSync(f, 0o555);
  for (const f of [
    path.join(built.state, 'plan.txt'),
    ...['settings.json', 'bridge.json', 'hook.cjs', 'entry.cjs'].map(file)
  ])
    fs.chmodSync(f, 0o444);
  invoke('containerd-rootless-setuptool.sh', [
    'nsenter',
    '--',
    'chown',
    info.uid + ':' + info.gid,
    path.join(built.state, launchLib.REPORT_FIFO),
    file('gate.sock'),
    proxy.socketPath
  ]);
  return adapter;
}
async function launch(selection, { executable, engine }) {
  if (process.platform !== 'linux') throw Error('Linux kernel required.');
  const loaded = selection.loaded,
    root = loaded.project;
  if (executable.startsWith(root + '/') || loaded.policy.dataAccess.allowCreate)
    throw Error('Use an external Claude installation and existing-file writes only.');
  const managed = require('./managed-settings.cjs').inspectManaged({ project: root });
  if (managed.blocksProjectHooks || managed.allowManagedHooksOnly || managed.unreadable.length)
    throw Error('Cannot verify managed hooks.');
  const compiled = kernel.compileRules(root, loaded.policy, { allowCreation: false, isolateClaude: true });
  const info = await backend.runtimeInfo();
  const image = backend.IMAGES.node;
  let runtimeImage;
  if (engine === 'nerdctl') {
    if (!/^\s*rootless\s*$/m.test(invoke(engine, ['info']))) throw Error('Rootless nerdctl is required.');
    runtimeImage = backend.verifiedImage(
      image,
      invoke(engine, ['image', 'inspect', image.ref.split('@')[1]]),
      false
    );
  } else runtimeImage = await backend.imageIdentity(image);
  const id = crypto.randomBytes(16).toString('hex'),
    name = 'secvelope-run-' + id.slice(0, 16);
  const built = await native.prepareNative(info, { egress: true, env: {} });
  let events,
    dir,
    fd,
    proxy,
    bridge,
    child,
    reason,
    ready = false,
    busy = false,
    timer,
    deadline,
    closed = false;
  function stop(why) {
    if (reason || closed) return;
    reason = why;
    if (child) {
      try {
        invoke(engine, ['rm', '-f', name]);
      } catch {}
      child.kill('SIGKILL');
    }
  }
  function record(type, fields) {
    try {
      events.record(type, fields);
    } catch {
      stop('Session event log unavailable.');
    }
  }
  async function check() {
    if (closed || reason) return false;
    try {
      events.intact();
      const current = await state.loadState(root);
      if (
        !state.policyChanged(current) &&
        current.policyDigest === loaded.policyDigest &&
        current.config.enrollmentId === loaded.config.enrollmentId
      )
        return !closed && !reason;
    } catch {}
    stop('Policy changed or unavailable. Restart Claude Code.');
    return false;
  }
  const signals = ['SIGTERM', 'SIGHUP', 'SIGINT'];
  const interrupt = () => stop('Session interrupted.');
  try {
    events = eventSink(loaded, id);
    dir = fs.mkdtempSync(path.join(path.dirname(built.state), 'agent-'));
    if ([dir, built.state].some((p) => p.startsWith(root + '/')))
      throw Error('Runtime must be outside project.');
    proxy = await startEgressProxy({ allow: [...PROVIDERS] });
    proxy.on('error', () => stop('Provider proxy failed.'));
    proxy.on('close', () => stop('Provider proxy stopped.'));
    proxy.on('denial', () =>
      record('proxy.blocked', { decision: 'deny', target: 'HTTPS', code: 'HOST_POLICY' })
    );
    const egress = { socketPath: proxy.socketPath, token: proxy.token };
    const rules = [
      ...compiled.rules,
      ...launchLib.scratchRules(),
      ...launchLib.egressRules(egress),
      'x\t/opt/claude',
      'd\t/opt/secvelope',
      'r\t/proc/self/maps'
    ];
    fs.writeFileSync(path.join(built.state, 'plan.txt'), launchLib.planText(rules, { opensslConfig: true }), {
      mode: 0o600
    });
    fd = kernel.openReportPipe(built.state);
    if (launchLib.maskPlan(compiled.mounts).files.length) kernel.ensureMaskSentinel(built.state);
    bridge = await hookBridge({
      dir,
      root,
      cli: path.resolve(__dirname, '../bin/secvelope.cjs'),
      check,
      fail: stop,
      linux: {
        ready() {
          if (ready || closed || reason) throw Error('Session already started or stopped.');
          const report = readReport({
            state: built.state,
            info,
            built,
            reportBytes: kernel.collectReport(fd),
            tty: true
          });
          if (report.abi < 4 || !report.scratch) throw Error('Kernel report missing required restrictions.');
          selection.start(() => {
            events.record('kernel.linux.ready', { target: 'Landlock', code: 'HOOK_VERIFIED' });
            ready = true;
            clearTimeout(deadline);
            console.error(
              'Secvelope preview · Linux Landlock ABI ' +
                report.abi +
                ' + seccomp + Claude tool hook · run ' +
                id.slice(0, 8)
            );
            console.error('Temporary Claude home. Provider HTTPS only. Watch with secvelope trustview.');
          });
        }
      }
    });
    const runtime = stageRuntime(built, dir, info, proxy, engine);
    const argv = launchLib.runArgs({
      name,
      info,
      root,
      mounts: compiled.mounts,
      state: built.state,
      runtimeImage,
      selected: launchLib.runtimeFor('node'),
      args: ['/opt/secvelope/entry.cjs'],
      opensslConfig: true,
      egress,
      tty: true
    });
    const runtimeIndex = argv.indexOf('--runtime');
    if (runtimeIndex < 0 || argv.at(runtimeIndex + 1) !== 'secvelope-runc' || !argv.includes(runtimeImage))
      throw Error('Unexpected container arguments.');
    argv.splice(runtimeIndex + 1, 1, runtime);
    argv.splice(
      argv.indexOf(runtimeImage),
      0,
      ...bind(executable, '/opt/claude'),
      ...bind(dir, '/opt/secvelope'),
      ...bind(path.join(built.state, 'denied'), '/opt/denied')
    );
    native.assertBinaryUnchanged(built);
    native.assertSeccompProfileUnchanged(built);
    if (!(await check())) throw Error(reason);
    for (const signal of signals) process.on(signal, interrupt);
    child = spawn(engine, argv, { stdio: 'inherit', cwd: root });
    deadline = setTimeout(() => stop('Kernel or hook verification timed out.'), 45000);
    timer = setInterval(async () => {
      if (!busy) {
        busy = true;
        try {
          await check();
        } finally {
          busy = false;
        }
      }
    }, 1500);
    const [code] = await once(child, 'close');
    if (reason || !ready)
      throw Error(reason || 'Linux kernel or hook verification failed. Check the runtime and pinned image.');
    return code ?? 1;
  } finally {
    closed = true;
    clearInterval(timer);
    clearTimeout(deadline);
    for (const signal of signals) process.off(signal, interrupt);
    if (child) {
      try {
        invoke(engine, ['rm', '-f', name]);
      } catch {}
    }
    if (bridge) bridge.close();
    if (fd !== undefined) fs.closeSync(fd);
    if (proxy) await proxy.close();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
    native.cleanupNative(built);
    if (events) {
      try {
        events.record(ready ? 'kernel.linux.closed' : 'kernel.linux.refused', {
          code: reason ? 'STOPPED' : 'END'
        });
      } finally {
        events.close();
      }
    }
  }
}
module.exports = { defaults, launch };
