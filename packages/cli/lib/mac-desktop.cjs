// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const net = require('node:net');
const { once } = require('node:events');
const { execFileSync, spawn } = require('node:child_process');
const { startEgressProxy } = require('./kernel-egress-proxy.cjs');

const bundle = '/Applications/Claude.app';
const requirement = 'anchor apple generic and identifier "com.anthropic.claudefordesktop" and certificate leaf[subject.OU] = "Q6L2SF6YDW"';
const source = path.resolve(__dirname, '../native/desktop');
const policyFile = path.join(source, 'claude-privacy-v1.json');
const policy = require('../native/desktop/claude-privacy-v1.json');
const sites = Object.freeze(policy.network.exactHosts);
const forms = 'secvelope run claude-desktop [--check | --restore-url | --install FILE.ipsw | --test-reads | --online] [--pick-files] [--vm DIR]';

function parse(args) {
  const result = { mode: 'offline', vm: path.join(os.homedir(), 'Library/Application Support/Secvelope/Desktop.vm') };
  let custom = false;
  for (let i = 0; i < args.length; i++) {
    const token = args.at(i);
    if (token === '--vm' && !custom) {
      custom = true;
      result.vm = file(args.at(++i));
    } else if (token === '--pick-files' && !result.pick) {
      result.pick = true;
    } else if (result.mode === 'offline' && ['--check', '--restore-url', '--install', '--online', '--test-reads'].includes(token)) {
      result.mode = token.slice(2);
      if (result.mode === 'install') result.image = file(args.at(++i));
    } else throw Error(forms);
  }
  if (result.pick && !['offline','online'].includes(result.mode)) throw Error(forms);
  return result;
  function file(name) {
    if (!name || name.startsWith('-') || /[\x00-\x1f]/.test(name)) throw Error(forms);
    return path.resolve(name);
  }
}

// The guest sees one CONNECT endpoint, never the proxy password. Rebuild
// the request instead of forwarding guest-supplied headers or cleartext URLs.
async function bridge(dir, proxy, fail) {
  const socket = path.join(dir, 'guest.sock');
  const clients = new Set();
  const server = http.createServer({ maxHeaderSize: 8192 }, (_, res) => res.writeHead(403, { Connection: 'close' }).end());
  server.maxConnections = 48;
  server.on('connection', c => {
    clients.add(c);
    c.on('close', () => clients.delete(c));
    c.on('error', () => c.destroy());
    c.setTimeout(10000, () => c.destroy());
  });
  server.on('connect', (req, c, head) => {
    if (!sites.some(host => req.url === host + ':443') || head.length) {
      c.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    c.setTimeout(0);
    const upstream = net.createConnection({ path: proxy.socketPath });
    upstream.on('error', () => c.destroy());
    upstream.on('close', () => c.destroy());
    c.on('close', () => upstream.destroy());
    const auth = Buffer.from('secvelope:' + proxy.token).toString('base64');
    upstream.write('CONNECT ' + req.url + ' HTTP/1.1\r\nHost: ' + req.url + '\r\nProxy-Authorization: Basic ' + auth + '\r\n\r\n');
    c.pipe(upstream).pipe(c);
  });
  server.listen(socket);
  await once(server, 'listening');
  server.on('error', fail);
  return { socket, close() { server.close(); for (const c of clients) c.destroy(); } };
}

function run(program, args, cwd) {
  const env = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: os.homedir(), LANG: 'en_US.UTF-8' };
  try {
    return execFileSync(program, args, { cwd, env, encoding: 'utf8', stdio: ['ignore','pipe','pipe'] }).trim();
  } catch (e) {
    throw Error(path.basename(program) + ' failed. ' + (e.stderr || '').slice(-350));
  }
}

function verify(app) {
  if (fs.realpathSync.native(app) !== app) throw Error('Expected the installed Claude.app at ' + app);
  run('/usr/bin/codesign', ['--verify', '--deep', '--strict', '-R=' + requirement, app]);
}

function media(dir, online, files = false, sample = false) {
  const stage = path.join(dir, 'media');
  fs.mkdirSync(stage, { mode: 0o700 });
  const copy = path.join(stage, 'Claude.app');
  run('/usr/bin/ditto', [bundle, copy]);
  verify(copy);
  if (files) fs.renameSync(path.join(dir, 'Approved'), path.join(stage, 'Approved'));
  const script = [
    '#!/bin/bash', 'set -euo pipefail', 'cd "$(dirname "$0")"',
    'case "$(/usr/sbin/sysctl -n hw.model)" in VirtualMac*) ;; *) echo "Open this volume inside the Secvelope guest."; exit 1;; esac',
    'test "$(/usr/sbin/diskutil info -plist "$PWD" | /usr/bin/plutil -extract Writable raw -)" = false',
    ...(sample ? [
      'test "$(/bin/cat ./Approved/report.txt)" = "approved sample"',
      'test ! -e ./Approved/payroll.txt',
      'test ! -e "' + dir + '/sample/payroll.txt"',
      'echo "PASS sample report readable, later edit and withheld neighbor absent, media read-only."'
    ] : []),
    "/usr/bin/codesign --verify --deep --strict -R='" + requirement + "' ./Claude.app",
    'exec ./Claude.app/Contents/MacOS/Claude' + (online ? ' --proxy-server=http://192.0.2.1:8080' : ''), ''
  ];
  fs.writeFileSync(path.join(stage, 'Start Claude.command'), script.join('\n'), { mode: 0o755 });
  const image = path.join(dir, 'Secvelope.cdr');
  run('/usr/bin/hdiutil', ['create', '-quiet', '-fs', 'HFS+', '-format', 'UDTO', '-volname', 'Secvelope', '-layout', 'GPTSPUD', '-srcfolder', stage, image]);
  fs.rmSync(stage, { recursive: true });
  return image;
}

// macOS can unmount the volume but still report a busy disk on eject.
// Resolve our exact backing file again before each retry. Never force eject.
function attachedDevice(image) {
  const info = run('/usr/bin/hdiutil', ['info', '-plist']);
  const json = execFileSync('/usr/bin/plutil', ['-convert', 'json', '-o', '-', '-'],
    { input: info, encoding: 'utf8', stdio: ['pipe','pipe','ignore'] });
  const { images } = JSON.parse(json);
  const matches = images.filter(entry => entry['image-path'] === image);
  if (matches.length === 0) return null;
  if (matches.length === 1) {
    const disks = matches[0]['system-entities'].map(e => e['dev-entry'])
      .filter(name => /^\/dev\/disk[0-9]+$/.test(name));
    if (disks.length === 1) return disks[0];
  }
  throw Error('Ambiguous test image. Cannot safely eject it.');
}

function detachMedia(mount, image, lookup = attachedDevice, execute = run) {
  let target = mount;
  for (let attempt = 0; ; attempt++) {
    try {
      execute('/usr/bin/hdiutil', ['detach', target]);
      return;
    } catch (error) {
      if (attempt >= 4 || !/resource busy/i.test(error.message)) throw error;
      execute('/bin/sleep', [String(0.25 * (2 ** attempt))]);
      target = lookup(image);
      if (target === null) return;
    }
  }
}

// Inspect the actual image without executing the app on the host.
function checkMedia(dir, image) {
  const mount = path.join(dir, 'inspect');
  run('/usr/bin/hdiutil', ['attach', '-readonly', '-nobrowse', '-mountpoint', mount, image]);
  try {
    const approved = path.join(mount, 'Approved');
    const entries = fs.readdirSync(mount).sort();
    if (entries.join('|') !== 'Approved|Claude.app|Start Claude.command' ||
        fs.readdirSync(approved).join('|') !== 'report.txt' ||
        fs.readFileSync(path.join(approved, 'report.txt'), 'utf8') !== 'approved sample\n' ||
        !fs.existsSync(path.join(dir, 'sample', 'payroll.txt'))) throw Error('Unexpected sample file exposure.');
    verify(path.join(mount, 'Claude.app'));
    run('/bin/bash', ['-n', path.join(mount, 'Start Claude.command')]);
    try {
      fs.writeFileSync(path.join(approved, 'probe.txt'), 'sample', {flag:'wx'});
      throw Error('Test medium was writable.');
    } catch (e) { if (e.code !== 'EROFS') throw e; }
  } finally {
    detachMedia(mount, image);
  }
}

function checkVM(vm) {
  if (fs.realpathSync.native(vm) !== vm) throw Error('Use the physical path to a dedicated VM.');
  const info = fs.lstatSync(vm);
  if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o077)) throw Error('Use a private VM directory.');
  for (const name of ['Installed', 'Hardware', 'Machine', 'Resources', 'Auxiliary', 'Disk.img']) {
    const f = fs.lstatSync(path.join(vm, name));
    if (!f.isFile() || f.nlink !== 1 || f.uid !== process.getuid() || (f.mode & 0o022)) throw Error('Unsafe VM file ' + name);
    if (!['Auxiliary','Disk.img'].includes(name) && f.size > 65536) throw Error('Invalid VM metadata.');
  }
  if (fs.readFileSync(path.join(vm, 'Installed'), 'utf8') !== '1\n') throw Error('Installation incomplete.');
}

async function launch(args) {
  const { vm, mode, image, pick } = parse(args);
  if (process.platform !== 'darwin' || process.arch !== 'arm64') throw Error('Claude Desktop preview requires Apple silicon and native Node.');
  const dir = fs.mkdtempSync('/private/tmp/secvelope-vm-');
  const bin = path.join(dir, 'Desktop');
  const online = mode === 'online';
  let proxy, adapter, child, session;
  const interrupt = () => console.error('Shut down macOS from inside the Secvelope window to protect the guest disk.');
  try {
    run('/usr/bin/swiftc', [path.join(source, 'Desktop.swift'), '-o', bin], dir);
    run('/usr/bin/codesign', ['-f', '-s', '-', '--entitlements', path.join(source, 'virtualization.plist'), bin], dir);
    if (mode === 'restore-url') { console.log(run(bin, ['restore-url'])); return; }
    verify(bundle);
    const status = run(bin, ['check']);
    if (mode === 'check') {
      console.log(status + ' Anthropic signature verified.');
      run(bin, ['sample', policyFile], dir);
      checkMedia(dir, media(dir, false, true, true));
      console.log('Host media test passed. Only the approved snapshot is present and the medium is read-only.');
      if (!fs.existsSync(vm)) throw Error('VM missing. Install a guest with --install FILE.ipsw --vm DIR.');
      checkVM(vm);
      console.log('Installed VM files present. Default network is offline.');
      return;
    }
    let argv;
    if (mode === 'install') {
      if (!fs.statSync(image).isFile() || !image.endsWith('.ipsw')) throw Error('Choose a macOS .ipsw restore file.');
      fs.mkdirSync(path.dirname(vm), {recursive: true, mode: 0o700});
      fs.mkdirSync(vm, {mode: 0o700});
      argv = ['install', vm, image];
    } else {
      checkVM(vm);
      const sample = mode === 'test-reads';
      if (pick || sample) {
        run(bin, [sample ? 'sample' : online ? 'pick-online' : 'pick-offline', policyFile], dir);
        console.log('Claude privacy v1 • ' + fs.readdirSync(path.join(dir, 'Approved')).length + ' read-only snapshot(s).');
      }
      const disk = media(dir, online, pick || sample, sample);
      if (sample) checkMedia(dir, disk);
      argv = ['boot', vm, disk];
      if (online) {
        const link = path.join(dir, 'link');
        run('/opt/homebrew/bin/go', ['build', '-mod=readonly', '-trimpath', '-o', link, '.'], path.join(source, 'network'));
        const failed = () => {
          adapter?.close();
          console.error('Proxy unavailable. Guest network disconnected.');
        };
        proxy = await startEgressProxy({ allow: [...sites], dir });
        proxy.on('error', failed);
        proxy.on('close', ({ unexpected }) => { if (unexpected) failed(); });
        proxy.on('denial', () => console.error('Desktop HTTPS request blocked.'));
        proxy.on('tunnel', ({ host }) => console.error('Desktop TLS connection to ' + host));
        adapter = await bridge(dir, proxy, failed);
        argv.push(link, adapter.socket);
      }
      if (pick) {
        session = fs.mkdtempSync(path.join(vm, 'session-'));
        argv.push(session);
        console.log('Disposable guest disk. Guest changes will be discarded on shutdown.');
      }
      console.log(online ? 'Filtered HTTPS only. ' + sites.join(', ') : 'Offline guest. No network adapter.');
      console.log('In the guest, open Finder → Secvelope → Start Claude.command. Shut down from the guest Apple menu.');
    }
    process.on('SIGINT', interrupt);
    child = spawn(bin, argv, {cwd: dir, env:{ PATH:'/usr/bin:/bin', HOME:os.homedir() }, detached:true, stdio:['ignore','inherit','inherit']});
    const [code, signal] = await once(child, 'exit');
    if (code !== 0) throw Error('Virtual machine exited with ' + (signal || code));
  } finally {
    process.off('SIGINT', interrupt);
    adapter?.close();
    if (proxy) await proxy.close();
    if (session) fs.rmSync(session, {recursive:true, force:true});
    // Never recurse into a still-mounted disk if the host refused to detach.
    if (!fs.existsSync(path.join(dir, 'inspect', 'Claude.app'))) fs.rmSync(dir, {recursive:true, force:true});
  }
}
module.exports = { launch, parse, forms, bridge, sites, detachMedia, checkVM, media, verify, bundle };
