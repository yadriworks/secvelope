// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// secvelope COMMAND --help and secvelope COMMAND -h print that command's help, the same text as
// secvelope help COMMAND, exit 0 and run nothing; the global usage stays where it was.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const GLOBAL = /policy controls and kernel-confined workloads/;
// Every command a person can ask help for (secvelope help COMMAND).
const COMMANDS = ['setup', 'init', 'check', 'enforce', 'status', 'run', 'connect', 'disconnect', 'policy', 'hook', 'verify', 'trust-view', 'workflow', 'retention', 'relocate',
  'doctor', 'serve', 'stop', 'test', 'runs', 'observe', 'sync', 'allow', 'local', 'remove', 'mcp', 'version'];
function secvelope(args, { cwd } = {}) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', cwd, input: '', env: { ...process.env, SECVELOPE_TOKEN: '' } });
}
function tmp(t) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-cli-help-')));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}
function snapshot(directory) {
  const files = new Map();
  for (const entry of fs.readdirSync(directory, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const file = path.join(entry.parentPath || entry.path, entry.name);
    files.set(path.relative(directory, file), fs.readFileSync(file, 'utf8'));
  }
  return files;
}

test('every <cmd> --help prints that command\'s help and exits 0', t => {
  const cwd = tmp(t);
  for (const command of COMMANDS) {
    const topic = secvelope(['help', command], { cwd });
    assert.equal(topic.status, 0, `help ${command}: ${topic.stderr}`);
    assert.doesNotMatch(topic.stdout, GLOBAL, `help ${command} prints the global usage`);
    assert.match(topic.stdout, new RegExp(`secvelope ${command}`));
    for (const flag of ['--help', '-h']) {
      const result = secvelope([command, flag], { cwd });
      assert.equal(result.status, 0, `${command} ${flag}: ${result.stderr}`);
      assert.equal(result.stderr, '', `${command} ${flag}`);
      assert.equal(result.stdout, topic.stdout, `${command} ${flag} prints the same text as secvelope help ${command}`);
    }
  }
  assert.deepEqual(fs.readdirSync(cwd), [], 'help created nothing');
});

test('policy subcommand --help prints the policy help, not the global usage', t => {
  const cwd = tmp(t);
  const policy = secvelope(['help', 'policy'], { cwd }).stdout;
  assert.match(policy, /secvelope policy check\|explain\|test\|accept/);
  for (const args of [['policy', '--help'], ['policy', '-h'], ['policy', 'check', '--help'], ['policy', 'accept', '--help'],
    ['policy', 'explain', '-h'], ['policy', 'export', '--help'], ['policy', 'check', '--json', '--help']]) {
    const result = secvelope(args, { cwd });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout, policy, args.join(' '));
  }
});

test('subcommands and values before --help still print that command\'s help', t => {
  const cwd = tmp(t);
  for (const [args, topic] of [[['workflow', 'enforce', '--help'], 'workflow'], [['mcp', 'list', '--help'], 'mcp'], [['runs', 'show', '--help'], 'runs'], [['allow', 'abc123', '--help'], 'allow'],
    [['observe', 'abc', '-h'], 'observe'], [['hook', 'claude', '--help'], 'hook'], [['init', '--mode', 'audit', '--help'], 'init'],
    [['run', '--help', '--', 'node', '-e', 'process.exit(9)'], 'run']]) {
    const result = secvelope(args, { cwd });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout, secvelope(['help', topic], { cwd }).stdout, args.join(' '));
  }
  assert.deepEqual(fs.readdirSync(cwd), []);
});

test('the global usage and the unknown command refusal are unchanged', t => {
  const cwd = tmp(t);
  for (const args of [['--help'], ['-h'], ['help'], []]) {
    const result = secvelope(args, { cwd });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.match(result.stdout, GLOBAL, args.join(' '));
  }
  for (const args of [['bogus', '--help'], ['bogus', '-h']]) {
    const result = secvelope(args, { cwd });
    assert.notEqual(result.status, 0, args.join(' '));
    assert.equal(JSON.parse(result.stderr).error, 'E_UNKNOWN_COMMAND');
  }
});

test('--help never runs the command', async t => {
  const fresh = tmp(t);
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: fresh }).status, 0);
  for (const flag of ['--help', '-h']) {
    const result = secvelope(['init', flag], { cwd: fresh });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.existsSync(path.join(fresh, '.secvelope')), false, `init ${flag} created .secvelope`);
  }
  const project = tmp(t);
  await state.initialize(project);
  const file = path.join(project, '.secvelope', 'policy.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), note: 'edited by hand' }));
  const before = snapshot(path.join(project, '.secvelope'));
  for (const args of [['policy', 'accept', '--help'], ['policy', 'accept', '-h'], ['remove', '--purge', '--help'], ['enforce', '--help']]) {
    const result = secvelope(args, { cwd: project });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.doesNotMatch(result.stdout + result.stderr, /type "|\[y\/N\]/, `${args.join(' ')} asked something`);
  }
  assert.deepEqual(snapshot(path.join(project, '.secvelope')), before);
});

test('offline guide and live decision help are available before init', t => {
  const cwd = tmp(t);
  assert.match(secvelope(['help', 'start'], { cwd }).stdout, /secvelope trustview/);
  const page = new URL(secvelope(['help', 'page'], { cwd }).stdout.trim());
  assert.equal(page.protocol, 'file:');
  const html = fs.readFileSync(page, 'utf8');
  for (const term of ['secvelope init', 'OpenAI', 'Claude', 'Codex', 'secvelope trustview']) assert.ok(html.includes(term));
  assert.match(secvelope(['trustview', '--help'], { cwd }).stdout, /--once/);
  assert.deepEqual(fs.readdirSync(cwd), []);
});

test('host launch refuses missing setup, extra arguments and unsupported agents', t => {
  const cwd = tmp(t);
  for (const args of [['--hook', 'claude'], ['--hook', 'claude', 'extra'], ['--hook', 'codex'], ['codex']]) {
    const result = secvelope(['run', ...args], { cwd });
    assert.ok(result.status > 0);
    assert.match(result.stderr, /init|hook|Claude|Codex/i);
  }
});

test('run claude requires a terminal, mandatory events and a fixed network policy', async t => {
  const cwd=tmp(t);
  await state.initialize(cwd,{template:'claude-code',mode:'enforce'});
  const help=secvelope(['help','run'],{cwd});
  assert.match(help.stdout,/kernel confinement, a verified hook and filtered HTTPS/);
  for(const args of [['claude'],['--no-events','claude'],['--json','claude'],['--egress-allow','example.org','claude'],['claude','extra']]){
    const r=secvelope(['run',...args],{cwd});
    assert.ok(r.status>0,JSON.stringify(args));
    assert.match(r.stderr,/terminal|kernel|interactive|E_PROTECTED_LAUNCH/i);
    assert.doesNotMatch(r.stderr,/host process|--hook claude/);
  }
});

test('Linux hook maps workspace paths and refuses mismatched directories',()=>{
  const {translateWorkspace}=require('../packages/cli/lib/agent-bridge.cjs');
  const event={cwd:'/workspace',tool_input:{file_path:'/workspace/src/main.js'}};
  translateWorkspace('/project',event);
  assert.equal(event.cwd,'/project');
  assert.equal(event.tool_input.file_path,'/project/src/main.js');
  for(const file_path of ['/other','/workspace/../other','/workspace-other/README']){
    assert.throws(()=>translateWorkspace('/project',{cwd:'/workspace',tool_input:{file_path}}));
  }
  assert.throws(()=>translateWorkspace('/project',{cwd:'/other'}));
});

test('native Claude configuration rejects relative paths and unknown runtimes', {skip:process.platform==='win32'},t=>{
  const cwd=tmp(t);
  const mac=require('../packages/cli/lib/mac-claude.cjs');
  const linux=require('../packages/cli/lib/linux-claude.cjs');
  assert.throws(()=>mac.defaults(cwd,{SECVELOPE_MAC_CLAUDE:'./claude'}),/absolute/);
  assert.throws(()=>linux.defaults(cwd,{SECVELOPE_LINUX_CLAUDE:'./claude'}),/absolute/);
  const executable=path.join(cwd,'client');
  fs.writeFileSync(executable,'fixture',{mode:0o700});
  assert.throws(()=>linux.defaults(cwd,{SECVELOPE_LINUX_CLAUDE:executable,SECVELOPE_LINUX_RUNTIME:'other'}),/Unsupported/);
  fs.chmodSync(executable,0o777);
  assert.throws(()=>mac.defaults(cwd,{SECVELOPE_MAC_CLAUDE:executable}),/trusted/);
  assert.throws(()=>linux.defaults(cwd,{SECVELOPE_LINUX_CLAUDE:executable}),/trusted/);
});

test('rootless launch maps only the caller and required runtime IDs without changing the project', {
  skip: process.platform === 'win32'
}, () => {
  const adapter=path.join(__dirname,'../packages/cli/lib/secvelope-runc.py');
  const result=spawnSync('python3',['-IB','-c',`
import io,runpy,sys
from unittest.mock import patch
adapter=runpy.run_path(sys.argv[1])
def mapping(name,**kwargs):
    return io.StringIO('0 %d 1\\n' % (501 if name.endswith('uid_map') else 1000))
def configure(uid=501,caps=None):
    spec={'annotations':{'ai.secvelope.proc':adapter['REQUIRED'],'ai.secvelope.rootless':'map-caller'},
          'process':{'user':{'uid':uid,'gid':1000},'noNewPrivileges':True,'capabilities':caps or {}},
          'linux':{'namespaces':[{'type':'mount'},{'type':'pid'}]},
          'mounts':[{'destination':'/proc','type':'proc','options':[]}]}
    with patch('builtins.open',mapping):
        adapter['configure'](spec)
    return spec
spec=configure()
assert 'hidepid=2' in spec['mounts'][0]['options']
assert {'type':'user'} in spec['linux']['namespaces']
for kind,ids in [('uid',{0:1,501:0}),('gid',{0:1,1000:0,5:2})]:
    mappings=spec['linux'][kind+'Mappings']
    assert all(item['size']==1 for item in mappings)
    assert {item['containerID']:item['hostID'] for item in mappings}==ids
for args in [{'uid':0},{'uid':502},{'caps':{'effective':['CAP_SETUID']}}]:
    try: configure(**args)
    except ValueError: continue
    raise AssertionError('unexpected mapping accepted')
`,adapter],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
});

test('macOS subscription handoff hides input, restores terminal mode and rejects other credentials', async () => {
  const {PassThrough}=require('node:stream');
  const {readSubscription,subscriptionOptions}=require('../packages/cli/lib/mac-subscription.cjs');
  const env={HOME:'/private/client'};
  const options=subscriptionOptions(env);
  assert.deepEqual(options.stdio,['inherit','inherit','inherit','pipe']);
  assert.deepEqual(options.env,{HOME:env.HOME,CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR:'3'});
  assert.deepEqual(Object.keys(env),['HOME']);
  await assert.rejects(readSubscription({},{}),/interactive/);
  const token=['sk','ant','oat01',require('node:crypto').randomBytes(32).toString('hex')].join('-');
  for(const value of [token,'example-invalid-secret','', '\x03']){
    const input=new PassThrough(),output=new PassThrough();
    input.isTTY=output.isTTY=true;
    input.setRawMode=enabled=>{input.isRaw=enabled;};
    let text='';
    output.on('data',chunk=>{text+=chunk;});
    const result=readSubscription(input,output);
    assert.equal(input.isRaw,true);
    input.write(value+'\r');
    if(value===token)assert.equal((await result).toString(),token);
    else await assert.rejects(result,/Expected a subscription|cancelled/);
    assert.equal(!!input.isRaw,false);
    if(value)assert.equal(text.includes(value),false);
    input.destroy();output.destroy();
  }
});

test('macOS broker asks once per login, reuses it, renews on expiry and honors cancellation', async () => {
  const {authorize,extractSubscription}=require('../packages/cli/lib/mac-broker.cjs');
  const token=()=>['sk','ant','oat01',require('node:crypto').randomUUID()].join('-');
  const first=token(),other=token();
  let saved,now=Date.now(),prompts=0,logins=0;
  const controller=new AbortController();
  const options={
    store:{read:()=>saved,save:item=>{saved=item;}},now:()=>now,signal:controller.signal,
    confirm:()=>{prompts++;return true;},login:()=>++logins===1?first:other,check:()=>{}
  };
  assert.equal((await authorize(options)).toString(),first);
  assert.equal((await authorize(options)).toString(),first);
  assert.deepEqual([prompts,logins],[1,1]);
  await assert.rejects(authorize({...options,renew:true,confirm:()=>false}),/cancelled/);
  assert.equal(saved.value,first);
  now=saved.expires;
  assert.equal((await authorize(options)).toString(),other);
  assert.deepEqual([prompts,logins],[2,2]);
  await assert.rejects(authorize({...options,renew:true,login:()=>{controller.abort();return first;}}),/did not complete/);
  assert.equal(saved.value,other);
  assert.equal(extractSubscription('Approved\n\x1b[1m'+first+'\x1b[0m\n'),first);
  assert.equal(extractSubscription(first.slice(0,29)+'\r\n'+first.slice(29)+'\n\n'),first);
  assert.equal(extractSubscription(first+'\n'+first),first);
  for(const bad of [first+'\n'+other,'missing','no login','sk-example-invalid']) {
    assert.throws(()=>extractSubscription(bad),/usable subscription/);
  }
});

test('macOS broker refuses to launch after storage or identity failure and keeps secrets out of errors',async()=>{
  const {authorize}=require('../packages/cli/lib/mac-broker.cjs');
  const value=['sk','ant','oat01',require('node:crypto').randomUUID()].join('-');
  const options={signal:new AbortController().signal,confirm:()=>true,check:()=>{},login:()=>value,
    store:{read:()=>null,save:()=>{throw Error('locked');}}};
  await assert.rejects(authorize(options),/locked/);
  await assert.rejects(authorize({...options,login:()=>value+' invalid'}),err=>!err.message.includes(value));
  await assert.rejects(authorize({...options,check:()=>{throw Error('changed');}}),/changed/);
  await assert.rejects(authorize({...options,store:{read:()=>{throw Error('unavailable');}}}),/unavailable/);
});

test('browser authentication runs only the subscription command with fresh config, no inherited secrets and cancellation', {skip:process.platform!=='darwin'},async t=>{
  const {browserLogin,verifyClient}=require('../packages/cli/lib/mac-broker.cjs');
  const dir=tmp(t),file=path.join(dir,'client');
  const value=['sk','ant','oat01',require('node:crypto').randomUUID()].join('-');
  fs.writeFileSync(file,[
    '#!/bin/sh','set -eu','test "$PWD" = "$HOME"','test "$CLAUDE_CONFIG_DIR" = "$HOME/.claude"',
    'test "$1" = "--setting-sources"','test "$2" = ""','test "$3" = "--strict-mcp-config"','test "$4" = "setup-token"',
    'test -z "$'+'{ANTHROPIC_API_KEY-}$'+'{CLAUDE_CODE_OAUTH_TOKEN-}$'+'{NODE_OPTIONS-}"','echo '+value
  ].join('\n'),{mode:0o700});
  const controller=new AbortController();
  assert.equal(await browserLogin(file,dir,controller.signal),value);
  assert.throws(()=>verifyClient(file),/signed native/);
  fs.writeFileSync(file,'#!/bin/sh\necho '+value+' >&2\nexit 1\n');
  await assert.rejects(browserLogin(file,dir,controller.signal),err=>!err.message.includes(value));
  fs.writeFileSync(file,'#!/bin/sh\nexec /bin/sleep 15\n');
  const waiting=browserLogin(file,dir,controller.signal);
  controller.abort();
  await assert.rejects(waiting,/cancelled/);
});

test('Desktop requires its own command, rejects mixed modes, and defaults to an offline guest', t => {
  const cwd = tmp(t);
  const desktop = require('../packages/cli/lib/mac-desktop.cjs');
  assert.match(secvelope(['run','--help'],{cwd}).stdout,/run claude-desktop/);
  assert.equal(desktop.parse([]).mode, 'offline');
  assert.equal(desktop.parse(['--vm',cwd,'--online']).mode, 'online');
  assert.equal(desktop.parse(['--install','test.ipsw','--vm',cwd]).vm, cwd);
  for (const args of [
    ['--hook','claude-desktop'], ['--backend','native','claude-desktop'],
    ['--egress-allow','example.org','claude-desktop'], ['claude-desktop','--vm'],
    ['claude-desktop','--online','--check'], ['claude-desktop','--install','--online'],
    ['claude-desktop','--online','--online'], ['claude-desktop','--extra-app-argument']
  ]) {
    const result = secvelope(['run', ...args],{cwd});
    assert.notEqual(result.status,0);
    assert.match(result.stderr,/Desktop|claude-desktop/);
  }
  assert.deepEqual(fs.readdirSync(cwd), []);
});

test('Desktop rechecks the image after a busy eject and never forces detachment', () => {
  const { detachMedia } = require('../packages/cli/lib/mac-desktop.cjs');
  const attempts = [];
  function busy(program, args) {
    if (program === '/bin/sleep') return;
    assert.equal(program, '/usr/bin/hdiutil');
    attempts.push(args);
    throw Error('Resource busy');
  }
  const devices = ['/dev/disk123', null];
  detachMedia('/inspect', '/sample.cdr', image => {
    assert.equal(image, '/sample.cdr');
    return devices.shift();
  }, busy);
  assert.deepEqual(attempts, [['detach','/inspect'], ['detach','/dev/disk123']]);
  attempts.length = 0;
  assert.throws(() => detachMedia('/inspect', '/sample.cdr', () => '/dev/disk123', busy), /busy/);
  assert.equal(attempts.length, 5);
  assert.throws(() => detachMedia('/inspect', '/sample.cdr', assert.fail,
    () => { throw Error('permission denied'); }), /permission denied/);
});

test('Desktop rejects incomplete and linked VM storage', {skip:process.platform==='win32'}, t => {
  const { checkVM } = require('../packages/cli/lib/mac-desktop.cjs');
  const dir = tmp(t);
  fs.chmodSync(dir,0o700);
  for (const name of ['Hardware','Machine','Resources','Auxiliary','Disk.img'])
    fs.writeFileSync(path.join(dir,name),'test',{mode:0o600});
  assert.throws(() => checkVM(dir));
  fs.writeFileSync(path.join(dir,'Installed'),'1\n',{mode:0o600});
  checkVM(dir);
  fs.linkSync(path.join(dir,'Disk.img'),path.join(dir,'other'));
  assert.throws(() => checkVM(dir),/Unsafe VM/);
  fs.unlinkSync(path.join(dir,'Disk.img'));
  fs.symlinkSync('other',path.join(dir,'Disk.img'));
  assert.throws(() => checkVM(dir),/Unsafe VM/);
});

test('Desktop uses the published read policy and requires explicit selection', () => {
  const desktop = require('../packages/cli/lib/mac-desktop.cjs');
  const published = require('../policies/desktop/claude-privacy-v1.json');
  assert.deepEqual(require('../packages/cli/native/desktop/claude-privacy-v1.json'), published);
  assert.deepEqual(desktop.sites, published.network.exactHosts);
  assert.equal(published.hostReads.default,'deny');
  assert.equal(published.hostReads.recursive,false);
  assert.equal(published.hostReads.denyOverridesAllow,true);
  assert.equal(desktop.parse(['--pick-files']).mode, 'offline');
  assert.equal(desktop.parse(['--pick-files','--online']).pick, true);
  assert.equal(desktop.parse(['--test-reads']).mode,'test-reads');
  for (const args of [['--pick-files','file.txt'],['--pick-files','--check'],['--pick-files','--pick-files'],
    ['--test-reads','--pick-files'], ['--test-reads','--online'],['--install','test.ipsw','--pick-files']]) {
    assert.throws(() => desktop.parse(args));
  }
});

test('Mac native picker policy stages one synthetic file and isolates guest disk edits', {
  skip:process.platform!=='darwin'||process.arch!=='arm64'||!fs.existsSync('/usr/bin/swiftc')
}, t => {
  const source = path.resolve(__dirname,'../packages/cli/native/desktop');
  const dir = tmp(t);
  const binary = path.join(dir,'Desktop');
  const policy = path.join(source,'claude-privacy-v1.json');
  function checked(program,args) {
    const result = spawnSync(program,args,{encoding:'utf8',timeout:90000});
    assert.equal(result.status,0,result.stderr);
  }
  checked('/usr/bin/swiftc',[path.join(source,'Desktop.swift'),'-o',binary]);
  checked('/usr/bin/codesign',['-f','-s','-','--entitlements',path.join(source,'virtualization.plist'),binary]);
  checked(binary,['check']);
  checked(binary,['sample',policy]);
  assert.deepEqual(fs.readdirSync(path.join(dir,'Approved')),['report.txt']);
  const contents = (where,file) => fs.readFileSync(path.join(dir,where,file),'utf8').trim();
  assert.equal(contents('Approved','report.txt'),'approved sample');
  assert.equal(contents('sample','report.txt'),'later edit');
  assert.equal(contents('sample','payroll.txt'),'withheld sample');
  assert.equal(contents('base','Disk.img'),'base');
  assert.equal(contents('disposable','Disk.img'),'guest');
});
