#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('../lib/private-fs.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawn,execFileSync} = require('node:child_process');
const readline = require('node:readline');
const {TextDecoder} = require('node:util');
const {loadPolicy} = require('@yadriworks/secvelope-core');
const state = require('../lib/state.cjs');
const service = require('../lib/service.cjs');
const remote = require('../lib/remote.cjs');
const {policyDigest} = require('../lib/policy-digest.cjs');
const kernel = require('../lib/kernel.cjs');
const cliVersion = require('../lib/version.cjs');
const {buildId} = require('../lib/build-id.cjs');
const {makeEmitter,validateEventsTarget} = require('../lib/events.cjs');
const {describeKernelError,sharedHomeDetail} = require('../lib/kernel-messages.cjs');
const {describeError}=require('../lib/messages.cjs');
const human=require('../lib/human.cjs');
const {agentHooks,liveDecision,cursorPresence}=require('../lib/agent-hooks.cjs');
const claudeHook=require('../lib/claude-hook.cjs');
const runsLib=require('../lib/runs.cjs');
const genericGate=require('../lib/generic-gate.cjs');
const localLib=require('../lib/local.cjs');
const presence=require('../lib/presence.cjs');
const managedSettings=require('../lib/managed-settings.cjs');
const mcpConfig=require('../lib/mcp-config.cjs');
const mcpProxy=require('../lib/mcp-proxy.cjs');
const allowLib=require('../lib/allow.cjs');
const uploadLib=require('../lib/upload.cjs');
const retentionLib=require('../lib/retention.cjs');
function detectClaudeClient(project) {
  return claudeHook.detectClaude(project,process.env) || Boolean(process.platform==='linux'
    ? process.env.SECVELOPE_LINUX_CLAUDE : process.platform==='darwin' && process.env.SECVELOPE_MAC_CLAUDE);
}
function projectMarker(project, name) {
  try { return fs.lstatSync(path.join(project, name)).isDirectory(); }
  catch (error) { if (error.code !== 'ENOENT') throw error; return false; }
}
function starterTemplate(project, claudeDetected=detectClaudeClient(project)) {
  // A local project marker takes precedence over a globally installed client.
  if (projectMarker(project, '.codex') && !projectMarker(project, '.claude')) return 'codex-default';
  return claudeDetected ? 'claude-default' : 'default';
}
const INIT_TEMPLATES=['default','claude-code','daily-developer','claude-default','codex-default','owasp-baseline'];
// secvelope run (tier 2) is a preview. The help topic lists its known limits, and every human-mode run
// starts with one stderr line so a success line is never read as a finished kernel tier.
const RUN_PREVIEW_NOTICE='secvelope run is a preview: no network; node, npm, python3 and sh only. See secvelope help run.';
// Content guardrails read an agent's tool-call input in the hook; the kernel tier only sees file access.
const RUN_GUARDRAILS_NOTICE='Content guardrails (prompt-injection, unsafe-content and personal-data checks) apply to agent tool calls through the hook only; they are not applied inside secvelope run.';
const RUN_PREVIEW_HELP=['secvelope run -- COMMAND [ARGS...] is a preview. It starts the command under Linux kernel file restrictions. Known limits:',
  '  secvelope run claude requires kernel confinement, a verified hook and filtered HTTPS on macOS or Linux.',
  '  Start with secvelope init in a trusted project. No host fallback. See docs/agent-launch.md.',
  '  macOS uses browser sign-in and a per-project Keychain item. For a new login use SECVELOPE_MAC_AUTH=renew secvelope run claude.',
  '  secvelope run --hook claude starts Claude Code on the host with routed tool checks only.',
  '  For workloads, use --backend auto|native|container before --. This overrides SECVELOPE_BACKEND.',
  '  Example: secvelope run --backend container -- sh -c "cat README.md"',
  '  secvelope run node app.js also works. Pass Secvelope options before the command.',
  '  - no network inside the run by default. Use --egress-allow HOST for HTTPS on port 443.',
  '    Use a client that reads HTTPS_PROXY, or CONNECT through SECVELOPE_PROXY_SOCKET.',
  '    Example: secvelope run --egress-allow example.com node --use-env-proxy app.js',
  '  - only node, npm, python3 and sh start',
  '  - repositories with many writable files, or with symbolic links that point outside the project, may refuse to launch',
  '  - always check the test count in the output: a run can report success after running zero tests',
  'What it reports:',
  '  - the summary line counts permission error hints from the workload\'s own EACCES/EPERM/EROFS output',
  '    (for example "exit 0 · 14 permission error hints in workload output (first: ...)"); a workload that hides the error is not counted',
  '  - links inside the project are followed; a refused launch names the cause (a link that points outside the project and its target,',
  '    a mount or unsupported file, the command, the stopped runtime, the runtime\'s own error) and a next step',
  '  - every run that starts, and every launch the kernel refused, writes .secvelope/runs/<runId>.json; secvelope runs lists refused launches as refused (CODE)',
  '  - secvelope test launches a tiny workload in this project to check that secvelope run really starts here'].join('\n');

// Every command that loosens the policy stops here unless a person at a terminal confirms it
// (lib/presence.cjs): it prints the refusal itself, and the command exits 3 having changed nothing.
// Modes that record instead of block are weaker than enforce; init into one of them on an existing
// project loosens it (or keeps it loose), so it needs the same confirmation.
const WEAKER_MODES=new Set(['audit','shadow','dry-run']);
// The accepted-policy record is a plain SHA-256: `secvelope policy explain` says what it detects.
const ACCEPT_RECORD={signed:false,detects:'drift',authenticatedFields:[],message:'.secvelope/policy-accepted.json is unsigned: it detects a policy changed outside the secvelope CLI (drift), not a deliberate rewrite of both files by a program running as you; none of its fields (by, recordedAt, weakerThanTemplate) is authenticated'};
async function needsHuman(command,options,preamble){
  const verdict=await presence.requireHuman({command,json:options.json===true,preamble});
  if(verdict.ok)return false;
  process.exitCode=verdict.exitCode;return true;
}
function fail(code,message,next) { const error=new Error(message||code); error.code=code; if(message)error.publicMessage=message; if(next)error.publicNext=next; throw error; }
// Commands and the options each one accepts.
const COMMANDS=['setup','init','protections','check','enforce','status','run','wrap','connect','disconnect','policy','hook','verify','trust-view','workflow','retention','relocate','doctor','serve','stop','test','runs','observe','sync','allow','approve','local','remove','mcp','keys','export','sidecar','help','version'];
const SCOPES=new Map([
  ['init',['--project','--bundle','--mode','--template','--no-hooks','--for-image','--json','--help']],
  ['keys',['--project','--json','--help']],
  ['export',['--project','--signed','--out','--key-dir','--json','--help']],
  ['sidecar',['--port','--host','--tenants-dir','--token','--token-env','--allow-unauthenticated','--store-file','--json','--help']],
  ['policy',['--project','--local-model','--provider','--model','--base-url','--owasp','--sentinel','--agent-id','--environment','--out','--check-corpus','--json','--help']],
  ['connect',['--project','--url','--tenant','--agent','--token-env','--token-stdin','--developer','--device','--project-label','--allow-loopback-http','--json','--help']],
  ['hook',['--project','--remove','--json','--help']],
  ['check',['--project','--session','--agent','--approval-token','--json','--help']],
  ['approve',['--project','--json','--help']],
  ['run',['--backend','--hook','--project','--events','--no-events','--json','--egress-allow','--help']],
  ['wrap',['--backend','--project','--policy','--timeout-ms','--memory','--cpus','--pids-limit','--tty','--no-tty','--egress-allow','--json','--help']],
  ['setup',['--backend','--json','--help']],
  ['doctor',['--backend','--json','--help']],
  ['protections',['--defaults','--template','--project','--json','--help']],
  ['status',['--project','--json','--preflight','--help']],
  ['verify',['--project','--expected-cut','--json','--help']],
  ['trust-view',['--project','--agent','--session','--expected-cut','--local-model','--workflow','--json','--help']],
  ['workflow',['--project','--brief','--bundle','--local-model','--template','--out','--policy','--json','--help']],
  ['retention',['--project','--max-age-days','--max-log-mb','--max-log-files','--archive-sealed','--archive-dir','--dry-run','--json','--help']],
  ['relocate',['--project','--json','--help']],
  ['test',['--project','--json','--skip-kernel','--help']],
  ['runs',['--project','--json','--help']],
  ['observe',['--project','--since','--json','--help']],
  ['remove',['--project','--purge','--json','--help']],
  ['sync',['--project','--json','--quiet','--help']],
  ['mcp',['--project','--all','--yes','--json','--help']],
  ['allow',['--project','--exact','--for','--json','--help']],
  // secvelope local parses its own arguments (lib/local.cjs); listed here so a misplaced option names it.
  ['local',localLib.OPTIONS],
]);
const DEFAULT_SCOPE=['--project','--json','--help'];
const VALUE_HINT=new Map([['--backend','auto|native|container'],['--provider','NAME'],['--model','NAME'],['--base-url','URL'],['--local-model','NAME'],['--project','DIR'],['--session','ID'],['--mode','audit|enforce'],['--template','default|claude-code|daily-developer|claude-default|codex-default|owasp-baseline'],['--url','URL'],['--tenant','TENANT'],['--agent','ID'],['--token-env','NAME'],['--developer','LABEL'],['--device','LABEL'],['--project-label','LABEL'],['--events','TARGET'],['--expected-cut','FILE'],['--since','DURATION|ISO'],['--for','DURATION'],['--approval-token','TOKEN'],['--agent-id','ID'],['--environment','ENV'],['--out','FILE'],['--brief','FILE'],['--bundle','FILE'],['--app-image','IMAGE'],['--policy','FILE'],['--key-dir','DIR'],['--port','PORT'],['--host','HOST'],['--tenants-dir','DIR'],['--store-file','FILE'],['--max-age-days','DAYS'],['--max-log-mb','MB'],['--max-log-files','N'],['--archive-dir','DIR'],['--timeout-ms','MS'],['--memory','SIZE'],['--cpus','N'],['--pids-limit','N'],['--egress-allow','HOST[:PORT]']]);
const ALL_OPTIONS=new Set([...DEFAULT_SCOPE,...Array.from(SCOPES.values()).flat()]);
const TOP_LEVEL=['--help','-h','--version'];
// Only option-shaped or word-shaped tokens are ever echoed back: any other value could be a credential.
function optionName(token){const name=token.includes('=')?token.slice(0,token.indexOf('=')):token;return /^--?[A-Za-z][A-Za-z0-9-]{0,40}$/.test(name)?name:null;}
function wordName(token){return /^[a-z][a-z0-9-]{0,31}$/.test(token)?token:null;}
function form(option){return VALUE_HINT.has(option)?`${option} ${VALUE_HINT.get(option)}`:option;}
function usage(message,next){fail('E_USAGE',message,next);}
function parse(argv) {
  const args=argv.slice();
  if (args[0]==='trustview') {
    if (args[1]==='--once') return parse(['trust-view',...args.slice(2)]);
    const parsed = parse(['observe',...args.slice(1)]);
    parsed.options.trustLive = true;
    return parsed;
  }
  if(args[0]==='trust' && args[1]==='view')args.splice(0,2,'trust-view');
  const command=args.shift() || 'help';
  const options={json:false,project:process.cwd(),projectExplicit:false,rest:[]};
  // A quoted request is one argument. Never interpret it as a shell command.
  if (!command.startsWith('-') && /\S\s+\S/.test(command)) {
    const parsed = parse(['policy','draft',command,...args]);
    parsed.options.reviewNow = true;
    return parsed;
  }
  if(command.startsWith('-')&&!TOP_LEVEL.includes(command)){
    const name=optionName(command);
    if(!name||!ALL_OPTIONS.has(name))usage(`${name||'That option'} is not a Secvelope option.`,'Run secvelope --help for the commands and their options.');
    const end=args.indexOf('--'),head=end===-1?args:args.slice(0,end);
    const verb=head.find(value=>COMMANDS.includes(value));
    if(verb)usage(`${name} must follow the command: secvelope ${verb} ${verb==='local'&&name==='--bundle'?'--bundle DIR':form(name)}`,`Options go after the command name. Run secvelope ${verb} --help for its options.`);
    // The example is a command that accepts the option.
    const owner=DEFAULT_SCOPE.includes(name)?'status':Array.from(SCOPES.keys()).find(verb=>SCOPES.get(verb).includes(name));
    usage(`${name} must follow a command, for example: secvelope ${owner==='hook'?'hook claude':owner==='local'?'local up':owner} ${form(name)}`,'Run secvelope --help to list the commands.');
  }
  if(!COMMANDS.includes(command)&&!TOP_LEVEL.includes(command))fail('E_UNKNOWN_COMMAND',`${wordName(command)||'That'} is not a Secvelope command.`);
  if(['help','--help','-h'].includes(command)&&args.length&&args[0]!=='--'&&!args[0].startsWith('-')){
    const topic=args.shift();
    if(!COMMANDS.includes(topic)&&!['start','page','trustview'].includes(topic))usage(`${wordName(topic)||'That'} is not a Secvelope command.`,'Run secvelope --help to list the commands.');
    options.topic=topic;
  }
  // secvelope COMMAND --help (or -h) prints that command's help, the same text as secvelope help COMMAND,
  // and runs nothing. The run parser stops reading flags at the first command word.
  if(!TOP_LEVEL.includes(command)&&command!=='help'&&command!=='run'){
    const end=args.indexOf('--'),head=end===-1?args:args.slice(0,end);
    if(head.some(token=>token==='--help'||token==='-h')){options.help=true;options.topic=command;return {command,options};}
  }
  const supported=SCOPES.get(command)||DEFAULT_SCOPE;
  const forms=`Options for secvelope ${command}: ${supported.map(name=>command==='workflow'&&name==='--template'?'--template NAME':form(name)).join(', ')}.`;
  if(command==='workflow'){
    options.sub=args.shift();
    if(options.sub==='draft'&&args.length&&!args[0].startsWith('-'))options.sentence=args.shift();
    if(!['guide','run','draft','plan','show','confirm','audit','simulate','enforce'].includes(options.sub))
      usage('Choose a workflow stage.', 'Run secvelope workflow --help for the stages in order.');
  }
  if(command==='keys'){
    const sub=args.shift();
    if(sub!=='rotate')usage('secvelope keys needs a subcommand: rotate','Run secvelope keys rotate [--project DIR] [--json].');
    options.sub=sub;
  }
  if(command==='policy'){
    const designer=args.length===0 && process.stdin.isTTY && process.stdout.isTTY;
    if(designer)options.designer=true;
    const sub=designer?'chat':args.shift();
    if(!['check','explain','test','accept','export',...DRAFT_OPERATIONS].includes(sub)){
      const name=sub!==undefined&&sub.startsWith('-')?optionName(sub):null;
      if(name)usage(`${name} must follow the subcommand: secvelope policy check ${form(name)}`,'Run secvelope policy check|explain|test|accept|export [--project DIR] [--json].');
      usage(sub===undefined?'secvelope policy needs a subcommand: secvelope policy check':`${wordName(sub)||'That'} is not a policy subcommand; run secvelope policy --help to list the available subcommands`,'Run secvelope policy check|explain|test|accept|export [--project DIR] [--json].');
    }
    options.sub=sub;
    if(['draft','compile'].includes(sub)&&args.length&&!args[0].startsWith('-'))options.sentence=args.shift();
  }
  if(command==='mcp'){
    const sub=args.shift(),forms='secvelope mcp protect NAME|--all [--yes] | unprotect NAME | trust NAME | list | test NAME [--project DIR] [--json]';
    if(!['protect','unprotect','trust','list','test'].includes(sub)){
      const name=sub!==undefined&&sub.startsWith('-')?optionName(sub):null;
      if(name==='--help'){options.help=true;options.topic='mcp';}
      else if(name)usage(`${name} must follow the subcommand: secvelope mcp list ${form(name)}`,forms);
      else usage(sub===undefined?'secvelope mcp needs a subcommand: secvelope mcp list':`${wordName(sub)||'That'} is not an mcp subcommand; the subcommands are protect, unprotect, trust, list and test: secvelope mcp list`,forms);
    }
    options.sub=sub;
    // A server name is the one value before the options; it is echoed only when it is a usable name.
    if(sub!=='list'&&args.length&&!args[0].startsWith('-'))options.server=args.shift();
  }
  if(command==='hook'){
    const sub=args.shift();
    if(sub!=='claude'&&sub!=='codex'){
      const name=sub!==undefined&&sub.startsWith('-')?optionName(sub):null;
      if(name)usage(`${name} must follow the subcommand: secvelope hook claude ${form(name)}`,'Run secvelope hook claude [--remove] or secvelope hook codex [--project DIR] [--json].');
      usage(sub===undefined?'secvelope hook needs an agent: secvelope hook claude':`${wordName(sub)||'That'} is not a supported agent; choose claude or codex`,'Run secvelope hook claude [--remove] or secvelope hook codex [--project DIR] [--json].');
    }
    options.sub=sub;
  }
  if(command==='retention'){
    const retentionForms='Run secvelope retention status|rotate|prune [--project DIR] [--max-age-days DAYS] [--max-log-mb MB] [--max-log-files N] [--archive-sealed] [--archive-dir DIR] [--dry-run] [--json].';
    const sub=args.shift();
    if(!['status','rotate','prune'].includes(sub)){
      const name=sub!==undefined&&sub.startsWith('-')?optionName(sub):null;
      if(name)usage(`${name} must follow the subcommand: secvelope retention status ${form(name)}`,retentionForms);
      usage(sub===undefined?'secvelope retention needs a subcommand: secvelope retention status':`${wordName(sub)||'That'} is not a retention subcommand; the subcommands are status, rotate and prune: secvelope retention status`,retentionForms);
    }
    options.sub=sub;
  }
  if(command==='runs'){
    const showForms='secvelope runs show <run id prefix | session id> [--project DIR] [--json]';
    if(args[0]==='show'){
      args.shift();
      const id=args.shift();
      // An empty id (easy to produce from an unset script variable) is not a
      // usable id either: refuse it the same way as a missing one, rather
      // than falling through as falsy and silently listing every run.
      if(id===undefined||id===''||id.startsWith('-'))usage('secvelope runs show needs an id: secvelope runs show <run id prefix | session id>',showForms);
      options.showId=id;
    } else if(args.length&&!args[0].startsWith('-')){
      usage('Use secvelope runs or secvelope runs show <id>.',showForms);
    }
  }
  // secvelope observe [<run or session id prefix>]: at most one id, before the options.
  if(command==='observe'&&args.length&&!args[0].startsWith('-')){
    const id=args.shift();
    if(!id)usage('secvelope observe got an empty id; give a run id prefix or a session id, or none to observe everything.','secvelope observe [<run or session id prefix>] [--since DURATION|ISO] [--project DIR] [--json]');
    options.observeId=id;
  }
  // secvelope allow RECEIPT: the receipt id comes first. There is deliberately no --yes: a person reads
  // the proposed change and confirms it at the terminal.
  if(command==='approve'){
    const approveForms='secvelope approve APPROVAL_ID [--project DIR] [--json]';
    if(args.length&&!args[0].startsWith('-'))options.approvalId=args.shift();
    else if(!args.includes('--help'))usage('secvelope approve needs the approval id: secvelope approve APPROVAL_ID',approveForms);
  }
  if(command==='allow'){
    const allowForms='secvelope allow RECEIPT [--exact] [--for DURATION] [--project DIR] [--json]';
    if(args.some(token=>['--yes','-y'].includes(token)||token.startsWith('--yes=')))usage('secvelope allow has no --yes: a person reads the proposed change and confirms it at the terminal.',allowForms);
    if(args.length&&!args[0].startsWith('-'))options.receiptId=args.shift();
    else if(!args.includes('--help'))usage('secvelope allow needs the receipt id of the denial: secvelope allow RECEIPT',allowForms);
  }
  const seen=new Set();
  while(args.length) {
    const token=args.shift();
    if(token==='--') { options.rest=args.slice(); break; }
    // The first command word ends Secvelope option parsing, even for --help and --json.
    if(command==='run' && (token==='--help'||token==='-h')) return {command,options:{...options,help:true,topic:command}};
    if(command==='run' && !token.startsWith('-')) { options.rest=[token,...args]; break; }
    if(!token.startsWith('-'))usage(command==='wrap'?'Put the command after --: secvelope wrap [OPTIONS] -- COMMAND [ARGS...]':`secvelope ${command} got an unexpected value (not shown, in case it is a credential); a value only follows its option.`,forms);
    const name=optionName(token);
    if(name&&token.includes('=')&&supported.includes(name))usage(VALUE_HINT.has(name)?`${name} takes its value after a space: secvelope ${command} ${form(name)}`:`${name} takes no value: secvelope ${command} ${name}`,forms);
    if(!name||!supported.includes(token))usage(`${name||'That option'} is not an option of secvelope ${command}.`,forms);
    // --environment is the one option given once per value (secvelope policy export --sentinel).
    if(seen.has(token)&&token!=='--environment'&&token!=='--egress-allow')usage(`${token} is given more than once; give it once.`,forms);
    seen.add(token);
    if(token==='--defaults') {options.defaults=true;continue;}
    if(token==='--json') {options.json=true;continue;}
    if(token==='--hook'){options.hookRun=true;continue;}
    if(token==='--preflight') {options.preflight=true;continue;}
    if(token==='--workflow'){options.workflow=true;continue;}
    if(token==='--token-stdin') {options.tokenStdin=true;continue;}
    if(token==='--allow-loopback-http') {options.allowLoopbackHttp=true;continue;}
    if(token==='--no-events') {options.noEvents=true;continue;}
    if(token==='--skip-kernel') {options.skipKernel=true;continue;}
    if(token==='--remove') {options.remove=true;continue;}
    if(token==='--purge') {options.purge=true;continue;}
    if(token==='--no-hooks') {options.noHooks=true;continue;}
    if(token==='--for-image') {options.forImage=true;continue;}
    if(token==='--owasp') {options.owasp=true;continue;}
    if(token==='--quiet') {options.quiet=true;continue;}
    if(token==='--all') {options.all=true;continue;}
    if(token==='--yes') {options.yes=true;continue;}
    if(token==='--exact') {options.exact=true;continue;}
    if(token==='--sentinel') {options.sentinel=true;continue;}
    if(token==='--check-corpus') {options.checkCorpus=true;continue;}
    if(token==='--archive-sealed') {options.archiveSealed=true;continue;}
    if(token==='--dry-run') {options.dryRun=true;continue;}
    if(token==='--signed') {options.signed=true;continue;}
    if(token==='--allow-unauthenticated') {options.allowUnauthenticated=true;continue;}
    if(token==='--help') {options.help=true;continue;}
    if(token==='--tty') {options.ttyFlag=true;continue;}
    if(token==='--no-tty') {options.noTtyFlag=true;continue;}
    const value=args.shift(); if(!value || value.startsWith('--')) usage(`${token} needs a value: secvelope ${command} ${form(token)}`,forms);
    if(token==='--project'){options.project=path.resolve(value);options.projectExplicit=true;}
    if(token==='--backend'){
      if(!['auto','native','container'].includes(value)||options.backend!==undefined)usage('Choose one backend with --backend auto|native|container.',forms);
      options.backend=value;
    }
    if(token==='--mode')options.mode=value;
    if(token==='--template'){if(command!=='workflow'&&!INIT_TEMPLATES.includes(value))usage(`${wordName(value)||'That'} is not a policy template; the templates are default, claude-code, daily-developer, claude-default, codex-default and owasp-baseline.`,'secvelope init --template default|claude-code|daily-developer|claude-default|codex-default|owasp-baseline');options.template=value;}
    if(token==='--url')options.url=value;
    if(token==='--tenant')options.tenant=value;
    if(token==='--agent')options.agentId=value;
    if(token==='--session')options.session=value;
    if(token==='--provider')options.provider=value;
    if(token==='--model')options.model=value;
    if(token==='--base-url')options.baseUrl=value;
    if(token==='--local-model')options.localModel=value;
    if(token==='--token-env')options.tokenEnv=value;
    if(token==='--token')options.token=value;
    if(token==='--developer')options.developer=value;
    if(token==='--device')options.device=value;
    if(token==='--project-label')options.projectLabel=value;
    if(token==='--expected-cut')options.expectedCut=value;
    if(token==='--events')options.events=validateEventsTarget(value);
    if(token==='--since')options.since=value;
    if(token==='--agent-id')options.exportAgentId=value;
    if(token==='--environment')(options.environments||=[]).push(value);
    if(token==='--brief')options.brief=value;
    if(token==='--out')options.out=value;
    if(token==='--max-age-days')options.maxAgeDays=retentionLib.parseNonNegativeNumber(value,'--max-age-days');
    if(token==='--max-log-mb')options.maxLogMb=retentionLib.parseNonNegativeNumber(value,'--max-log-mb');
    if(token==='--max-log-files')options.maxLogFiles=retentionLib.parseNonNegativeInt(value,'--max-log-files');
    if(token==='--archive-dir')options.archiveDir=value;
    if(token==='--policy')options.policyFile=value;
    if(token==='--timeout-ms')options.timeoutRaw=value;
    if(token==='--memory')options.memoryRaw=value;
    if(token==='--cpus')options.cpusRaw=value;
    if(token==='--pids-limit')options.pidsRaw=value;
    if(token==='--egress-allow')(options.egressRaw||=[]).push(value);
    if(token==='--bundle')options.bundleFile=value;
    if(token==='--key-dir')options.keyDir=value;
    if(token==='--port')options.port=Number(value);
    if(token==='--host')options.host=value;
    if(token==='--tenants-dir')options.tenantsDir=value;
    if(token==='--store-file')options.storeFile=value;
    if(token==='--for'){if(Number.isNaN(allowLib.parseDuration(value)))usage('--for takes a duration such as 30m, 8h or 2d, at most 30d.','secvelope allow RECEIPT --for 8h');options.forDuration=value;}
  }
  if(command==='policy'){
    if(options.provider||options.model||options.baseUrl) {
      if(!['draft','chat'].includes(options.sub)||options.localModel||!options.provider||!options.model)
        usage('Use --provider NAME with --model NAME on policy draft or chat. Use --local-model separately.',DRAFT_HELP);
    }
    if(options.localModel&&!['draft','chat'].includes(options.sub))usage('Choose policy draft or policy chat for a local model.',DRAFT_HELP);
    if(options.sub==='chat'&&options.json)usage('Chat is interactive. For JSON, use policy draft with --local-model NAME.',DRAFT_HELP);
    if(DRAFT_OPERATIONS.includes(options.sub)&&seen.has('--owasp'))usage('--owasp does not select a draft template.',DRAFT_HELP);
    const exportForms='secvelope policy export --sentinel [--project DIR] [--agent-id ID] [--environment ENV]... [--out FILE] [--check-corpus] [--json]';
    const exportOnly=['--sentinel','--agent-id','--environment','--out','--check-corpus'].filter(name=>seen.has(name));
    if(options.sub!=='export'&&exportOnly.length)usage(`${exportOnly.at(0)} is an option of secvelope policy export only.`,exportForms);
    if(options.sub==='export'&&!options.help){
      if(seen.has('--owasp'))usage('--owasp is not an option of secvelope policy export.',exportForms);
      if(!options.sentinel)usage('secvelope policy export needs a target: secvelope policy export --sentinel',exportForms);
      if(options.checkCorpus&&(options.out!==undefined||options.environments))usage('--check-corpus prints the local verdicts only; it takes no --out or --environment.',exportForms);
    }
  }
  if(command==='init'&&options.bundleFile&&(options.mode||options.forImage))
    usage('Initialise the base policy separately from the workflow bundle.', 'Run secvelope init --bundle agent.json.');
  if(command==='workflow'){
    if(['guide','run'].includes(options.sub)&&options.json)usage('This exercise is interactive.', 'Use trust-view --workflow --json after running.');
    if(options.brief && (options.sub!=='draft'||!options.localModel||options.bundleFile||options.out||
        !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}\.json$/.test(options.brief)))
      usage('Use --brief review.json only with workflow draft --local-model NAME.','Choose a new review filename without --bundle or --out.');
    if(options.bundleFile&&(!['draft','simulate'].includes(options.sub)||options.out))
      usage('Use --bundle for drafting or standalone simulation only. Choose either --bundle or --out.', 'Run secvelope workflow --help.');
    if(options.sub==='draft'){
      if(!options.localModel&&(!options.template||options.sentence||options.policyFile))
        usage('Choose an installed --local-model NAME for a description or --template coding for an offline example.', 'Run secvelope workflow --help.');
      if(options.template&&options.policyFile)usage('Choose one catalogue source.', 'Use --template or --policy.');
    }else if(options.template||(options.localModel&&options.sub!=='guide')||options.out)usage('These options belong to workflow draft.', 'Run secvelope workflow --help.');
    if(options.sub==='plan'&&!options.policyFile)usage('A plan needs a workflow specification.', 'Run secvelope workflow plan --policy SPEC.json.');
    if(options.policyFile&&!['draft','plan','audit'].includes(options.sub))usage('Only workflow draft, plan and audit accept --policy.', 'Run secvelope workflow --help.');
  }
  if(options.workflow&&(options.agentId||options.session||options.localModel))
    usage('The workflow view covers the project workflow history.', 'Use secvelope trust-view --workflow [--project DIR] [--expected-cut FILE] [--json].');
  if(command==='wrap'&&!options.help)options.wrap=validateWrapOptions(options,seen);
  if(options.rest.length && command!=='run' && command!=='wrap')usage('A command after -- is accepted only by secvelope run and secvelope wrap.','secvelope run -- COMMAND [ARGS...]');
  if(!options.projectExplicit && !['init','remove','help','--help','-h','--version','-v','local','check','gate','mcp-proxy'].includes(command)) {
    options.project=state.discoverProjectRoot(options.project);
  }
  return {command,options};
}
// secvelope wrap: exit codes are fixed. 0..124 is the command's own code; 125 means setup or enforcement
// failed and the command never started (this includes every usage error); 126 not executable or blocked
// by policy; 127 not found; 137 stopped by the timeout, the memory limit or the egress watchdog.
const WRAP_EXIT_SETUP=125,WRAP_EXIT_BLOCKED=126,WRAP_EXIT_NOT_FOUND=127,WRAP_EXIT_STOPPED=137;
const WRAP_DEFAULT_TIMEOUT_MS=1800000,WRAP_MAX_TIMEOUT_MS=7*24*3600*1000;
const WRAP_DEFAULT_MEMORY='2g',WRAP_DEFAULT_CPUS='2',WRAP_DEFAULT_PIDS=512;
const WRAP_MIN_MEMORY_BYTES=16*1024*1024,WRAP_MAX_MEMORY_BYTES=2**40;
const WRAP_MAX_ARGS=4096,WRAP_MAX_ARGV_BYTES=131072,WRAP_MAX_EGRESS=64;
const WRAP_FORMS='secvelope wrap [--project DIR] [--policy FILE] [--timeout-ms MS] [--memory SIZE] [--cpus N] [--pids-limit N] [--tty|--no-tty] [--egress-allow HOST[:PORT]]... [--json] -- COMMAND [ARGS...]';
const WRAP_HELP=[WRAP_FORMS,
  '  Runs COMMAND, and every process it starts, under kernel confinement. If confinement cannot be established, COMMAND does not start.',
  '  --project DIR          workspace root (default: the current project)',
  '  --policy FILE          policy file (default: .secvelope/policy.json in the project)',
  `  --timeout-ms MS        execution budget in milliseconds (default ${WRAP_DEFAULT_TIMEOUT_MS}; 0 turns the budget off; at most ${WRAP_MAX_TIMEOUT_MS})`,
  `  --memory SIZE          memory limit, a whole number with an optional k, m or g (default ${WRAP_DEFAULT_MEMORY}; 16m to 1024g)`,
  `  --cpus N              CPU quota, above 0 and at most 256 (default ${WRAP_DEFAULT_CPUS})`,
  `  --pids-limit N         most processes and threads in the tree, 1 to 4194304 (default ${WRAP_DEFAULT_PIDS})`,
  '  --tty / --no-tty       interactive terminal passthrough or plain streaming (default: detected from this terminal)',
  `  --egress-allow HOST[:PORT]   a host the command may reach through the egress proxy; repeat for more (at most ${WRAP_MAX_EGRESS}; default: none)`,
  '  --json                 print a launch and exit summary as one JSON line on stderr',
  'Exit codes: 0..124 the command\'s own code; 125 setup or enforcement failed (the command never started); 126 not executable or blocked by policy;',
  '  127 not found; 137 stopped by the timeout, the memory limit or the egress watchdog. A command that exits with 125, 126 or 127 itself is reported as 1.'].join('\n');
function wrapDecimal(value,pattern){return typeof value==='string'&&pattern.test(value)?Number(value):null;}
function validateWrapOptions(options,seen){
  const usageNext=WRAP_FORMS;
  if(!options.rest.length)usage('secvelope wrap needs a command after --: secvelope wrap [OPTIONS] -- COMMAND [ARGS...]',usageNext);
  const [commandName,...args]=options.rest;
  if(typeof commandName!=='string'||commandName===''||commandName.includes('\0'))usage('The command after -- must be a non-empty word without NUL bytes.',usageNext);
  if(args.length>WRAP_MAX_ARGS||[commandName,...args].some(value=>typeof value!=='string'||value.includes('\0')))usage(`The command takes at most ${WRAP_MAX_ARGS} arguments, none containing a NUL byte.`,usageNext);
  if([commandName,...args].reduce((total,value)=>total+Buffer.byteLength(value)+1,0)>WRAP_MAX_ARGV_BYTES)usage(`The command and its arguments are limited to ${WRAP_MAX_ARGV_BYTES} bytes.`,usageNext);
  if(seen.has('--tty')&&seen.has('--no-tty'))usage('--tty and --no-tty cannot be combined; give one.',usageNext);
  let timeoutMs=WRAP_DEFAULT_TIMEOUT_MS;
  if(options.timeoutRaw!==undefined){
    timeoutMs=wrapDecimal(options.timeoutRaw,/^(0|[1-9][0-9]{0,15})$/);
    if(timeoutMs===null||!Number.isSafeInteger(timeoutMs)||timeoutMs>WRAP_MAX_TIMEOUT_MS)usage(`--timeout-ms takes whole milliseconds from 0 to ${WRAP_MAX_TIMEOUT_MS}; 0 turns the budget off.`,usageNext);
  }
  let memoryBytes;
  {
    const match=/^([1-9][0-9]{0,12})([kKmMgG]?)$/.exec(options.memoryRaw===undefined?WRAP_DEFAULT_MEMORY:options.memoryRaw);
    const unit=match?match[2].toLowerCase():'';
    const factor=unit==='k'?1024:unit==='m'?1024**2:unit==='g'?1024**3:1;
    memoryBytes=match?Number(match[1])*factor:null;
    if(memoryBytes===null||!Number.isSafeInteger(memoryBytes)||memoryBytes<WRAP_MIN_MEMORY_BYTES||memoryBytes>WRAP_MAX_MEMORY_BYTES)usage('--memory takes a whole number with an optional k, m or g, from 16m to 1024g, for example --memory 2g.',usageNext);
  }
  const cpus=wrapDecimal(options.cpusRaw===undefined?WRAP_DEFAULT_CPUS:options.cpusRaw,/^[0-9]{1,3}(\.[0-9]{1,3})?$/);
  if(cpus===null||!(cpus>0)||cpus>256)usage('--cpus takes a number above 0 and at most 256, for example --cpus 2.',usageNext);
  const pidsLimit=options.pidsRaw===undefined?WRAP_DEFAULT_PIDS:wrapDecimal(options.pidsRaw,/^[1-9][0-9]{0,6}$/);
  if(pidsLimit===null||pidsLimit>4194304)usage('--pids-limit takes a whole number from 1 to 4194304.',usageNext);
  const egressAllow=[];
  for(const raw of options.egressRaw||[]){
    const match=/^((?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([0-9]{1,5}))?$/.exec(raw);
    const port=match&&match[2]!==undefined?Number(match[2]):null;
    if(!match||match[1].includes('..')||(port!==null&&(port<1||port>65535)))usage('--egress-allow takes a host name or IPv4 address with an optional port, for example --egress-allow api.example.com:443.',usageNext);
    const entry=port===null?match[1].toLowerCase():`${match[1].toLowerCase()}:${port}`;
    if(!egressAllow.includes(entry))egressAllow.push(entry);
  }
  if(egressAllow.length>WRAP_MAX_EGRESS)usage(`--egress-allow can be given at most ${WRAP_MAX_EGRESS} times.`,usageNext);
  if(options.policyFile!==undefined&&(options.policyFile===''||options.policyFile.includes('\0')))usage('--policy needs a file path.',usageNext);
  const policyPath=options.policyFile===undefined?path.join(options.project,'.secvelope','policy.json'):path.resolve(options.policyFile);
  const tty=seen.has('--tty')?true:seen.has('--no-tty')?false:'auto';
  return {command:commandName,args,timeoutMs,memoryBytes,cpus,pidsLimit,egressAllow,policyPath,tty};
}
// The one place that turns a wrap failure into an exit code: only these codes (or an explicit 126 or 127 on
// the error) leave the generic 125, so a refusal never looks like a command's own exit.
function wrapFailureExit(error){
  const code=error&&typeof error.code==='string'?error.code:'';
  if(error&&error.exitCode===WRAP_EXIT_NOT_FOUND||code==='WRAP_COMMAND_NOT_FOUND')return WRAP_EXIT_NOT_FOUND;
  if(error&&error.exitCode===WRAP_EXIT_BLOCKED||code==='WRAP_COMMAND_NOT_EXECUTABLE'||code==='WRAP_COMMAND_BLOCKED')return WRAP_EXIT_BLOCKED;
  return WRAP_EXIT_SETUP;
}
function wrapReportFailure(error){
  const code=error&&typeof error.code==='string'&&/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code)?error.code:'E_SECVELOPE';
  const described=describeError(code,error&&error.detail);
  console.error(JSON.stringify({error:code,message:(error&&error.publicMessage)||described.message,next:(error&&error.publicNext)||described.next}));
  process.exitCode=wrapFailureExit(error);
}
function wrapExitCode(result){
  if(result.stopped)return WRAP_EXIT_STOPPED;
  const code=result.exitCode;
  if(!Number.isInteger(code)||code<0||code>255)return 1;
  if(code>=WRAP_EXIT_SETUP&&code<=WRAP_EXIT_NOT_FOUND)return 1;
  return code;
}
async function wrapCommand(options){
  const wrap=options.wrap;
  let kernelWrap;
  try{kernelWrap=require('../lib/kernel-wrap.cjs');}catch{kernelWrap=null;}
  if(!kernelWrap||typeof kernelWrap.wrapKernel!=='function')return wrapReportFailure(Object.assign(new Error('WRAP_UNAVAILABLE'),{code:'WRAP_UNAVAILABLE',publicMessage:'secvelope wrap is not available in this installation, so nothing was started.',publicNext:'Reinstall Secvelope, then run the command again.'}));
  let result;
  try{
    // No environment is passed on: the credentials the command may see are decided by the kernel layer alone.
    // The policy comes from the project state unless --policy names a file; either way it is validated, and the
    // wrapper itself refuses anything that is not in enforce mode.
    const policy=options.policyFile===undefined?
      (await require('../lib/policy-launch.cjs').projectPolicy(options.project)).policy:
      loadPolicy(wrap.policyPath,{root:options.project});
    // Budgets are passed on only when given on the command line: the kernel tier enforces fixed budgets and refuses any
    // different request instead of recording it as applied.
    const budgets={};
    if(options.timeoutRaw!==undefined)budgets.timeoutMs=wrap.timeoutMs;
    if(options.memoryRaw!==undefined)budgets.memory=wrap.memoryBytes;
    if(options.cpusRaw!==undefined)budgets.cpus=wrap.cpus;
    if(options.pidsRaw!==undefined)budgets.pidsLimit=wrap.pidsLimit;
    result=await kernelWrap.wrapKernel({backend:options.backend,project:options.project,policy,runKernel:kernel.runKernel,argv:[wrap.command,...wrap.args],...budgets,
      onStdout:chunk=>process.stdout.write(chunk),onStderr:chunk=>process.stderr.write(chunk),
      tty:wrap.tty===true,egress:wrap.egressAllow.length?{allow:wrap.egressAllow}:undefined});
  }catch(error){return wrapReportFailure(error);}
  if(result?.refused && /^KERNEL_[A-Z0-9_]+$/.test(result.refused.code))return wrapReportFailure(result.refused);
  // Fail closed on a result that does not prove confinement: the code is reported as a setup failure.
  if(!result||typeof result!=='object'||result.kernel===null||typeof result.kernel!=='object')
    return wrapReportFailure(Object.assign(new Error('WRAP_NOT_CONFINED'),{code:'WRAP_NOT_CONFINED',publicMessage:'The kernel layer did not report confinement for this command, so its result is not trusted.',publicNext:'Run secvelope doctor, then run the command again.'}));
  const exitCode=wrapExitCode(result);
  if(options.json)console.error(JSON.stringify({secvelope:{wrap:{exitCode,commandExitCode:Number.isInteger(result.exitCode)?result.exitCode:null,signal:typeof result.signal==='string'?result.signal:null,stopped:typeof result.stopped==='string'?result.stopped:null,runId:typeof result.runId==='string'?result.runId:null}}}));
  process.exitCode=exitCode;
}
function privateJsonOrPlain(file) {
  let raw;
  try{const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{raw=readBounded(fd,65536);}finally{fs.closeSync(fd);}}catch(error){if(error.code&&error.code.startsWith('E_'))throw error;fail('RECEIPT_CUT_INVALID','The expected-cut file could not be read.');}
  try{return JSON.parse(raw);}catch{fail('RECEIPT_CUT_INVALID','The expected-cut file is not valid JSON.');}
}
// A closed {tip, streamRecordCount} object, or a wrapper carrying one as `cut`
// (the exact shape `secvelope verify --json` prints). Anything else — including
// every JSON falsy value, an array, an object missing or adding fields, or a
// non-integer/non-positive streamRecordCount — is a hard, non-'valid' refusal:
// silently treating a missing/failed cut as "no cut requested" previously let
// truncation detection disappear without any visible sign but externalCutVerified:false.
function closedObject(value,fields) {
  return value!==null&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key));
}
function expectedCutFromFile(file,workflow=false) {
  const parsed=privateJsonOrPlain(file);
  const wrapper=parsed!==null&&typeof parsed==='object'&&!Array.isArray(parsed)&&Object.hasOwn(parsed,'cut');
  // The whole `secvelope verify --json` output is accepted only from a successful run:
  // a failed verification must never become the cut a later run trusts.
  if(wrapper&&workflow&&(parsed.scope!=='workflow'||parsed.verified!==true||parsed.review!=='review'||parsed.pendingReceipts!==0||parsed.errorCode!=null))
    fail('RECEIPT_CUT_INVALID','Use a verified workflow report or its cut.','Save secvelope trust-view --workflow --json separately before checking it.');
  if(wrapper&&!workflow&&(parsed.valid!==true||parsed.errorCode!==null))fail('RECEIPT_CUT_INVALID','The expected-cut file is the output of a failed verification; only a successful secvelope verify can supply a trusted cut.');
  const candidate=wrapper?parsed.cut:parsed;
  const valid=closedObject(candidate,['tip','streamRecordCount'])&&
    Number.isSafeInteger(candidate.streamRecordCount)&&candidate.streamRecordCount>0&&
    closedObject(candidate.tip,['fileKey','ordinal','eventId','hash'])&&
    typeof candidate.tip.fileKey==='string'&&typeof candidate.tip.eventId==='string'&&typeof candidate.tip.hash==='string'&&
    Number.isSafeInteger(candidate.tip.ordinal)&&candidate.tip.ordinal>=0;
  if(!valid)fail('RECEIPT_CUT_INVALID','The expected-cut file must contain a cut object with a closed tip and a positive streamRecordCount.');
  return candidate;
}
// One y/N question to a person at the terminal (stdin), asked on stderr; anything but y or yes is no.
function askYesNo(question){
  return new Promise(resolve=>{
    const rl=readline.createInterface({input:process.stdin,output:process.stderr,terminal:Boolean(process.stdin.isTTY)});
    let answered=false;
    rl.question(question,answer=>{answered=true;rl.close();resolve(/^(y|yes)$/i.test(String(answer).trim()));});
    rl.once('close',()=>{if(!answered)resolve(false);});
  });
}
// One question to a person at the terminal (stdin), asked on stderr; the trimmed answer, '' at end of input.
function askLine(question){
  return new Promise(resolve=>{
    const rl=readline.createInterface({input:process.stdin,output:process.stderr,terminal:Boolean(process.stdin.isTTY)});
    let answered=false;
    rl.question(question,answer=>{answered=true;rl.close();resolve(String(answer).trim());});
    rl.once('close',()=>{if(!answered)resolve('');});
  });
}
function output(options,result) { console.log(JSON.stringify(result,null,options.json?0:2)); }
function readBounded(fd,limit) {
  const data=Buffer.alloc(limit+1);let length=0;
  while(length<data.length){const count=fs.readSync(fd,data,length,data.length-length,null);if(count===0)break;length+=count;}
  if(length>limit)fail('E_INPUT_LIMIT');
  try{return new TextDecoder('utf-8',{fatal:true}).decode(data.subarray(0,length));}
  catch{fail('E_INPUT_ENCODING');}
}
function workflowInput(file, operation) {
  let input;
  try {
    const initial=fs.lstatSync(file);
    if(!initial.isFile())throw new Error();
    const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    try {
      const opened=fs.fstatSync(fd);
      if(!opened.isFile()||initial.dev!==opened.dev||initial.ino!==opened.ino)throw new Error();
      input=JSON.parse(readBounded(fd,256*1024));
    } finally { fs.closeSync(fd); }
  } catch {
    usage('The workflow file must be a readable regular UTF-8 JSON file of at most 256 KiB.', 'Check the file supplied to --policy.');
  }
  if(operation==='bundle')return input;
  if(operation==='plan'?!closedObject(input,['id','initial','features','catalogue']):!Array.isArray(input))
    usage('Supply a workflow specification for plan or an array of steps for audit.', 'Run secvelope workflow --help.');
  return input;
}
const DRAFT_OPERATIONS = ['draft','chat','compile','show','audit','simulate','apply'];
const DRAFT_HELP = [
  'secvelope policy   (interactive designer · choose a model or draft offline)',
  'secvelope "The agent may read the project, edit only src/, and never read secrets"',
  '  Review the simulated changes and confirm the exact draft in a personal terminal.',
  'secvelope policy draft "The agent may read the project, edit only src/, and never read secrets"',
  'secvelope policy show|audit|simulate|apply [--project DIR] [--json]',
  'secvelope policy chat --local-model qwen3:1.7b   (interactive local Ollama drafting)',
  'secvelope policy draft "Let the agent read README.md" --local-model NAME   (one inactive draft)',
  'secvelope policy draft "Read the project and never read secrets" --provider openai --model gpt-4.1-mini',
  'secvelope policy chat --provider claude --model claude-haiku-4-5',
  'secvelope policy draft --provider openai-compatible --model NAME --base-url http://127.0.0.1:8080/v1',
  '  Providers: ollama, openai (OPENAI_API_KEY), claude (ANTHROPIC_API_KEY), llama, openai-compatible.',
  '  For a compatible API key, set both SECVELOPE_COMPAT_BASE_URL and SECVELOPE_COMPAT_API_KEY.',
  '  Provider flags also work after a quoted one-line request. Remote requests can incur charges.',
  '  Start Ollama, run ollama pull qwen3:1.7b, then choose an installed name from ollama list.',
  '  Type /guide for three questions. Use /show, /undo, /reset, /save or /quit. For stateful jobs use secvelope workflow draft.',
  '  Draft a narrower project policy in supported English. Run draft alone for a prompt.',
  '  Audit and simulate use local probes. Apply requires a person at a terminal.',
].join('\n');

async function draftInput(options, workflow=false) {
  if (options.sentence !== undefined) return options.sentence;
  if (process.stdin.isTTY && !options.json) {
    const input = readline.createInterface({input:process.stdin,output:process.stderr});
    try {
      if(workflow)console.error('Describe the agent’s job, who verifies the outcome and when to stop. The local model receives this text and the catalogue.');
      else console.error('Describe the project permissions for all connected agents. For example, “The agent may read the project, edit only src/, and never read secrets”.');
      return await new Promise(resolve => {
        input.once('close', () => resolve(''));
        input.question(workflow ? 'What does the agent do? ' : 'What may Claude do? ', resolve);
      });
    } finally { input.close(); }
  }
  if (process.stdin.isTTY) return '';
  const parts = [];
  let size = 0;
  for await (const part of process.stdin) {
    size += part.length;
    if (size > 4096) usage('The policy request is too long.','Use up to 4096 UTF-8 bytes.');
    parts.push(part);
  }
  try { return new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts)).trim(); }
  catch { usage('The policy request must be UTF-8.','Use plain English text.'); }
}

function describeDraft(report, reviewing=false) {
  const active = report.stage === 'applied';
  const lines = [
    'Claude Code · policy v' + report.version + ' · ' + report.stage,
    active ? 'Applied. Project mode is ' + report.policy.mode + '.' :
      'The active policy has not changed. Project mode is ' + report.policy.mode + '.',
    ...report.summary.map(item => '  ' + item),
  ];
  if (report.rows) {
    lines.push('', report.rows.some(row => row.before) ? 'Current → draft · simulated enforcement' : 'Draft · simulated enforcement');
    for (const row of report.rows) {
      const call = row.call;
      lines.push('  ' + (row.before ? row.before.toUpperCase() + ' → ' : '') + String(row.actual).toUpperCase() + '  ' + call.tool + ' ' +
        JSON.stringify(call.path || call.command || '') +
        (row.code ? '  ' + row.code : '') + (row.actual === row.expect ? '' : '  expected ' + row.expect));
    }
    lines.push('No requested file operation or command was executed.');
  }
  const next = new Map([['draft','audit'],['audited','simulate'],['simulated','apply']]).get(report.stage);
  if (report.passed === false) lines.push('A check failed. Review the draft before continuing.');
  else if (next && !reviewing) lines.push('Next, run secvelope policy ' + next + '.');
  if (active) lines.push('Saved to .secvelope/policy.json. Check the next routed calls with secvelope trust-view.');
  else if (reviewing && report.passed) lines.push('Inactive draft. Inspect the full definition with secvelope policy show --json.');
  lines.push('Digest  ' + report.digest);
  return lines.join('\n');
}

async function workflowPreview(options) {
  const {preview,render}=require('../lib/workflow-preview.cjs');
  const choice=options.policyFile ? workflowInput(options.policyFile,'plan') : null;
  const text=options.localModel ? await draftInput(options,true) : undefined;
  if(options.localModel&&!text.trim())usage('Describe one agent job.', 'Run secvelope workflow --help.');
  const target=options.out||options.bundleFile;
  if(target&&!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}\.json$/.test(target))
    usage('Choose a new JSON filename in this folder.', options.bundleFile?'For example, --bundle agent.json.':'For example, --out draft.json.');
  const loaded=fs.lstatSync(path.join(options.project,'.secvelope'),{throwIfNoEntry:false}) ?
    await state.loadState(options.project) : null;
  let result;
  try {
    result=await preview({model:options.localModel,text,choice,template:options.template,loaded});
  }catch(error){
    if(['WORKFLOW_DRAFT_INVALID','WORKFLOW_MODEL_INVALID','WORKFLOW_MODEL_UNAVAILABLE','WORKFLOW_MODEL_RESPONSE'].includes(error.code))
      fail(error.code,error.message,'No workflow was applied. Try secvelope workflow draft --template coding for an offline example.');
    throw error;
  }
  const out=target&&result.specification ? target : undefined;
  let bundle;
  if(options.bundleFile&&out){
    try { bundle=require('../lib/workflow-bundle.cjs').makeBundle(result); }
    catch { fail('WORKFLOW_BUNDLE_INVALID','Cannot bind this proposal to a complete workflow.','Review the catalogue and evidence requirements.'); }
  }
  if(out){
    try { fs.writeFileSync(out,JSON.stringify(bundle||result.specification,null,2)+'\n',{flag:'wx',mode:0o600}); }
    catch { fail('E_STATE','Cannot save a new specification here. Existing files are never replaced.',options.bundleFile?'Choose a new --bundle filename.':'Choose a new --out filename.'); }
  }
  let brief;
  if(options.brief && result.machine){
    brief=require('../lib/workflow-brief.cjs').reviewBrief(result,text);
    try { fs.writeFileSync(options.brief,JSON.stringify(brief,null,2)+'\n',{flag:'wx',mode:0o600}); }
    catch { fail('E_STATE','Cannot save a private review here. Existing files are never replaced.','Choose a new JSON filename.'); }
  }
  if(options.json)output(options,{...result,out,bundle,...(brief ? {brief,briefFile:options.brief} : {})});
  else {
    if(brief)console.log(require('../lib/workflow-brief.cjs').renderBrief(brief));
    console.log(render(result,out,!!bundle));
    if(brief)console.log('Saved private review with problem statement in '+options.brief+'.');
    if(bundle)console.log('Bundle SHA-256 · '+bundle.digest+'\nTry secvelope workflow simulate --bundle '+out+' before secvelope init --bundle '+out+'.');
    if(target&&!out)console.log('No executable file saved. Supply a reviewed tool catalogue first.');
  }
  if(!result.machine||(target&&!out))process.exitCode=1;
}

async function modelDraftCommand(options) {
  const session = require('../lib/policy-chat.cjs');
  let result;
  try {
    const model = options.provider ? require('../lib/policy-provider.cjs').selectProvider(options)
      : options.localModel || 'qwen3:1.7b';
    if(model.destination && !options.json)
      console.error('Policy translation sends the current request and target names to ' + model.destination + '. Avoid sensitive data.');
    if(options.sub==='chat'){
      if(!process.stdin.isTTY||!process.stdout.isTTY)usage('Policy chat requires an interactive terminal.',DRAFT_HELP);
      const reader=readline.createInterface({input:process.stdin,output:process.stdout,historySize:0});
      async function* turns(){for await(const line of reader)yield line;}
      const stream=turns();
      try {
        const input=async(prompt='You > ')=>{process.stdout.write(prompt);return (await stream.next()).value;};
        const ui={project:options.project,input,print:line=>console.log(line)};
        result=options.designer ? await require('../lib/policy-designer.cjs').design(ui) : await session.chat({...ui,model});
      } finally { reader.close(); }
    }else{
      const text=await draftInput(options);
      if(!text.trim())usage('Describe project file permissions.',DRAFT_HELP);
      result=await session.single(options.project,model,text);
    }
  }catch(error){
    if(error.draftMessage)fail(error.code,error.draftMessage,'Review the active policy before drafting.');
    if(error.code==='POLICY_PROVIDER_CONFIG')usage(error.message,DRAFT_HELP);
    if(error.code==='POLICY_PROVIDER_AUTH'||error.code==='POLICY_PROVIDER_UNAVAILABLE')
      fail(error.code,error.message,'Check the provider, model ID, credentials and endpoint. No fallback was attempted.');
    if(error.code==='WORKFLOW_MODEL_UNAVAILABLE')
      fail('POLICY_MODEL_UNAVAILABLE','Local Ollama did not finish the request.','Start Ollama and choose an installed model from ollama list. See docs/policy-drafts.md.');
    if(['WORKFLOW_MODEL_RESPONSE','WORKFLOW_MODEL_INVALID','POLICY_MODEL_UNCLEAR','POLICY_COMPILE_INVALID',
      'POLICY_CONVERSATION_INVALID','POLICY_CONVERSATION_FAILED'].includes(error.code))
      fail('POLICY_MODEL_UNCLEAR','No validated file policy could be drafted.',error.policyFeedback ||
        (error.code==='POLICY_COMPILE_INVALID' ? error.message : 'Check the current policy and name one allowed file operation. Run secvelope policy --help.'));
    if(error.code==='POLICY_CONVERSATION_STALE')
      fail(error.code,'The project changed during this session.','Review the baseline with secvelope policy check and start a fresh chat.');
    throw error;
  }
  if(!result)return;
  if(options.reviewNow)return draftCommand(options, result);
  if(options.json)output(options,result);
  else console.log(describeDraft(result));
}

async function draftCommand(options, translated) {
  if(!translated && (options.provider||options.localModel||options.sub==='chat'))return modelDraftCommand(options);
  const {manageDraft} = require('../lib/policy-draft.cjs');
  const operation = options.sub === 'compile' ? 'draft' : options.sub;
  const input = operation === 'draft' ? await draftInput(options) : undefined;
  if (operation === 'draft' && (!input.trim() || Buffer.byteLength(input) > 4096))
    usage('Enter a short project permission request.','Run secvelope policy --help for examples.');
  let refused = false;
  try {
    let expected;
    if (options.reviewNow) {
      const draft = translated || await manageDraft(options.project, 'draft', input);
      expected = { digest: draft.digest };
      for (const step of ['audit', 'simulate']) {
        const result = await manageDraft(options.project, step, undefined, undefined, expected);
        if (step === 'audit' || !result.passed) console.log(describeDraft(result, true));
        if (!result.passed) { process.exitCode = 1; return; }
      }
    }
    const report = await manageDraft(options.project, options.reviewNow ? 'apply' : operation, input, async review => {
      refused = await needsHuman('policy apply', options, review);
      return !refused;
    }, expected);
    if (refused) return;
    if (options.json) output(options, report);
    else console.log(describeDraft(report));
    if (report.passed === false) process.exitCode = 1;
  } catch (error) {
    if (refused) return;
    if (error.code === 'POLICY_COMPILE_INVALID')
      fail(error.code, error.message, 'Run secvelope policy --help for a supported example. No policy was applied.');
    if (error.draftMessage)
      fail(error.code || 'E_STATE', error.draftMessage, 'Use secvelope policy show to inspect a draft or secvelope policy draft to start again.');
    if (error.code === 'ENOENT')
      fail('E_STATE','No usable policy draft was found.','Run secvelope policy draft in an initialised project.');
    throw error;
  }
}

function prepareWorkflowOutput(options) {
  // Keep Node 22's SQLite experimental notice out of JSON diagnostics. Restore
  // all warning handling immediately after synchronous built-in module loading.
  if(options.json){
    const emit=process.emitWarning;
    try {
      process.emitWarning=function(message,type,...rest){
        if(type==='ExperimentalWarning'&&typeof message==='string'&&message.startsWith('SQLite is an experimental feature'))return;
        return emit.call(this,message,type,...rest);
      };
      require('node:sqlite');
    } finally { process.emitWarning=emit; }
  }
}

function readWorkflowBundle(file) {
  const input=workflowInput(file,'bundle');
  try { return require('../lib/workflow-bundle.cjs').validateBundle(input); }
  catch { fail('WORKFLOW_BUNDLE_INVALID','The saved machine, state policies or digest did not validate.','Review the original catalogue and generate a fresh bundle.'); }
}

async function workflowCommand(options) {
  if(options.sub==='draft')return workflowPreview(options);
  const workflow=require('../lib/workflow.cjs');
  const input=options.policyFile?workflowInput(options.policyFile,options.sub):undefined;
  prepareWorkflowOutput(options);
  if(options.bundleFile){
    const bundle=readWorkflowBundle(options.bundleFile);
    const result=require('../lib/workflow-simulation.cjs').simulateBundle(bundle);
    if(options.json)output(options,result);
    else {
      console.log('Offline bundle simulation · synthetic grants only · no workflow activated');
      for(const row of result.rows)console.log(row.decision.toUpperCase(),row.actor,row.action,row.code);
      console.log(result.passed?'PASS · Review the base policy before use.':'FAIL · Review the unexpected decisions.');
    }
    if(!result.passed)process.exitCode=1;
    return;
  }
  let refused=false;
  try {
    if(['guide','run'].includes(options.sub))return await require('../lib/guided/command.cjs').execute(options,async (command,text)=>{
      refused=await needsHuman(command,options,text);
      return !refused;
    });
    if(options.workflow){
      const cut=options.expectedCut!==undefined?expectedCutFromFile(options.expectedCut,true):undefined;
      const report=await workflow.trust(options.project,cut,require('../lib/guided/ledger.cjs').observations);
      if(options.json)output(options,report);
      else console.log(workflowTrustText(report,cut));
      if(!report.verified)process.exitCode=1;
      return;
    }
    const report=await workflow.manage(options.project,options.sub,input,async review=>{
      refused=await needsHuman('workflow '+options.sub,options,review);
      return !refused;
    });
    if(refused)return;
    if(options.json)output(options,report);
    else {
      console.log(workflow.describe(report));
      if(report.rows)console.log('This offline replay ran no external actions.');
      if(report.passed===false)console.log('Review the failed steps before continuing.');
      else if(report.active)console.log('Only integrated hosts enforce this workflow. Review its decisions with secvelope trust-view --workflow.');
      else {
        const next=new Map([['draft','confirm'],['reviewed','audit'],['audited','simulate'],['tested','enforce']]).get(report.stage);
        if(next)console.log('Next, run secvelope workflow '+next+'.');
      }
    }
    if(report.passed===false)process.exitCode=1;
  } catch(error){
    if(refused)return; // The terminal gate has already printed the refusal and set exit 3.
    if(error.code==='OUTSIDE_CEILING')
      fail(error.code,'This workflow needs a tool outside the reviewed project policy.',
        'Review the exact MCP tool names in .secvelope/policy.json and run secvelope policy accept in a terminal before planning again.');
    if(error.workflowMessage)fail('E_STATE',error.workflowMessage,'Run secvelope workflow --help to review the stages.');
    if(error.code==='ENOENT')fail('E_STATE','The workflow or its history is missing.', 'Check the project and run secvelope workflow plan --policy SPEC.json to start a new workflow.');
    if(!error.code)usage('The workflow could not be evaluated.', 'Review the specification and trace with secvelope workflow --help.');
    throw error;
  }
}
function workflowTrustText(report,cut) {
  const lines=[report.verified?'Workflow history verified.':'Workflow verification failed. Hold dispatch.'];
  if(report.verified){
    const {active,stats}=report;
    lines.push(cut?'The supplied checkpoint matched.':'Local verification only. No checkpoint was supplied.',
      active?'Active workflow v'+active.version+'  '+active.digest:'No active workflow.',
      'Offline audit replay recorded '+stats.audit+' decisions. '+stats.wouldBlock+' would have been blocked.',
      'The workflow gate allowed '+stats.allowed+' and blocked '+stats.blocked+'.');
  }
  if(report.sample)lines.push(require('../lib/guided/command.cjs').describe(report.sample));
  if(report.pendingReceipts)lines.push('Pending signed receipts: '+report.pendingReceipts+'.');
  lines.push('Replay runs no external actions. Signed decisions cannot prove execution or its outcome.');
  return lines.join('\n');
}
function privateJson(file) {
  const st=fs.lstatSync(file);
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||!privateFs.privateAccess(st)||st.size>65536) fail('E_STATE','The connection file .secvelope/remote.json is not a regular file owned by you with mode 0600.','Remove .secvelope/remote.json and run secvelope connect again.');
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try {const opened=fs.fstatSync(fd);if(st.dev!==opened.dev||st.ino!==opened.ino)fail('E_STATE','The connection file .secvelope/remote.json changed while Secvelope was reading it.','Retry; if a secvelope connect is running, let it finish first.');const raw=readBounded(fd,65536);try{return JSON.parse(raw);}catch{fail('E_STATE','The connection file .secvelope/remote.json is not valid JSON.','Remove .secvelope/remote.json and run secvelope connect again.');}}
  finally {fs.closeSync(fd);}
}
// The refusal a launch hit, with what the CLI knows and the kernel module
// does not: the command given, and why the project directory cannot be
// shared (so the message names the one reason that applies).
// For npx, only the first non-option argument (the tool) is kept, and
// kernel-messages.cjs quotes it only when it is a plain package name.
function enrichKernelRefusal(error,{project,command,args,stderrTail}){
  if(!error||typeof error.code!=='string')return;
  const detail=error.detail&&typeof error.detail==='object'?{...error.detail}:{};
  if(error.code==='KERNEL_NAMED_RUNTIME_REQUIRED'&&detail.command===undefined)detail.command=String(command).slice(0,80);
  if(error.code==='KERNEL_NAMED_RUNTIME_REQUIRED'&&detail.tool===undefined&&path.basename(String(command)).toLowerCase()==='npx'&&Array.isArray(args)){
    const tool=args.find(value=>typeof value==='string'&&!value.startsWith('-'));
    if(tool)detail.tool=tool.slice(0,80);
  }
  if(error.code==='KERNEL_ENFORCEMENT_NOT_ESTABLISHED'&&typeof stderrTail==='string'&&stderrTail)detail.runtimeError=stderrTail.slice(-2048);
  if(error.code==='KERNEL_SHARED_HOME_PROJECT_REQUIRED'&&detail.reason===undefined)Object.assign(detail,sharedHomeDetail(project));
  if(Object.keys(detail).length)error.detail=detail;
}
// The code a refused run is recorded under: the error's own code when it has the refusal-code shape, else E_SECVELOPE.
function refusalCode(error){return typeof error.code==='string'&&/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code)?error.code:'E_SECVELOPE';}
function recordRefusedRun(directory,{runId,policySource,policySha256},error){
  const code=refusalCode(error);
  const described=describeError(code,error.detail);
  const report={at:new Date().toISOString(),runId,policySource,policySha256,exitCode:null,signal:null,stopped:null,
    refused:{code,message:error.publicMessage||described.message,next:error.publicNext||described.next}};
  try{publishPrivate(path.join(directory,`${runId}.json`),report);}catch{/* the refusal itself is still reported */}
}
function publishPrivate(file,value) {
  let original=null;
  if(fs.existsSync(file)){privateJson(file);const beforeFile=fs.lstatSync(file);const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{const opened=fs.fstatSync(fd);if(beforeFile.dev!==opened.dev||beforeFile.ino!==opened.ino)fail('E_STATE','The connection file .secvelope/remote.json changed while Secvelope was reading it.','Retry; if a secvelope connect is running, let it finish first.');original={stat:opened,bytes:Buffer.from(readBounded(fd,65536))};}finally{fs.closeSync(fd);}}
  const directory=path.dirname(file);const before=fs.lstatSync(directory);
  if(!before.isDirectory()||before.isSymbolicLink()||!privateFs.privateAccess(before))fail('E_STATE','The directory Secvelope writes into (.secvelope or .secvelope/runs) is not a private directory owned by you (mode 0700).','Restore its owner and mode 0700 (chmod 700 .secvelope .secvelope/runs), then retry.');
  const temporary=path.join(directory,`.publish-${crypto.randomBytes(12).toString('hex')}`);
  const fd=fs.openSync(temporary,'wx',0o600);
  try {fs.writeFileSync(fd,JSON.stringify(value)+'\n');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  try {const after=fs.lstatSync(directory);if(before.dev!==after.dev||before.ino!==after.ino)fail('E_STATE','The directory Secvelope was writing into was replaced during the write; nothing was published.','Retry, and make sure no other program is changing .secvelope.');if(original){privateJson(file);const current=fs.lstatSync(file);if(current.dev!==original.stat.dev||current.ino!==original.stat.ino||!fs.readFileSync(file).equals(original.bytes))fail('E_STATE_CONFLICT');}else if(fs.existsSync(file))fail('E_STATE_CONFLICT');fs.renameSync(temporary,file);privateFs.syncDirectory(directory);}
  finally {if(fs.existsSync(temporary))fs.unlinkSync(temporary);}
}
// secvelope init --for-image, last step: stops the service the way secvelope stop does and confirms .secvelope
// holds nothing that names a running process (runtime.json with its token, service.lock, policy.lock, the
// receipt writer lock), so it can be baked into a container image. The receipt store needs no step of its
// own: every commit is complete on disk when it is acknowledged, and a stopped service holds no lock.
async function sealForImage(project){
  try{await service.stopService(project);}catch(error){if(error.code!=='SECVELOPE_SERVICE_NOT_RUNNING')throw error;}
  const loaded=await state.loadState(project);
  const left=['runtime.json','service.lock','policy.lock'].filter(name=>fs.existsSync(path.join(loaded.stateDir,name)));
  if(fs.existsSync(path.join(loaded.storeDir,'.receipt-writer.lock')))left.push('store/.receipt-writer.lock');
  if(left.length)fail('E_STATE',`.secvelope still holds ${left.join(', ')} after the service stopped, so it is not ready to be baked into an image.`,'Make sure no other secvelope process uses this project, then run secvelope init --for-image again.');
  return {service:'stopped',forImage:true};
}
// deadlineMs bounds the whole start; probeTimeoutMs bounds each health probe (the hook gate passes tighter values).
// A running service of another build (an upgrade, a git pull or an edit since it started) is stopped as
// secvelope stop does and replaced, once per call, under the rule in service.replacement: a service that
// reports no build is replaced at once, one of another build only once it has been ready for 2 seconds
// (SECVELOPE_SERVICE_BUILD_BUSY before that), and a fresh service that still reports another build ends
// the call with SECVELOPE_SERVICE_BUILD_MISMATCH.
async function ensureService(project,{deadlineMs=8000,probeTimeoutMs=2000}={}) {
  const own=buildId();
  const probe=left=>service.requestService(project,'/health',{timeoutMs:Math.max(100,Math.min(probeTimeoutMs,left))});
  let running=null;
  try {running=await probe(probeTimeoutMs);}catch{}
  if(running){
    const verdict=service.replacement(running,own);
    if(verdict==='keep')return;
    if(verdict==='busy')fail('SECVELOPE_SERVICE_BUILD_BUSY');
    // A stop that fails leaves the old service answering; the probes below then report the mismatch.
    try{await service.stopService(project,{bootId:running.bootId,deadlineMs});}catch{}
  }
  const loaded=await state.loadState(project);
  const logFile=path.join(loaded.stateDir,'service.log');
  const logFd=fs.openSync(logFile,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_APPEND|fs.constants.O_NOFOLLOW,0o600);
  const logStat=fs.fstatSync(logFd);
  if(!logStat.isFile()||logStat.nlink!==1||!privateFs.privateAccess(logStat)){fs.closeSync(logFd);fail('E_STATE','The service log .secvelope/service.log is not a regular file owned by you with mode 0600.','Remove .secvelope/service.log, then run secvelope init again.');}
  // With --disable-sigusr1 where Node supports it: this process holds the receipt signing key (service.nodeArgv).
  const child=spawn(process.execPath,service.nodeArgv(__filename,['serve','--project',project]),{detached:true,stdio:['ignore',logFd,logFd]});
  fs.closeSync(logFd);let startupError,exited=false,exitedAt=0;child.once('error',e=>{startupError=e;});const closed=new Promise(resolve=>child.once('close',()=>{exited=true;exitedAt=Date.now();resolve();}));child.unref();
  const deadline=Date.now()+deadlineMs;let wait=100;
  while(Date.now()<deadline) {
    if(startupError)break;
    // A child that exits because another caller's service won the lock is not a failure: keep probing for that service.
    if(exited&&Date.now()-exitedAt>3000)break;
    let ready=null;
    try {ready=await probe(deadline-Date.now());}catch{}
    // One restart per call: a service of another build answering now (another client's start won) is not replaced again.
    if(ready){if(service.replacement(ready,own)!=='keep')fail('SECVELOPE_SERVICE_BUILD_MISMATCH');return;}
    // Back off rather than poll every 100 ms: the service's first /health answer pays one full
    // readiness check (proportional to the open receipt segment); later polls are cheap.
    await new Promise(resolve=>setTimeout(resolve,Math.max(0,Math.min(wait,deadline-Date.now()))));
    wait=Math.min(wait*2,1000);
  }
  // The sentence states what actually happened: the start failed, the service exited, or the whole deadline passed.
  const message=startupError?'The local Secvelope service could not be started.':exited?'The local Secvelope service exited before it became ready.':
    `The local Secvelope service did not become ready within ${Number((deadlineMs/1000).toFixed(1))} seconds.`;
  if(child.pid&&!exited){child.kill('SIGTERM');await Promise.race([closed,new Promise(resolve=>setTimeout(resolve,1000))]);if(!exited){child.kill('SIGKILL');await Promise.race([closed,new Promise(resolve=>setTimeout(resolve,1000))]);}}
  fail('E_SERVICE_START',message);
}
// secvelope mcp proxy --server NAME --project DIR: the stdio gateway an MCP client starts for a protected
// server. The upstream is the recorded entry with its Keychain secrets (lib/mcp-config.cjs), started
// in this process's environment as the client would have started it; every tools/call is checked by
// this project's gate service (lib/mcp-proxy.cjs). Nothing but protocol frames is written to stdout.
async function runMcpProxy(argv){
  const say=text=>{try{process.stderr.write(`${text}\n`);}catch{/* the log is best effort */}};
  const given=new Map();
  for(let index=0;index<argv.length;index+=2){
    const name=argv.at(index),value=argv.at(index+1);
    if(!['--server','--project'].includes(name)||given.has(name)||typeof value!=='string'||value===''||value.startsWith('--')){
      say('x secvelope mcp proxy takes exactly --server NAME and --project DIR (it is started by your MCP client)');
      say('next: Run secvelope mcp protect NAME to write the entry that starts it.');
      process.exitCode=2;return;
    }
    given.set(name,value);
  }
  if(!given.has('--server')||!given.has('--project')){
    say('x secvelope mcp proxy needs --server NAME and --project DIR (it is started by your MCP client)');
    say('next: Run secvelope mcp protect NAME to write the entry that starts it.');
    process.exitCode=2;return;
  }
  const serverName=given.get('--server');
  let root,upstream,pin;
  try{
    root=fs.realpathSync(path.resolve(given.get('--project')));
    // The recorded upstream at its version pin; the proxy verifies the pin before the server starts.
    ({upstream,pin}=mcpConfig.proxyStart(serverName,root,{env:process.env}));
  }catch(error){
    if(error.code==='ENOENT'||error.code==='ENOTDIR'){
      say('x secvelope mcp proxy: the project folder this server entry names does not exist (SECVELOPE_MCP_NOT_INITIALIZED)');
      say('next: Run secvelope mcp list in the project folder, and secvelope mcp protect NAME again if the project moved.');
      process.exitCode=1;return;
    }
    const code=typeof error.code==='string'&&/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code)?error.code:'E_SECVELOPE';
    const described=describeError(code,error.detail);
    say(`x secvelope mcp proxy: ${String(error.publicMessage||described.message).replace(/\.$/,'')} (${code})`);
    say(`next: ${error.publicNext||described.next||'Run secvelope mcp list in a terminal.'}`);
    process.exitCode=1;return;
  }
  const code=await mcpProxy.runProxy({serverName,projectRoot:root,upstream,ensureService,pin});
  // Everything written to the client is flushed before the process ends.
  await new Promise(resolve=>{try{process.stdout.write('',resolve);}catch{resolve();}});
  process.exit(code);
}
// Answers one synthetic hook call for `secvelope test`, with the same stdin
// shape and env a real hook invocation carries (plus CLAUDE_PROJECT_DIR and
// cwd). It runs in this CLI's own environment: the env block of the project
// settings is not applied (secvelope test fails the check when that block sets
// a node-affecting key).
// `installedCommand` is non-null only when selftest.cjs has vetted it as
// byte-identical to what claudeHook.hookCommand writes for this project (see
// answerPlan there): only then is it run through /bin/sh as Claude Code would
// (exercising the pinned node path and the real quoting). A missing, stale or
// tampered entry is never executed: null runs this CLI's own gate handler.
// The result says which path was taken (via), so the report can say so.
function hookAnswer(project,payload,installedCommand) {
  return new Promise((resolve,reject)=>{
    const started=Date.now();
    const via=typeof installedCommand==='string'&&installedCommand?'installed':'cli-handler';
    const child=via==='installed'
      ?spawn(claudeHook.hookShell(),['-c',installedCommand],{cwd:project,env:{...process.env,CLAUDE_PROJECT_DIR:project},stdio:['pipe','pipe','pipe']})
      :spawn(process.execPath,service.nodeArgv(__filename,['gate','--agent','claude','--project',project]),
        {cwd:project,env:{...process.env,CLAUDE_PROJECT_DIR:project},stdio:['pipe','pipe','pipe']});
    let stdout='',stderr='';
    const timer=setTimeout(()=>{child.kill('SIGKILL');reject(new Error('HOOK_ANSWER_TIMEOUT'));},15000);
    child.stdout.on('data',data=>{stdout+=data;});
    child.stderr.on('data',data=>{stderr+=data;});
    child.stdin.on('error',()=>{});
    child.once('error',error=>{clearTimeout(timer);reject(error);});
    child.once('close',code=>{clearTimeout(timer);resolve({code,stdout,stderr,ms:Date.now()-started,via});});
    child.stdin.end(JSON.stringify(payload));
  });
}
const RUN_ID_PREFIX=/^[0-9a-f]{6,32}$/, SESSION_ID_GRAMMAR=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function resolveRunOrSession(loaded,id,decisions,gateHistoryError) {
  if(RUN_ID_PREFIX.test(id)){
    const all=runsLib.listRuns(loaded.stateDir,{limit:Infinity});
    const matches=all.filter(run=>run.runId.startsWith(id));
    if(matches.length===1)return{kind:'run',runId:matches.at(0).runId};
    if(matches.length>1)fail('E_RUN_ID_AMBIGUOUS',`More than one kernel run matches ${id}: ${matches.map(m=>m.runId).join(', ')}.`,'Give more of the run id; secvelope runs lists the full ids.');
  }
  if(SESSION_ID_GRAMMAR.test(id)){
    if(decisions.some(record=>record.sessionId===id))return{kind:'session',sessionId:id};
    // A gate-history read failure, not "no such session", is the real cause
    // when decisions could not be read at all: naming the wrong one sends
    // someone chasing a typo that was never the problem.
    if(gateHistoryError)fail('RECEIPT_UNAVAILABLE',`gate history unavailable (${gateHistoryError}); ${id} could not be checked against it.`,'Run secvelope doctor, then try again.');
    fail('E_RUN_NOT_FOUND',`No run or gate session matches ${id}.`,'List them with secvelope runs.');
  }
  usage(`${wordName(id)||'That'} is not a run id or session id.`,'secvelope runs show <run id prefix | session id> [--project DIR] [--json]');
}
function runJsonView(view) {
  const home=os.homedir();
  let report=view.report;
  // report.kernel.reportPath is a host-local launch artifact under
  // ~/.secvelope/native/; the JSON view never prints an absolute home path.
  if(report&&report.kernel&&typeof report.kernel.reportPath==='string'){
    const reportPath=report.kernel.reportPath.startsWith(home)?`~${report.kernel.reportPath.slice(home.length)}`:report.kernel.reportPath;
    report={...report,kernel:{...report.kernel,reportPath}};
  }
  return {kind:'kernel-run',runId:view.runId,report,ruleset:view.ruleset,events:view.events,
    inferredKernelBlocks:view.inferredKernelBlocks,deniedPathsObservable:false,note:view.note,gate:view.gate};
}
// A path as one shell word: plain paths as they are, anything else single-quoted.
function shellWord(value){return /^[A-Za-z0-9_@%+=:,./-]+$/.test(value)?value:claudeHook.quote(value);}
function cwdIs(project){try{return fs.realpathSync(process.cwd())===project;}catch{return false;}}
// The one-line offline check init prints under the first-block proof: the cut hint names the proof
// receipt's place in the stream, so it passes while that exact signed record is still there.
function verifyCommandFor(project,cutFile){
  if(cwdIs(project))return `secvelope verify --expected-cut ${shellWord(path.relative(project,cutFile))}`;
  return `secvelope verify --project ${shellWord(project)} --expected-cut ${shellWord(cutFile)}`;
}
// One line typed at the terminal (the prompt goes to stderr so --json stdout stays one object).
// secvelope remove's typed confirmation: null when the terminal closes without an answer (the mcp
// verbs use askLine above, which answers '' instead).
function askTypedLine(prompt){
  return new Promise(resolve=>{
    const rl=readline.createInterface({input:process.stdin,output:process.stderr,terminal:true});
    let answered=false;
    rl.question(prompt,answer=>{answered=true;rl.close();resolve(answer.trim());});
    rl.once('close',()=>{if(!answered)resolve(null);});
  });
}
function removeRefusal(options,code){
  const {message,next}=describeError(code);
  if(options.json)console.error(JSON.stringify({error:code,message,next}));else console.error(`x ${message}\nnext: ${next}`);
  process.exitCode=1;
}
// The receipt history as a tarball: config, policy and the whole store (and reports, which hold cut
// hints), never the service log, runtime records, locks or remote.json. Extracted into a folder,
// `secvelope verify --project FOLDER` checks it offline. secvelope verify loads the store as written,
// signing key included, so the archive holds that key: it is written OUTSIDE the project (a project
// folder is routinely committed, and a leaked key forges receipts), to ~/.secvelope/archive (0700),
// as <project>-<time>.tar.gz (0600).
const ARCHIVE_FILES=['config.json','policy.json','policy-accepted.json'];
function archiveFolder(project,home=os.homedir()){
  const dir=path.join(home,'.secvelope','archive');
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const real=fs.realpathSync(dir),info=fs.lstatSync(real);
  const relative=path.relative(project,real);
  if(!info.isDirectory()||(typeof process.getuid==='function'&&info.uid!==process.getuid())||relative===''||(!relative.startsWith('..')&&!path.isAbsolute(relative)))fail('E_REMOVE_ARCHIVE');
  fs.chmodSync(real,0o700);
  return real;
}
function archiveReceipts(project){
  const stamp=new Date().toISOString().replace(/[-:]/g,'').replace(/\.\d+Z$/,'Z');
  const label=path.basename(project).replace(/[^A-Za-z0-9._-]+/g,'-').replace(/^[.-]+/,'')||'project';
  const file=path.join(archiveFolder(project),`${label}-${stamp}.tar.gz`);
  const members=['.secvelope',...ARCHIVE_FILES.map(name=>`.secvelope/${name}`).filter(rel=>fs.existsSync(path.join(project,rel)))];
  const walk=rel=>{members.push(rel);const full=path.join(project,rel);if(fs.lstatSync(full).isDirectory())for(const name of fs.readdirSync(full).sort())walk(`${rel}/${name}`);};
  walk('.secvelope/store');
  if(fs.existsSync(path.join(project,'.secvelope','reports')))walk('.secvelope/reports');
  const fd=fs.openSync(file,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
  try{execFileSync('tar',['--no-recursion','-czf','-','-C',project,'-T','-'],{input:members.join('\n')+'\n',stdio:['pipe',fd,'pipe']});fs.fsyncSync(fd);}
  catch{fs.closeSync(fd);fs.rmSync(file,{force:true});fail('E_REMOVE_ARCHIVE');}
  fs.closeSync(fd);
  return file;
}
// The archive is extracted into a private temporary folder and verified there before anything is deleted.
async function verifyArchive(file){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'secvelope-archive-check-'));
  try{
    execFileSync('tar',['-xzf',file,'-C',dir],{stdio:['ignore','ignore','pipe']});
    return await state.verifySegments(await state.loadState(dir,{allowMoved:true}));
  }catch{return{valid:false};}
  finally{fs.rmSync(dir,{recursive:true,force:true});}
}
function gitTracked(project){
  try{return execFileSync('git',['-C',project,'ls-files','-z','--','.secvelope'],{stdio:['ignore','pipe','ignore'],encoding:'utf8'}).split('\0').filter(Boolean);}
  catch{return[];}
}
// secvelope remove [--purge]: takes Secvelope off this project in one step. It loosens protection, so
// only a person at a terminal runs it (stdin and stdout both a TTY), never an agent's tool call or a
// script. --purge also deletes .secvelope, after its receipts are archived and the archive verified,
// and only once the project folder's name is typed.
// TODO(mcp restore): MCP entries rewritten by `secvelope mcp protect` are not restored here yet.
async function removeCommand(options){
  // remove takes Secvelope off the project: only a person at a terminal, outside any coding agent, runs it.
  if(await needsHuman(options.purge?'remove --purge':'remove',options))return;
  const project=claudeHook.assertProjectScope(options.project);
  const stateDir=path.join(project,'.secvelope');
  const hasState=fs.existsSync(stateDir);
  const name=path.basename(project);
  if(options.purge&&hasState){
    const typed=await askTypedLine(`secvelope remove --purge deletes .secvelope after archiving its receipts. Type the project folder name (${name}) to continue: `);
    if(typed!==name)return removeRefusal(options,'E_REMOVE_CONFIRM');
  }
  const lines=[],report={project,hooks:null,mcp:[],service:null,deleted:[],receipts:null,archive:null,purged:false,leftBehind:[]};
  const nexts=[];
  const hook=claudeHook.removeHook({project});
  report.hooks=hook.action;
  lines.push(['ok',hook.action==='removed'?`hooks       removed Secvelope's PreToolUse, SessionStart and Stop entries from ${hook.file}; other settings kept`:`hooks       no Secvelope hook in ${hook.file}`]);
  // Entries Secvelope did not write (in .claude/settings.json, or the managed settings) are named, never edited.
  let shared=false;try{shared=claudeHook.inspect(project,{binPath:__filename}).files.includes('.claude/settings.json');}catch{/* the local file was handled above */}
  if(shared){lines.push(['x','hooks       .claude/settings.json still has Secvelope hook entries (not written by secvelope hook claude)']);nexts.push('remove the Secvelope entries from .claude/settings.json by hand');report.leftBehind.push('.claude/settings.json hook entries');}
  const managedView=managedSettings.inspectManaged({project});
  if(managedView.secvelopeHook){lines.push(['!',`managed     ${managedView.file} still holds a Secvelope hook for this project; an admin removes it`]);report.leftBehind.push('managed settings hook entries');}
  // Each MCP server routed through the gateway gets its recorded client entry back (lib/mcp-config.cjs,
  // the same restore as secvelope mcp unprotect, asking the same questions about secrets).
  let mcpKept=false;
  if(hasState){
    const restored=await mcpConfig.restoreAll({project,home:os.homedir(),env:process.env,io:{interactive:true,confirm:question=>askYesNo(question)}});
    report.mcp=restored.servers;
    for(const item of restored.lines){
      lines.push([item.level,`mcp         ${item.text}`]);
      if(item.level==='x'){mcpKept=true;if(item.next)nexts.push(item.next);}
    }
    if(mcpKept)report.leftBehind.push('.secvelope/mcp records');
  }
  let stopped=true;
  if(!hasState)report.service='not-running';
  else{
    try{const result=await service.stopService(project);report.service=result.stale?'stale-cleared':'stopped';lines.push(['ok','service     stopped']);}
    catch(error){
      if(error.code==='SECVELOPE_SERVICE_NOT_RUNNING'){report.service='not-running';lines.push(['ok','service     not running']);}
      else{stopped=false;report.service='still-running';lines.push(['x',`service     could not be stopped (${refusalCode(error)})`]);nexts.push('run secvelope stop, then secvelope remove again');}
    }
  }
  // A connected project tells its control plane it was removed (lib/remote.cjs offboard, the helper
  // disconnect uses): the "removed" event first, then remote.json and the Keychain credential go, whatever
  // the event's outcome. After the service stopped, so no sync starts against a connection being removed.
  if(hasState){
    let off=null;
    try{off=await remote.offboard(project,'removed',{keychain:keychainOptions()});}
    catch(error){report.connection={removed:false,error:refusalCode(error)};lines.push(['x',`connection  .secvelope/remote.json could not be removed (${refusalCode(error)})`]);nexts.push('run secvelope disconnect, then secvelope remove again');report.leftBehind.push('.secvelope/remote.json');}
    if(off){
      report.connection={removed:off.removed,credential:off.credential,lifecycle:off.lifecycle};
      if(off.removed){
        lines.push(['ok','connection  removed .secvelope/remote.json; decisions from this project are no longer uploaded']);
        if(off.credential==='left'){lines.push(['!','credential  the agent credential could not be deleted from the macOS Keychain; delete the secvelope.remote item in Keychain Access']);report.leftBehind.push('Keychain credential');}
        else lines.push(['ok',`credential  ${off.credential==='deleted'?'deleted the agent credential from the macOS Keychain':'no agent credential was left in the macOS Keychain'}`]);
        lines.push(off.lifecycle.state==='committed'?['ok','upload      the "removed" event was committed']
          :['!',`upload      the "removed" event was not recorded (${off.lifecycle.error||'not committed'}); the connection was removed anyway`]);
      }
    }
  }
  // The denial journal (concrete targets of recent denials) and the session tally go with the hook; the
  // signed receipts stay. Only after the service stopped, since it writes both as it signs.
  if(hasState&&stopped&&!options.purge){
    const files=[service.journalFile(stateDir),path.join(stateDir,state.TALLY),path.join(stateDir,state.TALLY_SHOWN)].filter(file=>fs.existsSync(file));
    for(const file of files)fs.rmSync(file,{force:true});
    report.deleted=files.map(file=>path.relative(stateDir,file));
    lines.push(['ok',`journal     ${files.length?`deleted ${files.map(file=>path.basename(file)).join(', ')} (the denial journal and the session tally); the signed receipts are kept`:'no denial journal or session tally to delete'}`]);
  }
  const tracked=hasState?gitTracked(project):[];
  if(!hasState)lines.push(['ok','receipts    no .secvelope here, so there is no receipt history to keep']);
  else{
    let live;
    try{live=await state.verifySegments(await state.loadState(project,{allowMoved:true}));}catch(error){live={valid:false,errorCode:refusalCode(error)};}
    report.receipts={store:'.secvelope/store',valid:live.valid===true,recordCount:Number.isSafeInteger(live.recordCount)?live.recordCount:null};
    const hint=`secvelope verify${cwdIs(project)?'':` --project ${shellWord(project)}`}`;
    if(!options.purge){
      lines.push(live.valid?['ok',`receipts    kept in .secvelope/store: ${live.recordCount} signed decisions · verify offline: ${hint}`]
        :['!',`receipts    kept in .secvelope/store, but they did not verify (${live.errorCode||'SECVELOPE_RECEIPTS_INVALID'}); keep the folder unchanged as evidence`]);
      lines.push(['!','left        .secvelope/ (policy, signed receipts, service log); secvelope remove --purge deletes it after archiving the receipts']);
      report.leftBehind.push('.secvelope');
      if(tracked.length)lines.push(['!',`left        tracked by git: ${tracked.join(', ')}`]);
    }else if(!stopped){
      lines.push(['x','purge       .secvelope was not deleted: the service is still running']);
      report.leftBehind.push('.secvelope');
    }else if(mcpKept){
      lines.push(['x','purge       .secvelope was not deleted: it holds the record of an MCP server that was not restored']);
      report.leftBehind.push('.secvelope');
    }else if(!live.valid){
      lines.push(['x',`purge       .secvelope was not deleted: its receipts do not verify (${live.errorCode||'SECVELOPE_RECEIPTS_INVALID'}), so they are kept unchanged as evidence`]);
      nexts.push('run secvelope verify to see where the history breaks; move .secvelope aside yourself if you still want it gone');
      report.leftBehind.push('.secvelope');
    }else{
      let archive=null,checked={valid:false};
      try{archive=archiveReceipts(project);checked=await verifyArchive(archive);}catch{/* reported below */}
      if(!archive||!checked.valid||checked.recordCount!==live.recordCount){
        if(archive)fs.rmSync(archive,{force:true});
        lines.push(['x','purge       .secvelope was not deleted: the receipt archive could not be written or did not verify']);
        nexts.push(describeError('E_REMOVE_ARCHIVE').next);
        report.leftBehind.push('.secvelope');
      }else{
        fs.rmSync(stateDir,{recursive:true});
        report.purged=true;
        report.archive={file:archive,recordCount:checked.recordCount,verified:true,holdsSigningKey:true,outsideProject:true};
        lines.push(['ok',`archive     ${archive}: ${checked.recordCount} signed decisions, verified before .secvelope was deleted`]);
        lines.push(['ok',`verify      d=$(mktemp -d) && tar -xzf ${shellWord(archive)} -C "$d" && secvelope verify --project "$d"`]);
        lines.push(['!','archive     it holds the receipt signing key (secvelope verify needs the store as written), so it is kept outside the project, private (0600): never copy it into a repository']);
        lines.push(['ok','purge       .secvelope deleted']);
        if(tracked.length)lines.push(['!',`git         ${tracked.join(', ')} ${tracked.length===1?'was':'were'} tracked by git; the deletion shows in git status`]);
      }
    }
  }
  const failed=lines.some(([kind])=>kind==='x');
  const next=failed?nexts.join('; ')||'fix the line marked x, then run secvelope remove again'
    :`restart any Claude Code session open in this project (a running session keeps the hook it loaded)${report.purged||!hasState?'':'; secvelope remove --purge also deletes .secvelope'}`;
  if(options.json)output(options,{...report,ok:!failed,next});else console.log(human.removeSummary({lines,next},{color:human.useColor(process.stdout,process.env)}));
  if(failed)process.exitCode=1;
}
// Observed liveness for init and status: the newest decision in the signed receipts from a real Claude
// Code session (lib/agent-hooks.cjs liveDecision). A history that cannot be read is reported as unknown.
async function observedLiveness(loaded){
  try{const read=await runsLib.readGateDecisions(loaded);return liveDecision({records:read.records,scope:read.scope});}
  catch(error){return liveDecision({error:refusalCode(error)});}
}
// secvelope status: the connection as the saved file and the uploader's checkpoint describe it (no network,
// no Keychain read). The row itself is drawn by human.connectionRow.
async function connectionStatus(loaded){
  // A file that is not private or not JSON is refused as before, without echoing it; a readable file of
  // another shape (an older secvelope connect wrote it) is reported, not fatal.
  const file=path.join(loaded.project,'.secvelope','remote.json');
  if(fs.existsSync(file))privateJson(file);
  let conn;
  try{conn=remote.loadConnectionFile(loaded.project);}catch(error){return {mode:'invalid',error:refusalCode(error)};}
  if(!conn)return {mode:'local'};
  return {mode:'remote',url:conn.url,host:remote.connectionHost(conn),tenant:conn.tenant,agentId:conn.agentId,
    developer:conn.developer,device:conn.device,project:conn.project,connectedAt:conn.connectedAt,credential:conn.credential,
    upload:await uploadLib.uploadStatus(loaded)};
}
// The Keychain the connection's credential lives in: the security tool on PATH, on this platform.
function keychainOptions(){return {env:process.env,platform:process.platform};}
// A label not given on the command line: asked once on the terminal (never stdin, which may carry the
// credential), with the default shown; Enter keeps the default. No terminal, or --json: the default.
function askLabel(options,question,fallback){
  if(options.json||!process.stdout.isTTY)return fallback;
  const terminal=presence.openTerminal();
  if(!terminal)return fallback;
  try{
    for(let tries=0;tries<3;tries+=1){
      terminal.write(`${question} (1-32 letters, digits, ., _ or -; Enter keeps ${fallback}): `);
      const typed=terminal.readLine().replace(/\r/g,'').trim();
      if(!typed)return fallback;
      if(remote.LABEL.test(typed))return typed;
      terminal.write('! that is not a label; try again\n');
    }
    return fallback;
  }finally{terminal.close();}
}
async function main() {
  cliVersion.assertSupportedNode();
  if(process.argv.at(2)==='demo')return require('../lib/demo.cjs').runDemo(__filename);
  // The gate reads its own arguments inside its fail-closed boundary: a usage error must never reach main().catch.
  if(process.argv.at(2)==='gate')return claudeHook.runGate({argv:process.argv.slice(3),ensureService,env:process.env});
  // Installed hooks, including Stop, need none of these CLI-only commands.
  const selftest=require('../lib/selftest.cjs');
  const standard=require('../lib/standard.cjs');
  const mcpAllow=require('../lib/mcp-allow.cjs');
  const observeLib=require('../lib/observe.cjs');
  const relocateLib=require('../lib/relocate.cjs');
  const receiptsLib=require('../lib/receipts.cjs');
  const mcpTest=require('../lib/mcp-test.cjs');
  const approvalsLib=require('../lib/approvals.cjs');
  const hollow=require('../lib/hollow-policy.cjs');
  const sentinelExport=require('../lib/sentinel-export.cjs');
  const evidenceLib=require('../lib/evidence.cjs');
  const sidecarLib=require('../lib/sidecar.cjs');
  const serverSdkLib=require('../lib/server-sdk.cjs');
  // secvelope check answers one generic tool call inside its own fail-closed boundary, like the gate.
  if(process.argv.at(2)==='check'&&!['--help','-h'].includes(process.argv.at(3)))return genericGate.runCheck({argv:process.argv.slice(3),ensureService,env:process.env});
  // secvelope local runs a trusted local bundle the person names with --bundle (lib/local.cjs); it has
  // its own strict arguments, and help or a usage error never starts anything.
  if(process.argv.at(2)==='local'){await localLib.runLocal({argv:process.argv.slice(3)});return;}
  // secvelope mcp proxy is what an MCP client starts for a protected server (hidden: protect writes it
  // into the client's entry). Its stdout carries MCP protocol frames only; every message is on stderr.
  if(process.argv.at(2)==='mcp'&&process.argv.at(3)==='proxy')return runMcpProxy(process.argv.slice(4));
  const {command,options}=parse(process.argv.slice(2));
  if(command==='mcp'&&options.help)options.topic='mcp';
  if(options.topic){
    if(options.topic==='start'||options.topic==='page'){
      const page = path.join(__dirname,'../lib/help.html');
      const url = require('node:url').pathToFileURL(page).href;
      if(options.topic==='page')console.log(url);
      else console.log([
        'Secvelope · Quick start',
        '1  Open a trusted project and run secvelope init, then secvelope status.',
        '2  Use the built-in translator immediately. No model download or account required.',
        '3  secvelope "Read the project, edit only src/, and never read secrets"',
        '   Optional model assistance is available in secvelope help policy.',
        '4  Review the simulated decisions and limits. Confirm in your terminal to save .secvelope/policy.json.',
        '5  Open another terminal in this project and run secvelope trustview for live decisions.',
        '6  Choose how to connect your agent. The rules apply to all routed calls in this project.',
        '   Use secvelope run claude for the sandbox preview on macOS and Linux.',
        '   Codex and third-party tools need an adapter using secvelope check --agent NAME before each action.',
        '   For a kernel workload, use secvelope run node agent.js with a trusted script.',
        '7  Use secvelope trustview --once for a summary and secvelope verify to check receipts.',
        'Offline guide  '+url,
      ].join('\n'));
      return;
    }
    if(options.topic==='trustview'||options.trustLive){
      console.log('secvelope trustview [ID] [--since 10m] [--project DIR] [--json]\nReplay recorded decisions and run events, then follow live. Ctrl-C stops.\nsecvelope trustview --once shows the signed summary. secvelope observe starts from now.');
      return;
    }
    const scope=SCOPES.get(options.topic)||DEFAULT_SCOPE;
    if(options.topic==='protections'){
      console.log('secvelope protections [--project DIR] [--json]\n  List configured project rules. Use --defaults for starter rules or --template NAME for a particular starter.');
      return;
    }
    if(options.topic==='wrap'){console.log(WRAP_HELP);return;}
    if(options.topic==='run')console.log(RUN_PREVIEW_HELP);
    if(options.topic==='init'){
      console.log('secvelope init [--bundle agent.json]\n  Stage a reviewed workflow against the existing project grants. No automatic activation.');
    }
    if(options.topic==='workflow'){console.log(require('../lib/workflow.cjs').HELP);return;}
    if(options.topic==='trust-view'){
      console.log(require('../lib/trust-view.cjs').HELP+'\nsecvelope trust-view --workflow [--project DIR] [--expected-cut FILE] [--json]   (separate workflow receipts)');
      return;
    }
    if(options.topic==='observe')console.log(observeLib.HELP);
    if(options.topic==='allow'){console.log(allowLib.HELP);return;}
    if(options.topic==='local'){console.log(localLib.HELP);return;}
    if(options.topic==='mcp'){console.log(mcpConfig.HELP);return;}
    if(options.topic==='retention'){console.log(retentionLib.HELP);return;}
    console.log(options.topic==='policy'?DRAFT_HELP+'\nsecvelope policy check|explain|test|accept [--project DIR] [--owasp] [--json]\nsecvelope policy export --sentinel [--project DIR] [--agent-id ID] [--environment ENV]... [--out FILE] [--check-corpus] [--json]   (--environment defaults to development, the Sentinel chart default; docs/sentinel-export.md)':`Options for secvelope ${options.topic}: ${scope.map(form).join(', ')}.\nRun secvelope help for every command and what it does.`);return;
  }
  if(['help','--help','-h'].includes(command)||options.help) {
    console.log('Secvelope — policy controls and kernel-confined workloads\n\n  secvelope demo [claude|codex|third-party|custom]    Verify a local sample\n  secvelope help start     Quick start and offline guide\n  secvelope trustview      Live decisions and run events\n  secvelope setup\n  secvelope protections [--defaults]\n  secvelope "The agent may read the project, edit only src/, and never read secrets"\n  secvelope run node app.js\n  secvelope trust view\n  secvelope init [--project DIR] [--bundle agent.json] [--mode audit|enforce] [--template default|claude-code|daily-developer|claude-default|codex-default|owasp-baseline] [--no-hooks] [--for-image]   (a new project starts in enforce: policy denies are blocked; --mode audit records them instead, as a trial; an existing project keeps its mode; --for-image stops the service afterwards so .secvelope can be baked into a container image: docs/kubernetes.md)\n  secvelope hook claude [--project DIR] [--remove]\n  secvelope hook codex [--project DIR]   (review and trust the new hook in Codex with /hooks)\n  secvelope gate --agent claude   (run by the Claude Code hook; reads the hook payload on stdin)\n  secvelope check [--project DIR] [--session ID] [--agent NAME] [--json]   (any agent: one tool call as JSON on stdin; docs/any-agent.md)\n  secvelope enforce [--project DIR] [--json]   (shows the audit-mode tally of the last 7 days, then blocks what the policy denies)\n  secvelope status [--project DIR] [--preflight] [--json]   (--preflight adds an offline boundary summary: platform, routed checks versus process scope, what is unverified; nothing is launched)\n  secvelope run [--project DIR] [--events TARGET|--no-events] [--json] -- COMMAND [ARGS...]   (preview: no network; node, npm, python3 and sh only; secvelope help run)\n  secvelope wrap [--project DIR] [--policy FILE] [--timeout-ms MS] [--memory SIZE] [--cpus N] [--pids-limit N] [--tty|--no-tty] [--egress-allow HOST[:PORT]]... [--json] -- COMMAND [ARGS...]   (runs any command and every process it starts under kernel confinement; refuses to start if confinement is unavailable; secvelope help wrap)\n  secvelope connect --url URL --tenant TENANT --agent ID --token-stdin [--developer LABEL] [--device LABEL] [--project-label LABEL]   (uploads decision metadata to the Sentinel control plane; the credential goes to the macOS Keychain; the local policy still decides)\n  secvelope disconnect   (terminal only; removes the connection and its Keychain credential)\n  secvelope policy chat [--local-model NAME]   (refine a draft in an interactive terminal)\n  secvelope policy draft [SENTENCE] [--local-model NAME]   (review Claude Code file permissions)\n  secvelope policy show|audit|simulate|apply\n  secvelope policy check\n  secvelope policy explain [--owasp]   (the OWASP Top 10 mapping of the policy)\n  secvelope policy test [--owasp]      (checks the mapped claims against the local gate)\n  secvelope policy accept              (after you review .secvelope/policy.json: shows what changed and records it; terminal only)\n  secvelope policy export --sentinel [--agent-id ID] [--environment ENV]... [--out FILE] [--json]   (the accepted policy as a Sentinel policy definition for POST /v1/deploy; read-only; rules Sentinel cannot express are listed and stay local; --check-corpus prints local verdicts to replay against /v1/evaluate; docs/sentinel-export.md)\n  secvelope test [--project DIR] [--skip-kernel] [--json]\n  secvelope runs [--project DIR] [--json]   (kernel runs, and agent sessions in the signed receipts)\n  secvelope runs show ID [--project DIR] [--json]\n  secvelope observe [ID] [--since DURATION|ISO] [--project DIR] [--json]   (every agent call, live: gate decisions and run events; secvelope help observe)\n  secvelope sync [--project DIR] [--json] [--quiet]   (uploads decision metadata to the connected control plane: no arguments, paths or commands)\n  secvelope allow RECEIPT [--exact] [--for DURATION]   (after a denial: shows the narrowest rule that allows that call and adds it once you confirm; terminal only; secvelope help allow)\n  secvelope verify [--expected-cut FILE]\n  secvelope workflow draft [JOB] --local-model NAME   (suggest a state machine and permissions)\n  secvelope workflow plan|show|confirm|audit|simulate|enforce [--project DIR] [--json]   (see secvelope workflow --help)\n  secvelope trust-view --workflow [--expected-cut FILE] [--json]\n  secvelope trust-view [--agent NAME | --session ID] [--expected-cut FILE] [--local-model NAME | --json]\n  secvelope retention status|rotate|prune [--project DIR] [--max-age-days DAYS] [--max-log-mb MB] [--archive-sealed] [--dry-run] [--json]   (disk usage, service log rotation, operational artifact pruning and verified receipt archival; secvelope help retention)\n  secvelope relocate [--project DIR]   (after you move or rename the project folder: rebinds its state and hooks)\n  secvelope remove [--project DIR] [--purge]   (terminal only: removes the Claude Code hook, puts MCP entries back, stops the service, ends a connection (the control plane is told it was removed) and deletes the denial journal and session tally; --purge also deletes .secvelope after archiving its receipts)\n  secvelope doctor\n  secvelope serve\n  secvelope stop\n  secvelope local up|status|stop|demo --bundle DIR [--project NAME] [--app-image IMAGE] [--json]   (runs a trusted local bundle on this machine; starting a stack is not protection; secvelope help local)\n  secvelope mcp protect NAME|--all [--yes] [--project DIR]   (routes a stdio MCP server through the Secvelope gateway; its secrets move to the macOS Keychain)\n  secvelope mcp unprotect NAME [--project DIR]   (puts the recorded entry back; terminal only)\n  secvelope mcp trust NAME [--project DIR]   (after the gateway refused a changed server: pins it as it is now; terminal only)\n  secvelope mcp list [--project DIR] [--json]   (protected, direct or remote; scope; secret names in the Keychain; drift)\n  secvelope mcp test NAME [--project DIR] [--json]   (each tool of a server against the policy, and the argument checks; nothing is called)\n  secvelope approve APPROVAL_ID [--project DIR] [--json]   (after approval-required, exit 3: a person approves the pending call and gets a single-use token for secvelope check --approval-token TOKEN; terminal only)\n  secvelope sidecar [--port PORT] [--host HOST] --tenants-dir DIR [--token TOKEN | --token-env NAME] [--allow-unauthenticated] [--store-file FILE]   (one local policy on 127.0.0.1: POST /v1/tenants/TENANT/evaluate; requires a bearer token from --token, --token-env or SECVELOPE_SIDECAR_TOKEN unless --allow-unauthenticated; docs/setup-guides.md)\n  secvelope keys rotate [--project DIR] [--json]   (rotates the receipt signing key and keeps the chain continuous; stops the project service so the next check uses the new key)\n  secvelope export --signed [--project DIR] [--out FILE] [--key-dir DIR] [--json]   (signed evidence bundle of the verified receipts, verifiable offline with secvelope-verify-standalone.cjs; --key-dir or SECVELOPE_KEY_DIR signs it with an external key)\n  secvelope --version [--json]\n\nCommands requiring a person (policy apply, policy accept, allow, remove, mcp unprotect, mcp trust, hook claude --remove, connect the first time or to another control plane, disconnect, and init --mode audit on an existing project) run only for a person at a terminal, outside any coding agent and outside the terminal panel of VS Code, Cursor or a JetBrains IDE, and ask for a phrase typed on that terminal.\n\nOptions go after the command. --json prints machine-readable output; color is off when NO_COLOR is set or output is not a terminal.\n\nKernel launch fails closed if isolation is unavailable. Mac workloads run inside Linux.');return;
  }
  if(['--version','version'].includes(command)){const report=cliVersion.versionReport();if(options.json)output(options,report);else console.log(cliVersion.versionLine(report));return;}
  // A --project folder that does not exist is named, not reported as a raw ENOENT (setup and doctor take no project).
  if(!['setup','doctor','sidecar'].includes(command)){try{fs.statSync(options.project);}catch(error){if(error.code==='ENOENT'||error.code==='ENOTDIR')fail('E_PROJECT_NOT_FOUND',`There is no folder at ${JSON.stringify(options.project)}.`,'Check the --project path, or run the command from inside the project folder.');}}
  if(command==='protections') {
    const starter = options.defaults || options.template;
    const template = starter ? options.template || starterTemplate(options.project) : null;
    const loaded = starter ? null : await state.loadState(options.project);
    const policy = starter ? state.templatePolicy(template,state.DEFAULT_INIT_MODE) : loaded.policy;
    const report = { source:starter?'starter':'project', template, mode:policy.mode,
      changedOutsideCli:loaded ? state.policyChanged(loaded) : false, policy };
    if(options.json)output(options,report);
    else console.log(require('../lib/protections.cjs').describe(report));
    return;
  }
  if(command==='init') {
    const workflowBundle=options.bundleFile?readWorkflowBundle(options.bundleFile):null;
    const realProject=claudeHook.assertProjectScope(options.project);
    const existed=fs.existsSync(path.join(realProject,'.secvelope'));
    if(existed&&options.mode&&WEAKER_MODES.has(options.mode)&&await needsHuman(`init --mode ${options.mode}`,options))return;
    let priorPolicy=null;
    if(existed){try{priorPolicy=(await state.loadState(options.project)).policy;}catch{/* a broken prior state surfaces its own error below */}}
    const claudeAvailable=detectClaudeClient(realProject);
    // A rerun keeps the accepted agent policy even if PATH or the markers changed.
    const priorAgent=['codex-default','claude-default'].find(name=>priorPolicy?.version===name+'@1');
    const template=priorAgent||options.template||starterTemplate(realProject,claudeAvailable);
    const codexProject=template==='codex-default';
    const detected=claudeAvailable&&!codexProject;
    const mode=options.mode||state.DEFAULT_INIT_MODE;
    // Where the project's mode came from: --mode (explicit), the new-project default (enforce), or an
    // existing project's own mode, which init without --mode keeps (an audit project stays in audit).
    const modeSource=options.mode?'explicit':existed?'kept':'default';
    // These mapped templates deny MCP tools the policy does not name. init names the project's
    // already-configured MCP servers but allows none of their tools: a person lists each tool
    // (mcp__<server>__<tool>) and accepts, or confirms secvelope allow after a denial.
    const mcp=(template==='owasp-baseline'||template==='claude-code'||template==='daily-developer'||template==='claude-default')&&!existed?mcpAllow.configuredServers(realProject):{servers:[],skipped:0};
    // claude-code names the servers it found (or skipped) only when there are some.
    const mcpShown=template==='owasp-baseline'||mcp.servers.length>0||mcp.skipped>0;
    let initialized=await state.initialize(options.project,{mode,template});
    if(workflowBundle){
      prepareWorkflowOutput(options);
      try {
        initialized.workflow=await require('../lib/workflow-bundle.cjs').stageBundle(options.project,workflowBundle);
      }catch{
        fail('WORKFLOW_BUNDLE_INVALID','The project could not stage this workflow.','Check the base policy and review any existing workflow with secvelope workflow show.');
      }
      if(!initialized.workflow.ready){
        const next='Review the required tools and base policy. No grants were added. Run secvelope init --bundle again after review.';
        if(options.json)output(options,{...initialized,next});
        else console.error(['Base policy present. Workflow blocked. Do not start this workflow.',...initialized.workflow.blockers,next].join('\n'));
        process.exitCode=1;
        return;
      }
    }
    let modeChange;
    // A rerun that changes the mode reports the state after the change: initialized was read before
    // setMode, and setMode returns the same status() shape, so its result replaces initialized and
    // `mode` (and everything else state-derived) agrees with modeChange.
    if(existed&&options.mode&&priorPolicy&&priorPolicy.mode!==options.mode){
      initialized=await state.setMode(options.project,options.mode);
      modeChange={from:priorPolicy.mode,to:options.mode};
    }
    // Linux cold starts on constrained CPUs can exceed eight seconds.
    // Extend only init. Hook decision budgets and health checks stay unchanged.
    await ensureService(options.project,process.platform==='linux'
      ? {deadlineMs:20000,probeTimeoutMs:5000} : {probeTimeoutMs:2000});
    let hooks;
    if(options.noHooks)hooks={action:'skipped'};
    else if(!detected)hooks={action:'not-detected'};
    else {
      try {hooks=await claudeHook.installHook({project:options.project,binPath:__filename});}
      catch(error){
        const code=typeof error.code==='string'&&/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code)?error.code:'E_SECVELOPE';
        const described=describeError(code,error.detail);
        console.error(JSON.stringify({error:code,message:error.publicMessage||described.message,next:error.publicNext||described.next}));
        process.exitCode=1;return;
      }
    }
    const loaded=await state.loadState(options.project);
    const warnings=[];
    const wired=hooks&&['installed','updated','unchanged'].includes(hooks.action);
    // --template chooses the policy of a new project only; an existing policy is never replaced by init.
    if(existed&&options.template&&loaded.policy.version!==state.templateVersion(options.template))warnings.push(`This project already has a policy (${typeof loaded.policy.version==='string'?loaded.policy.version.replace(/[^A-Za-z0-9@._-]/g,''):'unnamed'}); --template ${options.template} applies only when .secvelope is created, so the existing policy was kept.`);
    if(wired&&loaded.policy.agentId!=='claude-code')warnings.push('This project\'s policy was not written for Claude Code; normal coding calls may be blocked. Review .secvelope/policy.json.');
    const codexNext='Review the Secvelope hook in Codex with /hooks. If missing, run secvelope hook codex or route tools through secvelope check.';
    const nextLine=codexProject&&!options.noHooks?codexNext:options.noHooks?'secvelope status: any agent calls `secvelope check` before each tool call (docs/any-agent.md)':!detected?'call `secvelope check` before each tool call · docs/any-agent.md':loaded.policy.mode==='enforce'&&loaded.policy.agentId==='claude-code'?'secvelope run claude':'secvelope status';
    // Managed settings outrank .claude/settings.local.json: under allowManagedHooksOnly (without the
    // Secvelope hook in them) or disableAllHooks the hook just written never loads, so init claims no
    // protection, exits 1 and prints what an admin adds (lib/managed-settings.cjs; read-only).
    const managedView=detected?managedSettings.inspectManaged({project:realProject}):null;
    const managedBlocks=Boolean(wired&&managedView&&managedView.blocksProjectHooks);
    const gitRoot=claudeHook.gitRootOf(realProject);
    // Cursor runs this project's Claude hooks; with the hook wired every Cursor tool call is refused here.
    const cursor=cursorPresence(realProject,gitRoot);
    const cursorShown=Boolean(wired&&cursor.present);
    const next=managedBlocks?'ask an admin to add the Secvelope hook to the managed settings, then run secvelope init again'
      :cursorShown?`${nextLine}; Cursor tool calls are blocked here: use Claude Code, or route Cursor's tool calls through the secvelope check wrapper (docs/any-agent.md)`:nextLine;
    // An existing policy that lacks rules its template's mapping claims is named (status says the same).
    const weaker=existed?hollow.weakerThanTemplate(loaded.policy):[];
    const result={...initialized,modeSource,service:'ready',kernel:'not-launched',template,...(weaker.length?{weakerThanTemplate:weaker}:{}),...(template!=='default'&&mcpShown?{mcp:{servers:mcp.servers,...(mcp.skipped?{skipped:mcp.skipped}:{})}}:{}),hooks,tier1:managedBlocks?'blocked-by-managed-settings':wired?'requested':'not-wired',...(managedSettings.managedMatters(managedView)?{managedSettings:managedView}:{}),...(cursorShown?{cursor}:{}),...(modeChange?{modeChange}:{}),warnings,next};
    if(initialized.workflow)result.next='Inspect the workflow with secvelope workflow show. Only an integrated host can enforce it.';
    if(options.json){if(options.forImage)Object.assign(result,await sealForImage(options.project));output(options,result);if(managedBlocks)process.exitCode=1;return;}
    // Until a real Claude Code session's decision is in the receipts the hook is installed, not seen live
    // (human view only: --json keeps its keys; secvelope status --json carries liveDecision).
    const live=wired&&!managedBlocks?await observedLiveness(loaded):null;
    const managed=managedView?{view:managedView,snippet:managedBlocks?managedSettings.adminSnippet({preToolUse:hooks.command,
      sessionStart:claudeHook.hookCommand({nodePath:claudeHook.hookNodePath(hooks.command),binPath:__filename,project:realProject,event:'session-start'})}):null}:null;
    // The self-test and the project/type/agent lines are display-only: they never change the JSON
    // result above, so `--json` carries no self-test fields.
    const selfTest=wired&&hooks.command&&!managedBlocks?await claudeHook.initSelfTest({command:hooks.command,project:realProject}):undefined;
    // The self-test's outcome decides the exit code too, not just the wording: a broken hook (tier 1
    // not actually enforcing) must not exit 0. In audit mode a hook that never reached the gate also
    // exits 0 silently, so the probe's own signed receipt is looked up and must show an audit
    // would-deny before the summary claims one.
    let recorded=null;
    if(selfTest&&loaded.policy.mode==='audit'&&typeof selfTest.decisionId==='string'){try{recorded=await state.findDecision(realProject,selfTest.decisionId);}catch{recorded=null;}}
    const selfTestOutcome=selfTest?claudeHook.classifySelfTest({mode:loaded.policy.mode,selfTest,recorded}):undefined;
    const projectType=claudeHook.detectProjectType(realProject);
    const agents=codexProject?['codex']:detected?['claude']:[];
    const hookNode=wired?claudeHook.hookNodePath(hooks.command):null;
    // The proof decision's own signed receipt, and a cut hint at its place in the stream, so
    // `secvelope verify --expected-cut FILE` shows offline that this exact receipt is in the history.
    let receipt=null;
    if(selfTestOutcome&&selfTestOutcome.ok&&typeof selfTest.decisionId==='string'){
      try{
        const found=await receiptsLib.receiptForDecision(realProject,selfTest.decisionId);
        if(!found)fail('E_RECEIPT_NOT_FOUND');
        const cutFile=receiptsLib.saveCutHint(loaded.stateDir,found);
        receipt={id:found.id,cutFile,verifyCommand:verifyCommandFor(realProject,cutFile)};
      }catch(error){receipt={code:refusalCode(error)};}
    }
    const mcpLabels=await mcpConfig.serverLabels({project:realProject});
    const mcpLiteral=mcpConfig.literalCredentials(realProject);
    if(options.forImage)Object.assign(result,await sealForImage(options.project));
    console.log(human.initSummary(result,{policyHold:state.policyChanged(loaded)?(loaded.acceptedDigest?'changed':'missing'):null,mcpLabels,mcpLiteral,standardLine:standard.policyLine(loaded.policy),mcpServers:template!=='default'&&!existed&&mcpShown?mcp:null,mode:loaded.policy.mode,policy:loaded.policy,projectType,gitRoot,agents,selfTest,selfTestOutcome,hookNode,managed,receipt,live,cursor,color:human.useColor(process.stdout,process.env)}));
    if(initialized.workflow){
      const wf=initialized.workflow;
      console.log('Workflow '+wf.id+' · v'+wf.version+' · '+wf.stage+' · '+(wf.active?'already active':'inactive'));
    }
    if(options.forImage)console.log('for image: the service is stopped and .secvelope holds no runtime state; copy the whole project with .secvelope into the image (docs/kubernetes.md)');
    if((selfTestOutcome&&!selfTestOutcome.ok)||managedBlocks)process.exitCode=1;
    return;
  }
  if(command==='hook'){
    if(options.sub==='codex'){
      if(options.remove)usage('Automatic removal is only available for Claude Code.','Remove the Secvelope entry from .codex/hooks.json by hand.');
      const project=claudeHook.assertProjectScope(options.project);
      await state.loadState(project);
      let result;
      try { result=require('../lib/codex-hook.cjs').install(project); }
      catch(error){
        if(error.code==='EEXIST')fail('E_CODEX_HOOK_EXISTS','.codex/hooks.json already exists. No changes made.','Review the existing hooks and add the Secvelope entry manually. See docs/agent-launch.md.');
        fail('E_CODEX_HOOK_INSTALL','Cannot install the Codex hook.','Use a writable project with a real .codex directory and a POSIX shell.');
      }
      if(options.json)output(options,result);else console.log('Installed '+result.file+'\n'+result.next);
      return;
    }
    if(options.remove===true&&await needsHuman('hook claude --remove',options))return;
    const result=options.remove===true?claudeHook.removeHook({project:options.project}):await claudeHook.installHook({project:options.project,binPath:__filename});
    if(options.json)output(options,result);else console.log(claudeHook.hookSummary(result));
    return;
  }
  if(command==='serve') {
    // After SECVELOPE_SERVE_IDLE_MS (default 30 minutes) without a request the service closes itself and
    // the process exits 0; the next hook call or secvelope check starts a new one.
    const onIdle=error=>{
      if(error)process.exitCode=1;else console.log(JSON.stringify({service:'stopped',reason:'idle'}));
      setTimeout(()=>process.exit(),1000).unref();
    };
    const running=await service.startService(options.project,{idleMs:service.serveIdleMs(process.env),onIdle});
    output(options,{service:'ready',address:running.address,bootId:running.bootId});
    const close=()=>{Promise.resolve(running.close()).catch(()=>{process.exitCode=1;});};
    process.once('SIGINT',close);process.once('SIGTERM',close);return;
  }
  if(command==='stop') {
    // The same stop a client of another build uses to replace a service (service.stopService).
    const stopped=await service.stopService(options.project);
    output(options,{stopped:true,bootId:stopped.bootId,...(stopped.stale?{stale:true}:{})});return;
  }
  if(command==='status') {const current=await state.status(options.project);let serviceStatus='stopped',health=null;try{health=await service.requestService(options.project,'/health');serviceStatus='ready';}catch{}const loaded=await state.loadState(options.project);const connection=await connectionStatus(loaded);
    const agentHookState=agentHooks(loaded.project);
    // The build of the running service (null when stopped, or when it predates build reporting) and whether
    // it is this CLI's. Status only reports a mismatch; the next checked call or secvelope init replaces the service.
    let cliBuild=null;try{cliBuild=buildId();}catch{/* reported as null */}
    const serviceBuild=health&&typeof health.build==='string'?health.build:null;
    const builds={cliBuild,serviceBuild,serviceBuildMatches:health?serviceBuild!==null&&serviceBuild===cliBuild:null};
    const managedView=managedSettings.inspectManaged({project:loaded.project});
    // Liveness is read from the receipts only while the hook is wired and not stopped by managed settings.
    const live=agentHookState.wired&&!managedView.blocksProjectHooks?await observedLiveness(loaded):null;
    const cursor=cursorPresence(loaded.project,claudeHook.gitRootOf(loaded.project));
    // One row per MCP server with its label (lib/mcp-config.cjs): what the gateway does for it.
    const mcpServers=await mcpConfig.serverLabels({project:loaded.project});
    const weaker=hollow.weakerThanTemplate(loaded.policy);
    const result={...current,service:serviceStatus,...builds,connection,kernel:'not-observed-by-status',...(options.preflight?{boundaryPreflight:human.boundaryPreflight({platform:process.platform,arch:process.arch})}:{}),agentHooks:agentHookState,managedSettings:managedView,...(live?{liveDecision:live}:{}),cursor,...(mcpServers.length?{mcp:mcpServers}:{}),...(weaker.length?{weakerThanTemplate:weaker}:{})};
    if(options.json){output(options,result);return;}
    console.log(human.statusView({...result,address:current.service?current.service.address:null,standardLine:standard.policyLine(loaded.policy)},{cwd:process.cwd(),color:human.useColor(process.stdout,process.env)}));
    return;}
  if(command==='enforce'){
    // The audit-mode tally of the last 7 days is read and shown before the switch (the same counting
    // as the Stop hook's session line); a tally that cannot be read never stops the switch.
    const before=await state.loadState(options.project);
    const days=7,since=new Date(Date.now()-days*86400000).toISOString();
    let auditTally;
    try{const read=await runsLib.readGateDecisions(before);auditTally={days,...claudeHook.tallyDecisions(read.records,{since,mode:'audit'}),scope:read.scope};}
    catch(error){auditTally={days,error:typeof error.code==='string'&&/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code)?error.code:'RECEIPT_UNAVAILABLE'};}
    if(!options.json)console.log(human.enforceTallyText(auditTally));
    // A policy weaker than its template (a mapped rule removed and the change accepted) is switched only
    // for a person at a terminal, and the claims it lacks are recorded in the accept record.
    const weaker=hollow.weakerThanTemplate(before.policy);
    if(weaker.length&&!options.json)console.error(hollow.weakerLine(weaker));
    if(weaker.length&&await needsHuman('enforce',options))return;
    const switched=await state.setMode(options.project,'enforce',{weakerThanTemplate:weaker});
    if(options.json){output(options,{...switched,previousMode:before.policy.mode,auditTally,...(weaker.length?{weakerThanTemplate:weaker}:{})});return;}
    console.log(human.enforceModeText({tally:auditTally,previousMode:before.policy.mode,mode:switched.mode}));
    return;
  }
  if(command==='policy'&&DRAFT_OPERATIONS.includes(options.sub))return draftCommand(options);
  if(command==='policy'&&options.sub==='accept'){
    // A person accepts a reviewed policy: never an agent's tool call or a script. The review is shown on
    // the terminal, after the presence checks pass and before the confirmation phrase.
    let review;
    // A change that only tightens it (review.direction, lib/policy-direction.cjs) still needs the person,
    // but a [y/N] instead of the loosen phrase.
    if(await needsHuman('policy accept',options,async()=>{review=await state.reviewPolicy(options.project);return {text:human.policyReviewText(review,{cwd:process.cwd()}),direction:review.direction};}))return;
    const accepted=await state.acceptPolicy(options.project,review.sha256,{direction:review.direction});
    if(options.json)output(options,{...review,...accepted});else console.log(human.policyAcceptedText(accepted));
    return;
  }
  if(command==='policy'&&options.sub==='export'){
    // Read-only: the accepted policy as a Sentinel policy definition (lib/sentinel-export.cjs); .secvelope is never written.
    if(options.checkCorpus){
      const report=await sentinelExport.checkCorpus({project:options.project,agentId:options.exportAgentId});
      if(options.json)output(options,report);else console.log(sentinelExport.corpusText(report));return;
    }
    const report=await sentinelExport.exportSentinel({project:options.project,agentId:options.exportAgentId,environments:options.environments});
    const text=options.json?`${JSON.stringify({definition:report.definition,added:report.added,dropped:report.dropped,mapped:report.mapped,sourceDigest:report.sourceDigest,provenance:report.provenance,deployBody:report.deployBody})}\n`:`${JSON.stringify(report.definition,null,2)}\n`;
    const out=options.out!==undefined?sentinelExport.writeOut(options.out,text):null;
    if(!out)process.stdout.write(text);
    if(!options.json||out)console.error(sentinelExport.summaryText(report,{out}));
    return;
  }
  if(command==='policy'&&options.sub!=='check'){
    const loaded=await state.loadState(options.project);loadPolicy(loaded.policy);
    const bytes=fs.readFileSync(path.join(loaded.stateDir,'policy.json'));
    if(options.sub==='explain'){const report=standard.explain(loaded.policy,bytes);const weaker=hollow.weakerThanTemplate(loaded.policy);const hold=state.policyChanged(loaded);if(options.json)output(options,{...report,accepted:!hold,acceptRecord:ACCEPT_RECORD,weakerThanTemplate:weaker});else console.log(`${hold?'No matching acceptance record. All routed calls are blocked. Run secvelope policy check.\n':''}${standard.explainText(report)}${weaker.length?`\n${hollow.weakerLine(weaker)}`:''}\n\nrecord   ${ACCEPT_RECORD.message}`);return;}
    await ensureService(options.project,{probeTimeoutMs:2000});
    const report=await standard.runProbes({project:options.project,root:loaded.project,home:os.homedir(),policy:loaded.policy,bytes});
    const file=standard.writeReport(loaded.stateDir,report);
    const shownFile=path.relative(process.cwd(),file).startsWith('..')?file:path.relative(process.cwd(),file);
    if(options.json)output(options,{...report,report:file});else console.log(standard.testText(report,shownFile));
    if(!report.valid)process.exitCode=1;return;
  }
  if(command==='policy'){
    const loaded=await state.loadState(options.project);loadPolicy(loaded.policy);
    const allowCreate=loaded.policy.dataAccess.allowCreate===true;
    // The report states what `secvelope run` will actually do: the same compiler,
    // the same guards, on the same stored policy — never a paraphrase of writeAllow.
    let creation;
    if(!allowCreate){creation={enabled:false,writableSubtrees:[],message:'secvelope run: new files cannot be created; only existing allowed files may be written.'};}
    else{
      try{
        // Evaluated as `run` would in enforce mode; the mode gate itself is not the question here.
        const compiled=kernel.compileRules(loaded.project,{...loaded.policy,mode:'enforce'},{allowCreation:true});
        creation={enabled:true,writableSubtrees:compiled.creationRoots,message:compiled.creationRoots.length?`New files may be created only within: ${compiled.creationRoots.join(', ')}.`:'allowCreate is set but no writable subtree grants creation.'};
      }catch(error){
        if(!String(error.code||'').startsWith('KERNEL_'))throw error;
        const described=describeKernelError(error.code,error.detail);
        const why=described?`${described.message} ${described.next}`:`the kernel refused creation with ${error.code}.`;
        creation={enabled:true,writableSubtrees:[],refusal:{code:error.code,...(error.detail?{detail:error.detail}:{})},message:`allowCreate is set but secvelope run will refuse to start: ${why}`};
      }
    }
    // Content guardrails are a hook control: the report says the kernel run does not apply them.
    const guardrails=loaded.policy.contentGuardrails?{guardrails:{run:'not-applied',message:RUN_GUARDRAILS_NOTICE}}:{};
    // A server-wide mcp__<server>__* (an earlier init wrote one per configured server) keeps working, and
    // is named here with how to narrow it.
    const warnings=mcpAllow.wildcardWarnings(loaded.policy);
    if(!options.json)for(const warning of warnings)console.error(`! ${warning}`);
    // Valid syntax is not the same as accepted: the gate denies every call while the file differs from
    // the one the CLI last wrote or a person accepted, so the check says so (walkthrough bug 6).
    const accepted=!state.policyChanged(loaded);
    const notAccepted=accepted?{}:{warning:{code:'POLICY_NOT_ACCEPTED',
      message:loaded.acceptedDigest?'The policy differs from the accepted version, so the gate denies every call.':'There is no usable acceptance record for this policy. The gate denies every call, including in audit mode.',
      next:'Review .secvelope/policy.json. Only if you approve it, run secvelope policy accept in a terminal.'}};
    output(options,{valid:true,mode:loaded.policy.mode,accepted,creation,...guardrails,warnings,...notAccepted});
    if(!accepted&&!options.json)console.error(`policy   ${notAccepted.warning.message} ${notAccepted.warning.next}`);
    return;
  }
  // doctor takes no project: the managed-settings report says whether any Secvelope hook is in them.
  // A machine without the kernel runtime still hears about managed settings that stop the hook (stderr,
  // before the kernel refusal, which stays the last line).
  if(command==='doctor'){
    const managedView=managedSettings.inspectManaged();
    let probe;
    try{probe=await kernel.probeKernel({backend:options.backend});}
    catch(error){if(managedView.blocksProjectHooks||managedView.unreadable.length)console.error(managedSettings.managedLine(managedView));throw error;}
    output(options,{...probe,claudeManagedSettings:managedView});return;
  }
  if(command==='setup'){output(options,await kernel.setupKernel({backend:options.backend}));return;}
  if(command==='connect') {
    const loaded=await state.loadState(options.project);
    const missing=[['--url',options.url],['--tenant',options.tenant],['--agent',options.agentId]].filter(entry=>!entry[1]).map(entry=>entry[0]);
    if(missing.length){const list=missing.length===1?missing[0]:missing.slice(0,-1).join(', ')+' and '+missing.at(-1);usage(`secvelope connect needs ${list}.`,'secvelope connect --url URL --tenant TENANT --agent ID --token-stdin (pipe the agent credential on stdin).');}
    if(options.tokenStdin&&options.tokenEnv)usage('--token-stdin and --token-env both supply the credential; give only one.','Pipe it with --token-stdin, or name a variable with --token-env NAME.');
    for(const [option,value] of [['--developer',options.developer],['--device',options.device],['--project-label',options.projectLabel]]){
      if(value!==undefined&&!remote.LABEL.test(value))usage(`${option} takes a label of 1-32 letters, digits, ., _ or - (the value given is not shown).`,`For example: ${option} ${option==='--developer'?'dev-alex':option==='--device'?'laptop-1':'billing-api'}.`);
    }
    if(!options.tokenStdin&&options.tokenEnv!==undefined&&!/^[A-Z][A-Z0-9_]{0,63}$/.test(options.tokenEnv))usage('--token-env must name an environment variable: a capital letter, then capitals, digits or _ (the value given is not shown).','For example: --token-env SECVELOPE_TOKEN.');
    // The credential lives only in the Keychain: without one, nothing is connected.
    if(!remote.keychainSupported(keychainOptions()))fail('REMOTE_KEYCHAIN_UNSUPPORTED');
    // A first connection, or one that replaces the saved connection with another origin, tenant or agent,
    // starts sending this project's decisions somewhere new: only a person at a terminal does that. A
    // reconnect to the same control plane (a new credential or new labels) does not ask.
    let previous=null,replacing=false;
    try{previous=remote.loadConnectionFile(loaded.project);}catch{replacing=true;/* a broken earlier connection is replaced */}
    let target=null;try{const shape=remote.connection({url:options.url,token:'placeholder',tenant:options.tenant,agentId:options.agentId,allowLoopbackHttp:options.allowLoopbackHttp===true});target=shape;}catch{/* reported by the settings step */}
    if(previous&&(!target||previous.url!==target.url||previous.tenant!==target.tenant||previous.agentId!==target.agentId))replacing=true;
    // Settings that do not parse fail at the settings step below, before any network or Keychain use.
    if(target&&(!previous||replacing)){
      const where=target?remote.connectionHost(target):'the given URL';
      const preamble=replacing&&previous?`secvelope connect replaces the connection to ${remote.connectionHost(previous)} with ${where}: this project's decision metadata would go there instead.`
        :`secvelope connect sends this project's decision metadata (no arguments, paths or commands) to ${where}.`;
      if(await needsHuman('connect',options,preamble))return;
    }
    // Human mode reports each step as it passes, and a failed step as an x line with its next step.
    const say=line=>{if(!options.json)console.log(line);};
    let step='credential';
    try{
      let token;
      if(options.tokenStdin){token=readBounded(0,8192).trim();if(!token)fail('E_CREDENTIAL','No agent credential arrived on stdin.');}
      else {const name=options.tokenEnv||'SECVELOPE_TOKEN';token=new Map(Object.entries(process.env)).get(name);if(!token)fail('E_CREDENTIAL',`The environment variable ${name} is empty or not set.`);}
      step='settings';
      // Labels: what was given, else what this project used before, else an alias asked on the terminal
      // (defaults: a random dev- alias, and short hashes of the host name and the project folder, never the path).
      const labels=remote.defaultLabels({projectRoot:loaded.project,previous});
      const kept=previous||{};
      const developer=options.developer||(remote.LABEL.test(kept.developer||'')?kept.developer:askLabel(options,'developer alias',labels.developer));
      const projectLabel=options.projectLabel||(remote.LABEL.test(kept.project||'')?kept.project:askLabel(options,'project alias',labels.project));
      const conn=remote.connection({url:options.url,tenant:options.tenant,agentId:options.agentId,token,allowLoopbackHttp:options.allowLoopbackHttp===true,
        developer,device:options.device||(remote.LABEL.test(kept.device||'')?kept.device:labels.device),project:projectLabel});
      step='server';
      const reached=await remote.health(conn);
      say(`ok server      ${reached.host} answered /v1/health`);
      step='upload';
      let digest;try{digest=policyDigest(loaded.policy);}catch{digest=undefined;}
      const event=remote.lifecycleEvent(conn,'connected',{policyDigest:digest});
      const posted=await remote.postAudit(conn,[event]);
      if(!remote.committed(posted,event.eventId)){
        const rejected=posted.errors.find(entry=>entry.eventId===event.eventId);
        // The control plane's own words, never with the credential in them.
        fail('REMOTE_EVENT_NOT_COMMITTED',rejected?`The control plane did not record the "connected" event: ${rejected.error.split(token).join('[credential]')}${rejected.retryable?' (it may succeed if retried)':''}.`:undefined);
      }
      const receipt=posted.receipts.find(entry=>entry.eventId===event.eventId);
      say(`ok upload      the "connected" event was ${receipt.duplicate?'already recorded':'committed'} (${event.eventId})`);
      step='save';
      const saved=remote.saveConnection(loaded.project,conn,{keychain:keychainOptions()});
      const custody=remote.credentialLocation(loaded.project,saved);
      say(`ok saved       .secvelope/remote.json (mode 0600, no credential); the agent credential is in the macOS Keychain (${custody.service})`);
      if(options.json){output(options,{connected:true,...saved,host:reached.host,replaced:Boolean(previous&&replacing),lifecycle:{eventId:event.eventId,committed:receipt.committed,duplicate:receipt.duplicate},
        uploads:remote.UPLOADS,neverUploaded:remote.NEVER_UPLOADED,credential:{store:'keychain',service:custody.service},policy:'local'});return;}
      say(`ok connected   ${reached.host} · tenant ${saved.tenant} · agent ${saved.agentId}`);
      say(`labels         developer ${saved.developer} · device ${saved.device} · project ${saved.project} (labels are self-reported; change with --developer, --device, --project-label)`);
      remote.UPLOADS.forEach((line,index)=>say(`${index?'               ':'uploads        '}${line}`));
      say(`never          ${remote.NEVER_UPLOADED.join(', ')}`);
      say('policy         the local .secvelope/policy.json still decides every call; nothing is downloaded');
      return;
    }catch(error){
      if(options.json||error.code==='E_USAGE')throw error;
      const described=describeError(refusalCode(error),error.detail);
      console.error(`x ${step.padEnd(12)} ${error.publicMessage||described.message}`);
      console.error(`next: ${error.publicNext||described.next}`);
      process.exitCode=1;return;
    }
  }
  if(command==='disconnect'){
    // Stopping uploads loosens oversight, so a person does it in a terminal, never an agent's tool call or a script.
    if(await needsHuman('disconnect',options))return;
    const loaded=await state.loadState(options.project);
    const result=await remote.offboard(loaded.project,'disconnected',{keychain:keychainOptions()});
    if(options.json){output(options,{mode:'local',removed:result.removed,credential:result.credential,lifecycle:result.lifecycle});return;}
    if(!result.removed){console.log('ok disconnected  this project was not connected; nothing to remove');return;}
    console.log('ok disconnected  removed .secvelope/remote.json; decisions from this project are no longer uploaded');
    if(result.credential==='left')console.log('! credential     the agent credential could not be deleted from the macOS Keychain; delete the secvelope.remote item in Keychain Access');
    else console.log(`ok credential    ${result.credential==='deleted'?'deleted the agent credential from the macOS Keychain':'no agent credential was left in the macOS Keychain'}`);
    if(result.lifecycle.state==='committed')console.log('ok upload        the "disconnected" event was committed');
    else console.log(`! upload         the "disconnected" event was not recorded (${result.lifecycle.error||'not committed'}); the connection was removed anyway`);
    return;
  }
  if(command==='mcp'){
    const forms='secvelope mcp protect NAME|--all [--yes] | unprotect NAME | trust NAME | list | test NAME [--project DIR] [--json]';
    if(options.sub==='protect'&&(options.server===undefined)===(options.all!==true))usage('secvelope mcp protect needs one server name or --all, not both.',forms);
    if(options.sub==='protect'&&options.yes&&!options.all)usage('--yes goes with --all: protecting one named server does not ask.',forms);
    if(options.sub==='unprotect'&&(options.server===undefined||options.all||options.yes))usage(options.yes?'secvelope mcp unprotect does not take --yes: it asks a person at the terminal.':'secvelope mcp unprotect needs one server name: secvelope mcp unprotect NAME',forms);
    if(options.sub==='trust'&&(options.server===undefined||options.all||options.yes))usage(options.yes?'secvelope mcp trust does not take --yes: it asks a person at the terminal.':'secvelope mcp trust needs one server name: secvelope mcp trust NAME',forms);
    if(options.sub==='list'&&(options.all||options.yes))usage('secvelope mcp list takes no --all or --yes.',forms);
    if(options.sub==='test'&&(options.server===undefined||options.all||options.yes))usage(options.server===undefined?'secvelope mcp test needs one server name: secvelope mcp test NAME':'secvelope mcp test takes no --all or --yes.',forms);
    // Questions go to stderr, so stdout stays the result (and stays JSON with --json).
    // unprotect takes a server out of the gateway and trust accepts a changed one: both loosen, so only a
    // person at a terminal, outside any coding agent, runs them (lib/presence.cjs).
    if(['unprotect','trust'].includes(options.sub)&&await needsHuman(`mcp ${options.sub} ${options.server}`,options))return;
    const io={interactive:Boolean(process.stdin.isTTY)&&(options.sub!=='unprotect'||Boolean(process.stdout.isTTY)),confirm:question=>askYesNo(question),ask:question=>askLine(question)};
    const common={project:options.project,server:options.server,home:os.homedir(),env:process.env,io};
    let result;
    try{
      result=options.sub==='protect'?await mcpConfig.protect({...common,all:options.all===true,yes:options.yes===true,binPath:__filename})
        :options.sub==='unprotect'?await mcpConfig.unprotect(common):options.sub==='trust'?await mcpConfig.trust(common)
        :options.sub==='test'?await mcpTest.testServer(common):await mcpConfig.list(common);
    }catch(error){
      if(options.json||typeof error.code!=='string'||!/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code))throw error;
      const described=describeError(error.code,error.detail);
      console.error(mcpConfig.render({lines:[{level:'x',text:(error.publicMessage||described.message).replace(/\.$/,''),next:error.publicNext||described.next}]},{color:human.useColor(process.stderr,process.env)}));
      process.exitCode=1;return;
    }
    if(options.json)output(options,result);else console.log(mcpConfig.render(result,{color:human.useColor(process.stdout,process.env)}));
    if(!result.ok)process.exitCode=1;return;
  }
  if(command==='workflow'||options.workflow)return workflowCommand(options);
  if(command==='trust-view') {
    const view=require('../lib/trust-view.cjs');
    const problem=view.validate(options);
    if(problem)usage(problem,view.HELP);
    const expectedCut=options.expectedCut!==undefined?expectedCutFromFile(options.expectedCut):undefined;
    const report=await view.build(await state.loadState(options.project),options,expectedCut);
    if(options.json)output(options,report);
    else console.log(await view.describe(report,options.localModel));
    if(!report.verified)process.exitCode=1;
    return;
  }
  if(command==='verify') {
    // The signed history verifies from any folder: a moved or copied project's state loads here (and in
    // relocate) only, and the output names both folders.
    const loaded=await state.loadState(options.project,{allowMoved:true});
    const expectedCut=options.expectedCut!==undefined?expectedCutFromFile(options.expectedCut):undefined;
    const report=await state.verifySegments(loaded,{expectedCut});
    const moved=loaded.recordedProject?{projectMoved:{recorded:loaded.recordedProject,current:loaded.project}}:{};
    output(options,{scope:report.kernel?'tool-decision-and-kernel-receipts':'tool-decision-receipts',kernelRunReportsVerified:false,...report,...moved});
    // The report stays on stdout (JSON, for scripts and --expected-cut); a person also gets one line.
    if(!options.json)console.error(report.valid?`ok ${report.recordCount} receipts verified offline with this project's key`:`x the receipts did not verify offline (${report.errorCode||'SECVELOPE_RECEIPTS_INVALID'})\nnext: keep .secvelope unchanged as evidence; the report above names the segment that failed`);
    if(!options.json && report.valid && report.kernel) {
      const {launches,exits,unmatchedLaunches,latestLaunch}=report.kernel;
      console.error(`kernel.launch ${launches}, kernel.exit ${exits}, unmatched ${unmatchedLaunches}. Latest launch used Landlock ABI ${latestLaunch.landlockAbi}, seccomp SHA-256 ${latestLaunch.seccompProfileSha256}, ruleset SHA-256 ${latestLaunch.rulesetSha256}. Qualification pending.`);
    }
    if(!report.valid)process.exitCode=1;return;
  }
  if(command==='retention'){
    const loaded=await state.loadState(options.project);
    let report;
    if(options.sub==='status')report=retentionLib.retentionStatus(loaded);
    else if(options.sub==='rotate')report=retentionLib.rotateLogs(loaded,{maxLogMb:options.maxLogMb,maxLogFiles:options.maxLogFiles,dryRun:options.dryRun});
    else report=await retentionLib.pruneArtifacts(loaded,state,{maxAgeDays:options.maxAgeDays,maxLogMb:options.maxLogMb,maxLogFiles:options.maxLogFiles,archiveSealed:options.archiveSealed,archiveDir:options.archiveDir,dryRun:options.dryRun});
    if(options.json)output(options,report);else console.log(retentionLib.renderRetention(report));
    return;
  }
  if(command==='relocate'){output(options,await relocateLib.relocate({project:options.project,binPath:__filename}));return;}
  if(command==='wrap'){await wrapCommand(options);return;}
  if(command==='run') {
    if(options.hookRun||options.rest[0]==='claude'){
      if(options.backend!==undefined)usage('The backend option applies only to workload commands.','Run secvelope run claude.');
      if(!options.hookRun&&(options.rest.length!==1||options.egressRaw||options.json||options.events!==undefined||options.noEvents))
        usage('Protected Claude Code requires an interactive terminal and local events.','Run secvelope run claude.');
      if(options.hookRun&&(options.rest.length!==1 || options.rest[0]!=='claude'||options.egressRaw||options.json||options.events!==undefined||options.noEvents))
        usage('Hook mode starts only Claude Code without extra arguments or kernel options.','Use secvelope run --hook claude.');
      const initial=await state.loadState(options.project);
      if(initial.policy.mode!=='enforce'||initial.policy.agentId!=='claude-code'||state.policyChanged(initial))
        fail('E_HOOK_POLICY','Claude requires an accepted Claude Code policy in enforce mode.','Review secvelope status and secvelope policy check.');
      const launch = await require('../lib/policy-launch.cjs').prepare(initial,{
        confirm:async(command,text)=>!(await needsHuman(command,options,text)),
        edit:()=>modelDraftCommand({project:options.project,sub:'chat',designer:true})
      });
      if(!launch)return;
      const loaded=launch.loaded;
      const project = loaded.project;
      if(loaded.policy.mode!=='enforce'||loaded.policy.agentId!=='claude-code'||state.policyChanged(loaded))
        fail('E_HOOK_POLICY','Claude requires an accepted Claude Code policy in enforce mode.','Review secvelope status and secvelope policy check.');
      if(!options.hookRun){
        if(!['darwin','linux'].includes(process.platform)||!process.stdin.isTTY||!process.stdout.isTTY)
          fail('E_PROTECTED_LAUNCH','Protected Claude Code requires an interactive terminal on macOS or Linux.','Run secvelope run claude from your project in a terminal.');
        try{
          const runtime=process.platform==='darwin'?require('../lib/mac-claude.cjs'):require('../lib/linux-claude.cjs');
          const config=runtime.defaults(os.homedir(),process.env);
          process.exitCode=await runtime.launch(launch,config);
        }catch(error){
          if(error.publicMessage)throw error;
          fail('E_PROTECTED_LAUNCH','Protected Claude session stopped. '+(error.message||'Launch check failed.'),'Check secvelope status and docs/agent-launch.md. No host fallback.');
        }
        return;
      }
      const hook = claudeHook.inspect(project,{binPath:__filename});
      if(hook.status!=='pass'||hook.installedCommand!==hook.command||hook.disabledIn||hook.sharedUnreadable||
          hook.nodeEnv.length||!agentHooks(project).wired||managedSettings.inspectManaged({project}).blocksProjectHooks)
        fail('E_HOOK_UNAVAILABLE','The Claude Code hook is missing, disabled or out of date.','Review the project settings, then run secvelope init and secvelope status.');
      const selfTest=await claudeHook.initSelfTest({project,command:hook.command});
      if(!claudeHook.classifySelfTest({mode:'enforce',selfTest}).ok)
        fail('E_HOOK_UNAVAILABLE','The Claude Code hook did not deny the test read.','Run secvelope test and check the project hook.');
      const env={...process.env};
      delete env.SECVELOPE_COMPAT_API_KEY;
      delete env.OPENAI_API_KEY;
      const child=launch.start(()=>{
        console.error('Claude Code · active policy '+loaded.policyDigest+' · host process · routed tool checks only. No kernel sandbox or network filter. Watch with secvelope trustview.');
        return spawn('claude',[],{cwd:project,stdio:'inherit',shell:false,env});
      });
      process.exitCode=await new Promise((resolve,reject)=>{
        child.once('error',()=>reject(Object.assign(new Error('Claude Code could not start.'),{code:'E_CLAUDE_START',
          publicMessage:'Claude Code could not start.',publicNext:'Install Claude Code and check your PATH.'})));
        child.once('exit',(code,signal)=>resolve(code ?? (signal==='SIGINT'?130:1)));
      });
      return;
    }
    if(options.rest[0]==='codex'&&!options.json)usage('Codex needs an adapter for tool checks.','Route each proposed tool call through secvelope check --agent codex. See secvelope help page.');
    if(!options.rest.length)usage('secvelope run needs a command after --: secvelope run -- COMMAND [ARGS...]','For example: secvelope run -- node script.js. The kernel tier runs node, npm, python3 and sh.');
    if(options.events!==undefined&&options.noEvents)usage('--events and --no-events cannot be combined; give one.','Events go to .secvelope/runs/<runId>.ndjson by default; --events TARGET redirects them and --no-events turns them off.');
    if(!options.json)process.stderr.write((options.egressRaw ?
      'secvelope run is a preview. HTTPS is limited to approved hosts through the proxy. Direct networking stays disabled.' :
      RUN_PREVIEW_NOTICE)+'\n');
    // The policy is always the local one: a connection only uploads decisions (it is never a policy source).
    const loaded=await state.loadState(options.project);const policy=loaded.policy,policySource='local';
    const directory=path.join(loaded.stateDir,'runs');if(!fs.existsSync(directory))fs.mkdirSync(directory,{mode:0o700});
    const runId=crypto.randomBytes(16).toString('hex');
    // A run refused before launch (the policy is not in enforce mode) is recorded like a kernel refusal.
    // No events target is chosen yet, so this refusal writes no stream.
    if(policy.mode!=='enforce'){
      try{fail('E_AUDIT_MODE',`The policy is in ${policy.mode} mode; secvelope run launches only in enforce mode.`,'Run secvelope enforce, then run the command again.');}
      catch(error){recordRefusedRun(directory,{runId,policySource,policySha256:policyDigest(policy)},error);throw error;}
    }
    const commandName=options.rest.at(0),args=options.rest.slice(1);
    // Never silent: a policy with content guardrails is told they do not apply inside the run.
    const notApplied=policy.contentGuardrails?['contentGuardrails']:[];
    if(notApplied.length&&!options.json)process.stderr.write(RUN_GUARDRAILS_NOTICE+'\n');
    // Default to on: a run you cannot review later is the behaviour this task
    // fixes. --no-events opts out; --events TARGET redirects it.
    if(options.noEvents)options.events=null;
    else if(options.events===undefined)options.events=path.join(directory,`${runId}.ndjson`);
    const emit=makeEmitter(options.events,{runId,policySha256:policyDigest(policy),policySource});
    let planned=null,endedLine=true;
    // Refused file accesses are counted from the workload's own output as it
    // streams (Landlock writes no denial record); stdout and stderr are
    // counted apart so a line is never joined across the two.
    const outDenials=runsLib.createDenialCounter(),errDenials=runsLib.createDenialCounter();
    let result,stderrTail='';
    const kernelReceipts=require('../lib/receipts.cjs');
    let launchedKernel=null;
    try{
      // Report an unsupported command before policy drift. Both checks run
      // before any backend discovery and use the same inputs as the launch.
      require('../lib/kernel-launch.cjs').runtimeFor(commandName);
      require('../lib/policy-launch.cjs').assertProjectPolicy(loaded);
      result=await kernel.runKernel({backend:options.backend,root:loaded.project,policy,command:commandName,args,
        ...(options.egressRaw?{egress:{allow:options.egressRaw}}:{}),allowCreation:policy.dataAccess.allowCreate===true,
        // The signed kernel.launch is written as soon as the launcher report is validated; if it cannot be written the run fails closed.
        onLaunchReport:async summary=>{await kernelReceipts.appendKernelLaunchReceipt({project:loaded.project,runId,kernel:summary});launchedKernel=summary;},
        onPlan:plan=>{planned=plan;emit('kernel.ruleset',plan);},
        onStdout:chunk=>{process.stdout.write(chunk);if(process.stdout.isTTY&&chunk.length)endedLine=String(chunk).endsWith('\n');outDenials.push(chunk);emit('workload.stdout',{text:chunk});},
        onStderr:chunk=>{process.stderr.write(chunk);if(chunk.length)endedLine=String(chunk).endsWith('\n');errDenials.push(chunk);stderrTail=(stderrTail+String(chunk)).slice(-4096);emit('workload.stderr',{text:chunk});}});
    }catch(error){
      // A refused launch is a run too: it gets a report, so secvelope runs
      // lists it as refused (CODE) instead of an interrupted run.
      if(!endedLine)process.stderr.write('\n');
      enrichKernelRefusal(error,{project:loaded.project,command:commandName,args,stderrTail});
      // The stream ends with run.finished too (after the buffered workload
      // output it flushes), carrying the code only: the message and detail can
      // hold raw workload text that the events redactor never saw.
      try{emit('run.finished',{exitCode:null,signal:null,refused:{code:refusalCode(error)}});}catch{/* the stream never changes the refusal */}
      recordRefusedRun(directory,{runId,policySource,policySha256:policyDigest(policy)},error);
      throw error;
    }
    const denialsOut=outDenials.result(),denialsErr=errDenials.result();
    const measured=Number.isSafeInteger(result.openDenials) && result.openDenials>=0;
    const denials=measured ? {count:result.openDenials,signal:'kernel-native',complete:false,
      breakdown:{fs:result.openDenials,syscall:0,egress:0},coverage:'openat',outputCount:denialsOut.count+denialsErr.count}
      : {count:denialsOut.count+denialsErr.count,first:denialsErr.first||denialsOut.first||null,signal:'workload-output',complete:false};
    const report={at:new Date().toISOString(),runId,policySource,policySha256:policyDigest(policy),exitCode:result.exitCode,signal:result.signal,stopped:result.stopped||null,denials,kernel:result.kernel,...(notApplied.length?{notApplied}:{})};
    // The signed kernel.exit follows every recorded launch, including a run stopped by the timeout or the egress watchdog (exit code 137).
    let exitReceiptError=null;
    if(launchedKernel && measured)
      launchedKernel={...launchedKernel,denialTelemetry:{available:true,signal:'kernel-native',breakdown:denials.breakdown}};
    else if(launchedKernel?.network==='filtered-proxy' && result.denialTelemetry)
      launchedKernel={...launchedKernel,denialTelemetry:result.denialTelemetry};
    if(launchedKernel){try{await kernelReceipts.appendKernelExitReceipt({project:loaded.project,runId,kernel:launchedKernel,exitCode:result.exitCode,signal:result.signal,stopped:result.stopped});}catch(error){exitReceiptError=error;}}
    emit('run.finished',{exitCode:result.exitCode,signal:result.signal,kernel:result.kernel,denials});
    publishPrivate(path.join(directory,`${runId}.json`),report);
    // The report always starts its own line, so a line-by-line reader finds it after unterminated workload text.
    if(options.json){if(!endedLine)process.stderr.write('\n');console.error(JSON.stringify({secvelope:report}));}
    else {if(!endedLine)process.stderr.write('\n');console.error(human.runSummary(report,{plan:planned,mode:policy.mode,events:options.events,cwd:process.cwd(),color:human.useColor(process.stderr,process.env)}));}
    process.exitCode=Number.isInteger(result.exitCode)?result.exitCode:1;
    // A launch with no recorded exit is never silent: the run reports failure so the stream is not trusted as complete.
    if(exitReceiptError){process.stderr.write(`secvelope: the kernel.exit receipt could not be written (${exitReceiptError.code||'unknown'}); verify will flag UNMATCHED_KERNEL_LAUNCH.\n`);process.exitCode=1;}
    return;
  }
  if(command==='test') {
    const loaded=await state.loadState(options.project);
    // A service that cannot start is not a fatal error here: each gate probe
    // reports its own "service did not answer" failure (see selftest.cjs).
    try{await ensureService(options.project);}catch{/* surfaced per probe */}
    // Backstop for selftest.cjs's own vetting: the only command string this
    // CLI will ever hand to /bin/sh is the one claudeHook.hookCommand builds
    // for this project now; anything else runs this CLI's gate handler.
    let ownCommand=null;
    try{ownCommand=claudeHook.hookCommand({nodePath:claudeHook.stableNodePath().nodePath,binPath:__filename,project:claudeHook.assertProjectScope(options.project)});}catch{/* never run an installed command */}
    const deps={loaded,
      evaluate:call=>service.requestService(options.project,'/evaluate',{method:'POST',body:call}),
      hooks:{inspect:project=>claudeHook.inspect(project,{binPath:__filename}),
        answer:(payload,installedCommand)=>hookAnswer(options.project,payload,ownCommand!==null&&installedCommand===ownCommand?installedCommand:null)},
      // Records plus the read's scope: a history longer than the segments read is only partly checked.
      gateHistory:async()=>{const read=await runsLib.readGateDecisions(loaded);return{records:read.records,scope:read.scope,segments:runsLib.MAX_SEGMENTS_READ};},
      kernel:{runKernel:kernel.runKernel,compileRules:kernel.compileRules,assertSharedRoot:kernel.assertSharedRoot},
      // The Tier 1 hook *state* (requested/loaded/observed) is read from
      // .secvelope/agent-hooks.json, the same record secvelope status already
      // reads (SessionStart's own loadedAt), not inferred from receipt history.
      agentHooks:agentHooks(options.project),
      managedSettings:managedSettings.inspectManaged({project:loaded.project}),
      skipKernel:options.skipKernel===true};
    const report=await selftest.runSelfTest(deps);
    if(options.json)output(options,report);else console.log(selftest.renderSelfTest(report));
    process.exitCode=report.verdict==='fail'?1:0;return;
  }
  if(command==='runs') {
    const loaded=await state.loadState(options.project);
    if(options.showId!==undefined) {
      let decisions=[],gateHistoryError=null;
      try{decisions=(await runsLib.readGateDecisions(loaded)).records;}catch(error){gateHistoryError=error.code||'RECEIPT_UNAVAILABLE';}
      const resolved=resolveRunOrSession(loaded,options.showId,decisions,gateHistoryError);
      if(resolved.kind==='run') {
        const view=runsLib.readRun(loaded.stateDir,resolved.runId);
        if(options.json)output(options,runJsonView(view));else console.log(runsLib.renderRun(view));
        return;
      }
      const sessionDecisions=decisions.filter(record=>record.sessionId===resolved.sessionId).sort((a,b)=>a.occurredAt<b.occurredAt?-1:1);
      const view={sessionId:resolved.sessionId,decisions:sessionDecisions,
        blocked:sessionDecisions.filter(r=>r.effectiveDecision==='deny').length,
        wouldBlock:sessionDecisions.filter(r=>r.originalDecision==='deny'&&r.effectiveDecision==='allow').length,
        selfTest:claudeHook.isSelfTestSession(resolved.sessionId),agent:runsLib.agentOf(resolved.sessionId),
        currentPolicy:loaded.policy,currentPolicyDigest:policyDigest(loaded.policy)};
      if(options.json)output(options,{kind:'gate-session',sessionId:view.sessionId,agent:view.agent,decisions:view.decisions,blocked:view.blocked,wouldBlock:view.wouldBlock});
      else console.log(runsLib.renderSession(view));
      return;
    }
    const list=runsLib.listRuns(loaded.stateDir,{limit:20});
    let sessions=[],gateHistoryError=null,gateHistoryScope=null;
    try{const decisions=await runsLib.readGateDecisions(loaded);sessions=runsLib.summarizeSessions(decisions.records);gateHistoryScope=decisions.scope;}
    catch(error){gateHistoryError=error.code||'RECEIPT_UNAVAILABLE';}
    const view={runs:list,sessions,gateHistoryError,gateHistoryScope};
    if(options.json)output(options,view);else console.log(runsLib.renderRunList(view));
    return;
  }
  if(command==='remove'){await removeCommand(options);return;}
  if(command==='approve'){
    // Issuing an approval token lets a blocked call through, so it is a person's decision: the same
    // presence gate as policy accept (terminal, no agent environment or ancestor, typed phrase).
    if(await needsHuman('approve',options))return;
    const loaded=await state.loadState(options.project,{requirePolicy:false});
    const approved=approvalsLib.approvePending(loaded.stateDir,options.approvalId);
    if(options.json)console.log(JSON.stringify(approved,null,2));
    else console.log(`ok approved ${approved.approvalId} for ${approved.gateTool || 'tool'} (expires ${approved.expiresAt})\napproval token: ${approved.approvalToken}\nre-run check with: secvelope check --approval-token ${approved.approvalToken}`);
    return;
  }
  if(command==='allow'){
    process.exitCode=await allowLib.runAllow({project:options.project,receipt:options.receiptId,exact:options.exact===true,forDuration:options.forDuration,json:options.json});
    return;
  }
  if(command==='observe') {
    const loaded=await state.loadState(options.project);
    const since=options.trustLive && !options.since ? 0 : observeLib.parseSince(options.since);
    if(Number.isNaN(since))usage('--since takes a duration such as 30s, 10m, 2h or 1d, or an ISO time such as 2026-09-27T14:00:00Z.','secvelope observe [<run or session id prefix>] [--since DURATION|ISO] [--project DIR] [--json]');
    process.exitCode=await observeLib.observe({loaded,id:options.observeId,since,trustLive:options.trustLive,json:options.json,env:process.env});
    return;
  }
  // secvelope sync: decision metadata to the connected control plane (lib/upload.cjs). --quiet prints
  // nothing (the hook starts it detached); the exit code still says whether events are left pending.
  if(command==='sync') {
    // One transport: the connection connect saved (credential from the Keychain) and remote.postAudit.
    const loaded=await state.loadState(options.project,{requirePolicy:false});
    let connected=null;
    try{connected=remote.loadConnection(loaded.project,{keychain:keychainOptions()});}
    catch(error){if(options.quiet){process.exitCode=1;return;}throw error;}
    const report=connected?await uploadLib.flushNow(loaded.project,{connection:{agentId:connected.agentId,labels:{developer:connected.developer,device:connected.device,project:connected.project}},post:remote.uploader(connected)}):uploadLib.notConnectedReport();
    if(!options.quiet){if(options.json)output(options,report);else console.log(uploadLib.renderSync(report,{color:human.useColor(process.stdout,process.env)}));}
    process.exitCode=uploadLib.syncExitCode(report);return;
  }
  if(command==='keys'&&options.sub==='rotate') {
    const loaded=await state.loadState(options.project,{requirePolicy:false});
    const res=await evidenceLib.rotateSigningKeys(loaded);
    // The running project service holds the signing key it opened at start; after a rotation it would
    // refuse every decision with RECEIPT_KEY_INCOHERENT. Stop it the way secvelope stop does, so the next
    // secvelope check starts a service on the rotated key.
    let serviceStopped=false;
    try{await service.stopService(loaded.project);serviceStopped=true;}
    catch(error){if(error.code!=='SECVELOPE_SERVICE_NOT_RUNNING')throw error;}
    output(options,{...res,serviceStopped});return;
  }
  if(command==='export') {
    const loaded=await state.loadState(options.project,{requirePolicy:false});
    const exported=await evidenceLib.exportSignedEvidence(loaded,{keyDir:options.keyDir||null,env:process.env,outPath:options.out||null});
    if(options.out)output(options,{exported:true,signed:true,out:path.resolve(options.out),streamId:exported.manifest.streamId,recordCount:exported.manifest.recordCount,segmentCount:exported.manifest.segmentCount,signerKeyId:exported.manifest.signerKeyId,keySource:exported.manifest.keySource});
    else output(options,exported);
    return;
  }
  if(command==='sidecar') {
    if(!options.tenantsDir)usage('secvelope sidecar requires --tenants-dir DIR','secvelope sidecar --port 8080 --tenants-dir ./tenants');
    const envName=options.tokenEnv||'SECVELOPE_SIDECAR_TOKEN';
    const token=options.token||(new Map(Object.entries(process.env)).get(envName)||null);
    if(options.tokenEnv&&!token)fail('SIDECAR_TOKEN_REQUIRED',`The environment variable ${options.tokenEnv} named by --token-env is empty or unset.`,'Set it to the bearer token clients must send, or pass the token in SECVELOPE_SIDECAR_TOKEN.');
    if(!token&&!options.allowUnauthenticated)fail('SIDECAR_TOKEN_REQUIRED','secvelope sidecar requires a bearer token: set SECVELOPE_SIDECAR_TOKEN, pass --token-env NAME, or pass --token TOKEN.','Set SECVELOPE_SIDECAR_TOKEN to a long random secret and send it as Authorization: Bearer <token>. For local development only, --allow-unauthenticated starts the sidecar without a token.');
    const store=options.storeFile?serverSdkLib.createFileStore(options.storeFile):serverSdkLib.createMemoryStore();
    let started;
    try{started=await sidecarLib.startSidecar({port:Number.isSafeInteger(options.port)?options.port:8080,host:options.host||'127.0.0.1',tenantsDir:options.tenantsDir,token,allowUnauthenticated:options.allowUnauthenticated===true,store});}
    catch(error){if(error&&/^SIDECAR_TOKEN_/.test(String(error.code)))fail(error.code,error.message,'Set SECVELOPE_SIDECAR_TOKEN to a long random secret.');throw error;}
    output(options,{ready:true,url:started.url,port:started.port,host:started.host,tenants:started.manager.listTenants(),storeType:store.type});
    await new Promise(resolve=>{process.once('SIGTERM',()=>started.close().then(resolve));process.once('SIGINT',()=>started.close().then(resolve));});
    return;
  }
  fail('E_UNKNOWN_COMMAND');
}
main().catch(error=>{
  const code=typeof error.code==='string'&&/^[A-Z][A-Z0-9_]{1,80}$/.test(error.code)?error.code:'E_SECVELOPE';
  // Every refusal: a code for machines, a sentence and a next step for people.
  const described=describeError(code,error.detail);
  // POLICY_INVALID carries the first validation error (field and suggestion) about the person's own policy.
  const policyDetail=code==='POLICY_INVALID'&&typeof error.detail==='string'?`The policy is invalid: ${error.detail.replace(/[\u0000-\u001f\u007f]+/g,' ')}`:null;
  console.error(JSON.stringify({error:code,message:error.publicMessage||policyDetail||described.message,next:error.publicNext||described.next}));
  // A wrap that failed before the command started is a setup failure, never a command exit.
  process.exitCode=process.argv.at(2)==='wrap'?WRAP_EXIT_SETUP:1;});
