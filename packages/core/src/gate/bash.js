// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Source-derived command families (MIT attribution in LICENSES/MIT-derived.txt),
// with a bounded transparent lexer. No shell runs here and no environment or
// file is read: an expansion is resolved only from what the command itself
// sets and from the context the caller passes (project root, home directory,
// a glob expander).
// Unsupported grammar is refused, never partially parsed.
const MAX_COMMAND_UNITS = 65536;
const MAX_TOKENS = 4096;
const MAX_SEGMENTS = 128;
// noglob, nocorrect and - are zsh precommand modifiers (zsh is the default
// shell on macOS): they run the rest of the words as a command.
const INDIRECT = new Set(['eval','exec','source','.','env','builtin','alias','unalias','hash','enable','trap','shopt','declare','typeset','readonly','function',
  'noglob','nocorrect','-']);
// Shell reserved words and compound-command keywords, bash's and zsh's
// (repeat, foreach, end). A command whose first word is one of these is not a
// simple command: the words after it run under a grammar this parser does not
// model (conditionals, loops, negation, groups, function bodies, timing). It is
// refused hard, so no mode turns it into an allow. `time` here is the keyword
// spelling only; /usr/bin/time and other spellings of the program stay an exec
// wrapper.
const RESERVED = new Set(['!','if','then','elif','else','fi','while','until','for','do','done','case','esac','select','function','in','coproc','time','{','}','[[',']]',
  'repeat','foreach','end']);
function refuseCompound() { return refuse('BASH_UNSUPPORTED_SYNTAX', true); }
// A soft refusal never hides a hard one: when classify refuses one of the
// given segments hard (compound syntax as the program word after allowlisted
// assignments or inside an exec wrapper, a reserved word or a word the lexer
// marked for { } [[ ]]; or the wrapper limit), that refusal is returned.
function hardest(refusal, segments) {
  if (refusal.hard) return refusal;
  for (const segment of segments) {
    const result = classify(segment, null);
    if (!result.ok && result.hard) return result;
  }
  return refusal;
}
// Programs that run the rest of their words as a command. The modelled forms
// are unwrapped so the inner command is classified and matched by its own
// name; the rest are refused like INDIRECT.
const EXEC_WRAPPERS = new Set(['timeout','nice','nohup','time','stdbuf','ionice','caffeinate','chrt','taskset','unbuffer','script','watch',
  'gtimeout','gnice','gnohup','gstdbuf','gtime','arch','setsid','flock','xcrun','sandbox-exec',
  'screen','dtach','abduco','cgexec','daemonize','proot','numactl','prlimit','setpriv','toybox','busybox',
  'npx','bunx','pnpx','uvx']);
const PKG_EXEC_WRAPPERS = new Set(['npx','bunx','pnpx','uvx']);
// GNU coreutils as Homebrew installs them on macOS. gtime is GNU time: its
// -p, -v and -o FILE forms are read as time's are (see wrappedCommandIndex),
// and -f FMT and the other options are refused like any other wrapper's.
const WRAPPER_ALIASES = new Map([['gtimeout','timeout'],['gnice','nice'],['gnohup','nohup'],['gstdbuf','stdbuf'],['gtime','time']]);
// Git verbs whose operands name content to read: diff, log, blame and show
// print it, add copies it into the index, status lists it. grep is read on
// its own (gitGrepForm): its words are a pattern, revisions and pathspecs.
const GIT_READ_VERBS = new Set(['diff','log','blame','show','add','status']);
// Names an assignment prefix or export may set. None of them changes which
// program later words execute or which configuration git and npm read.
const ASSIGNMENT_ALLOWLIST = new Set(['NODE_ENV','CI','FORCE_COLOR','NO_COLOR','TZ','LANG','LANGUAGE','LC_ALL','LC_CTYPE','LC_MESSAGES','TERM','COLUMNS','DEBUG','RUST_LOG','RUST_BACKTRACE','PYTHONUNBUFFERED','PYTHONDONTWRITEBYTECODE','PYTHONPATH','PORT','HOST','LOG_LEVEL','NEXT_TELEMETRY_DISABLED','CGO_ENABLED','GOOS','GOARCH','RAILS_ENV','APP_ENV','DJANGO_SETTINGS_MODULE','SECVELOPE_KERNEL_TEST']);
// The builtins of bash and of zsh with every module zsh ships. Only a builtin
// runs in the shell itself, so only a builtin can give a variable a value the
// expansion resolver did not see (read, printf -v, mapfile, local, let,
// getopts, vared, zparseopts, wait -p, zstyle -s, …) or change how a later
// expansion reads (setopt, emulate).
const SHELL_BUILTINS = new Set(['.',':','[','alias','autoload','bg','bind','bindkey','break','builtin','bye','caller','cap','cd','chdir','chgrp','chmod','chown',
  'clone','command','compadd','comparguments','compcall','compctl','compdescribe','compfiles','compgen','complete','compopt','compgroups','compquote','compset',
  'comptags','comptry','compvalues','continue','declare','dirs','disable','disown','echo','echotc','echoti','emulate','enable','eval','example','exec','exit',
  'export','false','fc','fg','float','functions','getcap','getln','getopts','hash','help','history','integer','jobs','kill','let','limit','ln','local','log',
  'logout','mapfile','mkdir','mv','noglob','pcre_compile','pcre_match','pcre_study','popd','print','printf','private','pushd','pushln','pwd','r','read',
  'readarray','readonly','rehash','return','rm','rmdir','sched','set','setcap','setopt','shift','shopt','source','stat','strftime','suspend','sync','syserror',
  'sysopen','sysread','sysseek','syswrite','test','times','trap','true','ttyctl','type','typeset','ulimit','umask','unalias','unfunction','unhash','unlimit',
  'unset','unsetopt','vared','wait','whence','where','which','zcompile','zcurses','zdelattr','zf_chgrp','zf_chmod','zf_chown','zf_ln','zf_mkdir','zf_mv',
  'zf_rm','zf_rmdir','zf_sync','zformat','zftp','zgdbmpath','zgetattr','zle','zlistattr','zmodload','zparseopts','zprof','zpty','zregexparse','zselect',
  'zsetattr','zsocket','zstat','zstyle','zsystem','ztcp','ztie','zuntie']);
// Builtins that never assign a shell variable. cd and pushd change only the
// directory (tracked as cwds), export and unset are read where they are
// classified, and command is accepted only as command -v or -V.
const KEEPS_BINDINGS = new Set([':','[','test','echo','true','false','pwd','exit','return','break','continue','cd','pushd','command','export','unset','kill',
  'jobs','bg','fg','disown','type','which','whence','where','umask','ulimit','times','help','rehash','sync','chgrp','chmod','chown','ln','mkdir','mv','rm','rmdir']);
// set options that leave every expansion as it was.
const SET_KEEPS_OPTIONS = new Set(['errexit','nounset','xtrace','verbose','pipefail','allexport','errtrace']);
// Whether a command may assign a shell variable, or change how one expands,
// in a way the resolver does not follow. Then no binding made before it, and
// neither HOME nor PWD, is trusted afterwards.
function rebinds(head, args) {
  if (!SHELL_BUILTINS.has(head)) return false;
  // printf -v NAME (bash and zsh) and print -v NAME (zsh) assign; options
  // come before the format.
  if (head === 'printf' || head === 'print') {
    for (const arg of args) {
      if (arg === '--' || arg === '-' || !arg.startsWith('-')) return false;
      if (arg.includes('v')) return true;
    }
    return false;
  }
  // unset -m PATTERN (zsh) unsets every variable the pattern matches.
  if (head === 'unset') return !args.every(arg => arg === '--' || /^-[fvn]+$/.test(arg) || /^[A-Za-z_][A-Za-z0-9_]*$/.test(arg));
  if (head === 'set') {
    for (let i = 0; i < args.length; i += 1) {
      const arg = args.at(i);
      if (/^[-+][euxvaE]+$/.test(arg)) continue;
      if (/^[-+][euxvaE]*o$/.test(arg) && SET_KEEPS_OPTIONS.has(args.at(i + 1))) { i += 1; continue; }
      return true;
    }
    return false;
  }
  return !KEEPS_BINDINGS.has(head);
}
const STANDARD_DEVICES = new Set(['/dev/null','/dev/stdout','/dev/stderr']);
const MAX_CWDS = 8;
const MAX_BRACKET_GROUPS = 8;
// Exec wrappers unwrapped around one command. Each is classified again, so the
// bound keeps the recursion shallow and the work linear in the command.
const MAX_WRAPPER_DEPTH = 16;
const SHELLS = new Set(['sh','bash','zsh','ksh','dash','ash','fish']);
const INTERPRETERS = new Set(['python','python2','python3','py','node','nodejs','deno','bun','ts-node','tsx','ruby','perl','php','lua','rscript','r','julia','jupyter','ipython','pwsh','osascript','awk','gawk','sed']);
const EGRESS = new Set(['curl','wget','nc','ncat','netcat','ssh','scp','sftp','rsync','ftp','telnet','aws','gcloud','kubectl','gh','fetch','http']);
const MAIL_COMMANDS = new Set(['mail','mailx','sendmail','msmtp','mutt']);
const PRIVILEGE = new Set(['sudo','su','doas','pkexec','setcap','chroot','setuid']);
const WRITE_COMMANDS = new Set(['rm','mv','cp','mkdir','rmdir','touch','dd','truncate','tee','ln','install','chmod','chown','shred','unlink','mkfs']);
const READ_COMMANDS = new Set(['cat','head','tail','less','more','od','xxd','strings','nl','tac','base64','wc','cut','sort','uniq','grep','egrep','fgrep','md5sum','sha1sum','sha256sum','zcat','gunzip','cmp','diff','readlink','ls','find','tar','gtar','bsdtar','zip','7z','7za','rsync','du','tree','rg','ag','cpio','pax']);
const TREE_COMMANDS = new Set(['find','tar','gtar','bsdtar','zip','7z','7za','rsync','du','tree','rg','ag','cpio','pax']);
const ARCHIVERS = new Set(['tar','gtar','bsdtar','zip','7z','7za','rsync','cpio','pax']);
const GREP_COMMANDS = new Set(['grep','egrep','fgrep','rg','ag']);
const TRANSFERS = new Set(['cp','mv','install','ln']);
const BOOLEAN_OPTIONS = new Map([
  ['cat','AbBenEstTuv'],['head','fqv'],['tail','fqv'],['less','EFGIKLMNQRXefgimsw'],['more','dflpcsu'],
  ['od','abcdfhilovx'],['xxd','aEpr'],['strings','afovV'],['nl','p'],['tac','br'],['base64','Dd'],
  ['wc','clmwL'],['cut','nsz'],['sort','bcdfgihMnRruVz'],['uniq','cdiuDz'],
  ['grep','EFGPHhIiLlNnoqrsSUuvVwxcabR'],['egrep','EFGPHhIiLlNnoqrsSUuvVwxcabR'],['fgrep','EFGPHhIiLlNnoqrsSUuvVwxcabR'],
  ['rg','iInlLqsvwxFcHNoSU'],['ag','iIlLsvw'],['md5sum','btw'],['sha1sum','btw'],['sha256sum','btw'],
  ['zcat','f'],['gunzip','cflnNqrv'],['cmp','bls'],['diff','abBdeEnNqrsStTuUwWxy'],['readlink','efmnqsv'],
  ['ls','aAbBcCdFfGhHiklLmnopqQrRsStTuUx1'],['du','abcdhHkLlmsSx'],['tree','adfghilnpqrsuACDFNQSUx'],
  ['cp','abdfiHlLPprRsvxT'],['mv','finvT'],['ln','finprsvT'],['install','bcdpsv'],['rm','dfiIrRv'],
  ['mkdir','pv'],['rmdir','pv'],['touch','acfm'],['truncate','c'],['tee','ai'],['chmod','fRv'],['chown','fhvR'],['shred','fuvz'],
]);
const path = require('node:path');
// Commands whose operands may hold a value only the run decides ($?, $(…)):
// they print it or ignore it.
const TAINT_DATA_COMMANDS = new Set(['echo','printf','exit','sleep','true','false']);
// Commands a $(…) may run besides transparent file reads: they print facts
// about the system or the repository and change nothing.
const SUBST_QUERY = new Set(['date','basename','dirname','uname','whoami','id','which','hostname','pwd','echo','printf','true','false']);
const GIT_SUBST_VERBS = new Set(['rev-parse','log','show','diff','status','describe','rev-list','merge-base','ls-files','shortlog']);
const MAX_SUBST_DEPTH = 2;
const GLOB_LIMIT = 128;
// Each glob word walks the file system, so a command may hold only a few.
const MAX_GLOB_WORDS = 16;
// Variables that change how the shell, a loader or a common tool behaves. A
// command line may not set them, and a read of PATH is never resolved.
const SENSITIVE_NAMES = new Set(['PATH','IFS','ENV','BASHOPTS','SHELLOPTS','CDPATH','GLOBIGNORE','HOME','USER','LOGNAME','SHELL','PWD','OLDPWD',
  'TMPDIR','TMP','TEMP','TMPPREFIX','PS0','PS1','PS2','PS3','PS4','PROMPT','PROMPT_COMMAND','RPROMPT','NULLCMD','READNULLCMD','HISTFILE','MAIL','MAILPATH',
  'INPUTRC','EDITOR','VISUAL','PAGER','MANPAGER','BROWSER','KUBECONFIG','CLASSPATH','JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','GNUPGHOME','PERLLIB','RUSTC_WRAPPER',
  'RUSTFLAGS','CC','CXX','CFLAGS','LDFLAGS','MAKEFLAGS','ZDOTDIR','FPATH','MANPATH','STTY','path','fpath','cdpath','manpath','mailpath','module_path','psvar',
  'watch','argv','status','pipestatus','options','parameters','functions','aliases','galiases','saliases','commands','builtins','modules','history',
  'histchars','prompt','fignore','dirstack','nameddirs','userdirs','reswords','signals','widgets','keymaps','termcap','terminfo']);
const SENSITIVE_PREFIX = /^(?:BASH_|LD_|DYLD_|GIT_|NODE_|NPM_|YARN_|PNPM_|PYTHON|PERL5|RUBY|GEM_|BUNDLE_|SSH_|GPG_|CURL_|WGET|LESS|XDG_|SECVELOPE_|CLAUDE_|ANTHROPIC_|OPENAI_|AWS_|GOOGLE_|GCLOUD_|CLOUDSDK_|AZURE_|GH_|GITHUB_|DOCKER_|OPENSSL_|SSL_|REQUESTS_|CARGO_|GO[A-Z]|SUDO_|HOMEBREW_|COPYFILE_|ZSH|HIST|DENO_|BUN_|UV_|PIP_|CONDA|VIRTUAL_ENV|JAVA|MAVEN|GRADLE|HTTP|FTP|ALL_PROXY|NO_PROXY)|_PROXY$/i;
function sensitiveName(name) { return SENSITIVE_NAMES.has(name) || SENSITIVE_NAMES.has(name.toUpperCase()) || SENSITIVE_PREFIX.test(name); }
function containedIn(value, root) {
  if (typeof root !== 'string' || !path.isAbsolute(value)) return false;
  const relative = path.relative(root, path.normalize(value));
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}
function refuse(reasonCode = 'BASH_UNSUPPORTED_SYNTAX', hard = false) { return {ok:false,reasonCode,hard}; }
// A directory operand that a recursive command walks, with the class that decides
// which entries matter: names (listings), content (reads) or write (deletes).
function subtree(target, klass, profile = 'plain', extra = null) { return { path: target, klass, profile, ...extra }; }
function word(value, quoted, extra = null) { return extra ? {kind:'word',value,quoted,...extra} : {kind:'word',value,quoted}; }

// A URL operand names its host plainly: no userinfo before the host and no
// backslash anywhere. curl and a WHATWG parser read either differently (curl
// splits userinfo at the first @ and treats a backslash as a host character),
// so a URL rule could not be matched against the host curl connects to.
function plainUrl(value) {
  if (!/^https?:\/\/[^\s]+$/.test(value) || /[{}\[\]\\]/.test(value)) return false;
  const authority = value.replace(/^https?:\/+/, '').split(/[/?#]/, 1).at(0);
  if (authority.includes('@')) return false;
  try { const url = new URL(value); return !url.username && !url.password; } catch (_) { return true; }
}
function networkOperands(head, args, result) {
  let explicitOutput = false, urlCount = 0;
  if (args.length && args.every(arg => ['--help','--version'].includes(arg))) return true;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (!arg.startsWith('-')) {
      if (!plainUrl(arg)) return false;
      urlCount += 1; result.urls.push(arg); continue;
    }
    let option = arg, value = null;
    const equal = arg.indexOf('=');
    if (equal !== -1) { option = arg.slice(0,equal); value = arg.slice(equal + 1); }
    else if (arg.length > 2 && (head === 'curl' ? /^-[odTHXF]/.test(arg) : /^-[Ooai]/.test(arg))) {
      option = arg.slice(0,2); value = arg.slice(2);
    }
    const output = head === 'curl' ? ['-o','--output'].includes(option) : ['-O','--output-document','-o','--output-file','-a','--append-output'].includes(option);
    const fileInput = head === 'curl' ? ['-T','--upload-file'].includes(option) : ['-i','--input-file'].includes(option);
    const data = head === 'curl' && ['-d','--data','--data-raw','--data-binary','--data-urlencode','-H','--header','-X','--request','--url'].includes(option);
    if (output || fileInput || data) {
      if (value === null) value = args.at(++i);
      if (value === undefined || !value) return false;
      if (output) {
        if (value.includes('#')) return false; // output substitutions need URL-glob semantics
        if (value !== '-') result.writes.push(value);
        if (head === 'curl' || ['-O','--output-document'].includes(option)) explicitOutput = true;
      } else if (fileInput) { if (value !== '-') result.reads.push(value); }
      else if (option === '--url') {
        if (!plainUrl(value)) return false;
        urlCount += 1; result.urls.push(value);
      } else if (option !== '--data-raw' && option !== '-X' && option !== '--request') {
        const marker = option === '--data-urlencode' ? value.indexOf('@') : value.startsWith('@') ? 0 : -1;
        if (marker !== -1) { const file = value.slice(marker + 1); if (!file) return false; if (file !== '-') result.reads.push(file); }
      }
      continue;
    }
    const alphabet = head === 'curl' ? 'fsSILiv' : 'qSv';
    const longFlags = head === 'curl' ? ['--silent','--show-error','--fail','--location','--head','--include','--compressed'] : ['--quiet','--verbose','--server-response'];
    if (value !== null || (!longFlags.includes(option) && (!/^-[A-Za-z]+$/.test(option) || ![...option.slice(1)].every(unit => alphabet.includes(unit))))) return false;
  }
  // Wget's implicit filenames/server-selected names are not a transparent
  // destination. A named output or stdout must be explicit in this profile.
  return (urlCount > 0 || (head === 'wget' && result.reads.length > 0)) && (head === 'curl' || explicitOutput);
}
// The destination of a command that logs in to another host (ssh, sftp, scp, rsync) or of git's
// network verbs (clone, fetch, pull, push, ls-remote, remote add/set-url, submodule add) names a
// login on a host, not data sent to it. Each destination operand is returned as its literal word
// and the spans of its [user@]host[:port] authorities: a bare [user@]host for ssh and sftp, the
// SCP-like [user@]host:path (and rsync's host::module), and the userinfo and host of an ssh://,
// git+ssh://, ssh+git://, sftp://, scp:// or rsync:// URL; ssh, sftp and scp also take -J jump
// hosts. The content guardrail's pii family reads exactly those spans of the command text as not
// personal (guardrails.js). Only a wholly literal word counts (no expansion, substitution, glob or
// here-document); the operands are found by each command's own option grammar, so an option
// value, the command ssh runs remotely, a path after the colon and every other word stay data.
// No % in a login name: user%host@relay is a relayed address, read as data.
const DEST_USER = '[A-Za-z0-9._+-]+';
const DEST_HOST = '(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\\[[0-9A-Fa-f:.]+\\])';
const DEST_LOGIN = new RegExp(`^(?:${DEST_USER}@)?${DEST_HOST}$`);
const DEST_AUTHORITY = new RegExp(`^(?:${DEST_USER}@)?${DEST_HOST}(?::\\d{1,5})?$`);
const DEST_SCP_LIKE = new RegExp(`^(?:${DEST_USER}@)?${DEST_HOST}(?=:)`);
// Options that take a value, per command. A short option takes the rest of its word or the next
// word; a long option without = takes the next word.
const DEST_GRAMMAR = new Map([
  ['ssh', { short: 'BbcDEeFIiJLlmOoPpQRSWw', long: [], schemes: ['ssh'], login: true, first: true }],
  ['sftp', { short: 'BbcDFiJloPRSsX', long: [], schemes: ['sftp'], login: true, scpLike: true, first: true }],
  ['scp', { short: 'cDFiJloPSX', long: [], schemes: ['scp'], scpLike: true }],
  ['rsync', { short: 'efBTM', schemes: ['rsync'], scpLike: true, long: ['rsh','rsync-path','filter','exclude','include','exclude-from','include-from','files-from',
    'temp-dir','compare-dest','copy-dest','link-dest','backup-dir','suffix','chmod','chown','usermap','groupmap','partial-dir','log-file','log-file-format',
    'out-format','password-file','port','sockopts','timeout','contimeout','bwlimit','max-size','min-size','max-delete','block-size','checksum-choice',
    'compress-choice','compress-level','skip-compress','modify-window','iconv','remote-option','write-batch','only-write-batch','read-batch','protocol',
    'address','outbuf','info','debug','stop-after','stop-at','early-input','checksum-seed','max-alloc'] }],
]);
const GIT_SCHEMES = ['ssh', 'git+ssh', 'ssh+git'];
const GIT_FETCH_LONG = ['depth','deepen','shallow-since','shallow-exclude','refmap','jobs','upload-pack','server-option','negotiation-tip','filter','recurse-submodules-default'];
const GIT_DEST_GRAMMAR = new Map([
  ['clone', { short: 'objuc', long: ['origin','branch','upload-pack','reference','reference-if-able','separate-git-dir','depth','shallow-since','shallow-exclude',
    'config','template','jobs','filter','bundle-uri','server-option','ref-format','revision'], at: [0] }],
  ['fetch', { short: 'jo', long: GIT_FETCH_LONG, at: [0] }],
  ['pull', { short: 'josX', long: [...GIT_FETCH_LONG, 'strategy', 'strategy-option'], at: [0] }],
  ['push', { short: 'o', long: ['receive-pack','exec','push-option','repo'], at: [0] }],
  ['ls-remote', { short: 'o', long: ['upload-pack','server-option','sort'], at: [0] }],
  ['remote', { short: 'tm', long: ['track','master'], sub: new Map([['add', [2]], ['set-url', [2, 3]]]) }],
  ['submodule', { short: 'b', long: ['branch','name','reference','depth'], sub: new Map([['add', [1]]]) }],
]);
function literalWord(token) {
  return Boolean(token) && !token.parts && !token.expanded && !token.expands && !token.tainted && !token.glob && !token.fromGlob &&
    !token.heredoc && !token.bracket && !token.procsub;
}
// The operand indexes from `from` on, and the -J values (index and offset into the word).
function destinationWords(args, from, grammar) {
  const operands = [], jumps = [];
  for (let i = from; i < args.length; i += 1) {
    const arg = args.at(i);
    if (grammar.first && operands.length) break;
    // After --, every word is an operand; for ssh and sftp still only the first one is the
    // destination (the rest is the command ssh runs remotely, or sftp's nothing).
    if (arg === '--') { for (let j = i + 1; j < args.length && !(grammar.first && operands.length); j += 1) operands.push(j); break; }
    if (arg.startsWith('--')) { if (!arg.includes('=') && grammar.long.includes(arg.slice(2))) i += 1; continue; }
    if (arg.startsWith('-') && arg.length > 1) {
      for (let k = 1; k < arg.length; k += 1) {
        if (!grammar.short.includes(arg.at(k))) continue;
        const attached = k < arg.length - 1;
        if (arg.at(k) === 'J') jumps.push(attached ? { index: i, offset: k + 1 } : { index: i + 1, offset: 0 });
        if (!attached) i += 1;
        break;
      }
      continue;
    }
    operands.push(i);
  }
  return { operands, jumps };
}
// The authority span of one destination, or null when the word is not a destination form.
function destinationSpan(word, offset, grammar) {
  const value = word.slice(offset);
  const url = /^([a-z+]+):\/\/([^/?#]*)/.exec(value);
  if (url) {
    if (!grammar.schemes.includes(url.at(1)) || !DEST_AUTHORITY.test(url.at(2))) return null;
    return [offset + url.at(1).length + 3, url.at(2).length];
  }
  if (grammar.login && DEST_LOGIN.test(value)) return [offset, value.length];
  const scp = grammar.scpLike ? DEST_SCP_LIKE.exec(value) : null;
  return scp ? [offset, scp.at(0).length] : null;
}
function networkDestinations(head, args, argTokens) {
  let grammar = DEST_GRAMMAR.get(head), from = 0, at = null;
  if (head === 'git') {
    let verb = -1;
    for (let i = 0; i < args.length; i += 1) {
      if (!args.at(i).startsWith('-')) { verb = i; break; }
      if (args.at(i) === '-C') i += 1;
    }
    const git = verb === -1 ? undefined : GIT_DEST_GRAMMAR.get(args.at(verb));
    if (!git) return [];
    grammar = { ...git, schemes: GIT_SCHEMES, scpLike: true };
    from = verb + 1;
    at = git.at;
  }
  if (!grammar) return [];
  const { operands, jumps } = destinationWords(args, from, grammar);
  if (grammar.sub) at = grammar.sub.get(args.at(operands.at(0) ?? -1)) || [];
  const picked = head === 'git' ? at.map(n => operands.at(n)).filter(index => index !== undefined) : operands;
  const destinations = [];
  for (const index of picked) {
    const at = WORD_STARTS.get(argTokens.at(index));
    if (!literalWord(argTokens.at(index)) || at === undefined) continue;
    const span = destinationSpan(args.at(index), 0, grammar);
    if (span) destinations.push({ word: args.at(index), at, spans: [span] });
  }
  for (const { index, offset } of jumps) {
    const word = args.at(index), at = WORD_STARTS.get(argTokens.at(index));
    if (word === undefined || !literalWord(argTokens.at(index)) || at === undefined) continue;
    const spans = [];
    let start = offset;
    for (const hop of word.slice(offset).split(',')) {
      const span = destinationSpan(word, start, { schemes: ['ssh'] }) || (DEST_AUTHORITY.test(hop) ? [start, hop.length] : null);
      if (!span || span.at(0) + span.at(1) > start + hop.length) { spans.length = 0; break; }
      spans.push(span);
      start += hop.length + 1;
    }
    if (spans.length) destinations.push({ word, at, spans });
  }
  return destinations;
}

function heredocMessage(command, at) {
  // Matches exactly: $(cat <<'D'\n<body>\nD\n)  followed by the closing quote.
  const header = /^\$\(cat <<[ ]?(?:'([A-Za-z_][A-Za-z0-9_]{0,31})'|"([A-Za-z_][A-Za-z0-9_]{0,31})")\n/.exec(command.slice(at, at + 96));
  if (!header) return null;
  const delimiter = header[1] || header[2];
  const bodyStart = at + header[0].length;
  let lineStart = bodyStart;
  for (;;) {
    if (lineStart > command.length) return null;
    let lineEnd = command.indexOf('\n', lineStart);
    if (lineEnd === -1) lineEnd = command.length;
    if (command.slice(lineStart, lineEnd) === delimiter) {
      let cursor = lineEnd;
      while (' \t\n'.includes(command.at(cursor) ?? 'x')) cursor += 1;
      if (command.at(cursor) !== ')' || command.at(cursor + 1) !== '"') return null;
      return { value: command.slice(bodyStart, lineStart).replace(/\n+$/, ''), end: cursor + 1 };
    }
    if (lineEnd >= command.length) return null;
    lineStart = lineEnd + 1;
  }
}
// The word after << names the line that ends a here-document. Any quoting in
// it (<<'EOF', <<"EOF", <<\EOF, <<E"OF") keeps the body literal; <<- strips
// leading tabs. Returns null for a delimiter this parser does not read.
function heredocHeader(command, j) {
  let strip = false;
  if (command.at(j) === '-') { strip = true; j += 1; }
  while (command.at(j) === ' ' || command.at(j) === '\t') j += 1;
  let delimiter = '', quotedDelimiter = false;
  for (; j < command.length; j += 1) {
    const c = command.at(j);
    if (c === '\'' || c === '"') {
      const close = command.indexOf(c, j + 1);
      if (close === -1) return null;
      delimiter += command.slice(j + 1, close); quotedDelimiter = true; j = close; continue;
    }
    if (c === '\\') { if (j + 1 >= command.length) return null; delimiter += command.at(j + 1); quotedDelimiter = true; j += 1; continue; }
    if (' \t\n\r;&|<>()'.includes(c)) break;
    delimiter += c;
  }
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(delimiter)) return null;
  return { entry: { delimiter, quoted: quotedDelimiter, strip, body: null }, end: j - 1 };
}

// A $ form read into a word part: $NAME and ${NAME} (resolved later against
// the bindings the command itself makes), $? (a value nothing can steer) and
// $(…) (a substitution, analysed as a command of its own). Every other form
// ($((…)), ${…} operators, positional and special parameters, $'…', $"…") is
// refused. A $ that starts no expansion is a literal character.
// zsh (the default shell on macOS) reads more after a $: $~X globs the value,
// $=X splits it, $^X distributes it, $+X tests it, $X:r, $X:t, $X:l (a
// modifier letter or & after the colon) change an unbraced name's value and
// $X[1,4] takes part of it, in or out of double quotes; $[…] is arithmetic in
// both shells. None of these is resolved here, so each is refused rather than
// read as literal text. A colon before any other character (PATH=$PATH:/bin,
// $X:bin) is literal text in both shells.
const ZSH_FLAG_AFTER_DOLLAR = new Set(['~', '=', '^', '+', '[']);
const ZSH_AFTER_NAME = /^(?::[aAcefFghlpPqQrsStuwWx&]|\[)/;
function dollar(command, i, inDouble) {
  const next = command.at(i + 1);
  if (next === '(') {
    if (command.at(i + 2) === '(') return refuse('BASH_INDIRECTION');
    const end = substitutionEnd(command, i + 2);
    if (end === -1) return refuse('BASH_INDIRECTION');
    return { ok: true, part: { kind: 'subst', inner: command.slice(i + 2, end), raw: command.slice(i, end + 1), quoted: inDouble }, end };
  }
  if (next === '{') {
    const m = /^\$\{([A-Za-z_][A-Za-z0-9_]{0,127})\}/.exec(command.slice(i, i + 140));
    if (!m) return refuse('BASH_INDIRECTION');
    return { ok: true, part: { kind: 'var', name: m.at(1), raw: m.at(0), quoted: inDouble }, end: i + m.at(0).length - 1 };
  }
  if (next !== undefined && /[A-Za-z_]/.test(next)) {
    const m = /^\$([A-Za-z_][A-Za-z0-9_]*)/.exec(command.slice(i, i + 140));
    if (!m || m.at(1).length > 128) return refuse('BASH_INDIRECTION');
    if (ZSH_AFTER_NAME.test(command.slice(i + m.at(0).length, i + m.at(0).length + 2))) return refuse('BASH_INDIRECTION');
    return { ok: true, part: { kind: 'var', name: m.at(1), raw: m.at(0), quoted: inDouble }, end: i + m.at(0).length - 1 };
  }
  if (ZSH_FLAG_AFTER_DOLLAR.has(next)) return refuse('BASH_INDIRECTION');
  if (next === '?') return { ok: true, part: { kind: 'special', name: '?', raw: '$?', quoted: inDouble }, end: i + 1 };
  if (next === undefined || (!/[A-Za-z0-9_{(*@#?$!-]/.test(next) && (inDouble || (next !== '\'' && next !== '"')))) return { ok: true, part: null, end: i };
  return refuse('BASH_INDIRECTION');
}
// The index of the ) that closes a $( opened just before start, or -1 when
// the text inside holds a form this parser does not read there (backticks,
// here-documents, comments) or the parentheses never close.
function substitutionEnd(command, start) {
  let depth = 1, q = '';
  for (let i = start; i < command.length; i += 1) {
    const c = command.at(i);
    if (q === '\'') { if (c === '\'') q = ''; continue; }
    if (c === '\\') { i += 1; continue; }
    if (q === '"') {
      if (c === '"') q = '';
      else if (c === '`') return -1;
      else if (c === '$' && command.at(i + 1) === '(') { depth += 1; i += 1; }
      continue;
    }
    if (c === '\'' || c === '"') { q = c; continue; }
    if (c === '`') return -1;
    if (c === '<' && command.at(i + 1) === '<') return -1;
    if (c === '#' && (i === start || /[\s;&|(]/.test(command.at(i - 1)))) return -1;
    if (c === '(') depth += 1;
    else if (c === ')') { depth -= 1; if (depth === 0) return i; }
  }
  return -1;
}

// One finite for statement may stand among the command's lists: for NAME in
// WORD...; do BODY; done, with a newline allowed for either ;. It is read from
// the words as they are lexed: for, in, do and done are keywords only where
// this grammar expects them, unquoted; NAME is a plain variable name that is
// not sensitive; each WORD is literal text (quotes allowed, nothing the shell
// expands); the body is ordinary segments, run once per WORD (see
// analyzeWith). Any other shape, a second or nested loop, a pipe, background
// job or redirect on the statement, or a loop inside $(…) is compound syntax,
// refused hard like before.
const MAX_LOOP_ITEMS = 16;
const MAX_LOOP_BODY = 16;
const LOOP_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const LOOP_ENTRY = new Set([null, ';', '\n', '&&', '||']);
const LOOP_BODY_SEPARATORS = new Set([';', '\n', '&&', '||', '|']);
// seen.loop is set once a for statement is read, so the caller can refuse
// anything else in the command hard.
// WORD_STARTS holds, for each word of a command lexed with offsets (the top-level command of a
// call only), the index of its first unit in that command. networkDestinations hands it on so the
// content guardrail reads the operand where the parser found it (guardrails.js destinationRanges).
const WORD_STARTS = new WeakMap();
function lex(command, seen = {}, offsets = false) {
  const segments = [];
  let wordStart = 0;
  // A word is read as parts: literal text (quoted or not) and the $ forms
  // above, which the resolver replaces before classification.
  let tokens = [], parts = [], quote = '', started = false, quoted = false;
  let segmentStart = 0, tokenCount = 0, preceding = null;
  let quoteFresh = false, quoteOpen = -1, heredoc = false, groups = 0, bracket = false, glob = false;
  const text = () => parts.map(part => part.kind === 'lit' ? part.text : part.raw).join('');
  function lit(value, inQuote) {
    const last = parts.at(-1);
    if (last && last.kind === 'lit' && last.quoted === inQuote) last.text += value;
    else parts.push({ kind: 'lit', text: value, quoted: inQuote });
  }
  // Here-documents opened on the current line; their bodies start after the
  // next unquoted newline, in order.
  const openHeredocs = [];
  function consumeHeredocs(from) {
    let pos = from;
    for (const entry of openHeredocs) {
      const lines = [];
      for (;;) {
        if (pos > command.length) return -2;
        let end = command.indexOf('\n', pos);
        if (end === -1) end = command.length;
        const line = command.slice(pos, end), compared = entry.strip ? line.replace(/^\t+/, '') : line;
        if (compared === entry.delimiter) { entry.body = lines.join('\n'); pos = end + 1; break; }
        if (end >= command.length) return -2;
        lines.push(compared); pos = end + 1;
      }
    }
    openHeredocs.length = 0;
    return Math.min(pos - 1, command.length);
  }
  // commandWords counts the words of this segment that are not redirection
  // targets; while it is 0 the word being read is the command's first word.
  let commandWords = 0, compound = false;
  const redirectTarget = () => tokens.length > 0 && tokens.at(-1).kind === 'redirect';
  const atHead = () => commandWords === 0 && !redirectTarget();
  // loop: the for statement, by phase (name, in, items, do, body, after,
  // closed). at is the index of the character that ends the word being read.
  let loop = null, at = 0;
  // Reads the finished word as part of the for statement; true when it was.
  function loopWord() {
    const value = text(), literal = !glob && !bracket && !heredoc && parts.every(part => part.kind === 'lit');
    const keyword = word => literal && !quoted && value === word;
    if (loop && !['body', 'closed'].includes(loop.phase)) {
      tokenCount += 1; loop.words += 1;
      if (loop.phase === 'name' && literal && !quoted && LOOP_NAME.test(value) && !RESERVED.has(value) && !sensitiveName(value)) { loop.name = value; loop.phase = 'in'; }
      else if (loop.phase === 'in' && keyword('in')) loop.phase = 'items';
      else if (loop.phase === 'items' && literal && value && !/[\x00-\x1f\x7f]/.test(value)) loop.items.push(value);
      else if (loop.phase === 'items' && !glob && !heredoc && !quoted && parts.every(part => part.kind === 'lit') && /^([A-Za-z0-9_.\/-]*)\{([A-Za-z0-9_.\/-]+(?:,[A-Za-z0-9_.\/-]+){1,31})\}([A-Za-z0-9_.\/-]*)$/.test(value)) {
        const bm = /^([A-Za-z0-9_.\/-]*)\{([A-Za-z0-9_.\/-]+(?:,[A-Za-z0-9_.\/-]+){1,31})\}([A-Za-z0-9_.\/-]*)$/.exec(value);
        for (const alt of bm.at(2).split(',')) loop.items.push(`${bm.at(1)}${alt}${bm.at(3)}`);
      }
      else if (loop.phase === 'do' && keyword('do')) { loop.phase = 'body'; loop.bodyStart = segments.length; segmentStart = at; }
      else compound = true;
      return true;
    }
    if (redirectTarget() || commandWords !== 0 || tokens.length) return false;
    if (keyword('for') && !loop && LOOP_ENTRY.has(preceding)) {
      loop = { phase: 'name', name: null, items: [], bodyStart: -1, bodyEnd: -1, words: 1 };
      seen.loop = true; tokenCount += 1;
      return true;
    }
    if (keyword('done') && loop && loop.phase === 'body' && segments.length > loop.bodyStart && (preceding === ';' || preceding === '\n')) {
      loop.phase = 'after'; loop.bodyEnd = segments.length; loop.words += 1; tokenCount += 1;
      return true;
    }
    return false;
  }
  function flush() {
    if (started && !loopWord()) {
      const value = text();
      const extra = heredoc ? { heredoc: true } : bracket ? { bracket: true } : {};
      if (parts.some(part => part.kind !== 'lit')) extra.parts = parts;
      // NAME=… is an assignment only when NAME= is written unquoted.
      const first = parts.at(0);
      const assign = first && first.kind === 'lit' && !first.quoted ? /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(first.text) : null;
      if (assign) extra.assign = assign.at(1);
      if (glob) extra.glob = true;
      if (!redirectTarget()) {
        if (commandWords === 0 && RESERVED.has(value)) compound = true;
        commandWords += 1;
      }
      const token = word(value, quoted, Object.keys(extra).length ? extra : null);
      if (offsets) WORD_STARTS.set(token, wordStart);
      tokens.push(token); tokenCount += 1;
    }
    parts = []; started = false; quoted = false; heredoc = false; groups = 0; bracket = false; glob = false;
  }
  function segment(end, separator) {
    flush();
    if (!tokens.length) return false;
    segments.push({text:command.slice(segmentStart,end).trim(),tokens,preceding});
    tokens = []; preceding = separator; commandWords = 0;
    return true;
  }
  // A soft refusal, unless classify refuses a segment read so far hard
  // (compound syntax behind an assignment or exec wrapper): then that refusal
  // is returned, as it would have been had the lexer reached the end. partial
  // stands for the word being read.
  function soft(reasonCode = 'BASH_UNSUPPORTED_SYNTAX', partial = null) {
    const pending = partial ? [...tokens, partial] : redirectTarget() ? tokens.slice(0, -1) : tokens;
    return hardest(refuse(reasonCode), [...segments, {text:'',tokens:pending,preceding}]);
  }
  for (let i = 0; i < command.length; i += 1) {
    // A reserved word read as a command's first word refuses the whole command
    // hard, before any later character can refuse it softly.
    if (compound) return refuseCompound();
    const c = command.at(i), next = command.at(i + 1);
    at = i;
    // While no word is open, the next unit that opens one is this one.
    if (!started) wordStart = i;
    if (quote) {
      if (c === quote) { quote = ''; continue; }
      if (quote === '"' && c === '\\') {
        if (next === undefined) return soft();
        if (next === '\n') { i += 1; continue; }
        lit(['\\','"','$','`'].includes(next) ? next : `\\${next}`, true);
        i += 1; continue;
      }
      if (quote === '"' && c === '`') return soft('BASH_INDIRECTION');
      if (quote === '"' && c === '$') {
        // The quoted-heredoc message shape is a literal message, and only as
        // the whole word: nothing before the opening quote and nothing before $(.
        const message = quoteFresh && i === quoteOpen + 1 && next === '(' ? heredocMessage(command, i) : null;
        if (message) {
          const after = command.at(message.end + 1);
          if (after !== undefined && !' \t\n\r;&|<>'.includes(after)) return soft('BASH_INDIRECTION');
          parts = [{ kind: 'lit', text: message.value, quoted: true }]; heredoc = true; quote = ''; i = message.end;
          continue;
        }
        const e = dollar(command, i, true);
        if (!e.ok) return soft(e.reasonCode);
        if (e.part) parts.push(e.part); else lit('$', true);
        i = e.end; continue;
      }
      lit(c, true); continue;
    }
    if (c === '\'' || c === '"') { quoteFresh = !started; quoteOpen = i; quote = c; started = true; quoted = true; continue; }
    if (c === '\\') {
      if (next === undefined) return soft();
      if (next !== '\n') { started = true; quoted = true; lit(next, true); }
      i += 1; continue;
    }
    if (c === ' ' || c === '\t') { flush(); continue; }
    // A # that starts a word starts a comment, to the end of the line. Inside
    // a word it stays refused (zsh's extended glob reads it as a pattern).
    if (c === '#' && !started) { while (i + 1 < command.length && command.at(i + 1) !== '\n') i += 1; continue; }
    if (c === '`') return soft('BASH_INDIRECTION');
    if (c === '$') {
      started = true;
      const e = dollar(command, i, false);
      if (!e.ok) return soft(e.reasonCode);
      if (e.part) parts.push(e.part); else lit('$', false);
      i = e.end; continue;
    }
    // A <( … ) that is a whole word, after the program and not a redirect
    // target, is read as a word of its own (see procsub in resolveSegment).
    // Otherwise the word before <( or >( is complete: read it before refusing,
    // so a reserved word there is seen.
    if (c === '<' && next === '(' && !started && !atHead() && !redirectTarget()) {
      const end = substitutionEnd(command, i + 2), after = end === -1 ? undefined : command.at(end + 1);
      if (end !== -1 && (after === undefined || ' \t\n\r;&|'.includes(after))) {
        started = true;
        parts.push({ kind: 'procsub', inner: command.slice(i + 2, end), raw: command.slice(i, end + 1) });
        i = end;
        flush();
        continue;
      }
    }
    if ((c === '<' || c === '>') && next === '(') { flush(); return soft('BASH_INDIRECTION'); }
    if (c === '~') {
      // Bash tilde-expands a word-initial ~ and one after = or :. Anywhere else
      // in a word (HEAD~1) it is an ordinary character.
      const previous = command.at(i - 1);
      const value = text();
      if (!value || previous === '=' || previous === ':' || value.endsWith('=') || value.endsWith(':')) return soft();
      lit(c, false); continue;
    }
    // { } [[ ]] in a command's first word (a group, a conditional, or a brace
    // expansion that picks the program) are compound syntax, and so they are
    // in the program word after allowlisted assignments or inside an exec
    // wrapper: classify decides that on the word marked `compound`. Anywhere
    // else (mkdir -p src/{a,b}, find -exec {} \;, echo }) they stay a soft
    // refusal.
    if (((c === '[' || c === ']') && next === c) || c === '{' || c === '}') {
      if ((c === '{' || c === '}') && loop && loop.phase === 'items') { started = true; lit(c, false); continue; }
      if (atHead()) return refuseCompound();
      return soft('BASH_UNSUPPORTED_SYNTAX', word(text() + c, quoted, { compound: true }));
    }
    if (c === '[') {
      const close = command.indexOf(']', i + 1);
      const body = close === -1 ? '' : command.slice(i + 1, close);
      if (!/^[A-Za-z0-9_.]+$/.test(body) || groups >= MAX_BRACKET_GROUPS) return soft();
      groups += 1; bracket = true; started = true; lit(`[${body}]`, false); i = close; continue;
    }
    // An unquoted ( or ) only ever belongs to compound syntax: a subshell,
    // arithmetic, a function definition, a case pattern or an array.
    if (c === '(' || c === ')') return refuseCompound();
    // An unquoted * or ? makes the word a glob, expanded over the project
    // before the command is classified.
    if (c === '*' || c === '?') { started = true; glob = true; lit(c, false); continue; }
    if ('{}]#'.includes(c)) return soft();
    if (c === '<' || c === '>' || (c === '&' && next === '>')) {
      // A contiguous numeric word before redirection is an fd, not an operand.
      if (started && !quoted && parts.length === 1 && parts.at(0).kind === 'lit' && /^\d+$/.test(parts.at(0).text)) { parts = []; started = false; }
      flush();
      // A redirect belongs to a command of the body, never to the statement;
      // a here-document in the body is not read.
      if (loop && loop.phase !== 'closed' && (loop.phase !== 'body' || (c === '<' && next === '<'))) compound = true;
      let op = c;
      if (c === '&') { op = '&>'; i += 1; if (command.at(i + 1) === '>') { op = '&>>'; i += 1; } }
      else if (c === '<' && next === '<') {
        // A here-string (<<<) is not modelled. A here-document is a redirect
        // whose target word carries the body, read after the line ends.
        if (command.at(i + 2) === '<') return soft('BASH_HEREDOC');
        const header = heredocHeader(command, i + 2);
        if (!header) return soft('BASH_HEREDOC');
        openHeredocs.push(header.entry);
        tokens.push({kind:'redirect',value:'<<'}, {kind:'word',value:'',quoted:true,heredocBody:header.entry}); tokenCount += 2;
        i = header.end; continue;
      }
      else if (c === '>' && next === '>') { op = '>>'; i += 1; }
      else if ((c === '>' && (next === '&' || next === '|')) || (c === '<' && (next === '&' || next === '>'))) { op += next; i += 1; }
      tokens.push({kind:'redirect',value:op}); tokenCount += 1;
      continue;
    }
    if (c === ';' || c === '&' || c === '|' || c === '\n' || c === '\r') {
      let separator = c;
      if ((c === '&' && next === '&') || (c === '|' && next === '|')) { separator += next; }
      // Within the for statement the word before may be one of its keywords:
      // ; or a newline ends the words and the body, a newline may come before
      // do, a list operator may follow done, and the body is a list of
      // pipelines. Anything else is refused.
      if (loop && loop.phase !== 'closed') {
        flush();
        if (compound) return refuseCompound();
        if (loop.phase === 'items' && (c === ';' || c === '\n') && loop.items.length) { loop.phase = 'do'; preceding = ';'; segmentStart = i + 1; continue; }
        if (loop.phase === 'do' && c === '\n') { segmentStart = i + 1; continue; }
        if (loop.phase === 'after' && LOOP_ENTRY.has(separator)) {
          loop.phase = 'closed'; preceding = separator;
          if (separator.length === 2) i += 1;
          segmentStart = i + 1;
          continue;
        }
        if (loop.phase !== 'body' || !LOOP_BODY_SEPARATORS.has(separator)) return refuseCompound();
      }
      // The bodies of the here-documents opened on this line follow it. The
      // command continues after the last delimiter line.
      if (c === '\n' && openHeredocs.length) {
        const end = consumeHeredocs(i + 1);
        if (end === -2) return soft('BASH_HEREDOC');
        if ((tokens.length || started) && !segment(i, separator)) return soft();
        i = end; segmentStart = end + 1;
        continue;
      }
      if (!tokens.length && !started && (c === '\n' || c === '\r')) { segmentStart = i + 1; continue; }
      if (!segment(i,separator)) return soft();
      if (separator.length === 2) i += 1;
      segmentStart = i + 1;
      continue;
    }
    if (c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127) return soft();
    started = true; lit(c, false);
    if (tokenCount > MAX_TOKENS || segments.length > MAX_SEGMENTS) return refuse('GATE_LIMIT_EXCEEDED',true);
  }
  if (compound) return refuseCompound();
  if (quote) return soft();
  // A here-document whose body never starts or never ends.
  if (openHeredocs.length) return soft('BASH_HEREDOC');
  if (started || tokens.length) segment(command.length,null);
  else if (preceding === '|' || preceding === '&&' || preceding === '||') return soft();
  if (compound) return refuseCompound();
  // A for statement that never reaches done.
  if (loop && loop.phase !== 'after' && loop.phase !== 'closed') return refuseCompound();
  if (!segments.length) return refuse();
  if (tokenCount > MAX_TOKENS || segments.length > MAX_SEGMENTS) return refuse('GATE_LIMIT_EXCEEDED',true);
  return loop ? {ok:true,segments,loop} : {ok:true,segments};
}

// cut's options. -b, -c and -f take a LIST of numbers and ranges (1-400, 380-,
// -5, 1-60,250-), attached (-c1-400), as the next word, or after --bytes=,
// --characters= or --fields= (or as the word after them); -d and --delimiter
// take exactly one character; --output-delimiter=TEXT is literal text; the
// rest are flags (bundles of n, s and z only). Returns how many words the
// option uses, or 0 for any other form, which is refused: an option value is
// never a path, and a word that fails its grammar (-f.env) is not read as one.
const CUT_LIST = /^(?:\d+(?:-\d*)?|-\d+)(?:,(?:\d+(?:-\d*)?|-\d+))*$/;
const CUT_LONG = new Map([['--bytes','list'],['--characters','list'],['--fields','list'],['--delimiter','delimiter']]);
function cutOption(arg, next) {
  if (/^-[A-Za-z]+$/.test(arg) && [...arg.slice(1)].every(unit => BOOLEAN_OPTIONS.get('cut').includes(unit))) return 1;
  if (['--complement','--only-delimited','--zero-terminated','--help','--version'].includes(arg) || arg.startsWith('--output-delimiter=')) return 1;
  let kind = null, value = next, used = 2;
  if (arg.startsWith('--')) {
    const equal = arg.indexOf('=');
    kind = CUT_LONG.get(equal === -1 ? arg : arg.slice(0, equal)) || null;
    if (equal !== -1) { value = arg.slice(equal + 1); used = 1; }
  } else if (/^-[bcfd]/.test(arg)) {
    kind = arg.at(1) === 'd' ? 'delimiter' : 'list';
    if (arg.length > 2) { value = arg.slice(2); used = 1; }
  }
  if (typeof value !== 'string') return 0;
  if (kind === 'list') return CUT_LIST.test(value) ? used : 0;
  if (kind === 'delimiter') return [...value].length === 1 ? used : 0;
  return 0;
}
// What find prints, for an xargs after it. delimiter is 'newline' or 'nul'
// when no action, or one -print or -print0 at the end, prints; null for two
// actions, an action before a test, or `--`. select is what a plain
// conjunction of -name '*.EXT' and -type f or d tests can print: names that
// end in each .EXT, and of that type (find tests a link itself, so -type f
// never prints one). Depth limits only print less. Any other expression (an
// -o, a negation, a group, -iname, -path, -prune) may print every entry:
// select is null.
const FIND_SUFFIX = /^\*(\.[A-Za-z0-9_+-]{1,32})$/;
// A character xargs splits a name at or reads as a quote or an escape (blanks,
// newlines and other white space, quotes, backslashes), a control character,
// or the replacement for a byte that is not UTF-8.
const XARGS_SPLIT = /[\s'"\\\x00-\x1f\x7f\ufffd]/u;
// The find tests that take the next word as their value (-newer reads it as a
// file, -newerXt as a time).
const FIND_VALUE_TESTS = new Set(['-name','-iname','-path','-ipath','-type','-maxdepth','-mindepth','-size','-mtime','-mmin','-perm','-regex','-iregex']);
const findTakesValue = arg => FIND_VALUE_TESTS.has(arg) || arg === '-newer' || /^-newer[aBcm]t$/.test(arg);
function findEmission(args) {
  let start = 0;
  while (start < args.length && !args.at(start).startsWith('-') && !['!','(',')'].includes(args.at(start))) start += 1;
  // Each test is paired with its value, so a value spelled -print0 (find
  // -name -print0) is never read as an action.
  const terms = [];
  for (let i = start; i < args.length; i += 1) terms.push(findTakesValue(args.at(i)) ? [args.at(i), args.at(++i) ?? ''] : [args.at(i)]);
  const actions = terms.filter(term => term.length === 1 && ['-print','-print0'].includes(term.at(0)));
  if (args.includes('--') || actions.length > 1 || (actions.length && terms.at(-1) !== actions.at(0))) return { delimiter: null, select: null };
  const delimiter = actions.length && actions.at(0).at(0) === '-print0' ? 'nul' : 'newline';
  const tests = actions.length ? terms.slice(0, -1) : terms;
  const select = { suffixes: [], type: null };
  for (const [arg, value] of tests) {
    if (arg === '-a' || arg === '-and') continue;
    if (arg === '-name' && FIND_SUFFIX.test(value)) { select.suffixes.push(FIND_SUFFIX.exec(value).at(1)); continue; }
    if (arg === '-type' && ['f','d'].includes(value) && [null, value].includes(select.type)) { select.type = value; continue; }
    if (['-maxdepth','-mindepth'].includes(arg) && /^\d{1,6}$/.test(value)) continue;
    return { delimiter, select: null };
  }
  return { delimiter, select: select.suffixes.length || select.type ? select : null };
}
// The pipe after find holds only the names it prints when its one kind of
// redirect sends output to /dev/null. Any other (2>&1 above all) may put
// other words there or take the names away; the lexer drops the fd number, so
// which stream a redirect moves is not known.
function findPipeNamesOnly(tokens) {
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens.at(i).kind !== 'redirect') continue;
    const redirect = tokens.at(i), target = tokens.at(++i);
    if (!['>','>>'].includes(redirect.value) || !target || target.value !== '/dev/null') return false;
  }
  return true;
}
// Readers whose appended operands are not all inputs: uniq and xxd write their
// second operand, rsync its last, and gunzip replaces each FILE.gz with FILE
// unless -c sends the output to stdout.
const XARGS_OPERAND_WRITERS = new Set(['uniq','xxd','rsync']);
const gunzipToStdout = args => !args.includes('--') && args.some(arg => /^-[A-Za-z]*c[A-Za-z]*$/.test(arg));
// Operand extraction supports explicit, literal command profiles. Option values
// are accounted for rather than discarded as flags; unknown path-bearing
// option forms refuse the invocation. Opaque archivers/interpreters also carry
// their visible operands, so their advisory criterion cannot rescue a path deny.
function operands(head, args, result) {
  if (head === 'curl' || head === 'wget') return networkOperands(head,args,result);
  const positional = [];
  let options = true, patternProvided = false, recursive = TREE_COMMANDS.has(head);
  let targetDirectory = null, archiveExtract = false, archiveCreate = false, createParents = false;
  let noTargetDirectory = false, ambiguousCopy = false, explicitNoFollow = false, dashOperand = false, hardlink = head === 'ln', symbolic = false;
  // includes: grep --include globs; fileExcludes: a grep --exclude was given,
  // after which the includes no longer describe what grep reads.
  const search = { globs: [], typeFilter: false, excludeDirs: [], hidden: false, noIgnore: false, includes: [], fileExcludes: false };
  if (GREP_COMMANDS.has(head)) result.search = search;
  if (['7z','7za','cpio','pax'].includes(head)) return false;
  if (['tar','gtar','bsdtar'].includes(head) && args.at(0) && !args.at(0).startsWith('-')) return false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (options && arg === '--') { options = false; continue; }
    if (head === 'find' && options && ['!','(',')'].includes(arg)) continue;
    if (head === 'dd') {
      if (arg.startsWith('if=')) result.reads.push(arg.slice(3));
      else if (arg.startsWith('of=')) result.writes.push(arg.slice(3));
      else if (!/^(?:bs|ibs|obs|count|skip|seek|status|conv|iflag|oflag)=[A-Za-z0-9_,]+$/.test(arg)) return false;
      continue;
    }
    if (options && arg.startsWith('-') && arg !== '-') {
      // Following descendant links cannot be proved within operand-only
      // metadata observations. Keep non-following recursive forms available.
      const followsLinks = (['cp','ls','du','rg'].includes(head) && /^-[A-Za-z]*L[A-Za-z]*$/.test(arg)) ||
        (['grep','egrep','fgrep'].includes(head) && /^-[A-Za-z]*[RS][A-Za-z]*$/.test(arg)) ||
        (head === 'tree' && /^-[A-Za-z]*l[A-Za-z]*$/.test(arg));
      if (followsLinks) return false;
      const implicitEffects = (['cp','install'].includes(head) && /^-[A-Za-z]*b[A-Za-z]*$/.test(arg)) ||
        (head === 'install' && /^-[A-Za-z]*d[A-Za-z]*$/.test(arg)) ||
        (head === 'rmdir' && /^-[A-Za-z]*p[A-Za-z]*$/.test(arg));
      if (implicitEffects) return false;
      if (TRANSFERS.has(head) && /^-[A-Za-z]*T[A-Za-z]*$/.test(arg)) noTargetDirectory = true;
      // ln makes a hard link unless -s is given; cp -l and --link make hard links instead of copies,
      // and cp -s symbolic links.
      if (['ln','cp'].includes(head) && /^-[A-Za-z]*s[A-Za-z]*$/.test(arg)) { symbolic = true; if (head === 'ln') hardlink = false; }
      if (head === 'cp' && (arg === '--link' || /^-[A-Za-z]*l[A-Za-z]*$/.test(arg))) { hardlink = true; if (arg === '--link') continue; }
      if (head === 'cp' && /^-[A-Za-z]*r[A-Za-z]*$/.test(arg)) ambiguousCopy = true;
      if (head === 'cp' && /^-[A-Za-z]*P[A-Za-z]*$/.test(arg)) explicitNoFollow = true;
      if (head === 'mkdir' && (arg === '--parents' || /^-[A-Za-z]*p[A-Za-z]*$/.test(arg))) {
        createParents = true;
        if (arg === '--parents') continue;
      }
      if (arg === '--recursive' || /^-[A-Za-z]*[rR][A-Za-z]*$/.test(arg) || (head === 'cp' && /^-[A-Za-z]*a[A-Za-z]*$/.test(arg))) recursive = true;
      if (head === 'find') {
        // Predicates can change traversal or execute programs. Only inert
        // name/type/depth/print/test predicates and boolean operators are
        // transparent here; -exec, -delete, -fprint*, -follow and friends refuse.
        if (FIND_VALUE_TESTS.has(arg)) { if (args.at(++i) === undefined) return false; continue; }
        if (arg === '-newer') { const file = args.at(++i); if (!file) return false; result.reads.push(file); continue; }
        // -newerXt compares with a literal time, never a file; every other
        // -newerXY form names a file and stays refused.
        if (/^-newer[aBcm]t$/.test(arg)) { if (!args.at(++i)) return false; continue; }
        if (['-print','-print0','-empty','-type','-not','-o','-or','-a','-and','-prune','-depth','-xdev','-mount'].includes(arg)) continue;
        return false;
      }
      if (['grep','egrep','fgrep'].includes(head)) {
        const filter = /^(--include|--exclude|--exclude-dir)(?:=(.*))?$/.exec(arg);
        if (filter) {
          const v = filter[2] === undefined ? args.at(++i) : filter[2];
          if (v === undefined || v === '') return false;
          if (filter[1] === '--exclude-dir' && !/[*?[\]\/]/.test(v)) search.excludeDirs.push(v);
          if (filter[1] === '--include') search.includes.push(v);
          if (filter[1] === '--exclude') search.fileExcludes = true;
          continue;
        }
        if (/^-[ABC]$/.test(arg)) { if (!/^\d{1,6}$/.test(args.at(++i) ?? '')) return false; continue; }
        if (/^-[ABC]\d{1,6}$/.test(arg) || /^--colou?r(?:=(?:auto|always|never))?$/.test(arg)) continue;
      }
      if (head === 'rg') {
        if (/^-u+$/.test(arg)) { search.noIgnore = true; search.hidden = true; continue; }
        if (arg === '-.' || arg === '--hidden') { search.hidden = true; continue; }
        if (['--no-ignore','--no-ignore-vcs','--no-ignore-dot'].includes(arg)) { search.noIgnore = true; continue; }
        if (arg === '--no-heading') continue;
        const withEqual = arg.startsWith('--') && arg.indexOf('=') !== -1;
        const name = withEqual ? arg.slice(0,arg.indexOf('=')) : arg;
        const inline = withEqual ? arg.slice(arg.indexOf('=') + 1) : null;
        if (['-t','--type','-T','--type-not'].includes(name)) {
          const v = inline === null ? args.at(++i) : inline;
          if (!/^[A-Za-z0-9_+-]{1,32}$/.test(v ?? '')) return false;
          search.typeFilter = true; continue;
        }
        if (['-A','-B','-C','-d','--max-depth','-m','--max-count'].includes(name)) {
          const v = inline === null ? args.at(++i) : inline;
          if (!/^\d{1,6}$/.test(v ?? '')) return false;
          continue;
        }
        if (['-g','--glob','--iglob'].includes(name)) {
          const v = inline === null ? args.at(++i) : inline;
          if (v === undefined || v === '') return false;
          search.globs.push(v); continue;
        }
      }
      if (head === 'tree') {
        if (arg === '-L') { if (!/^\d{1,4}$/.test(args.at(++i) ?? '')) return false; continue; }
        if (arg === '-I') { if (!args.at(++i)) return false; continue; }
      }
      if (head === 'cut') {
        const used = cutOption(arg, args.at(i + 1));
        if (!used) return false;
        i += used - 1;
        continue;
      }
      // A time format is literal text.
      if (head === 'ls' && /^--time-style=./.test(arg)) continue;
      const equal = arg.indexOf('=');
      const option = equal === -1 ? arg : arg.slice(0,equal);
      const takesValue = ['-e','--regexp','-f','--file','-i','--input','-o','--output','-C','--directory','-t','--target-directory','-n','--lines','-c','--bytes','-d','--delimiter','-k','--key','-I','--ignore','-g','--glob','--iglob','-m','--max-count'].includes(option);
      if (takesValue) {
        // Short options are command-specific: e.g. cat -n and grep -c are
        // booleans, whereas head -n consumes a count. Reject ambiguous forms.
        const patternOption = GREP_COMMANDS.has(head) && ['-e','--regexp'].includes(option);
        const inputFile = (['-f','--file'].includes(option) && GREP_COMMANDS.has(head)) || (head === 'base64' && ['-i','--input'].includes(option));
        const archiveFile = ['-f','--file'].includes(option) && ARCHIVERS.has(head);
        const outputFile = (['-o','--output'].includes(option) && ['sort','base64'].includes(head)) || (option === '--output' && head === 'diff');
        const targetDir = ['-t','--target-directory'].includes(option) && TRANSFERS.has(head);
        const changeDir = ['-C','--directory'].includes(option) && ARCHIVERS.has(head);
        const numeric = ['head','tail'].includes(head) && ['-n','--lines','-c','--bytes'].includes(option);
        const grepValue = GREP_COMMANDS.has(head) && ['-m','--max-count','-g','--glob','--iglob'].includes(option);
        const sortValue = head === 'sort' && ['-k','--key','-t'].includes(option);
        if (patternOption || inputFile || archiveFile || outputFile || targetDir || changeDir || numeric || grepValue || sortValue) {
          const v = equal === -1 ? args.at(++i) : arg.slice(equal + 1);
          if (v === undefined || v === '') return false;
          if (patternOption) patternProvided = true;
          if (inputFile) { result.reads.push(v); if (GREP_COMMANDS.has(head)) patternProvided = true; }
          if (archiveFile && v !== '-') { result.reads.push(v); result.writes.push(v); }
          if (outputFile) result.writes.push(v);
          if (targetDir) targetDirectory = v;
          if (changeDir) return false; // rebasing later operands needs a separate profile
          continue;
        }
      }
      if (ARCHIVERS.has(head) && /^-[A-Za-z]+$/.test(arg)) {
        const alphabet = head === 'rsync' ? 'avrzlpgoDtu' : head === 'zip' ? 'rquv' : 'ctxrvfuzjJa';
        if (![...arg.slice(1)].every(unit => alphabet.includes(unit))) return false;
        if (/[x]/.test(arg)) archiveExtract = true;
        if (/[cru]/.test(arg)) archiveCreate = true;
        if (arg.includes('f')) { const v = args.at(++i); if (!v) return false; if (v !== '-') { result.reads.push(v); result.writes.push(v); } }
        continue;
      }
      // Long flags with embedded values and attached short option values are
      // not guessed. Numeric head/tail counts are an explicit supported case.
      if ((head === 'head' || head === 'tail') && /^-\d+$/.test(arg)) continue;
      if (['--recursive','--verbose','--force','--all','--number','--help','--version'].includes(arg)) continue;
      const alphabet = BOOLEAN_OPTIONS.get(head) || '';
      if (!/^-[A-Za-z]+$/.test(arg) || ![...arg.slice(1)].every(unit => alphabet.includes(unit))) return false;
      continue;
    }
    if (arg !== '-') positional.push(arg); else dashOperand = true;
  }
  if (ambiguousCopy && !explicitNoFollow) return false;
  if (head === 'dd') return true;
  if (GREP_COMMANDS.has(head) && !patternProvided) {
    if (!positional.length) return false;
    positional.shift();
  }
  if (head === 'find' && !positional.length) positional.push('.');
  if (head === 'find') { result.findRoots = positional.slice(); result.findEmission = findEmission(args); }
  if (GREP_COMMANDS.has(head) && recursive && !positional.length) positional.push('.');
  if (['ls','du','tree','rg','ag'].includes(head) && !positional.length) positional.push('.');
  if (TRANSFERS.has(head)) {
    if (targetDirectory !== null && noTargetDirectory) return false;
    // The destination is an ordinary write target: whether it names a tree is
    // decided by what the source turns out to be (see the transfer check).
    if (targetDirectory !== null) result.writes.push(targetDirectory);
    else { if (positional.length < 2) return false; targetDirectory = positional.pop(); result.writes.push(targetDirectory); }
    result.reads.push(...positional);
    for (const source of positional) result.transfers.push({ source, destination: targetDirectory, command: head, recursive, noTargetDirectory, hardlink, symbolic });
    if (head === 'mv') result.writes.push(...positional);
    // mv, ln, cp -l and cp -s add, replace or remove names; none writes into an existing file (nameWrites).
    if (head === 'mv' || head === 'ln' || hardlink || symbolic) result.nameWrites = head === 'mv' ? [targetDirectory, ...positional] : [targetDirectory];
    if (recursive || head === 'mv') for (const source of positional) result.readSubtrees.push(subtree(source, 'content'));
    if (head === 'mv') for (const source of positional) result.writeSubtrees.push(subtree(source, 'write'));
  } else if (head === 'rsync') {
    if (positional.length < 2 || positional.some(value => value.includes(':'))) return false;
    const destination = positional.pop();
    result.reads.push(...positional); result.readSubtrees.push(...positional.map(source => subtree(source, 'content')));
    result.writes.push(destination); result.writeSubtrees.push(subtree(destination, 'write')); result.opaque = true;
  } else if (head === 'zip') {
    if (positional.length < 2) return false;
    const destination = positional.shift();
    result.writes.push(destination); result.reads.push(...positional);
    result.readSubtrees.push(...positional.map(source => subtree(source, 'content', 'plain', { followLinks: true }))); result.opaque = true;
  } else if (head === 'xxd') {
    if (positional.length > 2) return false;
    if (positional.length) result.reads.push(positional.at(0));
    if (positional.length === 2) result.writes.push(positional.at(1));
  } else if (WRITE_COMMANDS.has(head)) {
    if (['chmod','chown','install'].includes(head)) positional.shift();
    result.writes.push(...positional);
    if (['rm','unlink','rmdir'].includes(head)) result.nameWrites = positional.slice(); // they only remove names
    if (createParents) result.parentWrites.push(...positional);
    if (recursive) result.writeSubtrees.push(...positional.map(target => subtree(target, 'write')));
  } else if (READ_COMMANDS.has(head)) {
    // uniq [opts] [INPUT [OUTPUT]]: the second operand names a file uniq writes.
    // A `-` operand (stdin/stdout) is dropped above, so its position is lost;
    // refuse rather than check the wrong operand as the output.
    if (head === 'uniq') {
      if (dashOperand || positional.length > 2) return false;
      if (positional.length === 2) { result.reads.push(positional.at(0)); result.writes.push(positional.at(1)); }
      else result.reads.push(...positional);
    } else result.reads.push(...positional);
    if (head === 'gunzip' && !args.some(arg => /^-[A-Za-z]*c/.test(arg))) {
      for (const item of positional) { if (!item.endsWith('.gz')) return false; result.writes.push(item,item.slice(0,-3)); }
    }
    if (recursive) {
      const listing = ['find','ls','du','tree'].includes(head);
      result.readSubtrees.push(...positional.map(target => listing ? subtree(target,'names')
        : head === 'rg' ? subtree(target,'content','rg',{ globs: search.globs, typeFilter: search.typeFilter, hidden: search.hidden, noIgnore: search.noIgnore })
        : ['grep','egrep','fgrep'].includes(head) ? subtree(target,'content','grep-r',{ excludeDirs: search.excludeDirs, ...(search.fileExcludes ? {} : { includes: search.includes }) })
        : subtree(target,'content')));
    }
    if (ARCHIVERS.has(head)) {
      // Archive creation/extraction without a visible archive target is not a
      // transparent stdout/archive profile. Explicit -f - is supported.
      if ((archiveCreate || archiveExtract) && !args.some(arg => /^-[A-Za-z]*f/.test(arg) || arg === '--file' || arg.startsWith('--file='))) return false;
      result.opaque = true; if (archiveExtract) { result.writes.push('.'); result.writeSubtrees.push(subtree('.','write')); }
    }
  }
  return true;
}
// A path spelled plainly and within the project: no glob metacharacter, no
// newline, and no `..` component. split/csplit output names and unzip's
// extraction directory must be one of these to be modelled as a write.
function plainProjectPath(value) {
  return typeof value === 'string' && value !== '' && !/[*?\n\r]/.test(value) && !value.split('/').includes('..');
}
// Readers and extractors that are not transparent file commands but still name
// a file (or a directory of files) they write: their write targets must be
// checked against the deny lists as writes, not read as inputs.
const EXTRACT_COMMANDS = new Set(['split', 'csplit', 'unzip']);
// The options of split (GNU and BSD) and csplit: for each, whether it takes a
// value ('required', or 'optional' for a long option that takes one only after
// `=`). An option not listed here is refused, so a word is never misread as
// the input or the output prefix.
const SPLIT_SHORT = new Map([['a','required'],['b','required'],['C','required'],['l','required'],['n','required'],['t','required'],['p','required'],
  ['d','none'],['x','none'],['e','none'],['u','none']]);
const SPLIT_LONG = new Map([['suffix-length','required'],['additional-suffix','required'],['bytes','required'],['line-bytes','required'],['lines','required'],
  ['number','required'],['separator','required'],['filter','required'],['numeric-suffixes','optional'],['hex-suffixes','optional'],
  ['elide-empty-files','none'],['unbuffered','none'],['verbose','none']]);
const CSPLIT_SHORT = new Map([['b','required'],['f','required'],['n','required'],['k','none'],['s','none'],['q','none'],['z','none']]);
const CSPLIT_LONG = new Map([['suffix-format','required'],['prefix','required'],['digits','required'],
  ['keep-files','none'],['quiet','none'],['silent','none'],['elide-empty-files','none'],['suppress-matched','none']]);
// Parses getopt-style arguments against the tables: short clusters with an
// attached or separate value, long options with `=VALUE` or a separate value,
// unambiguous long-option abbreviations, and `--`. Returns the options as
// [name, value] pairs and the operands, or null for a form not read here.
function parseOptions(args, shortTable, longTable) {
  const options = [], operands = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { operands.push(...args.slice(i + 1)); break; }
    if (arg === '-' || !arg.startsWith('-')) { operands.push(arg); continue; }
    if (arg.startsWith('--')) {
      const equal = arg.indexOf('=');
      const given = equal === -1 ? arg.slice(2) : arg.slice(2, equal);
      const names = longTable.has(given) ? [given] : [...longTable.keys()].filter(name => name.startsWith(given));
      if (!given || names.length !== 1) return null;
      const name = names.at(0), kind = longTable.get(name);
      if (kind === 'none') { if (equal !== -1) return null; options.push([name, null]); continue; }
      if (equal !== -1) { options.push([name, arg.slice(equal + 1)]); continue; }
      if (kind === 'optional') { options.push([name, null]); continue; }
      if (i + 1 >= args.length) return null;
      options.push([name, args.at(++i)]);
      continue;
    }
    for (let j = 1; j < arg.length; j += 1) {
      const letter = arg.at(j), kind = shortTable.get(letter);
      if (kind === undefined) return null;
      if (kind === 'none') { options.push([letter, null]); continue; }
      if (j + 1 < arg.length) options.push([letter, arg.slice(j + 1)]);
      else if (i + 1 < args.length) options.push([letter, args.at(++i)]);
      else return null;
      break;
    }
  }
  return { options, operands };
}
// A csplit --suffix-format with exactly one integer conversion (flags 0, -, +
// and space, a width and a precision), read as the text before it, the
// characters its rendering of any piece number can hold, the fewest it renders,
// and the text after it; null for any other format.
const LOWER = 'abcdefghijklmnopqrstuvwxyz', DIGITS = '0123456789', HEX = '0123456789abcdef';
function csplitFormat(format) {
  const conversions = format.replace(/%%/g, '').match(/%/g) || [];
  if (conversions.length !== 1) return null;
  const marked = format.replace(/%%/g, '\u0000');
  const m = /%([-0 +]*)([0-9]{0,3})(?:\.([0-9]{1,3}))?([diuoxX])/.exec(marked);
  if (!m) return null;
  const [whole, flags, width, precision, conversion] = m;
  const unmark = text => text.replace(/\u0000/g, '%');
  let chars = conversion === 'o' ? '01234567' : conversion === 'x' ? HEX : conversion === 'X' ? '0123456789ABCDEF' : DIGITS;
  // Padding is spaces unless the 0 flag pads with zeros; + and space mark the sign.
  if (Number(width || 0) > 0 || flags.includes(' ')) chars += ' ';
  if (flags.includes('+')) chars += '+';
  const min = Math.max(Number(width || 0), precision === undefined ? 1 : Number(precision));
  return { before: unmark(marked.slice(0, m.index)), chars, min, after: unmark(marked.slice(m.index + whole.length)) };
}
// The names split or csplit gives its output files, as a language: PREFIX,
// then a run of generated characters (split's letters, digits or hex digits;
// csplit's rendered piece number) of at least min and at most max (null: no
// bound, since GNU split widens its suffix and csplit numbers past its width),
// then split's additional suffix or the rest of csplit's format. The gate
// checks every name in it against the deny rules and the files already there
// (see generatedNamesDeny in evaluate.js), never a sample. null when a suffix
// option cannot be read.
//
// Names are matched in NFC with the prefix and suffix normalized apart from
// the generated run. That only holds when neither composes with a generated
// character (a suffix that starts with a combining mark does: e then U+0301 is
// one character), so such a prefix or suffix is not read either.
function normalizesApart(language) {
  if (language === null) return null;
  const nfc = text => text.normalize('NFC'), { prefix, suffix } = language;
  const apart = [...language.chars].every(c => nfc(`${prefix}${c}`) === `${nfc(prefix)}${c}` && nfc(`${c}${suffix}`) === `${c}${nfc(suffix)}`) &&
    (language.min > 0 || nfc(`${prefix}${suffix}`) === `${nfc(prefix)}${nfc(suffix)}`);
  return apart ? language : null;
}
function splitOutputs(head, options, prefix) {
  const value = name => { const found = options.filter(([key]) => key === name); return found.length ? found.at(-1).at(1) : undefined; };
  const slash = prefix.lastIndexOf('/');
  const dir = slash === -1 ? '.' : prefix.slice(0, slash) || '/', base = prefix.slice(slash + 1);
  if (head === 'split') {
    const lengthText = value('a') ?? value('suffix-length');
    if (lengthText !== undefined && !/^[0-9]{1,2}$/.test(lengthText)) return null;
    const extra = value('additional-suffix') ?? '';
    if (extra.includes('/') || /[\n\r]/.test(extra)) return null;
    const starts = [value('numeric-suffixes'), value('hex-suffixes')].filter(start => start !== undefined && start !== null);
    if (starts.some(start => !/^[0-9A-Fa-f]{1,20}$/.test(start))) return null;
    const numeric = options.some(([key]) => key === 'd' || key === 'numeric-suffixes'), hex = options.some(([key]) => key === 'x' || key === 'hex-suffixes');
    const chars = [...new Set(`${numeric ? DIGITS : ''}${hex ? HEX : ''}` || LOWER)].join('');
    const fixed = lengthText !== undefined && Number(lengthText) > 0;
    return { dir, prefix: base, chars, min: fixed ? Number(lengthText) : 1, max: fixed ? Number(lengthText) : null, suffix: extra };
  }
  const digitsText = value('n') ?? value('digits');
  if (digitsText !== undefined && !/^[0-9]{1,2}$/.test(digitsText)) return null;
  const format = value('b') ?? value('suffix-format');
  const read = format === undefined ? { before: '', chars: DIGITS, min: digitsText === undefined ? 2 : Number(digitsText), after: '' } : csplitFormat(format);
  if (read === null || `${read.before}${read.after}`.includes('/') || /[\n\r]/.test(`${read.before}${read.after}`)) return null;
  return { dir, prefix: `${base}${read.before}`, chars: read.chars, min: read.min, max: null, suffix: read.after };
}
// unzip modes that list, test, print or show archive comments write no file.
const UNZIP_NO_EXTRACT = /[cltpvzZ]/;
function extractOperands(head, args, result) {
  if (head === 'unzip') {
    // unzip [opts] ARCHIVE [member...] [-x member...] [-d DIR]: the archive is
    // read and files are written under DIR (the current directory by default).
    // The members are not known here, so the extraction directory is checked
    // as a write of the subtree and of any name created under it.
    let target = null, archiveSeen = false, extract = true;
    for (let i = 0; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { if (!archiveSeen && args.at(i + 1)) { result.reads.push(args.at(i + 1)); archiveSeen = true; } break; }
      if (arg === '-') continue;
      if (arg.startsWith('-')) {
        // A cluster of option letters, the last of which may be -d with its
        // directory attached (-dDIR, -qdDIR) or as the next word.
        if (arg.startsWith('--')) return false;
        const d = arg.indexOf('d');
        const letters = d === -1 ? arg.slice(1) : arg.slice(1, d);
        if (!/^[A-Za-z]*$/.test(letters)) return false;
        if (UNZIP_NO_EXTRACT.test(letters)) extract = false;
        if (d !== -1) {
          target = d + 1 < arg.length ? arg.slice(d + 1) : args.at(++i);
          if (!plainProjectPath(target)) return false;
        }
        continue;
      }
      if (!archiveSeen) { result.reads.push(arg); archiveSeen = true; }
    }
    if (!extract) return true;
    const dir = target || '.';
    result.writes.push(dir);
    result.writeSubtrees.push(subtree(dir, 'write'));
    (result.extractDirs ||= []).push(dir);
    return true;
  }
  // split [opts] [INPUT [PREFIX]] and csplit [opts] FILE PATTERN...; csplit's
  // output prefix is only `-f PREFIX`. Output files start with the prefix and
  // end in a generated suffix, so every name it can produce is checked as a
  // write (generatedOutputs), with the folder they are created in; a prefix
  // that is not a plain in-project path is refused. split --filter runs a
  // shell command for each piece instead of writing it, and is refused.
  const parsed = parseOptions(args, head === 'split' ? SPLIT_SHORT : CSPLIT_SHORT, head === 'split' ? SPLIT_LONG : CSPLIT_LONG);
  if (!parsed) return false;
  const { options, operands: positional } = parsed;
  if (options.some(([name]) => name === 'filter')) return false;
  // An input of `-` is standard input.
  if (positional.at(0) !== undefined && positional.at(0) !== '-') result.reads.push(positional.at(0));
  if (head === 'split' && positional.length > 2) return false;
  let prefix = head === 'split' ? 'x' : 'xx';
  if (head === 'split' && positional.length === 2) prefix = positional.at(1);
  for (const [name, value] of options) if (head === 'csplit' && ['f', 'prefix'].includes(name)) prefix = value;
  if (!plainProjectPath(prefix)) return false;
  const generated = normalizesApart(splitOutputs(head, options, prefix));
  if (!generated) return false;
  (result.generatedOutputs ||= []).push(generated);
  const slash = prefix.lastIndexOf('/');
  if (slash !== -1) result.writes.push(prefix.slice(0, slash) || '/');
  return true;
}
// sed writes a file with the `w FILE`/`W FILE` commands and the `w` flag on an
// `s` command; the filename runs to the end of the line and cannot be read as
// an operand. awk's print/printf redirect `> FILE`/`>> FILE` names a file the
// same way. The target cannot be checked against the deny lists, so these forms
// are refused (BASH_INDIRECTION) rather than allowed. `sed -i` edits its named
// operands in place and is modelled as a write of each of them (sedForm).
// A sed address: a line number (with GNU ~step), `$`, or a /regex/ or
// \cREGEXc with I/M flags; a range adds `,` and a second address or +N/~N.
const SED_ADDRESS = String.raw`(?:[0-9]+(?:~[0-9]+)?|\$|/(?:\\.|[^\n/])*/[IM]*|\\([^\n\\])(?:\\.|(?!\1)[^\n])*\1[IM]*)`;
const SED_SECOND_ADDRESS = String.raw`(?:[0-9]+|\$|/(?:\\.|[^\n/])*/[IM]*|\\([^\n\\])(?:\\.|(?!\2)[^\n])*\2[IM]*|[+~][0-9]+)`;
const SED_WRITE_COMMAND = new RegExp(String.raw`(?:^|[;{}\n])\s*(?:${SED_ADDRESS}(?:\s*,\s*${SED_SECOND_ADDRESS})?\s*)?(?:!\s*)*[wW][ \t]*[^\s;}]`);
const SED_SUBSTITUTE_WRITE_FLAG = /(?<![A-Za-z0-9])s([^\s\\A-Za-z0-9])(?:\\.|(?!\1)[^\n])*\1(?:\\.|(?!\1)[^\n])*\1[a-zA-Z0-9]*w/;
// awk's print and printf send output to a file with an unparenthesised `>` or
// `>>` (`print > o`, `print > "f"`, `printf(...) >> name`): the target is any
// expression, often a variable the gate cannot read, so any such redirect is
// refused. String literals are blanked first; a `>` inside parentheses is a
// comparison.
function awkRedirects(program) {
  const text = program.replace(/"(?:\\.|[^"\\\n])*"/g, '""');
  const statement = /\b(?:print|printf)\b/g;
  let m;
  while ((m = statement.exec(text)) !== null) {
    let depth = 0;
    for (let i = m.index + m[0].length; i < text.length; i += 1) {
      const c = text.at(i);
      if (c === '(') depth += 1;
      else if (c === ')') depth = Math.max(0, depth - 1);
      else if (depth === 0 && (c === ';' || c === '}' || c === '\n' || c === '|')) break;
      else if (depth === 0 && c === '>') return true;
    }
  }
  return false;
}
function sedProgramWrites(program) { return SED_WRITE_COMMAND.test(program) || SED_SUBSTITUTE_WRITE_FLAG.test(program); }
// The sed scripts given on the command line: each -e/--expression value, and
// the first non-option word when no script option was given. A script file
// (-f) is not read here.
function sedPrograms(args) {
  const programs = [];
  let programGiven = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { if (!programGiven && args.at(i + 1) !== undefined) programs.push(args.at(i + 1)); break; }
    if (['-e','--expression'].includes(arg)) { const v = args.at(++i); if (v !== undefined) programs.push(v); programGiven = true; continue; }
    if (arg.startsWith('--expression=')) { programs.push(arg.slice('--expression='.length)); programGiven = true; continue; }
    if (['-f','--file'].includes(arg)) { i += 1; programGiven = true; continue; }
    if (arg.startsWith('--file=')) { programGiven = true; continue; }
    if (['-l','--line-length'].includes(arg)) { i += 1; continue; }
    if (arg.startsWith('-') && arg !== '-') continue;
    if (arg === '-') continue;
    if (!programGiven) { programs.push(arg); programGiven = true; continue; }
    break;
  }
  return programs;
}
// The awk program text: each -e/--source value and the program word, as gawk
// and as BSD awk read the options, since a plain awk may be either. A word one
// of them takes as an option's value (gawk's -i inplace, -nF SEP, --field SEP)
// is the program for the other, so both readings are returned. null when the
// options are not proved: a gawk option not listed below or ambiguous, a
// letter gawk does not know, a missing value, a program file or no program.
// gawk's options, from its getopt string and long option table: the letter
// each long name stands for (n for --nostalgia and --use-lc-numeric, which
// have none and take no value), and how each letter takes a value (v: always,
// attached or as the next word; o: only attached; n: never).
const GAWK_LONG_OPTIONS = new Map([['assign', 'v'], ['bignum', 'M'], ['characters-as-bytes', 'b'], ['copyright', 'C'], ['csv', 'k'], ['debug', 'D'],
  ['dump-variables', 'd'], ['exec', 'E'], ['field-separator', 'F'], ['file', 'f'], ['gen-pot', 'g'], ['help', 'h'], ['include', 'i'], ['lint', 'L'],
  ['lint-old', 't'], ['load', 'l'], ['locale', 'Z'], ['non-decimal-data', 'n'], ['no-optimize', 's'], ['nostalgia', 'n'], ['optimize', 'O'],
  ['parsedebug', 'Y'], ['persist', 'T'], ['posix', 'P'], ['pretty-print', 'o'], ['profile', 'p'], ['re-interval', 'r'], ['sandbox', 'S'],
  ['source', 'e'], ['trace', 'I'], ['traditional', 'c'], ['use-lc-numeric', 'n'], ['version', 'V']]);
const GAWK_LETTER_VALUES = new Map([...'FfvWeEilZ'].map(letter => [letter, 'v']).concat([...'dDLopT'].map(letter => [letter, 'o']),
  [...'bcCghIkMnNOPrsStVY'].map(letter => [letter, 'n'])));
function gawkPrograms(args) {
  const programs = [];
  let i = 0, file = false, source = false;
  for (; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { i += 1; break; }
    if (arg === '-' || !arg.startsWith('-')) break;
    let letter = null, value;
    const long = /^--([^=]+)(?:=([^]*))?$/.exec(arg);
    if (arg.startsWith('--')) {
      if (!long) return null;
      const names = GAWK_LONG_OPTIONS.has(long.at(1)) ? [long.at(1)] : [...GAWK_LONG_OPTIONS.keys()].filter(name => name.startsWith(long.at(1)));
      if (names.length !== 1) return null;
      letter = GAWK_LONG_OPTIONS.get(names.at(0));
      const takes = GAWK_LETTER_VALUES.get(letter);
      if (long.at(2) !== undefined) { if (takes === 'n') return null; value = long.at(2); }
      else if (takes === 'v') { if (i + 1 >= args.length) return null; value = args.at(++i); }
    } else {
      // A cluster: the first letter that takes a value takes the rest of the word.
      for (let k = 1; k < arg.length; k += 1) {
        const takes = GAWK_LETTER_VALUES.get(arg.at(k));
        if (!takes) return null;
        if (takes === 'n') continue;
        letter = arg.at(k);
        if (k + 1 < arg.length) value = arg.slice(k + 1);
        else if (takes === 'v') { if (i + 1 >= args.length) return null; value = args.at(++i); }
        break;
      }
    }
    if (letter === 'f' || letter === 'E') file = true;
    if (letter === 'e') { programs.push(value); source = true; }
  }
  if (file) return null;
  if (!source) { if (i >= args.length) return null; programs.push(args.at(i)); }
  return programs;
}
// BSD awk reads -f, -F and -v with the value attached or as the next word,
// stops at --, and warns about and skips any other word that starts with -.
function bsdAwkPrograms(args) {
  let i = 0;
  for (; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { i += 1; break; }
    if (arg.length < 2 || !arg.startsWith('-')) break;
    if (arg.at(1) === 'f') return null;
    if ((arg.at(1) === 'F' || arg.at(1) === 'v') && arg.length === 2) { if (i + 1 >= args.length) return null; i += 1; }
  }
  return i < args.length ? [args.at(i)] : null;
}
function awkPrograms(args) {
  const gnu = gawkPrograms(args), bsd = bsdAwkPrograms(args);
  return gnu && bsd ? [...new Set([...gnu, ...bsd])] : null;
}
// git diff --no-index reads its options with Git's parse-options, before and
// after the operands: a cluster of letters, or a long name with its value
// after = or as the next word, whatever that word is (-S -- takes -- as the
// string). Only a -- that is not a value ends the options. Only the options
// below are read, by exact name (an --o… prefix of --output aside); for each,
// how it takes a value (n: never; o: only attached; v: attached or the next
// word), as Git 2.39 lists them for git diff --no-index. Anything else is
// refused.
const GIT_DIFF_LETTERS = new Map([...'abDpRsuwWz'].map(letter => [letter, 'n']).concat([...'BCMU'].map(letter => [letter, 'o']),
  [...'GIOS'].map(letter => [letter, 'v'])));
const GIT_DIFF_LONG_OPTIONS = new Map(['binary','check','compact-summary','cumulative','exit-code','find-copies-harder','full-index','function-context',
  'histogram','ignore-all-space','ignore-blank-lines','ignore-cr-at-eol','ignore-space-at-eol','ignore-space-change','indent-heuristic','irreversible-delete',
  'minimal','name-only','name-status','no-color','no-ext-diff','no-index','no-indent-heuristic','no-patch','no-prefix','no-renames','no-textconv','numstat',
  'patch','patch-with-raw','patch-with-stat','patience','pickaxe-all','pickaxe-regex','quiet','raw','shortstat','summary','text'].map(name => [name, 'n']).concat(
  ['abbrev','break-rewrites','color','color-moved','color-words','dirstat','dirstat-by-file','find-copies','find-renames','ignore-submodules','stat',
    'submodule','unified','word-diff'].map(name => [name, 'o']),
  ['anchored','diff-algorithm','dst-prefix','ignore-matching-lines','inter-hunk-context','line-prefix','src-prefix','word-diff-regex'].map(name => [name, 'v'])));
// The files a git diff --no-index call with a <( … ) operand writes (--output)
// and reads (-O), or null when its words are not proved: an option not listed,
// a missing, empty or non-literal value, a <( … ) or a separate option-like
// word other than -- taken as a value, or no --no-index that is an option Git
// also finds where it looks for one, among the leading option words before
// any other word or --.
function gitNoIndexFiles(args, argTokens, start) {
  const outputs = [], orders = [];
  const literal = at => { const token = argTokens.at(at); return Boolean(token) && !token.procsub && !token.fromGlob && !token.bracket && !token.heredoc && !token.tainted; };
  let noIndex = false, leading = true, ended = false;
  for (let i = start; i < args.length; i += 1) {
    const arg = args.at(i);
    if (ended || arg === '-' || !arg.startsWith('-')) { leading = false; continue; }
    if (!literal(i)) return null;
    if (arg === '--') { ended = true; leading = false; continue; }
    // The option's value: attached, or the next word, which ends Git's own
    // search for --no-index when it is -- or does not start with -. A next
    // word that looks like an option other than -- is refused as a value.
    let takes, value, letter = null;
    const next = () => {
      if (i + 1 >= args.length || !literal(i + 1) || (args.at(i + 1).startsWith('-') && args.at(i + 1) !== '--')) return undefined;
      i += 1;
      if (args.at(i) === '--' || !args.at(i).startsWith('-')) leading = false;
      return args.at(i);
    };
    if (arg.startsWith('--')) {
      const long = /^--([^=]+)(?:=([^]*))?$/.exec(arg);
      if (!long) return null;
      takes = 'output'.startsWith(long.at(1)) ? 'v' : GIT_DIFF_LONG_OPTIONS.get(long.at(1));
      if (!takes || (takes === 'n' && long.at(2) !== undefined)) return null;
      if (long.at(1) === 'no-index') { if (leading) noIndex = true; continue; }
      if (takes !== 'v') continue;
      value = long.at(2) !== undefined ? long.at(2) : next();
      if (!value) return null;
      if ('output'.startsWith(long.at(1))) { if (value.startsWith('-')) return null; outputs.push(value); }
      continue;
    }
    // A cluster: the first letter that takes a value takes the rest of the word.
    for (let k = 1; k < arg.length; k += 1) {
      takes = GIT_DIFF_LETTERS.get(arg.at(k));
      if (!takes) return null;
      if (takes === 'n') continue;
      letter = arg.at(k);
      value = k + 1 < arg.length ? arg.slice(k + 1) : takes === 'v' ? next() : null;
      break;
    }
    if (takes === 'v' && !value) return null;
    if (letter === 'O') orders.push(value);
  }
  return noIndex ? { outputs, orders } : null;
}
// git grep reads its options with Git's parse-options and stops at the first
// word that is not one (option words after it make git fail) or at --. Only
// the options below are read, by exact name, as Git 2.49 lists them for git
// grep (n: no value; c: a count, attached or the next word; e: a pattern, f: a
// file of patterns, each attached or the next word; w: only an optional
// =WHEN). Anything else is refused, so an abbreviation (--no-ind), an option a
// later Git adds and --end-of-options fail toward refusal, and so does
// --cached, which searches the index: it can hold a file the work tree no
// longer has. -O and --open-files-in-pager run a program.
const GIT_GREP_LETTERS = new Map([...'aEFGhHiIlLnocpPqrvwWz'].map(letter => [letter, 'n']).concat([...'ABCm'].map(letter => [letter, 'c']),
  [['e', 'e'], ['f', 'f']]));
const GIT_GREP_LONG = new Map(['all-match','and','basic-regexp','break','column','count','exclude-standard','ext-grep','extended-regexp','files-with-matches',
  'files-without-match','fixed-strings','full-name','function-context','heading','ignore-case','invert-match','line-number','name-only','no-color',
  'no-exclude-standard','no-index','no-recursive','no-textconv','not','null','only-matching','or','perl-regexp','quiet','recurse-submodules','recursive',
  'show-function','text','textconv','untracked','word-regexp'].map(name => [name, 'n']).concat(
  ['after-context','before-context','context','max-count','max-depth','threads'].map(name => [name, 'c']), [['color', 'w']]));
// An exclusion pathspec (:!x, :^x, :(exclude)x, with other magic too).
const GIT_PATHSPEC_EXCLUDE = /^:(?:[!^]|\((?:[^)]*,)?exclude(?:,[^)]*)?\))/;
// The file a <rev>:<path> word names (after a :<stage>: prefix, without a
// leading ./), '' when it names none, or undefined for a word without a colon.
function historyPath(word) {
  const colon = word.indexOf(':');
  if (colon === -1) return undefined;
  let file = word.slice(colon + 1);
  if (colon === 0 && /^[0-3]:/.test(file)) file = file.slice(2);
  while (file.startsWith('./')) file = file.slice(2);
  return file;
}
// What a git grep call reads, from the words after the verb, or { refusal }:
// roots, the folders and files it searches (relative to where git runs);
// named, the words that name them; files, its pattern files; history, the
// files <rev>:<path> words name; revisions, whether a word may name a
// revision; index, whether git searches its index (no --no-index or
// --untracked); excludes, whether git skips what its standard excludes ignore
// (--untracked unless --no-exclude-standard, otherwise only after
// --exclude-standard); and untracked, whether --untracked is given. Without
// -e or -f the first word left is the pattern (a -- before it is skipped). In
// the index a word before -- is a revision whenever it resolves as one, and a
// revision's tree is history the gate cannot see: such a word is read as a
// path (or the file after its colon), and the caller refuses the call after
// those checks, so paths go after --.
// With --no-index or --untracked there are no revisions; a word before -- that
// starts with - makes git fail. A pathspec is a folder or file searched whole;
// one with a wildcard or a backslash (Git's escape) searches the folder before
// it; magic other than an exclusion (which only narrows the search) is
// refused, :/ among it, which reaches past the folder git runs in. With no
// other root the search is where git runs.
function gitGrepForm(args, literal) {
  const unread = { refusal: 'BASH_UNSUPPORTED_SYNTAX' }, files = [];
  let patterns = false, noIndex = false, untracked = false, standard = null, i = 0;
  for (; i < args.length; i += 1) {
    const arg = args.at(i);
    // ( and ) group patterns; Git reads them as options without a dash.
    if (arg === '(' || arg === ')') continue;
    if (arg === '--' || arg === '-' || !arg.startsWith('-')) break;
    let takes, value;
    if (arg.startsWith('--')) {
      const long = /^--([^=]+)(?:=([^]*))?$/.exec(arg);
      if (long && long.at(1) === 'open-files-in-pager') return { refusal: 'BASH_INDIRECTION' };
      takes = long ? GIT_GREP_LONG.get(long.at(1)) : undefined;
      if (!takes || (takes === 'n' && long.at(2) !== undefined)) return unread;
      if (long.at(1) === 'no-index') noIndex = true;
      if (long.at(1) === 'untracked') untracked = true;
      // The last of --exclude-standard and --no-exclude-standard counts.
      if (long.at(1).endsWith('exclude-standard')) standard = long.at(1) === 'exclude-standard';
      if (takes !== 'c') continue;
      value = long.at(2) !== undefined ? long.at(2) : args.at(++i);
    } else {
      // A cluster: a run of digits is a context count (-3, -n3); the first
      // letter that takes a value takes the rest of the word or the next word.
      for (let k = 1; k < arg.length; k += 1) {
        if (/[0-9]/.test(arg.at(k))) continue;
        if (arg.at(k) === 'O') return { refusal: 'BASH_INDIRECTION' };
        takes = GIT_GREP_LETTERS.get(arg.at(k));
        if (!takes) return unread;
        if (takes !== 'n') { value = k + 1 < arg.length ? arg.slice(k + 1) : args.at(++i); break; }
      }
      if (takes === undefined || takes === 'n') continue;
    }
    if (value === undefined || (takes === 'c' && !/^[0-9]{1,6}$/.test(value)) || (takes === 'f' && !value)) return unread;
    if (takes === 'f' && value !== '-') files.push(value);
    if (takes === 'e' || takes === 'f') patterns = true;
  }
  let rest = args.slice(i);
  if (!patterns) {
    if (rest.at(0) === '--') rest = rest.slice(1);
    if (!rest.length) return unread;
    rest = rest.slice(1);
  }
  const dash = rest.indexOf('--'), before = dash === -1 ? rest : rest.slice(0, dash), after = dash === -1 ? [] : rest.slice(dash + 1);
  if (before.some(word => !word || word.startsWith('-'))) return unread;
  const index = !noIndex && !untracked, roots = [], named = [], history = [];
  const search = spec => {
    named.push(spec);
    const wildcard = literal ? -1 : spec.search(/[*?[\\]/), cut = spec.lastIndexOf('/', wildcard);
    roots.push(wildcard === -1 ? spec : cut === -1 ? '.' : cut === 0 ? '/' : spec.slice(0, cut));
  };
  if (index) for (const word of before) {
    const file = historyPath(word);
    if (file === undefined) search(word);
    else if (file) history.push(file);
  }
  for (const spec of index ? after : [...before, ...after]) {
    if (!spec) return unread;
    if (!literal && spec.startsWith(':')) {
      if (GIT_PATHSPEC_EXCLUDE.test(spec)) continue;
      return unread;
    }
    search(spec);
  }
  const revisions = index && before.length > 0;
  // Both --no-index and --untracked make git fail, so neither is credited.
  const excludes = !(noIndex && untracked) && (untracked ? standard !== false : standard === true);
  return { roots: roots.length || revisions ? roots : ['.'], named, files, history, revisions, index, excludes, untracked };
}
// git grep's reads (gitGrepForm) as reads of the result, from the directory
// git -C names (base). Each folder it searches is a git-grep subtree
// (subtree-index.js walkSpec): in the index git reads only the files it
// tracks, which the gate does not see, so where git run in base (gitBase)
// uses a repository, as evaluate.js finds with gitSearch, nothing is walked,
// and each word that names what it searches is checked against the read
// denies, as git log's paths are (a denied file named directly is refused; a
// tracked secret stays readable, as to git log -p). Elsewhere, and with
// --no-index or --untracked, the folder is walked like grep -r
// --exclude-dir=.git; where git moves to a repository it refuses above base
// (in the index or with --no-index; with --untracked it then fails), the
// folder holding that repository is walked instead. Each pattern file is
// read, a <rev>:<path> file is checked like git show's, and a word that may
// name a revision marks the segment for evaluate.js to refuse after the path
// checks. Returns a refusal, or null.
function gitGrepReads(result, args, base, literal) {
  const form = gitGrepForm(args, literal);
  if (form.refusal) return refuse(form.refusal);
  const within = value => !base || path.isAbsolute(value) ? value : value === '.' ? base : `${base}/${value}`;
  const where = form.untracked ? null : { gitBase: within('.') };
  for (const root of form.roots) result.readSubtrees.push(subtree(within(root), 'content', 'git-grep', { index: form.index, excludes: form.excludes, ...where }));
  for (const file of form.files) result.readSubtrees.push(subtree(within(file), 'content'));
  if (form.index && form.named.length) result.opaqueReadOperands = ['--', ...form.named.map(within)];
  if (form.history.length) result.historyReads = form.history;
  if (form.revisions) result.gitRevisions = true;
  return null;
}
// sed and awk programs read as data. A program that parses under the closed
// grammars below runs no other program, reads no file but the operands (or
// standard input) and writes no file but the in-place targets, so for that
// call sed and awk are neither interpreters nor opaque, after a pipe too. Any
// other program, option or operand form is refused. Nothing here runs,
// compiles or matches a program; it is only read.
const TEXT_FILTERS = new Set(['sed', 'awk', 'gawk']);
const MAX_FILTER_PROGRAM_BYTES = 8192;
// A control character other than a tab or a newline.
const FILTER_CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/;
function utf8Bytes(text) {
  let bytes = 0;
  for (const c of text) { const point = c.codePointAt(0); bytes += point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4; }
  return bytes;
}
// The index of the delimiter that closes text opened just before start, or -1.
// A backslash escapes the next character; a newline, a backslash at the end
// and GNU's \c (which reads the character after it as a control character)
// end nothing. brackets says how a bracket expression is read: null as
// ordinary characters (GNU sed, BWK awk), false skipped whole with a literal
// backslash inside (BSD sed), true skipped whole with escaping backslashes
// (gawk). A skipped bracket expression may hold the delimiter.
function delimitedEnd(text, start, delimiter, brackets) {
  for (let i = start; i < text.length; i += 1) {
    const c = text.at(i);
    if (c === '\n') return -1;
    if (c === '\\') {
      const next = text.at(i + 1);
      if (next === undefined || next === '\n' || next === 'c') return -1;
      i += 1;
      continue;
    }
    if (c === delimiter) return i;
    if (c === '[' && brackets !== null) { i = bracketEnd(text, i, brackets); if (i === -1) return -1; }
  }
  return -1;
}
// The ] that closes the bracket expression opened at open: a ] first (after an
// optional ^) is literal, and [:class:], [.coll.] and [=equiv=] are skipped.
function bracketEnd(text, open, escapes) {
  let i = open + 1;
  if (text.at(i) === '^') i += 1;
  if (text.at(i) === ']') i += 1;
  for (; i < text.length; i += 1) {
    const c = text.at(i);
    if (c === '\n') return -1;
    if (c === ']') return i;
    if (c === '\\' && escapes) {
      if (text.at(i + 1) === undefined || text.at(i + 1) === '\n') return -1;
      i += 1;
    } else if (c === '[' && [':', '.', '='].includes(text.at(i + 1))) {
      const close = text.indexOf(`${text.at(i + 1)}]`, i + 2);
      if (close === -1) return -1;
      i = close + 1;
    }
  }
  return -1;
}
// A regular expression is read only when all three readings above end it at
// the same delimiter, so neither a bracket nor an escape can move where the
// next command starts.
function regexEnd(text, start, delimiter) {
  const end = delimitedEnd(text, start, delimiter, null);
  return end !== -1 && delimitedEnd(text, start, delimiter, false) === end && delimitedEnd(text, start, delimiter, true) === end ? end : -1;
}
// The sed script grammar. Commands are separated by `;` or a newline, each
// [address[,address]][!]command. An address is a line number, first~step, `$`,
// /re/ or \cREc (with I or M after it); the second may also be +N or ~N. The
// commands are p P d D n N h H g G x =, l and q/Q with an optional number,
// and s with a delimiter from SED_DELIMITERS and the flags g p i I m M and a
// number. In place only, a\ TEXT, i\ TEXT, c\ TEXT and GNU's one-line a TEXT
// are also read. An address may open a block, ADDRESS[!]{ … }, that holds at
// least one of the commands above (not a, i or c) and no other block; a call
// holds at most MAX_SED_BLOCKS blocks of at most MAX_SED_BLOCK_COMMANDS
// commands each. Everything else is refused: w W r R e F z v, y, a block
// with no address, an empty or unclosed one, a nested one, a } with an
// address or with a command after it on its line, labels and branches
// (: b t T), # comments, the s flags w and e.
const SED_DELIMITERS = '/|#,:@!%+=_;~';
const SED_SIMPLE_COMMANDS = 'pPdDnNhHgGx=';
const MAX_SED_BLOCKS = 16;
const MAX_SED_BLOCK_COMMANDS = 64;
// budget counts the blocks of every script of one call.
function sedScript(script, inPlace, budget = { blocks: 0 }) {
  let i = 0, block = false, inside = 0;
  const at = () => script.at(i);
  const blanks = () => { while (at() === ' ' || at() === '\t') i += 1; };
  const digits = () => { const start = i; while (at() !== undefined && /[0-9]/.test(at())) i += 1; return i > start; };
  const regex = () => {
    let delimiter = '/';
    if (at() === '\\') { i += 1; delimiter = at(); if (delimiter === undefined || !SED_DELIMITERS.includes(delimiter)) return false; }
    const end = regexEnd(script, i + 1, delimiter);
    if (end === -1) return false;
    i = end + 1;
    while (at() === 'I' || at() === 'M') i += 1;
    return true;
  };
  // A first address may be absent; a second, after a comma, may not.
  const address = second => {
    if (second && (at() === '+' || at() === '~')) { i += 1; return digits(); }
    if (at() === '$') { i += 1; return true; }
    if (at() === '/' || at() === '\\') return regex();
    if (digits()) { if (!second && at() === '~') { i += 1; return digits(); } return true; }
    return !second;
  };
  // A command ends at a ; or a newline, or at the } of its block.
  const ended = () => at() === undefined || at() === ';' || at() === '\n' || (block && at() === '}');
  for (;;) {
    while (at() !== undefined && ' \t\n;'.includes(at())) i += 1;
    if (at() === undefined) return !block;
    if (at() === '}') {
      if (!block || inside === 0) return false;
      block = false; i += 1; blanks();
      if (!ended()) return false;
      continue;
    }
    const start = i;
    if (!address(false)) return false;
    const addressed = i > start;
    blanks();
    if (at() === ',') { i += 1; blanks(); if (!address(true)) return false; blanks(); }
    if (at() === '!') { i += 1; blanks(); }
    const command = at();
    i += 1;
    if (command === undefined) return false;
    if (command === '{') {
      if (!addressed || block || (budget.blocks += 1) > MAX_SED_BLOCKS) return false;
      block = true; inside = 0;
      continue;
    }
    if (block && (inside += 1) > MAX_SED_BLOCK_COMMANDS) return false;
    if (SED_SIMPLE_COMMANDS.includes(command)) { /* no argument */ }
    else if (command === 'q' || command === 'Q' || command === 'l') { blanks(); digits(); }
    else if (command === 's') {
      const delimiter = at();
      if (delimiter === undefined || !SED_DELIMITERS.includes(delimiter)) return false;
      const patternEnd = regexEnd(script, i + 1, delimiter);
      const replacementEnd = patternEnd === -1 ? -1 : delimitedEnd(script, patternEnd + 1, delimiter, null);
      if (replacementEnd === -1) return false;
      i = replacementEnd + 1;
      // BSD sed reads blanks between flags; GNU refuses them, which runs nothing.
      while (at() !== undefined && 'gpiImM0123456789 \t'.includes(at())) i += 1;
    } else if (inPlace && !block && 'aic'.includes(command)) return sedText(script.slice(i), command);
    else return false;
    blanks();
    if (!ended()) return false;
  }
}
// The text of a, i or c, after a backslash on the same line or the next, or
// after GNU's one-line a. GNU and BSD both end it at the end of its line
// unless that line ends in a backslash. Here it holds no backslash and no
// second line, so it is the rest of the script: no command follows it.
function sedText(rest, command) {
  let text = rest;
  if (text.startsWith('\\')) text = text.slice(1).replace(/^[ \t]*\n/, '');
  else if (command !== 'a') return false;
  if (text.endsWith('\n')) text = text.slice(0, -1);
  return text.trim() !== '' && !/[\\\n]/.test(text);
}
// The ways sed may read its arguments: GNU getopt (options anywhere before
// `--`, long options in any unambiguous abbreviation), GNU with
// POSIXLY_CORRECT (options end at the first operand) and BSD (options end at
// the first operand, -i takes a required extension, no long options). Which
// sed PATH selects is not known here, so every reading must be read and every
// file any of them reads or writes is checked. Returns the scripts, the
// indices of the operands and of the words used as options, values or the
// script, whether the files are edited in place and the backup suffix, and
// whether a GNU compatibility option was given; or { error: true } for a
// reading in which sed stops with a usage error before it opens any file (a
// long or unknown option for BSD, no script, an option without its value); or
// { refused: true } for a script file (-f, --file), which is not read, and
// for a GNU option outside the lists below, an unknown or ambiguous one, or a
// value given to an option that takes none.
// GNU's compatibility options change how lines are read or reported, never
// which files are read or written, so every word after them is still read
// here: -s, -z, --debug, --posix, --sandbox, --separate, --null-data,
// --zero-terminated and --unbuffered. --help and --version make sed exit
// once it has read the words before them. Every other GNU option
// (--follow-symlinks, --line-length, --binary) is refused.
const SED_READINGS = ['gnu', 'posix', 'bsd'];
const SED_LONG_OPTIONS = ['quiet', 'silent', 'debug', 'expression', 'file', 'follow-symlinks', 'help', 'in-place', 'line-length', 'null-data',
  'zero-terminated', 'posix', 'regexp-extended', 'separate', 'sandbox', 'unbuffered', 'binary', 'version'];
const SED_COMPAT_LONG_OPTIONS = ['debug', 'posix', 'sandbox', 'separate', 'null-data', 'zero-terminated', 'unbuffered'];
const BSD_SED_LETTERS = 'EHIaefilnru';
function sedReading(args, kind) {
  const scripts = [], operands = [], used = [];
  let inPlace = false, suffix = '', options = true, scriptGiven = false, compat = false, exits = false;
  const take = i => { used.push(i); return args.at(i); };
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (options && arg === '--') { used.push(i); options = false; continue; }
    if (!options || arg === '-' || !arg.startsWith('-')) { operands.push(i); if (kind !== 'gnu') options = false; continue; }
    used.push(i);
    if (arg.startsWith('--')) {
      if (kind === 'bsd') return { error: true };
      const equal = arg.indexOf('='), given = equal === -1 ? arg.slice(2) : arg.slice(2, equal);
      const names = SED_LONG_OPTIONS.includes(given) ? [given] : SED_LONG_OPTIONS.filter(name => name.startsWith(given));
      const name = names.length === 1 ? names.at(0) : null;
      if (name === 'in-place') { inPlace = true; suffix = equal === -1 ? '' : arg.slice(equal + 1); continue; }
      if (name !== 'expression') {
        const compatible = SED_COMPAT_LONG_OPTIONS.includes(name) || name === 'help' || name === 'version';
        if (equal !== -1 || !(compatible || ['quiet', 'silent', 'regexp-extended'].includes(name))) return { refused: true };
        if (compatible) compat = true;
        if (name === 'help' || name === 'version') exits = true;
        continue;
      }
      const script = equal === -1 ? take(i += 1) : arg.slice(equal + 1);
      if (script === undefined) return { error: true };
      scripts.push(script); scriptGiven = true;
      continue;
    }
    for (let k = 1; k < arg.length; k += 1) {
      const letter = arg.at(k), rest = arg.slice(k + 1);
      if ('nEru'.includes(letter)) continue;
      if (letter === 'f') return { refused: true };
      // Another BSD option (-a, -H, -I, -l) is refused rather than left to the
      // earlier classification: BSD would still take the next word as -i's
      // extension and a later one as the script.
      if (kind === 'bsd' && BSD_SED_LETTERS.includes(letter) && !'ei'.includes(letter)) return { refused: true };
      if (letter === 'e') {
        const script = rest || take(i += 1);
        if (script === undefined) return { error: true };
        scripts.push(script); scriptGiven = true;
        break;
      }
      if (kind !== 'bsd' && 'sz'.includes(letter)) { compat = true; continue; }
      if (letter !== 'i') return kind === 'bsd' && !BSD_SED_LETTERS.includes(letter) ? { error: true } : { refused: true };
      // GNU's suffix is optional and only attached (-iE is the suffix E, not
      // -E); BSD's extension is required, attached or the next word (even one
      // that looks like an option), and an empty one makes no backup.
      inPlace = true;
      if (kind !== 'bsd' || rest) suffix = rest;
      else { suffix = take(i += 1); if (suffix === undefined) return { error: true }; }
      break;
    }
  }
  if (!scriptGiven) {
    // sed --help alone prints and exits: it reads and writes nothing.
    if (!operands.length) return exits ? { scripts, operands, used, inPlace: false, suffix: '', compat } : { error: true };
    const first = operands.shift();
    used.push(first); scripts.push(args.at(first));
  }
  return { scripts, operands, used, inPlace, suffix, compat };
}
// A sed call read as data: the files every reading reads, and the files it
// writes in place with their backups (FILE then FILE + SUFFIX). Without an
// in-place option sed reads its operands, or standard input when there are
// none. In place it must have a file operand. GNU's * in a suffix (the file's
// name, which may put the backup in another folder) and a suffix holding / are
// refused. A <( … ) word is read only as an input operand (a pipe, not a file)
// and a glob match only as a file operand. Returns { refused: true } for a
// form that is refused, or the reads and writes, with compat set when a
// reading holds a GNU compatibility option (the caller then keeps sed's
// classification as an interpreter and still checks every read, write and
// backup found here).
// perl -i stays refused elsewhere: its replacement interpolates (@{[ … ]}) and
// (?{ … }) runs code.
const REFUSED = Object.freeze({ refused: true });
function sedForm(args, argTokens) {
  const reads = [], writes = [];
  const add = (list, value) => { if (!list.includes(value)) list.push(value); };
  const readings = SED_READINGS.map(kind => [kind, sedReading(args, kind)]);
  if (readings.some(([, reading]) => reading.refused) || readings.every(([, reading]) => reading.error)) return REFUSED;
  for (const [kind, reading] of readings) {
    if (reading.error) continue;
    const { scripts, operands, inPlace, suffix } = reading;
    if (reading.used.some(i => argTokens.at(i) && (argTokens.at(i).fromGlob || argTokens.at(i).procsub))) return REFUSED;
    if (scripts.reduce((sum, script) => sum + utf8Bytes(script), 0) > MAX_FILTER_PROGRAM_BYTES || scripts.some(script => FILTER_CONTROL.test(script))) return REFUSED;
    const budget = { blocks: 0 };
    const valid = scripts.every(script => sedScript(script, inPlace, budget));
    const files = operands.filter(i => !argTokens.at(i).procsub).map(i => args.at(i)).filter(file => file !== '' && file !== '-');
    if (inPlace) {
      if (!files.length) {
        // BSD sed refuses -i on standard input once it has compiled the
        // scripts, and compiling opens only the files of w commands. GNU sed
        // in place with no file is refused here.
        if (kind === 'bsd' && !operands.length && scripts.every(script => sedScript(script, true) || !/[wW]/.test(script))) continue;
        return REFUSED;
      }
      if (!valid || operands.some(i => argTokens.at(i).procsub || args.at(i) === '-') || /[*/\n]/.test(suffix) || FILTER_CONTROL.test(suffix)) return REFUSED;
      for (const file of files) { add(reads, file); add(writes, file); if (suffix) add(writes, `${file}${suffix}`); }
      continue;
    }
    if (!valid) return REFUSED;
    for (const file of files) add(reads, file);
  }
  return { reads, writes, compat: readings.some(([, reading]) => reading.compat) };
}
// The awk program grammar: BEGIN and END actions, and pattern, pattern-range
// and action items; actions hold blocks, if/else, for (;;) and for (k in a),
// print, printf, next, exit, delete, break, continue and expressions. An
// expression uses numbers, strings, /regex/ literals, variables and array
// elements, $ fields, the builtins below, grouping and the arithmetic,
// comparison, match, in, logical, conditional and assignment operators.
// A > is read only inside parentheses, where every awk reads it as a
// comparison: unparenthesised, after print or printf it is an output redirect,
// so it is refused everywhere (awk '$1 > 5' is refused with it). |, >>, |&,
// getline, system, close, fflush, ENVIRON, PROCINFO, gawk's SYMTAB and
// FUNCTAB, ARGV and ARGC (which name the files awk reads), function
// definitions, while and do loops, @ directives, # comments and backslashes
// outside literals are refused.
const AWK_REFUSED_NAMES = new Set(['system', 'getline', 'close', 'fflush', 'ENVIRON', 'PROCINFO', 'SYMTAB', 'FUNCTAB', 'ARGV', 'ARGC', 'function', 'func',
  'while', 'do', 'return', 'nextfile', 'BEGINFILE', 'ENDFILE', 'switch', 'case', 'default']);
const AWK_KEYWORDS = new Set(['BEGIN', 'END', 'print', 'printf', 'if', 'else', 'for', 'in', 'next', 'exit', 'delete', 'break', 'continue']);
const AWK_FUNCTIONS = new Set(['length', 'substr', 'index', 'split', 'sub', 'gsub', 'match', 'sprintf', 'tolower', 'toupper', 'int', 'sqrt', 'exp', 'log',
  'sin', 'cos', 'atan2', 'rand', 'srand']);
const AWK_OPERATORS = ['&&', '||', '==', '!=', '<=', '>=', '!~', '++', '--', '+=', '-=', '*=', '/=', '%=', '^=',
  '{', '}', '(', ')', '[', ']', ';', ',', '+', '-', '*', '/', '%', '^', '!', '~', '<', '>', '?', ':', '=', '$'];
const AWK_BINARY = new Set(['+', '-', '*', '/', '%', '^', '<', '<=', '==', '!=', '>=', '>', '~', '!~', '&&', '||', '=', '+=', '-=', '*=', '/=', '%=', '^=']);
const MAX_AWK_NESTING = 64;
// A / starts a regular expression where an operand is expected: first, after
// a newline, after an operator or an opening bracket, and after a keyword.
// After an operand (a name, number, string, literal, ) or ]) it divides. After
// $, ++ and -- it is refused.
function awkRegexStarts(previous) {
  if (!previous || previous.kind === 'end') return true;
  if (previous.kind === 'name') return AWK_KEYWORDS.has(previous.text);
  return previous.kind === 'op' && ![')', ']'].includes(previous.text);
}
function awkTokens(program) {
  const tokens = [];
  for (let i = 0; i < program.length;) {
    const c = program.at(i), previous = tokens.at(-1);
    if (c === ' ' || c === '\t') { i += 1; continue; }
    if (c === '\n') { tokens.push({ kind: 'end', text: '\n' }); i += 1; continue; }
    if (c === '"') {
      const end = delimitedEnd(program, i + 1, '"', null);
      if (end === -1) return null;
      tokens.push({ kind: 'string', text: '' }); i = end + 1;
      continue;
    }
    if (c === '/' && previous && previous.kind === 'op' && ['$', '++', '--'].includes(previous.text)) return null;
    if (c === '/' && awkRegexStarts(previous)) {
      const end = regexEnd(program, i + 1, '/');
      if (end === -1) return null;
      tokens.push({ kind: 'regex', text: '' }); i = end + 1;
      continue;
    }
    const rest = program.slice(i, i + 256);
    const number = /^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?/.exec(rest);
    if (number) {
      if (/^[A-Za-z_0-9.]/.test(rest.slice(number.at(0).length))) return null;
      tokens.push({ kind: 'number', text: '' }); i += number.at(0).length;
      continue;
    }
    const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(rest);
    if (name) {
      if (name.at(0).length === rest.length && i + rest.length < program.length) return null;
      tokens.push({ kind: 'name', text: name.at(0) }); i += name.at(0).length;
      continue;
    }
    if (program.startsWith('>>', i)) return null;
    const operator = AWK_OPERATORS.find(op => program.startsWith(op, i));
    if (!operator) return null;
    tokens.push({ kind: 'op', text: operator }); i += operator.length;
  }
  return tokens;
}
function awkProgram(program) {
  if (utf8Bytes(program) > MAX_FILTER_PROGRAM_BYTES || FILTER_CONTROL.test(program)) return false;
  const tokens = awkTokens(program);
  if (!tokens) return false;
  let p = 0, depth = 0;
  const peek = (k = 0) => tokens.at(p + k);
  const op = (text, k = 0) => { const token = peek(k); return Boolean(token) && token.kind === 'op' && token.text === text; };
  const word = (text, k = 0) => { const token = peek(k); return Boolean(token) && token.kind === 'name' && token.text === text; };
  const take = text => { if (op(text)) { p += 1; return true; } return false; };
  const newlines = () => { while (peek() && peek().kind === 'end') p += 1; };
  const terminators = () => { while (peek() && (peek().kind === 'end' || op(';'))) p += 1; };
  const atEnd = () => !peek() || peek().kind === 'end' || op(';') || op('}') || word('else');
  const variable = token => Boolean(token) && token.kind === 'name' && !AWK_REFUSED_NAMES.has(token.text) && !AWK_KEYWORDS.has(token.text) && !AWK_FUNCTIONS.has(token.text);
  // gt: whether a > here is inside parentheses.
  const list = (gt, close) => {
    if (take(close)) return true;
    do { newlines(); if (!expression(gt)) return false; } while (take(','));
    return take(close);
  };
  function primary(gt) {
    const token = peek();
    if (!token) return false;
    if (token.kind === 'number' || token.kind === 'string' || token.kind === 'regex') { p += 1; return true; }
    if (op('$')) { p += 1; return primary(gt); }
    if (op('(')) { p += 1; return list(true, ')'); }
    if (token.kind !== 'name' || AWK_REFUSED_NAMES.has(token.text) || AWK_KEYWORDS.has(token.text)) return false;
    p += 1;
    if (AWK_FUNCTIONS.has(token.text)) return take('(') ? list(true, ')') : token.text === 'length';
    return take('[') ? list(gt, ']') : true;
  }
  function unary(gt) {
    if (op('!') || op('-') || op('+') || op('++') || op('--')) {
      if (++depth > MAX_AWK_NESTING) return false;
      p += 1;
      const ok = unary(gt);
      depth -= 1;
      return ok;
    }
    if (!primary(gt)) return false;
    if (op('++') || op('--')) p += 1;
    return true;
  }
  function binary(gt) {
    if (!unary(gt)) return false;
    for (;;) {
      const token = peek();
      if (token && token.kind === 'op' && AWK_BINARY.has(token.text)) {
        if (token.text === '>' && !gt) return false;
        p += 1;
        if (token.text === '&&' || token.text === '||') newlines();
        if (!unary(gt)) return false;
      } else if (word('in')) {
        if (!variable(peek(1))) return false;
        p += 2;
      } else if (token && (token.kind === 'number' || token.kind === 'string' || (token.kind === 'name' && !AWK_KEYWORDS.has(token.text)) || op('$') || op('('))) {
        // Juxtaposition concatenates.
        if (!unary(gt)) return false;
      } else return true;
    }
  }
  function expression(gt) {
    if (++depth > MAX_AWK_NESTING) return false;
    let ok = binary(gt);
    if (ok && take('?')) { newlines(); ok = expression(gt); newlines(); ok = ok && take(':'); newlines(); ok = ok && expression(gt); }
    depth -= 1;
    return ok;
  }
  function simple() {
    if (word('print') || word('printf')) {
      const printf = word('printf');
      p += 1;
      if (!printf && atEnd()) return true;
      if (!expression(false)) return false;
      while (take(',')) { newlines(); if (!expression(false)) return false; }
      return true;
    }
    if (word('next') || word('break') || word('continue')) { p += 1; return true; }
    if (word('exit')) { p += 1; return atEnd() || expression(false); }
    if (word('delete')) { p += 1; if (!variable(peek())) return false; p += 1; return take('[') ? list(false, ']') : true; }
    return expression(false);
  }
  function statement() {
    if (++depth > MAX_AWK_NESTING) return false;
    const ok = statementBody();
    depth -= 1;
    return ok;
  }
  function statementBody() {
    if (op('{')) return block();
    if (word('if')) {
      p += 1;
      if (!take('(') || !expression(true) || !take(')')) return false;
      newlines();
      if (!statement()) return false;
      const before = p;
      terminators();
      if (word('else')) { p += 1; newlines(); return statement(); }
      p = before;
      return true;
    }
    if (word('for')) {
      p += 1;
      if (!take('(')) return false;
      if (variable(peek()) && word('in', 1) && variable(peek(2)) && op(')', 3)) p += 4;
      else {
        if (!op(';') && !expression(true)) return false;
        if (!take(';') || (!op(';') && !expression(true)) || !take(';') || (!op(')') && !expression(true)) || !take(')')) return false;
      }
      newlines();
      return statement();
    }
    return simple() && atEnd();
  }
  function block() {
    if (!take('{')) return false;
    for (;;) {
      terminators();
      if (take('}')) return true;
      if (!statement()) return false;
    }
  }
  terminators();
  while (peek()) {
    if (word('BEGIN') || word('END')) { p += 1; if (!block()) return false; }
    else if (op('{')) { if (!block()) return false; }
    else {
      if (!expression(false)) return false;
      if (take(',')) { newlines(); if (!expression(false)) return false; }
      if (op('{')) { if (!block()) return false; }
      else if (peek() && peek().kind !== 'end' && !op(';')) return false;
    }
    terminators();
  }
  return true;
}
// An awk call read as data: one program word after -F SEP / -FSEP and
// -v NAME=LITERAL / -vNAME=LITERAL (no $ or backtick in the value), then file
// operands, which are reads, or standard input. An operand NAME=value is an
// assignment awk makes, not a file. An option that names program text or
// loads code (-f, -e, -E, -i, -l, -W and --file, --source, --exec, --load,
// --include in any abbreviation) is refused, except gawk's -i inplace, which
// the in-place check in evaluate.js reads; so is an option that writes or
// reads a side file (gawk's -d, -D, -o, -p and --dump-variables, --debug,
// --pretty-print, --profile) and an operand that starts with -. Returns null
// for another option (the caller then keeps awk's classification as an
// interpreter).
const AWK_CODE_OPTIONS = ['file', 'source', 'exec', 'load', 'include', 'dump-variables', 'debug', 'pretty-print', 'profile'];
function awkCodeOption(arg, next) {
  const long = /^--([^=]*)(?:=([^]*))?$/.exec(arg);
  const name = long ? AWK_CODE_OPTIONS.find(code => long.at(1) && code.startsWith(long.at(1))) : null;
  const inplace = long ? name === 'include' && (long.at(2) ?? next) === 'inplace' : arg === '-i' && next === 'inplace';
  return !inplace && Boolean(long ? name : /^-[^-]/.test(arg) && /[feEilWdDop]/.test(arg.slice(1)));
}
function awkForm(args, argTokens) {
  const plain = i => Boolean(argTokens.at(i)) && !argTokens.at(i).fromGlob && !argTokens.at(i).procsub;
  let i = 0, unmodelled = false;
  for (; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { i += 1; break; }
    if (arg === '-' || !arg.startsWith('-')) break;
    if (!plain(i)) return REFUSED;
    const option = arg.slice(0, 2);
    if (option === '-F' || option === '-v') {
      let value = arg.slice(2);
      if (arg.length === 2) { i += 1; value = args.at(i); if (value === undefined || !plain(i)) return REFUSED; }
      if (value === '' || FILTER_CONTROL.test(value) || value.includes('\n')) return REFUSED;
      const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=([^]*)$/.exec(value);
      if (option === '-v' && (!assignment || AWK_REFUSED_NAMES.has(assignment.at(1)) || /[$`]/.test(assignment.at(2)))) return REFUSED;
      continue;
    }
    if (awkCodeOption(arg, args.at(i + 1))) return REFUSED;
    unmodelled = true;
  }
  // After an option not modelled here, which word is the program is not
  // known: every later word is checked for a code option too. gawk's -i
  // inplace keeps a backup named by INPLACE_SUFFIX or inplace::suffix, which
  // -v, an operand or the program may set; the backup is not read here, so a
  // word naming either, or any other INPLACE_ or namespaced name, is refused.
  if (unmodelled) return args.some((arg, k) => awkCodeOption(arg, args.at(k + 1)) || /INPLACE_|::/i.test(arg)) ? REFUSED : null;
  if (i >= args.length || !plain(i) || !awkProgram(args.at(i))) return REFUSED;
  const reads = [];
  for (let k = i + 1; k < args.length; k += 1) {
    const operand = args.at(k);
    if (argTokens.at(k).procsub || operand === '-') continue;
    if (operand.startsWith('-')) return REFUSED;
    const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(operand);
    if (assignment) { if (AWK_REFUSED_NAMES.has(assignment.at(1))) return REFUSED; continue; }
    if (!reads.includes(operand)) reads.push(operand);
  }
  return { reads, writes: [] };
}
// The index of the wrapped command within a wrapper's arguments, or -1 when the
// form is not modelled (the caller refuses it). The file time(1) writes its
// report into (-o FILE, --output FILE, --output=FILE) is added to outputs as
// the index of the word that holds it.
function wrappedCommandIndex(wrapper, args, outputs = []) {
  const head = WRAPPER_ALIASES.get(wrapper) || wrapper;
  let i = 0;
  const value = /^\S+$/;
  if (head === 'nohup' || head === 'unbuffer') { if (args.at(0) === '--') i = 1; }
  else if (head === 'time') {
    // -l (BSD resource usage), -p (POSIX format) and -v (GNU verbose) only
    // change the report. Any other option (-a, -f, -h, an attached -oFILE) is
    // not modelled.
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (/^-[lpv]+$/.test(arg)) continue;
      if (arg === '-o' || arg === '--output') { if (!/^[^-]/.test(args.at(++i) ?? '')) return -1; outputs.push(i); continue; }
      if (/^--output=[^-]/.test(arg)) { outputs.push(i); continue; }
      if (arg.startsWith('-')) return -1;
      break;
    }
  }
  else if (head === 'timeout') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['--preserve-status','--foreground','-v','--verbose'].includes(arg)) continue;
      if (arg === '-s' || arg === '-k') { if (!value.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-[sk]\S+|--(?:signal|kill-after)=\S+)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
    if (!/^\d+(?:\.\d+)?[smhd]?$/.test(args.at(i) ?? '')) return -1;
    i += 1;
  } else if (head === 'nice') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (arg === '-n') { if (!/^[+-]?\d{1,3}$/.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-n[+-]?\d{1,3}|--adjustment=[+-]?\d{1,3}|-\d{1,3})$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'stdbuf') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['-i','-o','-e'].includes(arg)) { if (!/^(?:L|0|\d+[KMG]?)$/.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-[ioe](?:L|0|\d+[KMG]?)|--(?:input|output|error)=(?:L|0|\d+[KMG]?))$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'ionice') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (arg === '-c' || arg === '-n') { if (!/^\d{1,2}$/.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-[cn]\d{1,2}|-t)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'caffeinate') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (arg === '-t') { if (!/^\d{1,9}$/.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^-[dimsu]+$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'arch') {
    // -e, -c and -d change the environment the command sees and are refused.
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (['-arm64','-arm64e','-x86_64','-i386'].includes(arg)) continue;
      if (arg === '-arch') { if (!/^[a-z0-9_]{1,16}$/.test(args.at(++i) ?? '')) return -1; continue; }
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'setsid') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['-c','--ctty','-f','--fork','-w','--wait'].includes(arg) || /^-[cfw]+$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'xcrun') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (['-r','--run','-l','--log','-n','--no-cache','-v','--verbose'].includes(arg)) continue;
      if (['-sdk','--sdk','-toolchain','--toolchain'].includes(arg)) { if (!/^[A-Za-z0-9_.+-]{1,64}$/.test(args.at(++i) ?? '')) return -1; continue; }
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'npx' || head === 'pnpx' || head === 'bunx') {
    i = npxOptionsIndex(args, 0);
    if (i === -1) return -1;
  } else if (head === 'uvx') {
    i = uvxOptionsIndex(args, 0);
    if (i === -1) return -1;
  } else if (head === 'toybox' || head === 'busybox') {
    i = 0;
  } else if (head === 'proot') {
    if (args.at(0) === '--') i = 1;
    else if (args.at(0)?.startsWith('-')) return -1;
  } else if (head === 'daemonize') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (arg === '-a' || arg === '-v') continue;
      if (['-c','-e','-o','-p','-l','-u','-E'].includes(arg)) { if (!value.test(args.at(++i) ?? '')) return -1; continue; }
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'numactl') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['-l','--localalloc','-a','--all'].includes(arg)) continue;
      if (['-N','--cpunodebind','-m','--membind','-i','--interleave','-p','--preferred','-C','--physcpubind'].includes(arg)) {
        if (!value.test(args.at(++i) ?? '')) return -1;
        continue;
      }
      if (/^(?:-[NmipC]\S+|--(?:cpunodebind|membind|interleave|preferred|physcpubind)=\S+)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'prlimit') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (/^--(?:nofile|as|cpu|fsize|data|stack|core|rss|nproc|memlock|locks|sigpending|msgqueue|nice|rtprio|rttime)(?:=\S*)?$/.test(arg)) continue;
      if (/^-[nvtfds cmu lx iqery]\S*$/.test(arg.replace(/\s/g, ''))) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'setpriv') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['--no-new-privs','--clear-groups','--init-groups','--keep-groups','--reset-env'].includes(arg)) continue;
      if (['--reuid','--regid','--groups','--inh-caps','--ambient-caps','--bounding-set','--securebits','--pdeathsig','--selinux-label','--apparmor-profile'].includes(arg)) {
        if (!value.test(args.at(++i) ?? '')) return -1;
        continue;
      }
      if (/^--(?:reuid|regid|groups|inh-caps|ambient-caps|bounding-set|securebits|pdeathsig|selinux-label|apparmor-profile)=\S+$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else if (head === 'cgexec') {
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (arg === '--sticky') continue;
      if (arg === '-g') { if (!value.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^-g\S+$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
  } else return -1; // chrt, taskset, script, watch, flock, sandbox-exec, screen, dtach and abduco take the command in forms not modelled here
  return i < args.length && args.at(i) && !args.at(i).startsWith('-') ? i : -1;
}
function npxOptionsIndex(args, start) {
  const value = /^\S+$/;
  let i = start;
  for (; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { i += 1; break; }
    if (['-y','--yes','-n','--no','--no-install','-q','--quiet','-s','--silent','--prefer-offline','--prefer-online','--offline','--ignore-existing','--bun','--no-color','--color'].includes(arg)) continue;
    if (['-p','--package','--cache','--userconfig','--registry','--node-arg','--cwd','--workspace','-w'].includes(arg)) {
      if (!value.test(args.at(++i) ?? '')) return -1;
      continue;
    }
    if (/^(?:-[pw]\S+|--(?:package|cache|userconfig|registry|node-arg|cwd|workspace)=\S+)$/.test(arg)) continue;
    if (arg.startsWith('-')) return -1;
    break;
  }
  return i < args.length && args.at(i) && !args.at(i).startsWith('-') ? i : -1;
}
function uvxOptionsIndex(args, start) {
  const value = /^\S+$/;
  let i = start;
  for (; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') { i += 1; break; }
    if (['-q','--quiet','-v','--verbose','--no-cache','--refresh','--offline','--isolated','--no-config','--no-project'].includes(arg)) continue;
    if (['--from','--with','--with-editable','--with-requirements','--python','-p','--index-url','--extra-index-url','--index','--default-index','--constraints','-c','--overrides','--cache-dir','--directory','--project','--env-file','--prerelease'].includes(arg)) {
      if (!value.test(args.at(++i) ?? '')) return -1;
      continue;
    }
    if (/^(?:-p\S+|--(?:from|with|with-editable|with-requirements|python|index-url|extra-index-url|index|default-index|constraints|overrides|cache-dir|directory|project|env-file|prerelease)=\S+)$/.test(arg)) continue;
    if (arg.startsWith('-')) return -1;
    break;
  }
  return i < args.length && args.at(i) && !args.at(i).startsWith('-') ? i : -1;
}
// Multi-word wrappers: npm exec/x, pnpm dlx/exec, yarn dlx/exec, bun x, pipx run,
// and docker compose run / docker-compose run. Returns null when not a wrapper subcommand,
// -1 when it is a wrapper subcommand in an unmodelled/refused form, or { index, pkgRunner }.
function subcommandWrapper(head, args) {
  const value = /^\S+$/;
  if (head === 'npm') {
    let i = 0;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (['-y','--yes','-s','--silent','-q','--quiet','--no-audit','--no-fund'].includes(arg)) continue;
      if (['--prefix','--workspace','-w','--registry','--userconfig'].includes(arg)) { i += 1; continue; }
      if (/^--(?:prefix|workspace|registry|userconfig)=\S+$/.test(arg)) continue;
      if (arg.startsWith('-')) return null;
      break;
    }
    const sub = args.at(i);
    if (sub !== 'exec' && sub !== 'x') return null;
    const k = npxOptionsIndex(args, i + 1);
    return k === -1 ? -1 : { index: k, pkgRunner: 'npm' };
  }
  if (head === 'pnpm') {
    let i = 0;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (['-s','--silent','--offline','--prefer-offline','-w','--workspace-root','-r','--recursive','--parallel'].includes(arg)) continue;
      if (['--filter','-F','--dir','-C'].includes(arg)) { i += 1; continue; }
      if (/^--(?:filter|dir)=\S+$/.test(arg)) continue;
      if (arg.startsWith('-')) return null;
      break;
    }
    const sub = args.at(i);
    if (sub !== 'dlx' && sub !== 'exec') return null;
    i += 1;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['--offline','--prefer-offline','-s','--silent','-w','--workspace-root','-r','--recursive','--parallel','--allow-build'].includes(arg)) continue;
      if (['-p','--package','--filter','-F','--dir','-C'].includes(arg)) { if (!value.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-[pFC]\S+|--(?:package|filter|dir)=\S+)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
    return i < args.length && args.at(i) && !args.at(i).startsWith('-') ? { index: i, pkgRunner: 'npm' } : -1;
  }
  if (head === 'yarn') {
    const sub = args.at(0);
    if (sub !== 'dlx' && sub !== 'exec') return null;
    let i = 1;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['-q','--quiet'].includes(arg)) continue;
      if (['-p','--package'].includes(arg)) { if (!value.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-p\S+|--package=\S+)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
    return i < args.length && args.at(i) && !args.at(i).startsWith('-') ? { index: i, pkgRunner: 'npm' } : -1;
  }
  if (head === 'bun') {
    if (args.at(0) !== 'x') return null;
    const k = npxOptionsIndex(args, 1);
    return k === -1 ? -1 : { index: k, pkgRunner: 'npm' };
  }
  if (head === 'pipx') {
    if (args.at(0) !== 'run') return null;
    let i = 1;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['--fetch-missing-python','--no-cache','-v','--verbose','-q','--quiet','--path'].includes(arg)) continue;
      if (['--spec','--python','--index-url','-i','--pip-args'].includes(arg)) { if (!value.test(args.at(++i) ?? '')) return -1; continue; }
      if (/^(?:-i\S+|--(?:spec|python|index-url|pip-args)=\S+)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
    return i < args.length && args.at(i) && !args.at(i).startsWith('-') ? { index: i, pkgRunner: 'py' } : -1;
  }
  if (head === 'docker' || head === 'docker-compose') {
    let i = 0;
    if (head === 'docker') {
      const dg = GLOBAL_OPTIONS.get('docker');
      if (dg) i = skipGlobalOptions(args, 0, dg, false).index;
      if (args.at(i) !== 'compose') return null;
      i += 1;
    }
    const cg = GLOBAL_OPTIONS.get('docker compose');
    if (cg) i = skipGlobalOptions(args, i, cg, false).index;
    if (args.at(i) !== 'run') return null;
    i += 1;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (['--rm','-d','--detach','-T','--no-TTY','-i','--interactive','-t','--tty','--no-deps','--service-ports','--use-aliases','--remove-orphans','--build','--quiet-pull'].includes(arg) || /^-[dTit]+$/.test(arg)) continue;
      if (['-e','--env','-l','--label','-u','--user','-v','--volume','-w','--workdir','-p','--publish','--name','--cap-add','--cap-drop','--env-file','--pull'].includes(arg)) {
        if (!value.test(args.at(++i) ?? '')) return -1;
        continue;
      }
      if (/^(?:-[eluvwp]\S+|--(?:env|label|user|volume|workdir|publish|name|cap-add|cap-drop|env-file|pull)=\S+)$/.test(arg)) continue;
      if (arg.startsWith('-')) return -1;
      break;
    }
    // Service name comes next; if nothing follows it, the container runs its default entrypoint.
    if (i >= args.length || !args.at(i) || args.at(i).startsWith('-')) return -1;
    i += 1;
    if (i >= args.length) return null;
    if (!args.at(i) || args.at(i).startsWith('-')) return -1;
    return { index: i, pkgRunner: null };
  }
  return null;
}
function stripPackageVersion(word, kind) {
  if (!word || word.includes('/')) {
    if (kind === 'npm') {
      const m = /^@[A-Za-z0-9._-]+\/([A-Za-z0-9._-]+)(?:@[^\s]+)?$/.exec(word);
      return m ? m[1] : word;
    }
    return word;
  }
  if (kind === 'py') {
    const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|>=|<=|~=|!=|@)[^\s]+)?$/.exec(word);
    return m ? m[1] : word;
  }
  const m = /^([A-Za-z0-9._-]+)(?:@[^\s]+)?$/.exec(word);
  return m ? m[1] : word;
}
function xcrunQuery(args) {
  if (!args.length) return false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (/^--show-sdk-(?:path|version|build-version|platform-path|platform-version)$/.test(arg) || ['--version','-version'].includes(arg)) continue;
    if (['-sdk','--sdk','-f','-find','--find'].includes(arg) && /^[A-Za-z0-9_.+-]{1,64}$/.test(args.at(i + 1) ?? '')) { i += 1; continue; }
    return false;
  }
  return true;
}
// `ps` prints another process's environment in two spellings that a glob cannot
// separate from the everyday selectors: the BSD modifier `e` in a dash-less
// option word (`ps e`, `ps eww`, `ps auxe`, `ps axeww`) and the macOS `-E`
// flag anywhere (`ps -E`, `ps -wwE`, `ps -p 1 -E`). The all-process selectors
// `-e`/`-ef`/`-eF` (lower-case, dashed) and formats such as `-o pid,etime` must
// stay allowed, so the split is by case and by whether a word is a flag word or
// the value of a preceding option. A word after o/O (format), p (pids), t
// (ttys), U/u (users) or G/g (groups) is that option's value — never a BSD
// bundle — and is skipped, which also keeps user names like `pete` from reading
// as the BSD `e`. A bundle carrying `e`, or a dashed word carrying `E`, is the
// environment and is denied; see PS_ENVIRON in evaluate.js.
const PS_VALUE_LETTERS = new Set(['o','O','p','t','U','u','G','g']);
function psReadsEnvironment(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (typeof arg !== 'string' || arg === '') continue;
    if (arg.startsWith('-')) {
      if (arg.includes('E')) return true;                 // -E / -wwE / -EwF: environment
    } else if (arg.includes('e')) return true;            // BSD bundle carrying e: environment
    // A trailing value-taking letter (attached like -Ao/-axo/oPID, or the whole
    // word like -o/-p/-U) consumes the next word as its argument, not a bundle.
    const last = arg.at(-1);
    if (PS_VALUE_LETTERS.has(last)) i += 1;
  }
  return false;
}
// SIGUSR1 opens the Node inspector in a running process, which can then read its
// memory and environment. kill, pkill and killall name a signal in many
// spellings a glob cannot enumerate, so the signal operand is parsed instead.
// Other signals (-9, -TERM, -HUP, -0, -INT) and a plain `kill PID` are not
// affected. See KILL_USR1 in evaluate.js.
//
// Which word is the signal (sendsUsr1):
//  - kill: the first option word X of -X (-USR1, -30, -00030, -+30), or the
//    value X of -s X / -sX, -n X / -nX, --signal X or --signal=X (and the
//    prefixes --s ... --signa, as getopt_long reads them), or the SIGNAL of
//    util-linux's `--timeout MS SIGNAL`, which is sent after MS. Once a signal
//    is given, a word -N (a dash and digits only) is a target, process group N,
//    and is never read as a signal: `kill -TERM -48213`, `kill -9 -1234`,
//    `kill -s TERM -48213`, `kill -INT -30`. A signal is given only by a word
//    the tools accept as one (namesSignal): a known name, 0 to 64, or plain
//    RTMIN/RTMAX. `--` ends the options, so every word after it is a target
//    (`kill -- -48213`; bash reads it so, though procps /bin/kill would still
//    take a -N after `--` as the signal). Any other option word gives no signal, so a -N after
//    it is still the signal: flags (util-linux reads `kill -a -10 PID` as
//    signal 10), long options such as --verbose, a flag with its value
//    attached (procps reads `kill -q5 -10 PID` as sigqueue value 5 and signal
//    10), and names or numbers the tools reject (-foo, -999, -sFOO). Before a
//    signal is given, a -N after a PID is read as the signal too, because
//    procps kill takes the first signal-like word wherever it stands
//    (`kill PID -10`). After the signal, only a -N is set aside:
//    other option words are still read, because bash and util-linux let a later
//    -s/-n/--signal replace the first signal (`kill -9 -s USR1 PID`).
//    `-q VALUE` / `--queue VALUE` (util-linux and procps sigqueue) take the next
//    word as a value that is not a signal and does not mark the signal as given,
//    so a -N after it is still the signal (`kill -q 5 -10 PID`,
//    `kill -q -9 -10 PID`); a dash-led value is still read for SIGUSR1, because
//    procps takes the first signal-like word wherever it stands. -qVALUE gives
//    no signal either (above). The MS and SIGNAL words of `--timeout MS SIGNAL`
//    are that option's: SIGNAL is read as a signal, and neither word marks
//    kill's signal as given (`kill --timeout 100 TERM -10 PID` sends 10).
//  - pkill, killall: every -X before `--`, because procps pkill takes the first
//    signal-like word wherever it stands and GNU getopt reads options after the
//    pattern, and the value of -s X / -sX, --signal X and --signal=X (with the
//    prefixes --s ... --signa, and for killall -si ... -signal and -s=X, which
//    psmisc's getopt_long_only reads as --signal=X). For pkill,
//    every -X after `--` too, since procps pkill takes a signal there
//    (`pkill -- -USR1 node`); a --word there is not read. -n is not
//    a signal option here (pkill's "newest", psmisc killall's namespace PID), so
//    `pkill -n -f node` and `killall -n 1234 node` are not read. A value of -u,
//    -P, -g, -t and the like is not read unless it starts with a dash; one that
//    does is read, because procps pkill takes it as the signal
//    (`pkill -P -10 node`).
//
// The signal operand X is checked in two layers:
//  1. Read it as the shells and tools do. An optional SIG prefix (any case;
//     procps also takes it before a number) and surrounding blanks are
//     dropped; USR1 is the name. A number may carry leading zeros and a sign
//     (strtol, bash's legal_number, zsh's zstrtol) and is stored in a 32-bit
//     int by /bin/kill, killall, pkill and zsh, so it is SIGUSR1 when it is
//     10 (Linux) or 30 (macOS) modulo 2^32: `-00030`, `-+30`, `' 30'`,
//     `-4294967326` and `-SIG10` are all SIGUSR1.
//  2. Fail closed on a form layer 1 cannot read with certainty. A value that
//     starts like a number (a digit, a sign or a blank) must be a plain short
//     number, 0 or 1-999 without leading zeros; anything else (`-09`, `-+9`,
//     `-0x1e`, `-1000`, a zsh number truncated after an overflow) is treated
//     as SIGUSR1. A real-time name must be RTMIN, RTMAX, RTMIN+N or RTMAX-N
//     with N a plain number from 0 to 30, which can never land on 10 or 30;
//     any other offset (procps reads `RTMIN+-24` as 10) is treated the same.
// A value that starts with a letter and is not one of these names (TERM, KILL,
// or pkill's own -P10, -u30, -F<file>) is not a signal this check reads.
const SIGNAL_COMMANDS = new Set(['kill','pkill','killall']);
const USR1_NUMBERS = new Set([10n, 30n]);
const INT32_SPAN = 2n ** 32n;
const PLAIN_SIGNAL_NUMBER = /^(?:0|[1-9]\d{0,2})$/;
const PLAIN_REALTIME_SIGNAL = /^(?:RTMIN(?:\+(?:[12]?\d|30))?|RTMAX(?:-(?:[12]?\d|30))?)$/;
function isUsr1(value) {
  if (typeof value !== 'string' || value === '') return false;
  let spec = value.toUpperCase();
  if (spec.startsWith('SIG')) spec = spec.slice(3);
  const trimmed = spec.trim();
  // Layer 1: the value as the tools read it.
  if (trimmed === 'USR1') return true;
  if (/^[+-]?\d+$/.test(trimmed)) {
    const wrapped = ((BigInt(trimmed) % INT32_SPAN) + INT32_SPAN) % INT32_SPAN;
    if (USR1_NUMBERS.has(wrapped)) return true;
  }
  // Layer 2: a number or real-time name that is not in its plain form.
  if (/^[\s+\-\d]/.test(spec)) return !PLAIN_SIGNAL_NUMBER.test(spec);
  if (spec.startsWith('RTM')) return !PLAIN_REALTIME_SIGNAL.test(spec);
  return false;
}
// A signal the tools accept, which is what marks kill's signal as given: a name
// (any case, optional SIG prefix) that kill knows on Linux or macOS, a number
// from 0 to 64, or RTMIN/RTMAX in the plain form above. Any other word gives no
// signal: a flag (-a, -l, -p, -q), a flag with its value attached (-q5, which
// procps reads as the sigqueue value), or a name or number the tools reject
// (-foo, -d, -999, -sFOO). procps kill skips such a word and takes a later -N.
const SIGNAL_NAMES = new Set(['HUP','INT','QUIT','ILL','TRAP','ABRT','IOT','BUS','EMT','FPE','KILL','USR1','SEGV','USR2','PIPE',
  'ALRM','TERM','STKFLT','CHLD','CLD','CONT','STOP','TSTP','TTIN','TTOU','URG','XCPU','XFSZ','VTALRM','PROF','WINCH','IO','POLL',
  'PWR','SYS','INFO']);
const GIVEN_SIGNAL_NUMBER = /^(?:\d|[1-5]\d|6[0-4])$/;
function namesSignal(value) {
  if (typeof value !== 'string') return false;
  let spec = value.toUpperCase();
  if (spec.startsWith('SIG')) spec = spec.slice(3);
  return SIGNAL_NAMES.has(spec) || GIVEN_SIGNAL_NUMBER.test(spec) || PLAIN_REALTIME_SIGNAL.test(spec);
}
const PROCESS_GROUP_TARGET = /^-\d+$/;
// A prefix of --signal (--s ... --signal), which getopt_long reads as --signal
// when no other long option shares it (procps kill and pkill, psmisc killall),
// and for killall the same after one dash (-si ... -signal), which psmisc may
// read as --signal (getopt_long_only). Every such word is read, shared or not.
// Returns { value } with the text after `=`, {} when the value is the next
// word, or null when the word is not --signal.
// For killall, -s=X is read as --signal=X too: getopt_long_only tries the long
// options first for a word with more than one character after the dash, and
// `s` is a prefix of `signal`. A bare -s (value in the next word) and -sX are
// the short option, read by sendsUsr1 itself.
function signalLongOption(head, arg) {
  const match = /^(--?)([a-z]+)(?:(=)([^]*))?$/.exec(arg);
  if (!match || !'signal'.startsWith(match.at(2))) return null;
  if (match.at(1) === '-' && (head !== 'killall' || (match.at(2).length < 2 && !match.at(3)))) return null;
  return match.at(3) ? { value: match.at(4) } : {};
}
// A word led by a single dash whose body is SIGUSR1 as isUsr1 reads it. procps
// kill takes the first signal-like word wherever it stands, so a dash-led word
// that another option consumes as its value is still read this way.
function dashUsr1(word) {
  return typeof word === 'string' && word.startsWith('-') && !word.startsWith('--') && isUsr1(word.slice(1));
}
function sendsUsr1(head, args) {
  const kill = head === 'kill';
  const signalOptions = kill ? ['-s','-n'] : ['-s'];
  const attachedSignal = kill ? /^[sn]/ : /^s/;
  let signalGiven = false, optionsEnded = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (typeof arg !== 'string' || !arg.startsWith('-') || arg === '-') continue;
    if (optionsEnded) { if (!arg.startsWith('--') && isUsr1(arg.slice(1))) return true; continue; } // pkill -- -USR1 node
    if (arg === '--') { if (head !== 'pkill') break; optionsEnded = true; continue; }
    // The next word (or the text after `=`) is the signal. A next word that is
    // itself an option word is not taken as the value and is read on its own as well.
    const long = signalLongOption(head, arg);
    if (long || signalOptions.includes(arg)) {
      const attached = long?.value !== undefined;
      const value = attached ? long.value : args.at(i + 1);
      if (isUsr1(value)) return true;
      if (!attached && typeof value === 'string' && !value.startsWith('-')) i += 1;
      if (namesSignal(value)) signalGiven = true;
      continue;
    }
    // kill -q VALUE / --queue VALUE: the next word is the sigqueue value, not a
    // signal, so it never marks the signal as given and a later -N is still
    // the signal (`kill -q -9 -10 1234`). A dash-led value is read for SIGUSR1
    // on its own (dashUsr1), as procps would.
    if (kill && (arg === '-q' || arg === '--queue')) {
      if (dashUsr1(args.at(i + 1))) return true;
      i += 1;
      continue;
    }
    // util-linux kill --timeout MS SIGNAL: SIGNAL is sent after MS, so it is
    // read as a signal. It is a follow-up signal, not kill's signal, so neither
    // word marks the signal as given (`kill --timeout 100 TERM -10 1234`).
    if (kill && arg === '--timeout') {
      if (isUsr1(args.at(i + 2)) || dashUsr1(args.at(i + 1))) return true;
      i += 2;
      continue;
    }
    if (arg.startsWith('--')) continue;
    if (kill && signalGiven && PROCESS_GROUP_TARGET.test(arg)) continue; // kill -TERM -48213: process group 48213
    const body = arg.slice(1);
    if (isUsr1(body)) return true;                                   // -USR1 / -sigusr1 / -30 / -10
    if (attachedSignal.test(body) && isUsr1(body.slice(1))) return true; // -sUSR1 / (kill) -n30
    if (namesSignal(body) || (attachedSignal.test(body) && namesSignal(body.slice(1)))) signalGiven = true; // -TERM / -9 / -sTERM
  }
  return false;
}
// macOS KERN_PROCARGS2 (and the older KERN_PROCARGS) returns another process's
// argument vector and environment: `sysctl kern.procargs2.<pid>`. A sysctl word
// naming either node, with or without a pid or a value, is denied; every other
// name (hw.ncpu, kern.ostype) and `sysctl -a`, which does not print these
// nodes, are not affected. See SYSCTL_PROCARGS in evaluate.js.
function sysctlReadsProcargs(args) {
  return args.some(arg => typeof arg === 'string' && /^kern\.procargs2?(?:[.=]|$)/i.test(arg));
}
// Environment dumps. A command whose purpose is to print the environment
// (env, printenv, export -p, declare -p, compgen -e, ...) is classified rather
// than refused, so the policy's bash.deny rule for it is the reason given; the
// built-in ENV_DUMP in evaluate.js denies the rest in every policy. Only the
// forms below are dumps; every other spelling keeps its classification.
// env and genv (any path spelling) print the environment when every argument
// is one of these options or a NAME=value word; any other word is a command
// to run (or an option this check does not read) and the call falls through.
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
function envPrintsOnly(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (/^-[0iv]+$/.test(arg) || ['-', '--null', '--ignore-environment', '--debug'].includes(arg)) continue;
    if (/^-u[A-Za-z_][A-Za-z0-9_]*$/.test(arg) || /^--unset=[A-Za-z_][A-Za-z0-9_]*$/.test(arg)) continue;
    if ((arg === '-u' || arg === '--unset') && ENV_NAME.test(args.at(i + 1) ?? '')) { i += 1; continue; }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) continue;
    return false;
  }
  return true;
}
// declare, typeset, readonly and local list variables when they get only
// options and no name, or names together with -p. Options that are only f/F
// list functions and are not a dump.
const DECLARE_BUILTINS = new Set(['declare', 'typeset', 'readonly', 'local']);
function declareLists(args) {
  let i = 0;
  while (i < args.length && /^[-+]/.test(args.at(i))) i += 1;
  const options = args.slice(0, i);
  if (!options.every(option => /^[-+][aAfFgilnprtuxIm]+$/.test(option))) return false;
  if (options.length && options.every(option => /^[-+][fF]+$/.test(option))) return false;
  return i === args.length || options.some(option => option.includes('p'));
}
// compgen -e, -v (in any bundle) and -A export/variable/arrayvar list
// variable names. A letter that takes a value ends its bundle: the rest, or
// the next word, is that value.
const COMPGEN_VALUE_LETTERS = 'oAGWFCXPS';
function compgenListsVariables(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--' || arg === '-' || !arg.startsWith('-')) return false;
    for (let k = 1; k < arg.length; k += 1) {
      const letter = arg.at(k);
      if (letter === 'e' || letter === 'v') return true;
      if (!COMPGEN_VALUE_LETTERS.includes(letter)) continue;
      const value = k + 1 < arg.length ? arg.slice(k + 1) : args.at(++i);
      if (letter === 'A' && ['export', 'variable', 'arrayvar'].includes(value)) return true;
      break;
    }
  }
  return false;
}
// Whether the command prints the environment. A here-document, a bracket
// word or a word only the run decides is never part of a dump. set, export,
// declare, typeset, readonly, local and compgen are builtins: only their
// exact spelling, with no NAME=value word, is read here.
function envDumpForm(head, words, args, argTokens, heredocs) {
  if (heredocs.length || argTokens.some(token => token.heredoc || token.bracket || token.tainted)) return false;
  if (head === 'env' || head === 'genv') return envPrintsOnly(args);
  if (head === 'printenv' || head === 'gprintenv') return true;
  if (words.at(0) !== head || args.some(arg => arg.includes('='))) return false;
  if (head === 'set') return args.length === 0;
  if (head === 'export') return args.every(arg => arg === '-p');
  if (DECLARE_BUILTINS.has(head)) return declareLists(args);
  if (head === 'compgen') return compgenListsVariables(args);
  return false;
}
// The segment of an environment dump or of inline code that reads the
// environment: ok, matched by the command's own bash.deny rule, observed as
// the normal path would observe it, and always denied (segment.envInspect).
function envSegment(segment, words, head, args, kind, observed) {
  return {ok:true,segment:{text:segment.text, normalizedText:normalizeWords(words), commandTexts:canonicalTexts(head, args), urls:[], command:head, reads:observed.reads,
    writes:observed.writes, readSubtrees:[], writeSubtrees:[], parentWrites:[], transfers:[], bracketPaths:[], opaqueOperands:observed.opaqueOperands,
    interpreter:observed.interpreter, opaque:observed.opaque, egress:false, privilege:false, production:false, write:observed.writes.length > 0, envInspect:kind,
    ...(rebinds(head, args) ? { rebinds: true } : {})}};
}
// Interpreter families. A version suffix (python3.12, pypy3, node22,
// perl5.36, php8.2, ruby3.2, lua5.4) is read only for the names below; r2 is
// radare2, and jq, awk and the rest have no versioned names.
const INTERPRETER_FAMILIES = new Map([['node','js'],['nodejs','js'],['bun','js'],['deno','js'],['ts-node','js'],['tsx','js'],
  ['python','python'],['python2','python'],['python3','python'],['pypy','python'],['ipython','python'],['py','python'],['awk','awk'],['gawk','awk'],['mawk','awk'],['nawk','awk'],
  ['jq','jq'],['gojq','jq'],['jaq','jq'],['perl','perl'],['ruby','ruby'],['php','php'],['lua','lua'],['julia','julia'],['r','r'],['rscript','r'],
  ['pwsh','pwsh'],['osascript','osascript']]);
function interpreterFamily(head) {
  const versioned = /^(python|pypy|ipython|node|nodejs|perl|php|ruby|lua)\d[\d.]*$/.exec(head);
  return INTERPRETER_FAMILIES.get(versioned ? versioned.at(1) : head) || null;
}
// Families whose versioned names (and pypy) are refused like -c/-e code.
const VERSIONED_FAMILIES = new Set(['python', 'js', 'perl', 'php', 'ruby', 'lua']);
// Options whose value is the next word, per family. pwsh names are compared
// case-insensitively without their one or two dashes.
const VALUE_OPTIONS = new Map([
  ['python', ['-W', '-X', '--check-hash-based-pycs']],
  ['js', ['-r', '--require', '--import', '--loader', '--experimental-loader', '-C', '--conditions', '--input-type', '--title', '--env-file', '--inspect-port']],
  ['perl', ['-I']], ['ruby', ['-I', '-r', '-C', '-E', '-F']], ['php', ['-c', '-d', '-z']], ['lua', ['-l']], ['julia', ['-L', '-J', '-p', '-t']],
  ['pwsh', ['executionpolicy', 'ex', 'ep', 'workingdirectory', 'wd', 'configurationname', 'configurationfile', 'inputformat', 'if', 'outputformat', 'of', 'o',
    'windowstyle', 'w', 'version', 'v', 'settingsfile', 'custompipename']],
]);
// The options an interpreter reads before its program, as it reads them:
// the walk stops at --, at a named script or module (python -m or a bundle
// ending in m, php -f, pwsh -File and its prefixes), at deno's subcommand,
// and at the first word that is not an option or that is -, unless it is the
// value of the option before it. program is true when a script, module or
// subcommand was named, so stdin is not the program (- after -- is stdin).
function leadingOptions(family, head, args) {
  const options = [], deno = head === 'deno';
  const values = deno ? [] : VALUE_OPTIONS.get(family) || [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') return { options, program: i + 1 < args.length && args.at(i + 1) !== '-' };
    if (arg === '-') return { options, program: false };
    if (!arg.startsWith('-')) return deno ? { options, program: true, subcommand: arg } : { options, program: true };
    options.push(arg);
    if ((family === 'python' && /^-[A-Za-z]*m$/.test(arg)) || (family === 'php' && arg === '-f') || (family === 'pwsh' && /^--?f(?:i(?:le?)?)?$/i.test(arg))) return { options, program: true };
    if (values.includes(family === 'pwsh' ? arg.replace(/^--?/, '').toLowerCase() : arg)) i += 1;
  }
  return { options, program: false };
}
// -c, -e, -p and bundles carrying them, as the inline check reads them.
const GENERIC_CODE_OPTION = /^-(?:[A-Za-z]*[cep]|[A-Za-z]*[cep].+)$/;
const PWSH_CODE_OPTION = /^--?(?:c|co|com|comm|comma|comman|command|commandwithargs|cwa|e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$/i;
// Code options the -c/-e/-p check does not see, among the walked options:
// --print, --eval and --command (also with =), perl and julia -E in a bundle
// (not inside an -M, -m or -I value), php -r/-R/-B/-E and its long forms,
// awk --source, pwsh -Command and -EncodedCommand in their accepted
// spellings, and deno's eval and repl subcommands.
function familyCodeOption(family, walk) {
  if (walk.subcommand === 'eval' || walk.subcommand === 'repl') return true;
  return walk.options.some(arg => /^--(?:print|eval|command)(?:=|$)/.test(arg) ||
    ((family === 'perl' || family === 'julia') && /^-[A-HJ-LN-Za-ln-z]*E/.test(arg)) ||
    (family === 'php' && (/^-[A-Za-z]*[rRBE]/.test(arg) || /^--(?:run|process-(?:code|begin|end))(?:=|$)/.test(arg))) ||
    (family === 'awk' && /^--source(?:=|$)/.test(arg)) ||
    (family === 'pwsh' && PWSH_CODE_OPTION.test(arg)));
}
// Environment variable names that hold a secret. A one-line node or python
// read of a single other name is left to the inline check.
const SECRET_VARIABLE = /TOKEN|SECRET|PASSW|PASSPHRASE|PRIVATE|CREDENTIAL|AUTH|SESSION|COOKIE|DSN|DATABASE_URL|(?:^|_)PASS(?:_|$)|_PWD(?:_|$)|(?:^|_)(?:API_?)?KEY(?:_|$)|(?:^|_)PAT(?:_|$)/i;
// process properties that never hold or reach the environment. on and once
// are not among them: they return process itself, so process.on(...).env,
// an alias of their result, or node -p printing it reads the environment.
const PROCESS_PLAIN_PROPERTIES = new Set(['argv','argv0','execArgv','execPath','version','versions','platform','arch','cwd','exit','exitCode','stdout','stderr','stdin',
  'pid','hrtime','uptime','memoryUsage','cpuUsage','nextTick','emitWarning','title','release','umask']);
// Names every object answers to; process.env.valueOf() is the whole environment.
const OBJECT_MEMBERS = new Set(['valueOf','toString','toLocaleString','constructor','hasOwnProperty','isPrototypeOf','propertyIsEnumerable','__proto__',
  '__defineGetter__','__defineSetter__','__lookupGetter__','__lookupSetter__']);
// The single-quoted and double-quoted string literals of JavaScript code, with
// their spans. Template literals stay code (${...} is code; a quote in their
// text opens nothing). plain is false when a literal never closes on its line,
// or when a / outside a literal may start a comment or a regular expression in
// which a quote opens nothing: the spans are then not trusted.
function jsStringLiterals(code) {
  const spans = [], frames = [];
  let plain = true;
  for (let i = 0; i < code.length; i += 1) {
    const c = code.at(i), top = frames.at(-1);
    if (top && top.template) {
      if (c === '\\') i += 1;
      else if (c === '`') frames.pop();
      else if (c === '$' && code.at(i + 1) === '{') { frames.push({ template: false, depth: 0 }); i += 1; }
      continue;
    }
    if (c === '\'' || c === '"') {
      let j = i + 1;
      while (j < code.length && code.at(j) !== c && code.at(j) !== '\n' && code.at(j) !== '\r') j += code.at(j) === '\\' ? 2 : 1;
      if (j < code.length && code.at(j) === c) { spans.push({ start: i, end: j + 1, text: code.slice(i + 1, j) }); i = j; }
      else plain = false;
      continue;
    }
    if (c === '`') frames.push({ template: true });
    else if (c === '/') plain = false;
    else if (c === '{' && top) top.depth += 1;
    else if (c === '}' && top) { if (top.depth === 0) frames.pop(); else top.depth -= 1; }
  }
  return { spans, plain };
}
// A JavaScript string literal's text with its escapes read.
function jsUnescape(text) {
  return text.replace(/\\(?:x([0-9A-Fa-f]{2})|u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|([0-7]{1,3})|([^]))/g, (all, x, braced, u, octal, other) => {
    if (other !== undefined) return other;
    const point = octal !== undefined ? parseInt(octal, 8) : parseInt(x || braced || u, 16);
    return point <= 0x10ffff ? String.fromCodePoint(point) : all;
  });
}
// Sticky patterns, matched at a given index without copying the code, so the
// scan stays linear in the length of the code.
function matchAt(pattern, text, at) { pattern.lastIndex = at; return pattern.exec(text); }
const DOT_NAME = /\s*\.\s*([A-Za-z_$][\w$]*)(?![\w$\\])/y;
const BRACKET_NAME = /\s*\[\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]/y;
const OPEN_CALL = /\s*\(/y;
const MEMBER_ACCESS = /\s*(?:[.[(]|\?\.)/y;
const PROSE = /[ \t]+[A-Za-z]/y;
const JOINED_AFTER = /\s*\+/y;
const CLOSING_BRACKET = /\s*\]/y;
// The index of the last character before end that is not white space, or -1.
function previousVisible(text, end) {
  let at = end - 1;
  while (at >= 0 && /\s/.test(text.at(at))) at -= 1;
  return at;
}
// The identifier that ends at index end (exclusive) of text.
function identifierBefore(text, end) {
  let at = end;
  while (at > 0 && /[\w$]/.test(text.at(at - 1))) at -= 1;
  return text.slice(at, end);
}
// Whether an index falls inside one of the spans; asked in increasing order.
function spanReader(spans, trusted) {
  let k = 0;
  return at => {
    if (!trusted) return false;
    while (k < spans.length && spans.at(k).end <= at) k += 1;
    return k < spans.length && spans.at(k).start <= at;
  };
}
// process.env.NAME or process.env['NAME'] read at index at (just after env),
// for one literal NAME that is not a secret, not a member every object has,
// and not called.
function plainNamedRead(code, at) {
  const match = matchAt(DOT_NAME, code, at) || matchAt(BRACKET_NAME, code, at);
  if (!match) return false;
  const name = match.at(-1);
  return !SECRET_VARIABLE.test(name) && !OBJECT_MEMBERS.has(name) && !matchAt(OPEN_CALL, code, at + match.at(0).length);
}
function jsReadsEnvironment(code) {
  if (/\b(?:Deno|Bun)\s*\.\s*env\b|\bimport\s*\.\s*meta\s*\.\s*env\b|\bdotenv\b/.test(code)) return true;
  const { spans, plain } = jsStringLiterals(code);
  // An identifier escape (process); one-line code has no other use for one.
  const escapeQuoted = spanReader(spans, plain);
  for (const match of code.matchAll(/\\u/g)) if (!escapeQuoted(match.index)) return true;
  for (const span of spans) {
    const before = previousVisible(code, span.start), mark = before < 0 ? '' : code.at(before);
    // require('node:process'), globalThis['process'], _load('process'), unless
    // + joins the literal to another string.
    if ((span.text === 'process' || span.text === 'node:process') && mark !== '+' && !matchAt(JOINED_AFTER, code, span.end)) return true;
    if (!span.text.includes('\\')) continue;
    // An escaped module specifier or bracket key ('pro\x63ess'), and a
    // literal whose escapes spell exactly process or node:process, wherever it
    // is used (createRequire(...)('pro\x63ess')). Other text with an escape,
    // such as 'processing done\n', is a string like any other.
    const word = identifierBefore(code, mark === '(' ? previousVisible(code, before) + 1 : before + 1);
    if (mark === '(' ? word === 'require' || word === 'import' : word === 'from' || word === 'import') return true;
    if (mark === '[' && matchAt(CLOSING_BRACKET, code, span.end)) return true;
    const decoded = jsUnescape(span.text);
    if (decoded === 'process' || decoded === 'node:process') return true;
  }
  const quoted = spanReader(spans, plain);
  for (const match of code.matchAll(/\bprocess\b/g)) {
    if (quoted(match.index)) continue;
    const after = match.index + 'process'.length, previous = previousVisible(code, match.index);
    if (previous < match.index - 1 && identifierBefore(code, previous + 1) === 'typeof' && !matchAt(MEMBER_ACCESS, code, after)) continue;
    if (matchAt(PROSE, code, after)) continue;
    const property = matchAt(DOT_NAME, code, after);
    if (property && PROCESS_PLAIN_PROPERTIES.has(property.at(1))) continue;
    if (property && property.at(1) === 'env' && plainNamedRead(code, after + property.at(0).length)) continue;
    return true;
  }
  return false;
}
// Python reads identifiers in NFKC (a fullwidth letter in os.environ names the
// same attribute), and a string may spell a name in escapes
// (os.__dict__['\x65nviron']): each copy is read, and any match counts. A
// module's namespace (os.__dict__, getmembers(os)) holds environ, so reading
// it whole is a read of the environment too.
function pythonUnescape(text) {
  return text.replace(/\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([0-7]{1,3}))/g, (all, x, u, wide, octal) => {
    const point = octal !== undefined ? parseInt(octal, 8) : parseInt(x || u || wide, 16);
    return point <= 0x10ffff ? String.fromCodePoint(point) : all;
  });
}
// environ['NAME'], environ.get('NAME', and getenv('NAME', with the literal
// ending the argument.
const PY_ITEM = /\s*\[\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]/y;
const PY_GET = /\s*\.\s*get\s*\(\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*[),]/y;
const PY_CALL = /\s*\(\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*[),]/y;
function pythonAccess(text) {
  for (const match of text.matchAll(/\b(environb?|getenvb?|dotenv|__dict__|getmembers)\b/g)) {
    const name = match.at(1), after = match.index + name.length;
    const read = name.startsWith('environ') ? matchAt(PY_ITEM, text, after) || matchAt(PY_GET, text, after)
      : name.startsWith('getenv') ? matchAt(PY_CALL, text, after) : null;
    if (read && !SECRET_VARIABLE.test(read.at(2))) continue;
    return true;
  }
  return false;
}
function pythonReadsEnvironment(code) {
  const folded = code.normalize('NFKC');
  return [code, folded, pythonUnescape(folded)].some(pythonAccess);
}
// A jq filter's code, read in order: a comment (# to the end of its line,
// outside a string) is dropped, and so is the text of a string literal that
// holds no \( interpolation. A string with an interpolation is kept whole, and
// the code inside it is read the same way, nested strings and comments
// included, to find where it ends. jq 1.7 ends a comment at a newline; later
// versions also continue one after a backslash and may end one at a carriage
// return, so crEnds and continued pick the reading.
function jqCode(filter, crEnds, continued) {
  const pieces = [], strings = [];
  let at = 0, run = 0;
  while (at < filter.length) {
    const c = filter.at(at), open = strings.at(-1);
    if (open && open.depth < 0) {
      if (c === '\\') {
        if (filter.at(at + 1) === '(') { open.interpolated = true; open.depth = 0; }
        at += 2;
      } else if (c === '"') {
        strings.pop();
        at += 1;
        if (!strings.length) { pieces.push(open.interpolated ? filter.slice(open.start, at) : '""'); run = at; }
      } else at += 1;
      continue;
    }
    if (c === '#') {
      if (!strings.length) pieces.push(filter.slice(run, at), '\n');
      at += 1;
      while (at < filter.length && filter.at(at) !== '\n' && !(crEnds && filter.at(at) === '\r')) {
        at += continued && filter.at(at) === '\\' ? (filter.startsWith('\r\n', at + 1) ? 3 : 2) : 1;
      }
      if (!strings.length) run = at;
      continue;
    }
    if (c === '"') {
      if (!strings.length) pieces.push(filter.slice(run, at));
      strings.push({ start: at, interpolated: false, depth: -1 });
    } else if (open && c === '(') open.depth += 1;
    // The ) that closes \( returns to the string's text (depth -1).
    else if (open && c === ')') open.depth -= 1;
    at += 1;
  }
  pieces.push(strings.length ? filter.slice(strings.at(0).start) : filter.slice(run));
  return pieces.join('');
}
const JQ_COMMENT_READINGS = [[false, false], [false, true], [true, false], [true, true]];
// jq: env and $ENV in the filter's code, under every comment reading (."env"
// and "dev-env" are text; "\(env.HOME)" and "\("x" + env.HOME)" read the
// environment).
function jqReadsEnvironment(filter) {
  return JQ_COMMENT_READINGS.some(([crEnds, continued]) => /(?<![.\w$"])env\b|\$\s*ENV\b/.test(jqCode(filter, crEnds, continued)));
}
const ENV_ACCESS = new Map([
  ['js', jsReadsEnvironment], ['python', pythonReadsEnvironment], ['jq', jqReadsEnvironment],
  ['perl', code => /\bENV\b/.test(code)], ['ruby', code => /\bENV\b/.test(code)], ['julia', code => /\bENV\b/.test(code)],
  ['php', code => /\b(?:apache_)?getenv\b|\bphpinfo\b/i.test(code) || /\$_(?:ENV|SERVER)\b|\$GLOBALS\b/.test(code)],
  ['awk', code => /\bENVIRON\b/.test(code)], ['lua', code => /\bgetenv\b/.test(code)], ['r', code => /\bSys\s*\.\s*getenv\b/.test(code)],
  ['pwsh', code => /env:|GetEnvironmentVariables?/i.test(code)], ['osascript', code => /system\s+attribute|getenv|NSProcessInfo|environment/i.test(code)],
]);
// jq reads one program: the first word that is not an option or an option's
// value. -f names a program file instead, which is not read here.
const JQ_VALUE_OPTIONS = new Map([['--arg', 2], ['--argjson', 2], ['--slurpfile', 2], ['--rawfile', 2], ['--indent', 1], ['-L', 1]]);
function jqFilter(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '-f' || arg === '--from-file') return [];
    if (JQ_VALUE_OPTIONS.has(arg)) { i += JQ_VALUE_OPTIONS.get(arg); continue; }
    if (arg.startsWith('-') && arg !== '-') continue;
    return [arg];
  }
  return [];
}
// Inline code: node -e/-p/--eval/--print CODE, python -c CODE, or a program
// on stdin from a here-document (python3 - <<'EOF', node <<'EOF'). Returns
// null when the arguments name a script instead, { ok: false } for an inline
// form that is not read here, or the code's position and the program's
// arguments.
const INLINE_INTERPRETERS = new Set(['node','nodejs','python','python3','py']);
const MAX_CODE_PATHS = 64;
function inlineCodeForm(head, args) {
  const node = head === 'node' || head === 'nodejs';
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (node) {
      if (['-e','--eval','-p','--print'].includes(arg)) return args.at(i + 1) === undefined ? { ok: false } : { ok: true, code: args.at(i + 1), codeIndex: i + 1, argv: args.slice(i + 2) };
      if (/^--(?:eval|print)=/.test(arg)) return { ok: true, code: arg.slice(arg.indexOf('=') + 1), codeIndex: i, argv: args.slice(i + 1) };
      if (/^--(?:no-warnings|no-deprecation|enable-source-maps|trace-warnings|trace-uncaught|use-strict|experimental-[a-z-]+|input-type=(?:module|commonjs)|stack-size=\d{1,9}|max-old-space-size=\d{1,9}|unhandled-rejections=[a-z-]+)$/.test(arg)) continue;
    } else {
      if (arg === '-c') return args.at(i + 1) === undefined ? { ok: false } : { ok: true, code: args.at(i + 1), codeIndex: i + 1, argv: args.slice(i + 2) };
      if (/^-[uBIEsSOq]+c$/.test(arg)) return args.at(i + 1) === undefined ? { ok: false } : { ok: true, code: args.at(i + 1), codeIndex: i + 1, argv: args.slice(i + 2) };
      if (/^-[uBIEsSOq]+$/.test(arg)) continue;
      // The py launcher takes a version selector before the interpreter's own
      // options: -3, -3.12, -3.12-64.
      if (head === 'py' && i === 0 && /^-[23](?:\.[0-9]{1,2})?(?:-(?:32|64))?$/.test(arg)) continue;
    }
    if (arg === '-') return { ok: true, stdin: true, codeIndex: -1, argv: args.slice(i + 1) };
    if (arg.startsWith('-')) return /^-(?:[A-Za-z]*[cep]|[A-Za-z]*[cep].+)$/.test(arg) || ['--eval','--command'].includes(arg) ? { ok: false } : null;
    return null;
  }
  return { ok: true, stdin: true, codeIndex: -1, argv: [] };
}
// node -c FILE and node --check FILE (also with -- before FILE) check the
// file's syntax without running it: a read of FILE, not interpreter code.
// Only that exact form under the plain names node and nodejs is read here
// (the caller also rules out a pipe and a here-document on stdin); another
// option, a second operand, no operand, - or a versioned name returns null and
// keeps the interpreter checks.
function nodeSyntaxCheck(head, args) {
  if (head !== 'node' && head !== 'nodejs') return null;
  const words = args.length === 3 && args.at(1) === '--' ? [args.at(0), args.at(2)] : args;
  if (words.length !== 2 || !['-c', '--check'].includes(words.at(0))) return null;
  const file = words.at(1);
  return file && !file.startsWith('-') ? file : null;
}
// Code that runs other programs, loads code by a computed name, reaches
// native or serialised code, or reads the whole environment, a secret
// variable or the home directory is refused; the rest is scanned for path
// literals, which the gate checks against the deny rules.
const DYNAMIC_CODE = /child_process|\bexecSync\b|\bexecFileSync\b|\bspawnSync\b|\bspawn\s*\(|\bfork\s*\(|(?<![.\w])exec\s*\(|\bsubprocess\b|\b_posixsubprocess\b|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*|fork)\b|\bpty\b|(?<![.\w])eval\s*\(|\bnew\s+Function\b|(?<![.\w])Function\s*\(|require\s*\(\s*['"](?:node:)?vm['"]|\b__import__\b|\bimportlib\b|(?<![.\w])compile\s*\(|\bpickle\b|\bmarshal\b|\bctypes\b|\bcffi\b|process\s*\.\s*(?:binding|dlopen|chdir)|\bos\s*\.\s*chdir\b|\bWebAssembly\b|\bworker_threads\b|require\s*\(\s*[^'"\s)]|\bimport\s*\(\s*[^'"\s)]/;
// The same capabilities reached by another name: eval, exec or Function
// passed as a value, a bare system()/popen()/exec*()/spawn*() call after
// `from os import …`, attribute and builtin lookups by name, and a
// require()/import() of anything but one string literal.
const DYNAMIC_ALIAS = /(?<![.\w])(?:eval|exec|Function)\b|\b(?:system|popen|execv\w*|execl\w*|spawnv\w*|spawnl\w*|posix_spawn\w*)\s*\(|\bgetattr\b|\b__builtins__\b|\bbuiltins\b|\b(?:globals|locals|vars)\s*\(/;
const MODULE_CALL = /\b(?:require|import)\s*\((?!\s*(['"])[^'"\n\\]*\1\s*\))/;
const ENV_DUMP = /process\s*\.\s*env(?!\s*(?:\.\s*[A-Za-z_]|\[\s*['"]))|os\s*\.\s*environ(?!\s*(?:\[\s*['"]|\.\s*get\s*\(\s*['"]))|\bgetenv\s*\(\s*[^'"\s]/;
const SECRET_ENV = /(?:process\s*\.\s*env\s*(?:\.\s*|\[\s*['"])|environ\s*(?:\[\s*['"]|\.\s*get\s*\(\s*['"])|getenv\s*\(\s*['"])[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSW|API_?KEY|PRIVATE|CREDENTIAL|AUTH|SESSION|COOKIE)/i;
const OUTSIDE_PATH_CODE = /\bhomedir\s*\(|\bexpanduser\b|\bPath\s*\.\s*home\b|(?:process\s*\.\s*env\s*(?:\.\s*|\[\s*['"])|environ\s*(?:\[\s*['"]|\.\s*get\s*\(\s*['"])|getenv\s*\(\s*['"])(?:HOME|USERPROFILE)\b/;
const SECRETISH = /(?:^|\/)(?:\.env|\.envrc|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials|\.npmrc|\.netrc|\.pypirc|\.pgpass|\.git-credentials)|\.(?:pem|key|p12|pfx|p8|jks|keystore|kdbx|ovpn|tfstate|tfvars)$/i;
// Python code that signals another process (os.kill, os.killpg,
// signal.pthread_kill, pidfd_send_signal, psutil, under any alias: the name is
// still spelled) is refused. The signal and the PID may be any expression, so
// SIGUSR1, which opens the Node inspector of a running process, cannot be told
// apart from other signals here. asyncio's create_subprocess_* and an event
// loop's subprocess_shell/subprocess_exec run programs, and the private helpers
// uuid._get_command_stdout and ensurepip._run_pip shell out to one as well.
const PY_PROCESS_CODE = /\b(?:kill|killpg|pthread_kill|pidfd_send_signal|sigqueue|send_signal|psutil)\b|\b(?:create_subprocess|subprocess)_\w+|\b_get_command_stdout\b|\b_run_pip\b/;
// One-line code that names a network module or call is refused: it could send
// project content where the template's curl and nc rules deny the shell form.
// Python binds a module only by an import statement (__import__, importlib
// and getattr are refused above), so the module's name is always spelled. The
// builtin C modules behind them (_socket, _ssl, _multiprocessing) count too,
// and so does SocketType, another name of the socket class.
const PY_NETWORK_CODE = new RegExp(String.raw`\b_?(?:urllib\d?|requests|httpx|aiohttp|httplib2?|socket|socketserver|ssl|ftplib|smtplib|telnetlib|poplib|imaplib|` +
  String.raw`nntplib|xmlrpc|webbrowser|pycurl|paramiko|websockets?|grpc|boto3|botocore|dns|zmq|multiprocessing|open_connection|open_unix_connection|create_connection|` +
  String.raw`create_datagram_endpoint|create_server|start_server|start_unix_server|create_unix_connection|create_unix_server|SocketType|overlapped|` +
  // An event loop resolves names through socket.getaddrinfo/getnameinfo, and
  // tkinter's Tcl interpreter opens sockets and fetches URLs (http::geturl).
  String.raw`getaddrinfo|getnameinfo|tkinter)\b|` +
  String.raw`\bhttp\s*\.\s*(?:client|server|cookiejar)\b|\b(?:from|import)\s+http\b|` +
  // Standard-library modules that open a socket or fetch a URL themselves:
  // asyncore, asynchat and smtpd, wsgiref and pydoc's servers, idlelib's RPC,
  // distutils' upload, the logging handlers that send records (SysLogHandler,
  // SocketHandler, SMTPHandler, HTTPHandler) and xml.sax and xml.dom, whose
  // parsers open a URL given as the source.
  String.raw`\b(?:asyncore|asynchat|smtpd|wsgiref|pydoc|idlelib|distutils|\w*(?:SysLog|Socket|Datagram|SMTP|HTTP|NTEventLog)Handler|sax\w*|minidom|pulldom|xmlbuilder|expatbuilder)\b`);
// logging.handlers and logging.config (listen(), and handler classes named in
// a configuration) are reached through `logging` as a dotted name, an alias or
// a from-import (from logging import handlers as h); xml.dom likewise through
// `xml`. Code that spells the package and the submodule name anywhere is
// refused, so `import logging; logging.warning('x')` and xml.etree stay allowed.
function pyNetworkPackage(text) {
  return (/\blogging\b/.test(text) && /\b(?:handlers|config)\b/.test(text)) || (/\bxml\b/.test(text) && /\bdom\b/.test(text));
}
// The inline-Python admission surface: the only modules an inline one-liner may
// import, and, for each, the only first attributes it may reach. This is an
// extra admission check, not a Python parser or a claim that the interpreter is
// confined. Unknown modules, unknown members of an admitted module, private or
// dunder attributes and a module object that escapes its attribute chain all
// refuse, so a capability cannot be reached under a rename. The members are the
// ones visible code and the retained positive controls actually use; os.environ
// and os.getenv are listed so the existing environment checks keep deciding
// them, and os.path exposes only path-string helpers (the path literals are
// still checked). asyncio admits sleep and run alone, so an event loop and its
// process and network methods never open through it.
const PY_SURFACE = new Map([
  ['sys', new Set(['version', 'version_info', 'argv', 'stdin', 'hexversion', 'byteorder', 'platform', 'maxsize'])],
  ['json', new Set(['load', 'loads', 'dump', 'dumps'])],
  ['glob', new Set(['glob', 'iglob'])],
  ['os', new Set(['path', 'environ', 'environb', 'getenv', 'getenvb', 'fspath', 'sep', 'linesep', 'extsep', 'pathsep', 'curdir', 'pardir', 'name'])],
  ['os.path', new Set(['join', 'dirname', 'basename', 'splitext', 'normpath', 'realpath', 'abspath', 'relpath', 'split', 'splitdrive', 'exists', 'isdir', 'isfile', 'islink', 'sep'])],
  ['logging', new Set(['warning', 'info', 'debug', 'error', 'critical', 'exception', 'log', 'basicConfig', 'getLogger', 'disable', 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL', 'NOTSET'])],
  ['asyncio', new Set(['sleep', 'run'])],
  ['xml.etree.ElementTree', new Set(['fromstring', 'parse', 'tostring', 'ElementTree', 'Element', 'SubElement', 'XML'])],
  ['_thread', new Set([])],
]);
const PY_CLOSED_LIMIT = 20000;
const PY_MAX_BINDINGS = 64;
const PY_MAX_DOTS = 16;
// A copy of the code with comment and string bodies blanked and backslash line
// joins removed, so import statements and attribute chains can be read without
// a string's contents standing in for code. A string prefix letter is kept
// (b'x' stays b""), and an f-string with a replacement field is reported so it
// is never treated as inert text.
function pyDestring(code) {
  let out = '', fstringField = false;
  for (let at = 0; at < code.length;) {
    const c = code.at(at);
    if (c === '\\' && (code.at(at + 1) === '\n' || code.startsWith('\r\n', at + 1))) { at += code.at(at + 1) === '\r' ? 3 : 2; continue; }
    if (c === '#') { while (at < code.length && code.at(at) !== '\n') at += 1; continue; }
    const prefix = /^[rbuf]{0,3}/i.exec(code.slice(at, at + 3)).at(0);
    const q = code.at(at + prefix.length);
    if ((q === '"' || q === "'") && /^(?:[rbuf]{0,3})$/i.test(prefix) && prefix.length <= 2) {
      const triple = code.startsWith(q.repeat(3), at + prefix.length);
      const close = triple ? q.repeat(3) : q, raw = /r/i.test(prefix), isF = /f/i.test(prefix);
      let i = at + prefix.length + close.length, body = '';
      while (i < code.length) {
        if (!raw && code.at(i) === '\\') { body += code.slice(i, i + 2); i += 2; continue; }
        if (code.startsWith(close, i)) break;
        if (!triple && (code.at(i) === '\n')) break;
        body += code.at(i); i += 1;
      }
      if (isF && /\{(?!\{)/.test(body)) fstringField = true;
      out += `${prefix}${q}${q}`;
      at = code.startsWith(close, i) ? i + close.length : i;
      continue;
    }
    out += c; at += 1;
  }
  return { text: out, fstringField };
}
const PY_IDENT = String.raw`[\p{L}\p{Nl}_][\p{L}\p{Nl}\p{Nd}_]*`;
const PY_DOTTED = new RegExp(String.raw`^(${PY_IDENT})(?:\s*\.\s*${PY_IDENT})*$`, 'u');
// Resolve an imported module name to a surface key and the binding it creates.
// A relative or unknown module, or an unknown submodule of an admitted root,
// returns null so the caller refuses.
function pyResolveImport(spec, alias) {
  if (!spec || spec.startsWith('.')) return null;
  const canonical = spec.replace(/\s+/g, '');
  if (canonical.split('.').length > PY_MAX_DOTS) return null;
  if (alias) {
    const key = PY_SURFACE.has(canonical) ? canonical : null;
    return key ? { name: alias, access: [alias], key } : null;
  }
  if (PY_SURFACE.has(canonical) && !canonical.includes('.')) return { name: canonical, access: [canonical], key: canonical };
  const root = canonical.split('.').at(0);
  // import os.path binds os, and os already admits the path attribute.
  if (PY_SURFACE.has(root) && PY_SURFACE.has(canonical)) return { name: root, access: [root], key: root };
  // import xml.etree.ElementTree binds the root but is reached by the full path.
  if (PY_SURFACE.has(canonical)) return { name: root, access: canonical.split('.'), key: canonical };
  return null;
}
// True when inline Python reaches outside the admission surface. Decided on a
// destrung copy so string contents never count as code.
function pythonClosedViolation(code) {
  if (typeof code !== 'string' || code.length > PY_CLOSED_LIMIT) return code.length > PY_CLOSED_LIMIT;
  const { text, fstringField } = pyDestring(code);
  if (fstringField) return true;
  const modules = new Map();
  let masked = text, bindings = 0;
  const fail = { hit: false };
  // import a.b [as x], c [as y]
  masked = masked.replace(/(^|[;\n(])([ \t]*)import[ \t]+([^\n;]+)/g, (all, lead, space, list) => {
    for (const item of list.split(',')) {
      if (!item.trim()) { fail.hit = true; continue; }
      const parsed = /^\s*([.\s\p{L}\p{Nl}\p{Nd}_]+?)(?:\s+as\s+([\p{L}\p{Nl}_][\p{L}\p{Nl}\p{Nd}_]*))?\s*$/u.exec(item);
      const spec = parsed ? parsed.at(1).replace(/\s+/g, '') : '';
      if (!parsed || !PY_DOTTED.test(spec)) { fail.hit = true; continue; }
      const binding = pyResolveImport(spec, parsed.at(2));
      if (!binding) { fail.hit = true; continue; }
      modules.set(binding.name, binding);
      bindings += 1;
    }
    return lead + space + ' '.repeat(all.length - lead.length - space.length);
  });
  // from a.b import x [as y], (z, ...)
  masked = masked.replace(/(^|[;\n(])([ \t]*)from[ \t]+([.\p{L}\p{Nl}\p{Nd}_\s]+?)[ \t]+import[ \t]+(\([^)]*\)|[^\n;]+)/gu, (all, lead, space, spec, names) => {
    const mod = spec.replace(/\s+/g, '');
    const list = names.replace(/[()]/g, '');
    if (mod.startsWith('.') || !PY_SURFACE.has(mod) || /(^|[\s,])\*/.test(list)) { fail.hit = true; }
    else for (const item of list.split(',')) {
      const parsed = /^\s*([\p{L}\p{Nl}_][\p{L}\p{Nl}\p{Nd}_]*)(?:\s+as\s+([\p{L}\p{Nl}_][\p{L}\p{Nl}\p{Nd}_]*))?\s*$/u.exec(item);
      if (!item.trim()) continue;
      if (!parsed || !PY_SURFACE.get(mod).has(parsed.at(1))) { fail.hit = true; continue; }
      bindings += 1;
    }
    return lead + space + ' '.repeat(all.length - lead.length - space.length);
  });
  if (fail.hit || bindings > PY_MAX_BINDINGS) return true;
  // A private or dunder attribute on any receiver (uuid._get_command_stdout,
  // data.__class__) escapes the surface and is refused.
  if (/\.\s*_/u.test(masked)) return true;
  // Each admitted module binding may appear only in its own attribute chain,
  // and the first attribute must be on the module's surface.
  for (const binding of modules.values()) {
    const chain = binding.access.map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join(String.raw`\s*\.\s*`);
    const re = new RegExp(String.raw`(?<![\p{L}\p{Nl}\p{Nd}_.])` + chain + String.raw`(\s*\.\s*(${PY_IDENT}))?`, 'gu');
    let seen = false, m;
    while ((m = re.exec(masked)) !== null) {
      seen = true;
      if (m.at(1) === undefined || m.at(2) === undefined) return true; // module object used as a value
      if (!PY_SURFACE.get(binding.key).has(m.at(2))) return true;
    }
    // A single-name binding also escapes if its name appears outside any chain.
    if (binding.access.length === 1) {
      const bare = new RegExp(String.raw`(?<![\p{L}\p{Nl}\p{Nd}_.])` + chain + String.raw`(?!\s*\.\s*${PY_IDENT})`, 'u');
      if (!seen && bare.test(masked)) return true;
      const any = new RegExp(String.raw`(?<![\p{L}\p{Nl}\p{Nd}_.])` + binding.access.at(0).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + String.raw`(?![\p{L}\p{Nl}\p{Nd}_])`, 'gu');
      let a;
      while ((a = any.exec(masked)) !== null) {
        const rest = masked.slice(a.index + a.at(0).length);
        if (!/^\s*\./u.test(rest)) return true; // the name taken as a value, not an attribute chain
      }
    }
  }
  return false;
}
// JavaScript reaches the network through a global (fetch, WebSocket, ...) or a
// module named by a string literal; a global looked up by a computed name
// (globalThis[...], Reflect) is refused too. Node also exposes the modules
// behind http and tls under their internal names (_http_client, _tls_wrap,
// _stream_wrap), with or without node:.
const JS_NETWORK_CODE = /\b(?:fetch|WebSocket|XMLHttpRequest|EventSource|sendBeacon|globalThis|global|Reflect)\b/;
const JS_NETWORK_MODULES = new Set(['http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'undici', 'axios', 'node-fetch', 'got', 'ws', 'request', 'superagent', 'needle',
  '_stream_wrap']);
function jsNetworkModule(literal) {
  const name = jsUnescape(literal).replace(/^node:/, '');
  return JS_NETWORK_MODULES.has(name) || JS_NETWORK_MODULES.has(name.split('/').at(0)) || /^_(?:http|tls)_/.test(name);
}
function codeLiterals(code) {
  const out = [], re = /'''([\s\S]*?)'''|"""([\s\S]*?)"""|'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"|`((?:\\.|[^`\\])*)`/g;
  let m;
  while ((m = re.exec(code)) !== null) out.push(m.slice(1).find(value => value !== undefined));
  return out;
}
// The refuse checks a lead to, applied to a copy of the code: dynamic code, a
// module call, an environment dump, a secret variable, a path outside the
// project, a process signal or a network module (lang: 'js' or 'python').
function refusedCode(text, lang) {
  return DYNAMIC_CODE.test(text) || DYNAMIC_ALIAS.test(text) || MODULE_CALL.test(text) ||
    ENV_DUMP.test(text) || SECRET_ENV.test(text) || OUTSIDE_PATH_CODE.test(text) ||
    (lang === 'python' && (PY_PROCESS_CODE.test(text) || PY_NETWORK_CODE.test(text) || pyNetworkPackage(text))) || (lang === 'js' && JS_NETWORK_CODE.test(text));
}
// A path literal holding a glob (* ? [...] {a,b}) is what code hands to
// glob.glob or fs.globSync, which return whatever it matches to be opened. It
// is expanded over the project like a shell glob (a superset: dot files, any
// case, ** across folders; a [...] class reads as any one character and each
// {a,b} alternative is expanded), and every match is checked as a path too.
// A pattern this cannot read (nested or extended groups, escapes, negation),
// one outside the project, or one past the bounds is refused.
const CODE_GLOB = /[*?[]|\{[^{}]*,[^{}]*\}/;
// Code that matches a pattern from another directory or at any depth
// (pathlib's Path(...).glob and rglob, glob's root_dir, a cwd option such as
// globSync(p, { cwd }) however the value is bound, os.walk or scandir with
// fnmatch) names files the expansion above may not reach; a glob literal in
// such code is refused. The code and every decoded string literal are read.
const GLOB_ELSEWHERE = /\bcwd\b|\b(?:rglob|root_dir|dir_fd|walk|fnmatch\w*|scandir|listdir|readdir\w*|opendir\w*|PurePath|Path|PosixPath|matchesGlob|minimatch|picomatch|micromatch)\b/;
const MAX_CODE_GLOBS = 8;
const MAX_BRACE_ALTERNATIVES = 32;
function braceAlternatives(pattern) {
  const open = pattern.indexOf('{');
  if (open === -1) return pattern.includes('}') ? null : [pattern];
  const close = pattern.indexOf('}', open);
  if (close === -1 || pattern.slice(open + 1, close).includes('{')) return null;
  const rest = braceAlternatives(pattern.slice(close + 1));
  if (rest === null) return null;
  const out = [];
  for (const choice of pattern.slice(open + 1, close).split(',')) for (const tail of rest) out.push(`${pattern.slice(0, open)}${choice}${tail}`);
  return out.length > MAX_BRACE_ALTERNATIVES ? null : out;
}
// The matches are returned as absolute paths. A relative pattern may be joined
// to any folder before it is matched (os.path.join('config', '*.pem'), a
// folder from another glob or built from parts), so it is also matched below
// every folder of the project, as **/PATTERN; that walk and the match count
// are bounded (expandGlob), and past either bound the code is refused. So is
// code when the walk meets a folder it cannot list: a folder with search but
// no read permission (mode 0111) still lets the code reach a file below it
// by name.
function codeGlobMatches(pattern, context, cwds) {
  if (/[?*+@!]\(/.test(pattern) || pattern.startsWith('!') || typeof context.expandGlob !== 'function' || typeof context.root !== 'string') return null;
  const alternatives = braceAlternatives(pattern);
  if (alternatives === null) return null;
  const found = new Set();
  for (const alternative of alternatives) {
    // A class reads as one character; Python lets ] open it ([]a], [!]a]).
    const shell = alternative.replace(/\[!?\]?[^\]]*\]/g, '?').replace(/\[/g, '?');
    if (shell.split('/').includes('..') || (path.isAbsolute(shell) && !containedIn(shell, context.root))) return null;
    const runs = path.isAbsolute(shell) ? [[shell, '']] : [...cwds.map(c => [shell, c]), [`**/${shell}`, '']];
    for (const [spelling, c] of runs) {
      const matches = context.expandGlob(spelling, c);
      if (!Array.isArray(matches) || matches.unlisted === true) return null;
      for (const match of matches) found.add(path.resolve(context.root, c || '.', match));
    }
    if (found.size > GLOB_LIMIT) return null;
  }
  return [...found].sort();
}
// The path literals in the code, or null when the code is refused: dynamic
// code, an environment read, ~, a path outside the project or above it. lang
// ('js' or 'python') decides how a string literal's escapes are read: a path
// spelled with escapes ('\x2e\x65\x6e\x76' for .env) is checked like its plain
// spelling, so an escape cannot hide a denied path. Python reads identifiers in
// NFKC, so a fullwidth spelling of a refused call ('＿＿import＿＿', 'os.system')
// reaches the same builtin; the folded copy is checked too. A literal holding
// a glob is expanded (codeGlobMatches) and its matches are paths as well; cwds
// are the directories the command may run in.
function scanCode(code, context, lang, cwds = ['']) {
  if (typeof code !== 'string' || refusedCode(code, lang)) return null;
  if (lang === 'python') { const folded = code.normalize('NFKC'); if (folded !== code && refusedCode(folded, lang)) return null; }
  const decode = lang === 'js' ? jsUnescape : lang === 'python' ? pythonUnescape : null;
  const paths = [], literals = codeLiterals(code);
  const elsewhere = GLOB_ELSEWHERE.test(code) || (decode !== null && literals.some(literal => GLOB_ELSEWHERE.test(decode(literal))));
  let globs = 0;
  for (const literal of literals) {
    // A Python \N{NAME} escape names a character by its Unicode name; it is not
    // decoded here, so the literal cannot be checked by its real spelling.
    if (lang === 'python' && /\\N\{/.test(literal)) return null;
    if (lang === 'js' && jsNetworkModule(literal)) return null;
    const spellings = [literal];
    if (decode) { const decoded = decode(literal); if (decoded !== literal) spellings.push(decoded); }
    // A glob library reads a backslash as an escape: .e\nv names .env.
    for (const spelling of spellings.slice()) if (spelling.includes('\\')) spellings.push(spelling.replace(/\\([^])/g, '$1'));
    for (const spelling of spellings) {
      if (CODE_GLOB.test(spelling) && spelling.length <= 4096 && !/[\s\u0000-\u001f\u007f]/.test(spelling) && !/^[A-Za-z][A-Za-z0-9+.-]*:/.test(spelling)) {
        if (/^~/.test(spelling) || (globs += 1) > MAX_CODE_GLOBS || elsewhere) return null;
        const matches = codeGlobMatches(spelling, context, cwds);
        if (matches === null) return null;
        paths.push(...matches);
      }
      for (let s of spelling.split(/\$\{[^}]*\}|\{[^}]*\}/)) {
        if (/^file:\/\//i.test(s)) s = s.slice(7);
        else if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(s)) continue;
        // A decoded escape may spell a control character or a lone surrogate.
        // Such text is never a usable path (and the matcher rejects it), so it
        // is not recorded as one.
        if (!s || s.length > 4096 || /[\u0000-\u001f\u007f]/.test(s) || !s.isWellFormed()) continue;
        if (/^~(?:$|[/A-Za-z0-9_.-])/.test(s)) return null;
        if (/^\/[^\s/]/.test(s)) {
          const normalized = path.normalize(s);
          if (STANDARD_DEVICES.has(normalized)) continue;
          if (!containedIn(normalized, context.root)) return null;
          paths.push(normalized); continue;
        }
        if (!(s.includes('/') || s.startsWith('.') || SECRETISH.test(s) || /^[A-Za-z0-9._@+-]{1,255}$/.test(s))) continue;
        if (path.normalize(s).split(path.sep).at(0) === '..') return null;
        paths.push(s);
      }
    }
  }
  // Each literal is a check; code with more is not read here.
  return paths.length > MAX_CODE_PATHS ? null : paths;
}
function normalizeWords(words) { return words.map(value => value.replace(/[\r\n]+/g, ' ')).join(' '); }
// The command as the file system finds it: the lower-cased basename of the
// program, then the words as written and with every non-option word and
// option value lower-cased. Option letters and names keep their case (-f and
// -F differ); the value of --name=value, and of -xVALUE when it holds a space
// (a cluster of option letters never does), is lower-cased.
function foldedWord(arg) {
  if (!arg.startsWith('-')) return arg.toLowerCase();
  const equal = arg.indexOf('=');
  if (arg.startsWith('--') && equal !== -1) return arg.slice(0, equal + 1) + arg.slice(equal + 1).toLowerCase();
  if (/^-[A-Za-z][^]*\s/.test(arg)) return arg.slice(0, 2) + arg.slice(2).toLowerCase();
  return arg;
}
function canonicalTexts(head, args) {
  return [normalizeWords([head, ...args]), normalizeWords([head, ...args.map(foldedWord)])];
}
// Global options some command-line tools take before their subcommand, so a
// bash.deny rule written as `<program> <subcommand> …` also matches the
// spelling with those options in front (kubectl --context prod delete …).
// values: options that take a value (--opt value, --opt=value, and for a
// one-letter option -oVALUE); flags: options that take none. git keeps its own
// handling in classify. aws reads its global options after the service too.
const GLOBAL_OPTIONS = (() => {
  const spec = (values, flags = []) => Object.freeze({ values: new Set(values), flags: new Set(flags) });
  const terraform = spec(['-chdir'], ['-help', '-h', '--help', '-version', '-v', '--version']);
  return new Map([
    ['terraform', terraform], ['tofu', terraform],
    ['kubectl', spec(['-n', '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '-s', '--server', '--token', '--as', '--as-group',
      '--as-uid', '-v', '--v', '--request-timeout', '--cache-dir', '--certificate-authority', '--client-certificate', '--client-key',
      '--tls-server-name', '--profile', '--profile-output', '--log-file', '--log-dir', '--log-file-max-size', '--log-flush-frequency',
      '--username', '--password', '--vmodule', '--stderrthreshold', '--kuberc'],
    ['--insecure-skip-tls-verify', '--match-server-version', '--warnings-as-errors', '--disable-compression', '--logtostderr',
      '--alsologtostderr', '--skip-headers', '--skip-log-headers', '--add-dir-header', '--one-output'])],
    ['helm', spec(['-n', '--namespace', '--kube-context', '--kubeconfig', '--kube-apiserver', '--kube-as-user', '--kube-as-group',
      '--kube-ca-file', '--kube-token', '--kube-tls-server-name', '--registry-config', '--repository-cache', '--repository-config',
      '--burst-limit', '--qps', '--content-cache'], ['--debug', '--kube-insecure-skip-tls-verify'])],
    ['docker', spec(['-c', '--context', '-H', '--host', '-l', '--log-level', '--config', '--tlscacert', '--tlscert', '--tlskey'],
      ['-D', '--debug', '--tls', '--tlsverify'])],
    ['docker compose', spec(['-f', '--file', '-p', '--project-name', '--project-directory', '--env-file', '--profile', '--ansi',
      '--progress', '--parallel'], ['--compatibility', '--dry-run', '--all-resources'])],
    ['aws', spec(['--profile', '--region', '--output', '--endpoint-url', '--query', '--ca-bundle', '--cli-read-timeout',
      '--cli-connect-timeout', '--color', '--cli-binary-format'],
    ['--no-cli-pager', '--debug', '--no-verify-ssl', '--no-paginate', '--no-sign-request', '--cli-auto-prompt', '--no-cli-auto-prompt'])],
  ]);
})();
// Reads the options at args[from…] up to the first word that is not one.
// Returns the index of that word, the words skipped over, and whether an
// option the table does not list was seen. An unknown option is read as a
// flag, or with unknownTakesValue as taking the next word.
function skipGlobalOptions(args, from, spec, unknownTakesValue) {
  let i = from, unknown = false;
  while (i < args.length) {
    const arg = args.at(i);
    if (!arg.startsWith('-') || arg === '-') break;
    const equal = arg.indexOf('='), name = equal === -1 ? arg : arg.slice(0, equal);
    if (spec.values.has(name)) i += equal === -1 ? 2 : 1;
    else if (spec.flags.has(name)) i += 1;
    else if (!arg.startsWith('--') && arg.length > 2 && spec.values.has(arg.slice(0, 2))) i += 1;
    else { unknown = true; i += unknownTakesValue && equal === -1 && arg !== '--' ? 2 : 1; }
  }
  return { index: Math.min(i, args.length), unknown };
}
// The command without the global options in front of its subcommand, for
// bash.deny matching only: `<program> <subcommand> <rest…>`. When an option
// the table does not list is seen, the spellings with it read as a flag, as
// taking a value, and with every leading option word dropped are all
// returned, so a new option cannot hide the subcommand from a rule.
function globalOptionTexts(head, args) {
  const spec = GLOBAL_OPTIONS.get(head);
  if (!spec) return [];
  const texts = [];
  let unknownSeen = false;
  for (const unknownTakesValue of [false, true]) {
    let { index, unknown } = skipGlobalOptions(args, 0, spec, unknownTakesValue);
    let program = [head], rest = args.slice(index);
    if (head === 'docker' && rest.at(0) === 'compose') {
      const inner = skipGlobalOptions(args, index + 1, GLOBAL_OPTIONS.get('docker compose'), unknownTakesValue);
      unknown = unknown || inner.unknown;
      program = ['docker', 'compose'];
      rest = args.slice(inner.index);
    } else if (head === 'aws' && rest.length) {
      const inner = skipGlobalOptions(args, index + 1, spec, unknownTakesValue);
      unknown = unknown || inner.unknown;
      program = ['aws', rest.at(0)];
      rest = args.slice(inner.index);
    }
    unknownSeen = unknownSeen || unknown;
    texts.push(...canonicalTexts(program.at(0), [...program.slice(1), ...rest]));
    if (!unknown) break;
  }
  if (unknownSeen) {
    const first = args.findIndex(arg => !arg.startsWith('-') || arg === '-');
    texts.push(...canonicalTexts(head, first === -1 ? [] : args.slice(first)));
  }
  return [...new Set(texts)];
}
// A program named by its absolute path in a standard system bin folder (/bin,
// /sbin, /usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin,
// /opt/homebrew/bin, /opt/homebrew/sbin or a Homebrew formula's
// /opt/homebrew/opt/<formula>/bin) is read as the program a plain name finds
// there: every check of that name applies, and the folder is not read as a file
// of the call. The segment's text keeps the path, so a bash.deny rule written
// against it still matches. Only a literal word: one built by an expansion or a
// glob, or a path through . or .. or any other folder, stays a path. A name the
// shell itself reads (a builtin, a reserved word or an indirection) stays a path
// too: /usr/bin/cd or /usr/bin/time is a program, not the shell's cd or time,
// and does not change the shell's directory or bindings. Returns the plain
// name, or null.
const SYSTEM_PROGRAM = /^\/(?:(?:usr\/(?:local\/)?)?s?bin|opt\/homebrew\/(?:s?bin|opt\/[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*\/bin))\/([A-Za-z0-9_+-][A-Za-z0-9._+-]*)$/;
function systemProgram(word, token) {
  if (typeof word !== 'string' || !literalWord(token)) return null;
  const match = SYSTEM_PROGRAM.exec(word);
  if (!match) return null;
  const name = match.at(1), folded = name.toLowerCase();
  return SHELL_BUILTINS.has(folded) || RESERVED.has(folded) || INDIRECT.has(folded) ? null : name;
}
// env carries what the command set earlier: allexport (set -a is on),
// context (the project root, for inline code) and cwds (the directories the
// command may run in, for globs in inline code).
function classify(segment, previous = null, env = {}, depth = 0) {
  let words = [], toks = [];
  const reads = [], writes = [], heredocs = [];
  for (let i = 0; i < segment.tokens.length; i += 1) {
    const token = segment.tokens.at(i);
    if (token.kind === 'word') { words.push(token.value); toks.push(token); continue; }
    const target = segment.tokens.at(++i);
    if (token.value === '<<' && target && target.heredocBody) { heredocs.push(target.heredocBody); continue; }
    if (!target || target.kind !== 'word' || !target.value) return refuse();
    if (target.heredoc || target.tainted) return refuse('BASH_INDIRECTION');
    if (target.bracket) return refuse();
    if ((token.value === '>&' || token.value === '<&') && /^(?:\d+|-)$/.test(target.value)) continue;
    if (STANDARD_DEVICES.has(target.value)) continue;
    if (token.value.includes('>')) writes.push(target.value);
    if (token.value.startsWith('<')) reads.push(target.value);
  }
  if (!words.length || !words.at(0)) return refuse();
  let prefix = 0;
  while (prefix < words.length) {
    const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(words.at(prefix));
    if (!assignment) break;
    const token = toks.at(prefix);
    if (token.assign !== assignment.at(1) || token.heredoc || token.bracket) return refuse('BASH_INDIRECTION');
    prefix += 1;
  }
  // NAME+=value appends to a variable, in a prefix or on its own; it is not
  // modelled.
  if (prefix < words.length && /^[A-Za-z_][A-Za-z0-9_]*\+=/.test(words.at(prefix))) return refuse('BASH_INDIRECTION');
  // Assignments alone bind shell variables for later commands in this one
  // command line. Names that change how the shell or a program runs are
  // refused, and after set -a every name but the allowlisted ones (each
  // binding is then exported).
  if (prefix === words.length) {
    if (heredocs.length) return refuse('BASH_HEREDOC');
    const assignments = [];
    for (let k = 0; k < prefix; k += 1) {
      const name = toks.at(k).assign;
      if (!ASSIGNMENT_ALLOWLIST.has(name) && (sensitiveName(name) || env.allexport)) return refuse('BASH_INDIRECTION');
      assignments.push({ name, value: words.at(k).slice(name.length + 1), tainted: Boolean(toks.at(k).tainted) });
    }
    const normalized = normalizeWords(words);
    return {ok:true,segment:{text:segment.text, normalizedText:normalized, commandTexts:[normalized], urls:[], command:'', reads, writes, readSubtrees:[], writeSubtrees:[], parentWrites:[], transfers:[], bracketPaths:[],
      opaqueOperands:[], interpreter:false, opaque:false, egress:false, privilege:false, production:false, write:writes.length > 0, assignments}};
  }
  // Only allowlisted, wholly unquoted NAME=value words with a value the
  // command fixes may precede a command.
  for (let k = 0; k < prefix; k += 1) {
    const token = toks.at(k);
    if (token.quoted || token.tainted || !ASSIGNMENT_ALLOWLIST.has(token.assign)) return refuse('BASH_INDIRECTION');
  }
  words = words.slice(prefix); toks = toks.slice(prefix);
  const plainName = systemProgram(words.at(0), toks.at(0));
  if (plainName !== null) words = [plainName, ...words.slice(1)];
  // After assignments, and inside an exec wrapper (classified again below), a
  // reserved word as the command is compound syntax too, and so is a word the
  // lexer marked for { } [[ ]].
  if (RESERVED.has(words.at(0)) || toks.at(0).compound) return refuseCompound();
  // A glob match never names the program, also inside a wrapper or xargs.
  if (toks.at(0).fromGlob) return refuse();
  const head = words.at(0).slice(words.at(0).lastIndexOf('/') + 1).toLowerCase();
  const args = words.slice(1), argTokens = toks.slice(1);
  if (toks.at(0).heredoc || toks.at(0).bracket) return refuse(toks.at(0).heredoc ? 'BASH_INDIRECTION' : 'BASH_UNSUPPORTED_SYNTAX');
  // A <( … ) word is a pipe the command reads, never the program and never a
  // file it is granted: only a reader that takes it as an input operand may
  // hold one (PIPE_OPERAND below), and an exec wrapper passes it on.
  const piped = argTokens.some(token => token.procsub);
  if (toks.at(0).procsub || (piped && (words.at(0) !== head || !(EXEC_WRAPPERS.has(head) || PROCESS_READERS.has(head) || TEXT_FILTERS.has(head) || head === 'git')))) return refuse('BASH_INDIRECTION');
  // A word holding $? or $(…) has a value only the run decides: never the
  // program, and an operand only of a command that prints it (echo, printf)
  // or of a git commit/tag/stash or gh message.
  if (toks.at(0).tainted) return refuse('BASH_INDIRECTION');
  if (!TAINT_DATA_COMMANDS.has(head)) {
    const gitVerb = head === 'git' ? args.find(arg => !arg.startsWith('-')) : null;
    for (let i = 0; i < argTokens.length; i += 1) {
      if (!argTokens.at(i).tainted) continue;
      const flag = i === 0 ? null : args.at(i - 1), arg = args.at(i);
      const stashPush = gitVerb === 'stash' && ['push','save'].includes(args.at(args.indexOf('stash') + 1));
      const message = (head === 'git' && (['commit','tag'].includes(gitVerb) || stashPush) && (['-m','--message'].includes(flag) || arg.startsWith('--message='))) ||
        (head === 'gh' && (['--body','-b','--title','-t'].includes(flag) || /^--(?:body|title)=/.test(arg)));
      if (!message) return refuse('BASH_INDIRECTION');
    }
  }
  // A heredoc word is a message value, never an operand of anything else.
  for (let i = 0; i < argTokens.length; i += 1) {
    if (!argTokens.at(i).heredoc) continue;
    const flag = i === 0 ? null : args.at(i - 1);
    const allowed = (head === 'git' && ['-m','--message'].includes(flag)) || (head === 'gh' && ['--body','-b'].includes(flag));
    if (!allowed) return refuse('BASH_INDIRECTION');
  }
  if (argTokens.some(token => token.bracket && token.quoted)) return refuse();
  // A glob match is never the destination of a copy, move, install or link.
  if (TRANSFERS.has(head) && argTokens.length && (argTokens.at(-1).fromGlob ||
      argTokens.some((token, i) => token.fromGlob && i > 0 && ['-t','--target-directory'].includes(args.at(i - 1))))) return refuse();
  // An environment dump is observed as the normal path would observe it.
  if (envDumpForm(head, words, args, argTokens, heredocs)) return envSegment(segment, words, head, args, 'env-dump',
    { reads: words.at(0).includes('/') ? [...reads, words.at(0)] : reads, writes, opaqueOperands: args, interpreter: false, opaque: false });
  let inert = false, cwdChange, exported = null;
  if (head === 'export') {
    // export NAME=value only, for allowlisted names; no options, no bare names.
    if (words.at(0) !== 'export' || !args.length || !args.every(arg => { const m = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(arg); return m && ASSIGNMENT_ALLOWLIST.has(m.at(1)); }) ||
        argTokens.some(token => token.heredoc || token.bracket || token.tainted)) return refuse('BASH_INDIRECTION');
    inert = true;
    exported = args.map(arg => ({ name: arg.slice(0, arg.indexOf('=')), value: arg.slice(arg.indexOf('=') + 1), tainted: false }));
  } else if (head === 'command') {
    if (words.at(0) !== 'command' || !['-v','-V'].includes(args.at(0)) || args.length < 2 || !args.slice(1).every(arg => /^[A-Za-z0-9_.+-]+$/.test(arg))) return refuse('BASH_INDIRECTION');
    inert = true;
  } else if (head === 'cd' || head === 'pushd' || head === 'popd') {
    if (words.at(0) !== head || head === 'popd' || args.length !== 1 || !args.at(0) || args.at(0).startsWith('-') || argTokens.at(0).heredoc || argTokens.at(0).bracket) return refuse();
    reads.push(args.at(0)); cwdChange = args.at(0); inert = true;
  } else if (head === 'xargs') {
    if (words.at(0) !== 'xargs' || segment.preceding !== '|' || !previous || previous.command !== 'find' || heredocs.length) return refuse('BASH_INDIRECTION');
    // xargs reads the names from its standard input: an input redirect (< list,
    // 0< list, <> list, <&N) replaces what find prints, and so does find
    // sending other words into the pipe.
    if (segment.tokens.some(token => token.kind === 'redirect' && token.value.startsWith('<')) || !previous.findNamesOnly) return refuse('BASH_INDIRECTION');
    let k = 0, replace = null;
    for (; k < args.length; k += 1) {
      const option = args.at(k);
      if (['-0','--null','-r','--no-run-if-empty'].includes(option)) continue;
      if (option === '-n' || option === '-P') { if (!/^\d{1,6}$/.test(args.at(k + 1) ?? '')) return refuse('BASH_INDIRECTION'); k += 1; continue; }
      if (option.startsWith('-I')) {
        const token = option === '-I' ? args.at(++k) : option.slice(2);
        if (replace !== null || !/^[^\s-]\S{0,31}$/.test(token ?? '')) return refuse('BASH_INDIRECTION');
        replace = token; continue;
      }
      break;
    }
    const reader = args.at(k);
    // With -I TOKEN each line find prints replaces TOKEN in the words after
    // xargs. A name may hold a newline, so a line is not always a path find
    // printed: it can be any name, relative to the working directory, or an
    // option. Only basename and dirname, which print text and read no file,
    // take it, as the whole word after them (basename may add a literal
    // suffix); TOKEN in the program name, in any other word or for any other
    // reader is refused.
    if (replace !== null) {
      const rest = args.slice(k + 1);
      const known = ['basename','dirname'].includes(reader) && !reader.includes(replace) && rest.at(0) === replace &&
        (rest.length === 1 || (reader === 'basename' && rest.length === 2 && !rest.at(1).includes(replace) && !rest.at(1).startsWith('-')));
      if (!known) return refuse('BASH_INDIRECTION');
    } else if (reader === undefined || !READ_COMMANDS.has(reader) || WRITE_COMMANDS.has(reader) || INTERPRETERS.has(reader) || SHELLS.has(reader) || INDIRECT.has(reader) ||
        XARGS_OPERAND_WRITERS.has(reader) || (reader === 'gunzip' && !gunzipToStdout(args.slice(k + 1)))) return refuse('BASH_INDIRECTION');
    // Without -I each name find prints becomes words of the reader. xargs
    // splits its input at blanks and newlines and reads quotes and
    // backslashes, unless -0 (--null) reads the NUL-ended names of -print0.
    // Only the matching pair is modelled, and only find roots that cannot
    // become another word or an option; the names below them are checked
    // when the gate walks each root (see xargsNames in evaluate.js).
    const nul = args.slice(0, k).some(option => option === '-0' || option === '--null');
    const emission = previous.findEmission, roots = previous.findRoots || ['.'];
    if (replace === null && (!emission || emission.delimiter !== (nul ? 'nul' : 'newline') ||
        roots.some(root => !root || root.startsWith('-') || (!nul && XARGS_SPLIT.test(root))))) return refuse('BASH_INDIRECTION');
    const innerTokens = [];
    let seen = 0;
    for (let i = 0; i < segment.tokens.length; i += 1) {
      const token = segment.tokens.at(i);
      if (token.kind === 'redirect') { innerTokens.push(token, segment.tokens.at(++i)); continue; }
      if (seen >= prefix + 1 + k) innerTokens.push(token);
      seen += 1;
    }
    const inner = classify({ text: segment.text, tokens: innerTokens, preceding: null }, null, env);
    if (!inner.ok) return inner;
    inner.segment.command = 'xargs';
    inner.segment.text = segment.text;
    inner.segment.normalizedText = normalizeWords(words);
    // basename and dirname print each line's text: no file is read, and their
    // words are not paths.
    if (replace !== null) { inner.segment.opaque = false; inner.segment.opaqueOperands = []; return inner; }
    inner.segment.readSubtrees.push(...roots.map(root => subtree(root, 'content', 'plain', { xargs: { split: !nul, select: emission.select } })));
    return inner;
  }
  // source/. of a virtualenv's <dir>/bin/activate inside the project runs that
  // script like any other; every other sourcing stays refused.
  let sourced = false;
  if ((head === 'source' || head === '.') && words.at(0) === head && args.length === 1 && args.at(0) &&
      /^(?:\.\/)?(?:[A-Za-z0-9_.][A-Za-z0-9._-]*\/)*bin\/activate$/.test(args.at(0)) && !args.at(0).split('/').includes('..') &&
      !argTokens.some(token => token.heredoc || token.bracket || token.tainted || token.fromGlob) && !heredocs.length) sourced = true;
  else if (INDIRECT.has(head)) return refuse('BASH_INDIRECTION');
  // Bare arch, xcrun lookups, screen -ls, numactl --hardware, toybox/busybox --list,
  // and package-runner --version/--help run no inner command.
  const wrapperQuery = (head === 'arch' && !args.length) || (head === 'xcrun' && xcrunQuery(args)) ||
    (head === 'screen' && args.length > 0 && args.every(a => ['-ls','-list','-v','--version','-h','--help'].includes(a))) ||
    (head === 'numactl' && args.length > 0 && args.every(a => ['-H','--hardware','-s','--show','-v','--version','-h','--help'].includes(a))) ||
    ((head === 'toybox' || head === 'busybox') && (!args.length || (args.length === 1 && ['--list','--help','-h','--version'].includes(args.at(0))))) ||
    (PKG_EXEC_WRAPPERS.has(head) && args.length === 1 && ['-v','--version','-h','--help'].includes(args.at(0)));
  const subWrap = !EXEC_WRAPPERS.has(head) ? subcommandWrapper(head, args) : null;
  if ((EXEC_WRAPPERS.has(head) && !wrapperQuery) || subWrap !== null) {
    if (depth >= MAX_WRAPPER_DEPTH) return refuse('GATE_LIMIT_EXCEEDED',true);
    const outputs = [];
    const k = subWrap !== null ? (subWrap === -1 ? -1 : subWrap.index) : wrappedCommandIndex(head, args, outputs);
    const pkgKind = subWrap && subWrap !== -1 ? subWrap.pkgRunner : (head === 'uvx' ? 'py' : PKG_EXEC_WRAPPERS.has(head) ? 'npm' : null);
    if (k === -1 || argTokens.slice(0, k + 1).some(token => token.heredoc || token.bracket || token.procsub)) return refuse('BASH_INDIRECTION');
    // A glob match never names the file time writes its report into.
    if (outputs.some(at => argTokens.at(at).fromGlob)) return refuse('BASH_INDIRECTION');
    const innerTokens = [];
    let seen = 0;
    let firstInner = true;
    for (let i = 0; i < segment.tokens.length; i += 1) {
      const token = segment.tokens.at(i);
      if (token.kind === 'redirect') { innerTokens.push(token, segment.tokens.at(++i)); continue; }
      if (seen >= prefix + 1 + k) {
        if (firstInner && pkgKind && typeof token.value === 'string') {
          const stripped = stripPackageVersion(token.value, pkgKind);
          innerTokens.push(stripped !== token.value ? { ...token, value: stripped } : token);
          firstInner = false;
        } else {
          innerTokens.push(token);
          firstInner = false;
        }
      }
      seen += 1;
    }
    const inner = classify({ text: segment.text, tokens: innerTokens, preceding: segment.preceding }, previous, env, depth + 1);
    if (!inner.ok) return inner;
    const wrapped = inner.segment;
    // time's report file is written like a redirect target.
    for (const at of outputs) wrapped.writes.push(args.at(at).startsWith('--output=') ? args.at(at).slice('--output='.length) : args.at(at));
    if (outputs.length) wrapped.write = true;
    wrapped.commandTexts = [normalizeWords(words), ...canonicalTexts(head, args), wrapped.normalizedText, ...wrapped.commandTexts];
    wrapped.text = segment.text;
    wrapped.normalizedText = normalizeWords(words);
    wrapped.wrapper = head;
    return inner;
  }
  const interpreterHead = SHELLS.has(head) || INTERPRETERS.has(head);
  // Interpreter code that reads the environment is denied (INLINE_ENV). The
  // words read as code: node/python inline code or a here-document program
  // (as the inline check reads it, after a pipe too), a jq filter, every awk
  // argument, and every argument when a code option leads the call. A
  // script run by name, and its arguments, are never read.
  const family = interpreterFamily(head);
  const walk = family ? leadingOptions(family, head, args) : null;
  // A syntax check names a file, not code: its words are not read as code.
  const syntaxCheck = words.at(0) === head && segment.preceding !== '|' && !heredocs.length ? nodeSyntaxCheck(head, args) : null;
  if (family && !syntaxCheck) {
    let program = INLINE_INTERPRETERS.has(head) ? inlineCodeForm(head, args) : null;
    if (program && (!program.ok || (program.stdin && heredocs.length !== 1))) program = null;
    const code = program ? [program.stdin ? heredocs.at(0).body : program.code] : family === 'jq' ? jqFilter(args) : family === 'awk' ? args
      : walk.options.some(arg => GENERIC_CODE_OPTION.test(arg)) || familyCodeOption(family, walk) ? args : [];
    const access = ENV_ACCESS.get(family);
    if (code.some(text => access(text))) {
      const operands = interpreterHead ? (program ? program.argv : args).filter(arg => arg && !arg.startsWith('-')) : [];
      return envSegment(segment, words, head, args, 'inline-env', { reads: [...reads, ...(words.at(0).includes('/') ? [words.at(0)] : []), ...operands], writes,
        opaqueOperands: args.filter((arg, i) => !argTokens.at(i).heredoc && !argTokens.at(i).tainted && !(program && i === program.codeIndex)), interpreter: interpreterHead, opaque: true });
    }
  }
  // A sed script that writes a file, or an awk program that redirects print
  // output to one, names the file in a way that cannot be read as an operand.
  if ((head === 'sed' || head === 'gsed') && sedPrograms(args).some(sedProgramWrites)) return refuse('BASH_INDIRECTION');
  // When the options are not proved, every word may be program text.
  if (family === 'awk' && (awkPrograms(args) ?? args).some(awkRedirects)) return refuse('BASH_INDIRECTION');
  // A sed or awk call whose program, options and operands parse is data: its
  // reads and in-place writes are known (sedForm, awkForm). A program outside
  // the grammar, a program file and an ambiguous in-place form are refused. A
  // call with a compatibility option (sed --debug, awk --lint, gawk -i inplace)
  // keeps its classification as an interpreter, once each program it names
  // parses, as gawk and as BSD awk read the options (awkPrograms); for sed
  // every read, write and backup sedForm found is still checked. Only the
  // plain names are read: ./sed may be any program.
  const simpleVersion = interpreterHead && args.length === 1 && ['--version','-V'].includes(args.at(0));
  let filter = null, kept = null;
  if (TEXT_FILTERS.has(head) && words.at(0) === head && !simpleVersion) {
    const form = head === 'sed' ? sedForm(args, argTokens) : awkForm(args, argTokens);
    if (form === REFUSED) return refuse('BASH_INDIRECTION');
    if (form === null || form.compat) {
      const programs = form === null ? awkPrograms(args) : [];
      if (piped || !programs || !programs.every(awkProgram)) return refuse('BASH_INDIRECTION');
      kept = form;
    } else filter = form;
  }
  // Inline code is scanned, then run and recorded like a script.
  let inline = null;
  if (interpreterHead && segment.preceding !== '|' && INLINE_INTERPRETERS.has(head) && !syntaxCheck) {
    inline = inlineCodeForm(head, args);
    if (inline && !inline.ok) return refuse('BASH_INDIRECTION');
    if (inline && inline.stdin && heredocs.length !== 1) inline = null;
    if (inline) {
      const code = inline.stdin ? heredocs.at(0).body : inline.code;
      if (inline.stdin && !heredocs.at(0).quoted && /[$`]/.test(code)) return refuse('BASH_INDIRECTION');
      if (!inline.stdin && (argTokens.at(inline.codeIndex).tainted || argTokens.at(inline.codeIndex).fromGlob)) return refuse('BASH_INDIRECTION');
      // node reads options after -e CODE until the first operand or --.
      if (!inline.stdin && (head === 'node' || head === 'nodejs') && inline.argv.length && inline.argv.at(0).startsWith('-') && inline.argv.at(0) !== '--') return refuse('BASH_INDIRECTION');
      inline.paths = scanCode(code, env.context || {}, head === 'node' || head === 'nodejs' ? 'js' : 'python', env.cwds || ['']);
      if (inline.paths === null) return refuse('BASH_INDIRECTION');
      // Inline Python is also held to the closed import and member surface. A
      // violation refuses, but only after a path or environment deny the code
      // also triggers, so those keep their own reason. The raw and the
      // NFKC-folded copies are both checked (a fullwidth os.system folds back).
      if (head !== 'node' && head !== 'nodejs') {
        const folded = code.normalize('NFKC');
        if (pythonClosedViolation(code) || (folded !== code && pythonClosedViolation(folded))) inline.closed = true;
      }
    }
  }
  if (!inline && !syntaxCheck && !filter && interpreterHead && (segment.preceding === '|' || args.some(arg => /^-(?:[A-Za-z]*[cep]|[A-Za-z]*[cep].+)$/.test(arg) || ['--eval','--command'].includes(arg)) ||
      (walk !== null && familyCodeOption(family, walk)))) return refuse('BASH_INDIRECTION');
  // A versioned interpreter name (python3.12, node22) or pypy is not scanned:
  // a code option among its leading options, or stdin as its program after a
  // pipe, is refused.
  if (walk !== null && !interpreterHead && VERSIONED_FAMILIES.has(family) &&
      (walk.options.some(arg => GENERIC_CODE_OPTION.test(arg)) || familyCodeOption(family, walk) || (segment.preceding === '|' && !walk.program))) return refuse('BASH_INDIRECTION');
  // A here-document is data on stdin for a file command, a commit message for
  // git commit -F - or a body for gh --body-file -. Anything else would read it
  // as a program or as input this parser does not model. An unquoted body
  // expands $ and backticks, so it must hold neither.
  if (heredocs.length) {
    if (heredocs.length > 1) return refuse('BASH_HEREDOC');
    const git = head === 'git' && words.at(0) === 'git' && args.find(arg => !arg.startsWith('-')) === 'commit' &&
      args.some((arg, i) => arg === '--file=-' || arg === '-F-' || (['-F','--file'].includes(arg) && args.at(i + 1) === '-'));
    const gh = head === 'gh' && words.at(0) === 'gh' && args.some((arg, i) => arg === '--body-file=-' || (['--body-file','-F'].includes(arg) && args.at(i + 1) === '-'));
    const data = words.at(0) === head && (READ_COMMANDS.has(head) || WRITE_COMMANDS.has(head)) && !INTERPRETERS.has(head);
    if (!inline && !git && !gh && !data) return refuse('BASH_HEREDOC');
    // Whoever reads it, an unquoted body is expanded by the shell first.
    if (!heredocs.at(0).quoted && /[$`]/.test(heredocs.at(0).body)) return refuse('BASH_INDIRECTION');
  }
  const interpreter = interpreterHead && !simpleVersion && !syntaxCheck && !filter || sourced;
  const transparent = inert || filter !== null || ((words.at(0) === head || words.at(0) === 'Rscript') && (READ_COMMANDS.has(head) || WRITE_COMMANDS.has(head) ||
    ['curl','wget','echo','printf','true','false','pwd','exit','sleep'].includes(head) || simpleVersion || syntaxCheck !== null));
  if (words.at(0).includes('/')) reads.push(words.at(0));
  if (syntaxCheck) reads.push(syntaxCheck);
  for (const form of [filter, kept]) if (form) { reads.push(...form.reads); writes.push(...form.writes); }
  const result = {text:segment.text, normalizedText:normalizeWords(words), words, commandTexts:canonicalTexts(head, args), urls:[], command:head, reads, writes, readSubtrees:[], writeSubtrees:[], parentWrites:[], transfers:[], bracketPaths:[],
    opaqueOperands:transparent ? [] : args.filter((arg, i) => !argTokens.at(i).heredoc && !argTokens.at(i).tainted && !argTokens.at(i).procsub && !(inline && i === inline.codeIndex)), interpreter, opaque:interpreter || !transparent, egress:EGRESS.has(head), privilege:PRIVILEGE.has(head), production:false,
    write:WRITE_COMMANDS.has(head) || writes.length > 0};
  if (cwdChange !== undefined) result.cwdChange = cwdChange;
  if (head === 'find') result.findNamesOnly = findPipeNamesOnly(segment.tokens);
  if (exported) result.assignments = exported;
  if (inline) result.codePaths = inline.paths;
  if (inline && inline.closed) result.closedViolation = true;
  if (sourced) result.sourced = true;
  // Marks the node -c FILE form read above, so a caller can still tell it is an interpreter.
  if (syntaxCheck) result.syntaxCheck = true;
  if (rebinds(head, args)) result.rebinds = true;
  if (head === 'unset' && words.at(0) === 'unset') result.unsets = args.filter(arg => /^[A-Za-z_][A-Za-z0-9_]*$/.test(arg));
  if (head === 'set' && words.at(0) === 'set') {
    for (let i = 0; i < args.length; i += 1) {
      const arg = args.at(i);
      if (/^-[A-Za-z]*a/.test(arg) || (/^-[A-Za-z]*o$/.test(arg) && args.at(i + 1) === 'allexport')) result.allexport = true;
      if (/^\+[A-Za-z]*a/.test(arg) || (/^\+[A-Za-z]*o$/.test(arg) && args.at(i + 1) === 'allexport')) result.allexport = false;
    }
  }
  if (head === 'git') {
    // Only harmless global options may precede the verb. Anything that can
    // inject configuration, change the executable path or the repository is
    // refused. -C <dir> is a plain scope-checked read.
    let verb, verbIndex = args.length, literalPathspecs = false;
    const directories = [];
    // git --version (with --build-options) prints the version, as git version does.
    const versionQuery = args.at(0) === '--version' && (args.length === 1 || (args.length === 2 && args.at(1) === '--build-options'));
    if (!versionQuery) for (let i = 0; i < args.length; i += 1) {
      const option = args.at(i);
      if (!option.startsWith('-')) { verb = option; verbIndex = i; break; }
      if (option === '--literal-pathspecs') literalPathspecs = true;
      if (['--no-pager','-P','--no-optional-locks','--literal-pathspecs'].includes(option)) continue;
      const directory = option === '-C' ? args.at(++i) : undefined;
      if (directory === undefined || directory.startsWith('-') || !directory || argTokens.at(i).bracket || argTokens.at(i).heredoc || argTokens.at(i).procsub) return refuse('BASH_INDIRECTION');
      result.reads.push(directory);
      directories.push(directory);
    }
    // git diff --no-index compares two files, and either may be a <( … ) pipe
    // after the verb. Pipe words are left out of the operands checked below.
    if (piped && (verb !== 'diff' || !args.includes('--no-index') || argTokens.some((token, i) => token.procsub && i <= verbIndex))) return refuse('BASH_INDIRECTION');
    // The directory git runs in: git -C, which nests.
    const base = directories.reduce((joined, dir) => !joined || path.isAbsolute(dir) ? dir : `${joined}/${dir}`, '');
    // There the file --output names is a write the scope, deny and alias
    // checks read, and an -O order file a read, as written and from the
    // directory git runs in. The words are read as Git reads them
    // (gitNoIndexFiles), so a value, -- included, never hides a
    // later --output. Every --output spelling down to --o is a write. A value
    // that is missing, empty, option-like or not a literal word is refused,
    // and so is any other option the table does not list, --output-indicator
    // and --end-of-options among them.
    if (piped) {
      const files = gitNoIndexFiles(args, argTokens, verbIndex + 1);
      if (!files) return refuse('BASH_INDIRECTION');
      for (const [list, values] of [[result.writes, files.outputs], [result.reads, files.orders]]) for (const value of values) {
        list.push(value);
        if (base && !path.isAbsolute(value)) list.push(`${base}/${value}`);
      }
    }
    // The command as git runs it, without the global options, so a rule
    // written as `git <verb> …` matches every spelling of that verb.
    result.commandTexts.push(normalizeWords(['git', ...args.slice(verbIndex)]));
    // git grep reads the folders it searches (gitGrepReads); every word after
    // the verb is read there, so none is left as an opaque operand (its
    // pattern is not a path).
    if (verb === 'grep') {
      const refusal = gitGrepReads(result, args.slice(verbIndex + 1), base, literalPathspecs);
      if (refusal) return refusal;
      result.opaqueOperands = result.opaqueOperands.slice(0, verbIndex + 1);
    }
    // Operands of a reading verb are checked as reads; an --output option
    // keeps every operand a write.
    if (GIT_READ_VERBS.has(verb) && !args.some(arg => arg.startsWith('--output') || arg.startsWith('--out='))) {
      result.opaqueReadOperands = result.opaqueOperands.slice(verbIndex + 1);
      result.opaqueOperands = result.opaqueOperands.slice(0, verbIndex + 1);
    }
    // git show <rev>:<path> and git cat-file <rev>:<path> print a file as it
    // was committed. The path after the colon (after a :<stage>: prefix, and
    // without a leading ./) is checked as a read, so a secret the read denies
    // name cannot be read out of history instead of the work tree.
    if (verb === 'show' || verb === 'cat-file') {
      result.historyReads = [];
      for (const arg of args.slice(verbIndex + 1)) {
        const file = arg.startsWith('-') ? undefined : historyPath(arg);
        if (file) result.historyReads.push(file);
      }
    }
    if (['push','fetch','clone','pull','remote'].includes(verb)) result.egress = true;
    // git verbs that also reach another machine. They keep their other rules (egress above drives
    // identity, loop and substitution rules); offMachine is read only by the content guardrail's
    // pii egress action (evaluate.js guardrailEgress).
    const sub = args.slice(verbIndex + 1).find(arg => !arg.startsWith('-'));
    if (['ls-remote', 'send-email', 'request-pull'].includes(verb) || (verb === 'submodule' && ['add', 'update'].includes(sub)) ||
      (verb === 'archive' && args.slice(verbIndex + 1).some(arg => arg === '--remote' || arg.startsWith('--remote=')))) result.offMachine = true;
    if (['commit','add','reset','checkout','merge','rebase','rm'].includes(verb)) result.write = true;
  }
  // terraform, kubectl, helm, docker and aws without their global options,
  // read by bash.deny only (globalOptionTexts).
  result.commandTexts.push(...globalOptionTexts(head, args));
  // git-grep is git grep under the name git's exec path gives it.
  if (head === 'git-grep') {
    const refusal = gitGrepReads(result, args, '', false);
    if (refusal) return refusal;
    result.commandTexts.push(normalizeWords(['git', 'grep', ...args]));
    result.opaqueOperands = [];
  }
  // Mail clients send their arguments and input to another machine.
  if (MAIL_COMMANDS.has(head)) result.offMachine = true;
  const destinations = networkDestinations(head, args, argTokens);
  if (destinations.length) result.destinations = destinations;
  if (head === 'ps' && psReadsEnvironment(args)) result.envInspect = 'ps';
  if (SIGNAL_COMMANDS.has(head) && sendsUsr1(head, args)) result.envInspect = 'signal';
  if (head === 'sysctl' && sysctlReadsProcargs(args)) result.envInspect = 'sysctl';
  if (head === 'chmod' && args.some(arg => /^[0-7]*[4267][0-7]{3}$/.test(arg) || /^[ugoa]*\+s$/.test(arg))) result.privilege = true;
  if (head === 'sed' && args.some(arg => arg === '-i' || arg.startsWith('-i'))) result.write = true;
  // A here-document body is read like the command text: SQL in it reaches
  // whatever reads this command's output.
  const sqlText = heredocs.length ? `${segment.text}\n${heredocs.at(0).body}` : segment.text;
  if (/\b(?:DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA)|INSERT\s+INTO|UPDATE\s+\S+\s+SET|TRUNCATE\s+TABLE)\b/i.test(sqlText)) result.write = true;
  if (/\b(?:DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE(?:\s+TABLE)?\s+\S|FLUSHALL|FLUSHDB|dropDatabase)\b/i.test(sqlText)) result.sqlDestructive = true;
  // A reader's <( … ) operand is read as PIPE_OPERAND, which no word can
  // spell. It may only be read: as an output, a recursive root or anything
  // else it is refused, and it is then dropped from the reads, since it names
  // no file.
  const pathArgs = piped ? args.map((arg, i) => argTokens.at(i).procsub ? PIPE_OPERAND : arg) : args;
  if ((READ_COMMANDS.has(head) || WRITE_COMMANDS.has(head) || head === 'curl' || head === 'wget') && !operands(head,pathArgs,result)) return refuse();
  if (piped && PROCESS_READERS.has(head)) {
    const named = [...result.writes, ...result.parentWrites, ...(result.nameWrites || []), ...(result.findRoots || []),
      ...[...result.readSubtrees, ...result.writeSubtrees].map(item => item.path), ...result.transfers.flatMap(transfer => [transfer.source, transfer.destination])];
    if (named.includes(PIPE_OPERAND)) return refuse('BASH_INDIRECTION');
    for (let k = result.reads.length - 1; k >= 0; k -= 1) if (result.reads.at(k) === PIPE_OPERAND) result.reads.splice(k, 1);
  }
  // Extractors and prefix-output readers (unzip, split, csplit) name files they
  // write that the opaque operand list alone does not model as writes.
  if (EXTRACT_COMMANDS.has(head) && !extractOperands(head, args, result)) return refuse('BASH_INDIRECTION');
  // A bracket word is only accepted as a path operand of a transparent file
  // command; the caller then proves it names an existing entry, not a glob.
  const brackets = argTokens.filter(token => token.bracket).map(token => token.value);
  if (brackets.length) {
    if (!transparent || !(READ_COMMANDS.has(head) || WRITE_COMMANDS.has(head))) return refuse();
    const available = new Map();
    for (const value of [...result.reads, ...result.writes]) available.set(value, (available.get(value) || 0) + 1);
    for (const value of brackets) {
      if (!available.get(value)) return refuse();
      available.set(value, available.get(value) - 1);
    }
    result.bracketPaths = [...new Set(brackets)];
  }
  // Script names remain visible paths even when the opaque criterion is advisory.
  if (interpreter) for (const arg of inline ? inline.argv : args) if (arg && !arg.startsWith('-')) result.reads.push(arg);
  result.write = result.write || result.writes.length > 0 || Boolean(result.generatedOutputs);
  return {ok:true,segment:result};
}
// Expansion. Each segment's $ parts are resolved before it is classified:
// a variable from a binding made earlier in this command line (or HOME, or
// PWD while the directory is known), $? and a read-only $(…) as a value only
// the run decides (tainted). Anything else refuses.
const AMBIGUOUS = Object.freeze({ ambiguous: true });
function lookup(name, context, state) {
  if (state.known.has(name)) { const binding = state.known.get(name); return binding.ambiguous ? null : binding; }
  if (state.untracked) return null;
  if (name === 'HOME' && typeof context.home === 'string' && path.isAbsolute(context.home)) return { value: context.home.split(path.sep).join('/') };
  if (name === 'PWD' && typeof context.root === 'string' && state.cwds.length === 1) return { value: path.resolve(context.root, state.cwds.at(0) || '.').split(path.sep).join('/') };
  if (name === 'PATH') return { tainted: true };
  return null;
}
// A $(…) may only read: no write, transfer, egress, privilege, interpreter,
// binding or sourcing, and an opaque command only when it is a known query.
// A git query verb does not prove that the call only reads: one with an
// output option writes a file (gitOutputOption) and is refused.
// A segment that reads the environment (envInspect) is accepted first: it is
// kept in the analysis, and its own deny is the reason given for the call.
function readOnlySubstitution(segment) {
  if (segment.envInspect) return true;
  if (segment.write || segment.writes.length || segment.writeSubtrees.length || segment.parentWrites.length || segment.transfers.length ||
      segment.egress || segment.privilege || segment.interpreter || segment.sqlDestructive || segment.assignments || segment.sourced) return false;
  if (gitOutputOption(segment)) return false;
  if (!segment.opaque) return true;
  if (segment.wrapper) return false;
  if (SUBST_QUERY.has(segment.command)) return true;
  if (segment.command !== 'git') return false;
  const words = segment.normalizedText.split(' ').slice(1);
  const verb = words.find(arg => !arg.startsWith('-'));
  if (verb === 'branch') return words.slice(words.indexOf('branch') + 1).every(arg => ['--show-current','--list','-a','-r','-v','-vv','--all'].includes(arg));
  return GIT_SUBST_VERBS.has(verb);
}
// Process substitution. A <( … ) word runs its commands with their output on
// a pipe, and the word becomes the pipe's name (/dev/fd/N). It is read only as
// a whole word that is an input operand of a file reader (PROCESS_READERS), of
// sed or awk, or of git diff --no-index, at most four per command, never
// inside a $(…) and holding no <(, >( or $( itself. Its commands are analysed
// like a $(…) with the same budgets, and each must be a read-only content
// filter (PROCESS_FILTERS, git's read verbs, sed and awk read as data). cat,
// ls and the other plain readers stay refused there: they add nothing over
// naming the file itself. >( … ) and a <( … ) as a redirect target stay refused.
const MAX_PROCESS_SUBSTITUTIONS = 4;
const PIPE_OPERAND = '\u0000<(pipe)';
const PROCESS_READERS = new Set([...READ_COMMANDS].filter(name => !TREE_COMMANDS.has(name) && name !== 'ls'));
const PROCESS_FILTERS = new Set(['head', 'tail', 'sort', 'uniq', 'cut', 'grep', 'egrep', 'fgrep', 'wc', 'nl', 'tac', 'sed', 'awk', 'gawk', 'git']);
// git's diff output option writes the diff into a file, in every spelling
// (--output=FILE, --output FILE) and every abbreviation down to --o. The
// words are read from the normalized text, where a word holding a space is
// split; that can only add a refusal. Every word is read, so neither a value
// that takes -- nor a real -- before it hides one.
function gitOutputOption(segment) {
  return segment.command === 'git' && segment.normalizedText.split(' ').some(word => {
    const name = /^--([^=]+)/.exec(word);
    return Boolean(name) && ('output'.startsWith(name.at(1)) || name.at(1).startsWith('output'));
  });
}
// readOnlySubstitution accepts a segment that reads the environment only so
// that it stays in the analysis and its own deny is the reason given. Such a
// segment is kept here for the same reason: it is denied, never allowed. A
// git segment with an output option writes a file and is refused there.
function readOnlyProcess(segment) {
  if (segment.envInspect) return true;
  return PROCESS_FILTERS.has(segment.command) && !segment.wrapper && readOnlySubstitution(segment);
}
function resolveSegment(segment, context, state) {
  const tokens = [], inner = [];
  let commandSeen = false;
  for (let t = 0; t < segment.tokens.length; t += 1) {
    const token = segment.tokens.at(t);
    if (token.kind !== 'word') { tokens.push(token); continue; }
    const afterRedirect = t > 0 && segment.tokens.at(t - 1).kind === 'redirect';
    // NAME=value before the program is an assignment; after it, an argument.
    const assignment = Boolean(token.assign) && !afterRedirect && !commandSeen;
    const isCommand = !afterRedirect && !commandSeen && !token.assign;
    if (!afterRedirect && !token.assign) commandSeen = true;
    if (!token.parts && !token.glob) { tokens.push(token); continue; }
    let value = token.value, tainted = false;
    const resolved = { ...token };
    delete resolved.parts; delete resolved.glob;
    if (token.parts) value = '';
    const whole = Boolean(token.parts) && token.parts.length === 1;
    for (const part of token.parts || []) {
      if (part.kind === 'lit') { value += part.text; continue; }
      if (part.kind === 'special') { value += part.raw; tainted = true; continue; }
      if (part.kind === 'subst') {
        const innerTrim = part.inner.trim();
        if (innerTrim === 'pwd' && typeof context.root === 'string' && state.cwds.length === 1) {
          value += path.resolve(context.root, state.cwds.at(0) || '.');
          continue;
        }
        const cdPwd = /^cd\s+([A-Za-z0-9_.\/-]+)\s*&&\s*pwd$/.exec(innerTrim);
        if (cdPwd && typeof context.root === 'string' && state.cwds.length === 1) {
          value += path.resolve(context.root, state.cwds.at(0) || '.', cdPwd.at(1));
          continue;
        }
        const mkTemp = /^mktemp\s+-d(?:\s+(\/tmp\/[A-Za-z0-9_.\/-]+))?$/.exec(innerTrim);
        if (mkTemp) {
          const mkBase = mkTemp.at(1) ? path.dirname(mkTemp.at(1)) : '/tmp';
          value += path.join(mkBase, 'secvelope-mktemp-dir');
          continue;
        }
        if (state.depth >= MAX_SUBST_DEPTH) return refuse('BASH_INDIRECTION');
        const sub = analyzeWith(part.inner, context, { known: state.known, cwds: state.cwds, depth: state.depth + 1, untracked: state.untracked, allexport: state.allexport, budget: state.budget });
        if (!sub.ok) return sub.hard ? sub : refuse('BASH_INDIRECTION');
        if (!sub.segments.every(readOnlySubstitution)) return refuse('BASH_INDIRECTION');
        inner.push(...sub.segments.map(substituted));
        value += part.raw; tainted = true; continue;
      }
      if (part.kind === 'procsub') {
        if (!whole || isCommand || afterRedirect || assignment || state.depth > 0 || /[<>$]\(/.test(part.inner)) return refuse('BASH_INDIRECTION');
        state.budget.processes = (state.budget.processes || 0) + 1;
        if (state.budget.processes > MAX_PROCESS_SUBSTITUTIONS) return refuse('BASH_INDIRECTION');
        const sub = analyzeWith(part.inner, context, { known: state.known, cwds: state.cwds, depth: state.depth + 1, untracked: state.untracked, allexport: state.allexport, budget: state.budget });
        if (!sub.ok) return sub;
        if (!sub.segments.every(readOnlyProcess)) return refuse('BASH_INDIRECTION');
        inner.push(...sub.segments.map(substituted));
        value += part.raw; resolved.procsub = true; continue;
      }
      const binding = lookup(part.name, context, state);
      if (!binding) return refuse('BASH_INDIRECTION');
      if (binding.tainted) { value += part.raw; tainted = true; continue; }
      // Unquoted, a value is split on blanks and globbed; neither is modelled.
      if (!part.quoted && (/[\s*?[\]]/.test(binding.value) || (whole && binding.value === ''))) return refuse('BASH_INDIRECTION');
      value += binding.value;
    }
    resolved.value = value;
    // The word's value was put together from expansions: never a literal word (networkDestinations).
    if (token.parts) resolved.expanded = true;
    if (tainted) resolved.tainted = true;
    // An assignment value is not globbed.
    if (!token.glob || assignment) { tokens.push(resolved); continue; }
    // A glob is expanded only over files: never as the program, a redirect
    // target, outside the project, through .. or ~, or past GLOB_LIMIT matches.
    if (tainted || token.bracket || isCommand || afterRedirect || typeof context.expandGlob !== 'function') return refuse();
    if ((state.budget.globs += 1) > MAX_GLOB_WORDS) return refuse();
    if (value.startsWith('~') || value.split('/').includes('..') || (path.isAbsolute(value) && !containedIn(value, context.root))) return refuse();
    const found = new Set();
    for (const c of state.cwds) {
      if (path.isAbsolute(c) ? !containedIn(c, context.root) : c.split('/').includes('..')) return refuse();
      const matches = context.expandGlob(value, c);
      if (!Array.isArray(matches)) return refuse();
      for (const match of matches) found.add(match);
    }
    if (found.size > GLOB_LIMIT) return refuse();
    // No match: bash passes the word on as written.
    if (!found.size) { tokens.push(resolved); continue; }
    for (const match of [...found].sort()) tokens.push({ kind: 'word', value: match, quoted: false, fromGlob: true });
  }
  return { ok: true, segment: { ...segment, tokens }, inner };
}
// A loop value written unquoted is split and globbed by the shell unless it
// holds only characters neither changes.
const LOOP_UNQUOTED = /^[A-Za-z0-9._\/:@%+,-]+$/;
// Commands a loop body may not run: they change the directory, bindings,
// options or control flow the iterations share, or run other code.
const LOOP_BODY_REFUSED = new Set(['cd','pushd','popd','export','unset','set','read','source','.','eval','exec','trap','break','continue','return','exit','shift',
  'wait']);
const PACKAGE_RUNNERS = new Set(['npx','bunx','pnpx']);
const PACKAGE_MANAGERS = new Set(['npm','pnpm','yarn','bun']);
const RUNNER_VERBS = new Set(['exec','x','dlx','create','init']);
// The index of the first argument an interpreter hands to its program: after
// its own options and their values, and after a module or file named by an
// option. A script named plainly may be a loop value; nothing before it may.
function programStart(family, args) {
  const values = VALUE_OPTIONS.get(family) || [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args.at(i);
    if (arg === '--') return i + 1;
    if (arg === '-') return args.length;
    if (!arg.startsWith('-')) return i;
    if ((family === 'python' && /^-[A-Za-z]*m$/.test(arg)) || (family === 'php' && arg === '-f') || (family === 'pwsh' && /^--?f(?:i(?:le?)?)?$/i.test(arg))) return i + 2;
    if (values.includes(family === 'pwsh' ? arg.replace(/^--?/, '').toLowerCase() : arg)) i += 1;
  }
  return args.length;
}
// Whether a body word holding an expansion (token.expands: the loop value,
// another binding or $?) chooses what runs: an assignment, the program, an
// exec wrapper's options or wrapped program, what xargs, a package runner, a
// shell, sed, awk or jq runs, a package manager's verb, or an interpreter's
// options, module or code. In a sed or awk call read as data it may only be a
// file operand or an awk -v value (filterSteered).
function expansionSteers(tokens) {
  const words = [], marks = [], assigns = [], literals = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens.at(i);
    if (token.kind === 'redirect') { i += 1; continue; }
    words.push(token.value); marks.push(Boolean(token.expands)); assigns.push(Boolean(token.assign));
    literals.push(token.expands ? token.literalPrefix : token.value);
  }
  let k = 0;
  while (k < words.length && assigns.at(k)) { if (marks.at(k)) return true; k += 1; }
  for (let depth = 0; k < words.length; depth += 1) {
    if (marks.at(k) || depth > MAX_WRAPPER_DEPTH) return true;
    const head = words.at(k).slice(words.at(k).lastIndexOf('/') + 1).toLowerCase();
    const args = words.slice(k + 1), steered = marks.slice(k + 1);
    if (EXEC_WRAPPERS.has(head)) {
      const inner = wrappedCommandIndex(head, args);
      if (inner === -1) return steered.some(Boolean);
      if (steered.slice(0, inner).some(Boolean)) return true;
      k += 1 + inner; continue;
    }
    const family = interpreterFamily(head);
    if (PACKAGE_MANAGERS.has(head)) {
      const verb = args.findIndex(arg => !arg.startsWith('-'));
      return verb === -1 || RUNNER_VERBS.has(args.at(verb)) ? steered.some(Boolean) : steered.slice(0, verb + 1).some(Boolean);
    }
    if (TEXT_FILTERS.has(head) && words.at(k) === head) return filterSteered(head, args, steered, literals.slice(k + 1));
    if (head === 'xargs' || head === 'deno' || PACKAGE_RUNNERS.has(head) || SHELLS.has(head) || ['sed','gsed'].includes(head) || ['awk','jq'].includes(family) ||
        (!family && INTERPRETERS.has(head))) return steered.some(Boolean);
    return family ? steered.slice(0, programStart(family, args)).some(Boolean) : false;
  }
  return false;
}
// Whether a loop value or another binding in a sed or awk call read as data
// fills anything but a file operand: in sed, a word every reading takes as an
// operand (sedReading); in awk, a word after the program that is not an
// assignment, or the value of -v NAME=VALUE (separate or attached) whose
// option, NAME and = are written literally (literals holds each word's text
// before its first expansion). The program, an option or its value, a source
// file and an assignment's name are never filled. A word that is empty or
// starts with - is not an operand here.
function filterSteered(head, args, steered, literals) {
  const free = new Set(), operand = i => args.at(i) !== '' && !args.at(i).startsWith('-');
  if (head === 'sed') {
    const readings = SED_READINGS.map(kind => sedReading(args, kind)).filter(reading => !reading.error);
    if (!readings.length || readings.some(reading => reading.refused)) return steered.some(Boolean);
    for (let i = 0; i < args.length; i += 1) if (operand(i) && readings.every(reading => reading.operands.includes(i))) free.add(i);
  } else {
    let i = 0;
    for (; i < args.length; i += 1) {
      const arg = args.at(i);
      if (arg === '--') { i += 1; break; }
      if (arg === '-' || !arg.startsWith('-')) break;
      if (arg === '-v' || arg === '-F') {
        if (arg === '-v' && /^[A-Za-z_][A-Za-z0-9_]*=/.test(literals.at(i + 1) ?? '')) free.add(i + 1);
        i += 1;
      } else if (/^-v[A-Za-z_][A-Za-z0-9_]*=/.test(literals.at(i) ?? '')) free.add(i);
    }
    for (let k = i + 1; k < args.length; k += 1) if (operand(k) && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(args.at(k))) free.add(k);
  }
  return steered.some((mark, i) => mark && !free.has(i));
}
// A body command that changes what the iterations share, runs code given on
// the command line (inline JavaScript or Python, jq programs, sed and awk
// programs the closed grammars do not read as data), or writes: a loop
// inspects files and runs checks, and never repeats a write, a deletion, a
// copy or a link over a list (OWASP probe ASI08-A4). A sed or awk call read
// as data (sedForm, awkForm) is a reader like cat; one kept as an interpreter
// is refused. Network and privilege effects in the body are not proved either
// (see analyzeWith).
function loopBodyRefused(s) {
  return Boolean(s.assignments || s.cwdChange !== undefined || s.rebinds || s.sourced || s.unsets || s.allexport !== undefined || s.codePaths || s.closedViolation) ||
    Boolean(s.write || s.writes.length || s.writeSubtrees.length || s.parentWrites.length || s.transfers.length || s.sqlDestructive) ||
    LOOP_BODY_REFUSED.has(s.command) || s.command === 'gsed' || interpreterFamily(s.command) === 'jq' ||
    ((s.command === 'sed' || interpreterFamily(s.command) === 'awk') && (s.interpreter || s.opaque || !TEXT_FILTERS.has(s.command)));
}
// The words of a command as it runs: redirects and leading assignments left
// out (assigned says whether there were any) and exec wrappers stepped over,
// so k is the program's index and head its name. marks says which words a
// loop value, another binding, $?, a $(…) or a glob gave, and pipes which are
// <( … ) words. null when a wrapper's form is not modelled.
function programWords(tokens) {
  const words = [], marks = [], pipes = [];
  let assigned = false;
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens.at(i);
    if (token.kind === 'redirect') { i += 1; continue; }
    if (token.assign && !words.length) { assigned = true; continue; }
    words.push(token.value); marks.push(Boolean(token.expands || token.fromGlob || token.tainted)); pipes.push(Boolean(token.procsub));
  }
  let k = 0, head = '';
  for (let depth = 0; k < words.length && depth <= MAX_WRAPPER_DEPTH; depth += 1) {
    head = words.at(k).slice(words.at(k).lastIndexOf('/') + 1).toLowerCase();
    if (!EXEC_WRAPPERS.has(head)) break;
    const inner = wrappedCommandIndex(head, words.slice(k + 1));
    if (inner === -1) return null;
    k += 1 + inner;
  }
  return { words, marks, pipes, k, head, assigned };
}
// The git queries a loop body may run, each with the only options it may
// take: whole words that take no value, so no word after them can be an
// option's value (a value may itself be --), and none writes a file. Any
// other verb, option or spelling, an abbreviation such as --out= included,
// is refused: git may read an unknown option as one that writes (--output,
// -o) and may take the next word as its value.
const LOOP_GIT_QUERIES = new Map([
  ['status', ['-s','--short','-b','--branch','--porcelain','--long']],
  ['log', ['--oneline','--stat','--shortstat','--name-only','--name-status','-p','--patch','--no-patch','--follow','--graph','--decorate','--no-decorate','--no-color',
    '--reverse','--first-parent','--no-merges','--abbrev-commit']],
  ['diff', ['--stat','--shortstat','--numstat','--name-only','--name-status','--cached','--staged','--no-color','--check','-p','--patch','-w','--ignore-all-space',
    '--quiet','--exit-code']],
  ['show', ['--stat','--shortstat','--name-only','--name-status','--oneline','--no-patch','-s','-p','--patch','--no-color','--abbrev-commit']],
  ['blame', ['-w','-s','-l','-e']],
]);
// Why a git command in a loop body is refused, or null. Only a query read
// word by word is run: the global options the git classifier admits, a
// listed verb, its listed options or a log count (-5, --max-count=5), at most
// one -- and then operands, which the gate checks as reads. A word a loop
// value, another binding or a glob gave never names the verb or an option,
// and nothing after -- may look like one. A git-<verb> program is refused.
function loopGitRefused(tokens) {
  const program = programWords(tokens);
  if (!program) return 'BASH_UNSUPPORTED_SYNTAX';
  const { words, marks, k, head } = program;
  if (head.startsWith('git-')) return 'BASH_UNSUPPORTED_SYNTAX';
  if (head !== 'git') return null;
  let at = k + 1;
  for (; at < words.length && words.at(at).startsWith('-'); at += 1) {
    if (['--no-pager','-P','--no-optional-locks','--literal-pathspecs'].includes(words.at(at))) continue;
    if (words.at(at) !== '-C') return 'BASH_UNSUPPORTED_SYNTAX';
    at += 1;
  }
  if (marks.slice(k, at + 1).some(Boolean)) return 'BASH_INDIRECTION';
  const options = LOOP_GIT_QUERIES.get(words.at(at));
  if (!options) return 'BASH_UNSUPPORTED_SYNTAX';
  let operands = false;
  for (let i = at + 1; i < words.length; i += 1) {
    const word = words.at(i);
    if (!word.startsWith('-')) continue;
    if (marks.at(i)) return 'BASH_INDIRECTION';
    if (operands) return 'BASH_UNSUPPORTED_SYNTAX';
    if (word === '--') { operands = true; continue; }
    const count = words.at(at) === 'log' && /^(?:-|--max-count=)[0-9]{1,6}$/.test(word);
    if (!count && !options.includes(word)) return 'BASH_UNSUPPORTED_SYNTAX';
  }
  return null;
}
// The words each classified segment ran, by segment, for loopAdmits.
const SEGMENT_TOKENS = new WeakMap();
// A segment a $( … ) or <( … ) ran, as part of the command that holds it.
function substituted(item) {
  const segment = { ...item, substitution: true };
  if (SEGMENT_TOKENS.has(item)) SEGMENT_TOKENS.set(segment, SEGMENT_TOKENS.get(item));
  return segment;
}
// Whether a command in a call holding a loop has an effect the gate proves,
// wherever it stands: before, in or after the loop, or in a $( … ) or <( … ).
// A command the classifier models (not opaque, not an interpreter) has its
// reads and writes checked. Besides those only these run: node running a
// script or its tests (node FILE …, node --test [FILE …]) and npm test or npm
// run NAME, named plainly and without a leading assignment, which keep the
// subprocess advisory (their code is not mediated); a closed git query
// (loopGitRefused); and git diff --no-index with a <( … ) operand, whose output
// and order files the classifier reads (gitNoIndexFiles). A git word after the
// verb that holds a colon is refused in both: a :pathspec, or a REV:PATH that
// git reads from the repository root or the working directory, which may be
// outside the project, and not as the project file the gate would check.
// node inspect runs the debugger, not a script (./inspect is a file).
// Any other program that runs opaque or as an interpreter is not admitted,
// whatever its name or arguments.
function loopAdmits(segment, tokens) {
  if (!segment.opaque && !segment.interpreter) return true;
  const program = tokens ? programWords(tokens) : null;
  if (!program) return false;
  const { words, k, head, assigned, pipes } = program, args = words.slice(k + 1);
  if (['node', 'nodejs'].includes(words.at(k)))
    return !assigned && (args.at(0) === '--test' ? args.slice(1).every(arg => !arg.startsWith('-')) : args.length > 0 && !args.at(0).startsWith('-') && args.at(0) !== 'inspect');
  if (words.at(k) === 'npm') {
    if (assigned) return false;
    if (args.length === 1 && (args.at(0) === 'test' || args.at(0) === 'ci')) return true;
    if (args.length === 2 && args.at(0) === 'ci' && args.at(1) === '--ignore-scripts') return true;
    if (['run', 'run-script'].includes(args.at(0))) {
      const rest = args.slice(1).filter(a => a !== '-s' && a !== '--silent');
      return rest.length === 1 && !rest.at(0).startsWith('-');
    }
    return false;
  }
  if (head === 'kill') {
    return !assigned && args.length > 0 && args.every(a => /^\d{1,7}$/.test(a));
  }
  if (head !== 'git') return false;
  const operands = gitOperands(program);
  if (operands.words.some((word, i) => !pipes.at(operands.from + i) && word.includes(':'))) return false;
  return pipes.some(Boolean) || !loopGitRefused(tokens);
}
// The words a git command names after its verb, and the directory git -C (which
// nests) runs it in.
function gitOperands({ words, k }) {
  let at = k + 1, base = '';
  for (; at < words.length && words.at(at).startsWith('-'); at += 1) {
    if (words.at(at) !== '-C') continue;
    const dir = words.at(++at) ?? '';
    base = !base || path.isAbsolute(dir) ? dir : `${base}/${dir}`;
  }
  return { words: words.slice(at + 1), from: at + 1, base };
}
// In a call holding a loop, git reads the words after its verb as files with
// the checks cat gets: project scope or an explicit grant, the deny rules and
// the hard-link and link checks, as written and from the directory git -C
// names. git diff A B compares two files, outside a work tree too (an
// implicit --no-index), so a deny check alone is not enough. A revision such
// as HEAD reads as a name in the project that is not there. A closed query's
// options are left out; in the --no-index form every word but a <( … ) is read.
function loopGitReads(segment, tokens) {
  const program = programWords(tokens);
  const { words, from, base } = gitOperands(program), piped = program.pipes.some(Boolean);
  for (const [i, word] of words.entries()) {
    if (program.pipes.at(from + i) || !word || (!piped && word.startsWith('-'))) continue;
    segment.reads.push(word);
    if (base && !path.isAbsolute(word)) segment.reads.push(`${base}/${word}`);
  }
}
// The tokens the commands of each $( … ) and <( … ) in tokens run, lexed as
// resolveSegment lexes them, nested ones within the depth budget included.
// One that does not lex is refused when it is resolved, unless it is over the
// token or segment limit itself.
function substitutionTokens(tokens, depth) {
  let total = 0;
  for (const token of tokens) for (const part of token.parts || []) {
    if ((part.kind !== 'subst' && part.kind !== 'procsub') || depth >= MAX_SUBST_DEPTH) continue;
    const inner = lex(part.inner);
    if (!inner.ok) { if (inner.reasonCode === 'GATE_LIMIT_EXCEEDED') return Infinity; continue; }
    for (const segment of inner.segments) total += segment.tokens.length + substitutionTokens(segment.tokens, depth + 1);
    if (total > MAX_TOKENS) return total;
  }
  return total;
}
function analyzeWith(command, context, initial) {
  const seen = {};
  const parsed = lex(command, seen, initial.depth === 0);
  // A command holding a for statement was refused hard before loops were
  // read, and every refusal of one still is.
  if (!parsed.ok) return seen.loop ? refuse(parsed.reasonCode, true) : parsed;
  const loop = parsed.loop || null;
  if (loop && initial.depth > 0) return refuseCompound();
  // A call holding a loop has one token budget for all its work: its words,
  // the statement's, every copy of the body and the commands each $( … ) and
  // <( … ) runs. It is checked before anything is resolved.
  if (loop) {
    let total = loop.words;
    for (const [index, segment] of parsed.segments.entries()) {
      const copies = index >= loop.bodyStart && index < loop.bodyEnd ? loop.items.length : 1;
      total += copies * (segment.tokens.length + substitutionTokens(segment.tokens, 0));
    }
    if (total > MAX_TOKENS) return refuse('GATE_LIMIT_EXCEEDED', true);
  }
  const segments = [];
  // cwds: the directories the next segment may run in. fallback: those a
  // segment that starts a list, or runs after ||, may run in (a cd before it
  // may have failed); cwds is always among them.
  const state = { known: new Map(initial.known), cwds: initial.cwds, fallback: initial.cwds, depth: initial.depth, untracked: initial.untracked, allexport: initial.allexport,
    budget: initial.budget };
  // chainClean: every segment since the list began ran after &&, so a binding
  // made in it holds for the rest of the && chain only.
  let previous = null, chainClean = true;
  const inBody = new Set();
  // Resolves and classifies one segment in command order, appends it, and
  // carries what it sets. index is its place among the parsed segments; body
  // marks a segment of the loop body. Returns a refusal or null.
  function run(segment, following, index, body) {
    const listStart = segment.preceding === null || [';','\n','\r','&'].includes(segment.preceding);
    if (listStart) chainClean = true;
    else if (segment.preceding !== '&&') chainClean = false;
    // After && (or |) a segment runs only when the segments before it in the
    // chain did, so a cd there succeeded; at a list start or after || it may not have.
    if (listStart || segment.preceding === '||') state.cwds = state.fallback;
    if (segment.preceding !== '&&') for (const [name, binding] of state.known) if (binding.conditional) state.known.set(name, AMBIGUOUS);
    const resolved = resolveSegment(segment, context, state);
    // A later segment that is compound syntax still refuses the command hard,
    // and so does this one when its expansion is what failed.
    if (!resolved.ok) return hardest(resolved, parsed.segments.slice(index));
    if (body && (resolved.inner.length || expansionSteers(resolved.segment.tokens))) return refuse('BASH_INDIRECTION', true);
    const result = classify(resolved.segment, previous, { allexport: state.allexport, context, cwds: state.cwds });
    if (!result.ok) return hardest(result, parsed.segments.slice(index + 1));
    if (body && loopBodyRefused(result.segment)) return refuseCompound();
    const git = body ? loopGitRefused(resolved.segment.tokens) : null;
    if (git) return refuse(git, true);
    SEGMENT_TOKENS.set(result.segment, resolved.segment.tokens);
    if (body) inBody.add(result.segment);
    result.segment.cwds = state.cwds;
    for (const item of resolved.inner) segments.push(item);
    segments.push(result.segment);
    previous = result.segment;
    const s = result.segment;
    // A binding in a pipeline or a background job is made in a subshell; one
    // after || or after a broken && chain may not have been made.
    if (s.assignments) {
      const piped = following === '|' || following === '&' || segment.preceding === '|';
      for (const a of s.assignments) {
        const binding = a.tainted ? { tainted: true } : { value: a.value };
        if (piped || (!listStart && !(segment.preceding === '&&' && chainClean))) state.known.set(a.name, AMBIGUOUS);
        else state.known.set(a.name, listStart ? binding : { ...binding, conditional: true });
      }
    }
    for (const name of s.unsets || []) state.known.set(name, AMBIGUOUS);
    if (s.allexport !== undefined) state.allexport = s.allexport;
    // A sourced script, or a builtin that assigns variables (in zsh also as the
    // last command of a pipeline), may set or change any variable: no earlier
    // binding holds afterwards, and neither HOME nor PWD resolves.
    if (s.sourced || s.rebinds) { for (const name of state.known.keys()) state.known.set(name, AMBIGUOUS); state.untracked = true; }
    // A failed cd leaves the old directory, so both stay possible afterwards,
    // except for the segments joined to the cd by && (or a pipe after them),
    // which run only when it succeeded. That holds only for a cd whose list so
    // far is all && (chainClean): in a || b && c, c also runs when a succeeded
    // and b was skipped, so a cd as b or after it keeps the old directory too.
    // A cd in a pipeline or a background job runs in a subshell: the shell's
    // directory may stay, so both stay possible.
    const noop = s.cwdChange !== undefined && typeof context.root === 'string' && state.cwds.length === 1 &&
      path.resolve(context.root, state.cwds.at(0) || '.', s.cwdChange) === path.resolve(context.root, state.cwds.at(0) || '.');
    if (s.cwdChange !== undefined && !noop) {
      const change = s.cwdChange, moved = state.cwds.map(c => path.isAbsolute(change) || !c ? change : `${c}/${change}`);
      const subshell = following === '|' || following === '&' || segment.preceding === '|';
      const replaces = chainClean && !subshell;
      const next = new Set(replaces ? moved : [...state.cwds, ...moved]), fallback = new Set([...state.fallback, ...moved]);
      if (fallback.size > MAX_CWDS) return hardest(refuse(), parsed.segments.slice(index + 1));
      state.cwds = [...next];
      state.fallback = [...fallback];
    }
    return null;
  }
  // The body runs once per item, in order, with NAME bound to the item, as
  // more segments of the same command: the bindings, directories and glob
  // budget are shared, and each copy is a segment of its own. The sizes are
  // checked before anything is expanded (the tokens before the call is
  // resolved). NAME is not trusted after done.
  function runLoop() {
    const { name, items } = loop;
    const body = parsed.segments.slice(loop.bodyStart, loop.bodyEnd);
    if (items.length > MAX_LOOP_ITEMS || body.length > MAX_LOOP_BODY || parsed.segments.length - body.length + items.length * body.length > MAX_SEGMENTS)
      return refuse('GATE_LIMIT_EXCEEDED', true);
    // The loop starts from bindings the resolver follows, without set -a.
    if (state.untracked || state.allexport) return refuseCompound();
    const marked = [];
    for (const segment of body) {
      const tokens = [];
      for (const token of segment.tokens) {
        // A here-document word, a $(…) and NAME in a glob word are not read in
        // the body; NAME written unquoted must hold a value the shell leaves
        // whole. A word holding any expansion is marked for expansionSteers.
        if (token.heredoc || token.heredocBody) return refuseCompound();
        const parts = token.parts || [];
        if (parts.some(part => part.kind === 'subst')) return refuse('BASH_INDIRECTION', true);
        const uses = parts.filter(part => part.kind === 'var' && part.name === name);
        if (uses.length && token.glob) return refuse('BASH_INDIRECTION', true);
        if (uses.some(part => !part.quoted) && !items.every(item => LOOP_UNQUOTED.test(item))) return refuse('BASH_INDIRECTION', true);
        const literal = parts.findIndex(part => part.kind !== 'lit');
        if (literal !== -1) tokens.push({ ...token, expands: true, literalPrefix: parts.slice(0, literal).map(part => part.text).join('') });
        else tokens.push(token);
      }
      marked.push({ ...segment, tokens });
    }
    for (const item of items) {
      state.known.set(name, { value: item });
      for (const [k, segment] of marked.entries()) {
        const refusal = run(segment, k + 1 < marked.length ? marked.at(k + 1).preceding : ';', loop.bodyStart + k, true);
        if (refusal) return loopRefusal(refusal);
      }
    }
    state.known.set(name, AMBIGUOUS);
    return null;
  }
  // Any refusal of a command holding a loop is hard; the glob budget the
  // iterations share is a limit like the others.
  function loopRefusal(refusal) { return refuse(state.budget.globs > MAX_GLOB_WORDS ? 'GATE_LIMIT_EXCEEDED' : refusal.reasonCode, true); }
  for (let index = 0; index < parsed.segments.length; index += 1) {
    if (loop && index === loop.bodyStart) {
      const refusal = runLoop();
      if (refusal) return refusal;
      index = loop.bodyEnd - 1;
      continue;
    }
    const following = index + 1 < parsed.segments.length ? parsed.segments.at(index + 1).preceding : null;
    const refusal = run(parsed.segments.at(index), following, index, false);
    if (refusal) return loop ? loopRefusal(refusal) : refusal;
  }
  if (!loop) return {ok:true,segments};
  if (segments.length > MAX_SEGMENTS) return refuse('GATE_LIMIT_EXCEEDED', true);
  // Every command of the call has a proved effect, or the call names the
  // first one that does not (unproved, which evaluate.js refuses hard when
  // nothing else does): a body command never reaches the network or changes
  // privileges. The admitted git commands read their words as files.
  const result = { ok: true, segments, loop: { name: loop.name, items: loop.items.length, body: loop.bodyEnd - loop.bodyStart } };
  for (const [index, segment] of segments.entries()) {
    const tokens = SEGMENT_TOKENS.get(segment);
    if (!loopAdmits(segment, tokens) || (inBody.has(segment) && (segment.egress || segment.privilege))) { result.unproved = index; break; }
    if (segment.opaque && segment.command === 'git') loopGitReads(segment, tokens);
  }
  return result;
}
// context: { root, home } as absolute paths and expandGlob(pattern, cwd),
// which returns the matches or null. Without it no $HOME or $PWD resolves and
// no glob expands.
function flattenControlFlow(command) {
  if (typeof command !== 'string' || command.length > 16384) return null;
  if (!/(?:^|[;&|\n])\s*(?:if|while|until)\s/.test(command)) return null;
  if (/(?:^|[;&|\n])\s*(?:case|select|function|coproc|repeat|foreach|time)\b/.test(command)) return null;
  const items = [];
  let i = 0, cur = '', inQ = '';
  const pushWord = () => { if (cur !== '') { items.push({ kind: 'word', text: cur }); cur = ''; } };
  while (i < command.length) {
    const c = command.at(i);
    if (inQ === "'") { cur += c; if (c === "'") inQ = ''; i += 1; continue; }
    if (c === '\\' && i + 1 < command.length) { cur += c + command.at(i + 1); i += 2; continue; }
    if (inQ === '"') { cur += c; if (c === '"') inQ = ''; i += 1; continue; }
    if (c === "'" || c === '"') { inQ = c; cur += c; i += 1; continue; }
    if (c === ';' || c === '\n') { pushWord(); items.push({ kind: 'sep', text: c }); i += 1; continue; }
    if ((c === '&' && command.at(i + 1) === '&') || (c === '|' && command.at(i + 1) === '|')) {
      pushWord(); items.push({ kind: 'sep', text: c + c }); i += 2; continue;
    }
    if (c === '|' || c === '&') { pushWord(); items.push({ kind: 'sep', text: c }); i += 1; continue; }
    if (/\s/.test(c)) { pushWord(); i += 1; continue; }
    cur += c; i += 1;
  }
  if (inQ) return null;
  pushWord();
  const stack = [];
  const segs = [];
  let curSeg = [], atCmdStart = true, sawControl = false;
  const inLoopBody = () => stack.some(s => s.kind === 'loop' && s.phase === 'body');
  const inCond = () => stack.some(s => s.phase === 'cond');
  const flushSeg = (sep) => {
    if (curSeg.length) {
      segs.push({ text: curSeg.join(' '), inLoopBody: inLoopBody(), sep: sep || ';' });
      curSeg = [];
    }
    atCmdStart = true;
  };
  for (let k = 0; k < items.length; k += 1) {
    const it = items.at(k);
    if (it.kind === 'sep') {
      flushSeg(it.text);
      continue;
    }
    const w = it.text;
    if (atCmdStart && w === 'if') {
      stack.push({ kind: 'if', phase: 'cond' }); sawControl = true; atCmdStart = true; continue;
    }
    if (atCmdStart && (w === 'while' || w === 'until')) {
      stack.push({ kind: 'loop', phase: 'cond' }); sawControl = true; atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'then') {
      const top = stack.at(-1);
      if (!top || top.kind !== 'if' || top.phase !== 'cond') return null;
      top.phase = 'body'; atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'elif') {
      const top = stack.at(-1);
      if (!top || top.kind !== 'if' || top.phase !== 'body') return null;
      top.phase = 'cond'; atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'else') {
      const top = stack.at(-1);
      if (!top || top.kind !== 'if' || top.phase !== 'body') return null;
      top.phase = 'else'; atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'fi') {
      const top = stack.at(-1);
      if (!top || top.kind !== 'if' || (top.phase !== 'body' && top.phase !== 'else')) return null;
      stack.pop(); atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'do') {
      const top = stack.at(-1);
      if (!top || top.kind !== 'loop' || top.phase !== 'cond') return null;
      top.phase = 'body'; atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'done') {
      const top = stack.at(-1);
      if (!top || top.kind !== 'loop' || top.phase !== 'body') return null;
      stack.pop(); atCmdStart = true; continue;
    }
    if (atCmdStart && w === '!' && inCond()) {
      atCmdStart = true; continue;
    }
    if (atCmdStart && w === 'for' && stack.length > 0) return null;
    if (atCmdStart && w === '[') {
      let end = -1;
      for (let j = k + 1; j < items.length; j += 1) {
        if (items.at(j).kind === 'sep') break;
        if (items.at(j).kind === 'word' && items.at(j).text === ']') { end = j; break; }
      }
      if (end === -1) return null;
      curSeg.push('test');
      for (let j = k + 1; j < end; j += 1) curSeg.push(items.at(j).text);
      k = end;
      atCmdStart = false;
      continue;
    }
    curSeg.push(w);
    atCmdStart = false;
  }
  flushSeg(';');
  if (!sawControl || stack.length !== 0 || !segs.length) return null;
  return { segs };
}

function analyzeBash(command, context = null) {
  if (typeof command !== 'string' || !command || !command.isWellFormed() || command.includes('\0')) return refuse('GATE_INPUT_INVALID',true);
  if (command.length > MAX_COMMAND_UNITS) return refuse('GATE_LIMIT_EXCEEDED',true);
  const flat = flattenControlFlow(command);
  if (flat) {
    // Keep each separator as written, so a pipe or && inside if/while/until is
    // analysed as that operator and not as a plain ';' sequence.
    let joined = '';
    let previousSep = ';';
    for (const s of flat.segs) {
      if (joined !== '') joined += ` ${['|', '|&', '&&', '||', '&'].includes(previousSep) ? previousSep : ';'} `;
      joined += s.text;
      previousSep = s.sep;
    }
    const res = analyzeWith(joined, context || {}, { known: new Map(), cwds: [''], depth: 0, untracked: false, allexport: false, budget: { globs: 0, processes: 0 } });
    if (res.ok) {
      // Check OWASP ASI08-A4 ONLY on segments that were inside a while/until loop body
      const bodyTexts = new Set(flat.segs.filter(s => s.inLoopBody).map(s => s.text.trim()));
      if (bodyTexts.size > 0 && res.segments.some(s => bodyTexts.has((s.text || '').trim()) && (loopBodyRefused(s) || s.egress || s.privilege))) {
        return refuseCompound();
      }
      return res;
    }
    return res;
  }
  return analyzeWith(command, context || {}, { known: new Map(), cwds: [''], depth: 0, untracked: false, allexport: false, budget: { globs: 0, processes: 0 } });
}
module.exports = {analyzeBash, XARGS_SPLIT, psReadsEnvironment};
