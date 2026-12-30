// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Parse complete clauses into a narrow set of operations. No model, file
// lookup, shell execution or interpolation of arbitrary policy patterns.
const { loadPolicy, glob, selfProtection } = require('@yadriworks/secvelope-core');

const PROJECT = /^(?:(?:the|this) )?(?:entire )?(?:project|repository|repo)(?: files)?$/i;
const COMMANDS = ['pwd', 'git status', 'git diff', 'npm test'];
const SECRET_NAMES = ['**/.env', '**/.env.*', '**/secrets/**', '**/credentials/**',
  '**/secrets', '**/credentials', '**/secret.*', '**/secrets.*', '**/credentials.*', '**/*.pem', '**/*.key'];
const FILE_WRITERS = ['Write', 'Edit', 'MultiEdit'];
const SPECIAL_TOOLS = ['Read', ...FILE_WRITERS, 'Grep', 'Glob', 'NotebookEdit', 'WebFetch', 'WebSearch', 'Bash'];
const UNSUPPORTED = 'Use a complete rule such as "Allow the agent to read README.md and deny reading .env".';
const CONFLICT = 'The request conflicts with another rule or exceeds the current policy.';
function invalid(message = UNSUPPORTED) {
  throw Object.assign(new Error(message), { code: 'POLICY_COMPILE_INVALID' });
}
function literal(value) {
  const quoted = value.match(/^([`"'])(.+)\1$/);
  return quoted ? quoted[2] : value;
}

function target(value) {
  if (PROJECT.test(value)) return 'project';
  if (/^(?:the )?(?:secrets|secret files|credentials)$/i.test(value)) return 'secrets';
  const suffix = value.match(/^(?:the )?(\S+) (file|folder|directory)$/i);
  const prefix = suffix ? [value, suffix[2], suffix[1]] : value.match(/^(?:the )?(file|folder|directory) (.+)$/i);
  const name = literal(prefix ? prefix[2] : value);
  const directory = prefix ? prefix[1].toLowerCase() !== 'file' : name.endsWith('/');
  const path = directory ? name.replace(/\/$/, '') : name;
  // No wildcard, native escape, drive, device, empty component or dot segment.
  // Bare English nouns are ambiguous. Use "folder docs" or "file LICENSE".
  if (!path || path.length > 240 || path.includes('..') || (!directory && ['project', 'secrets'].includes(path)) ||
      (!prefix && !directory && !/[./]/.test(path)) ||
      path.split('/').some(part => !/^[a-zA-Z0-9_.][a-zA-Z0-9._-]*$/.test(part) ||
        part.endsWith('.') || /^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(part))) {
    invalid('Name a literal project file or a folder ending in / without wildcards or parent traversal.');
  }
  return directory ? path + '/' : path;
}

function parseClause(clause, afterDeny) {
  const text = clause.replace(/^please /i, '').replace(/^only allow /i, 'allow only ');
  const view = text.match(/^(?:(?:make |keep )?(?:claude(?: code)?|codex|(?:the |my |a |an )?(?:coding |third-party )?agent) (?:(?:is|should be|must be) )?)?read[ -]only(?: access)?(?: (?:to|for) (.+))?$/i);
  if (view) return { op: 'read', path: target(view[1] || 'project'), onlyRead: true };
  const body = text.replace(/^(?:claude(?: code)?|codex|(?:the |my |a |an )?(?:coding |third-party )?agent) /i, '');
  const negative = /^(?:deny|block|forbid|disable|no|(?:never|do not|don't)(?: allow)?|cannot|can't|may not|must not|should not|can not) /i;
  const positive = /^(?:allow|let|permit|may|can|should|is allowed to) /i;
  const deny = negative.test(body);
  if (!deny && afterDeny && !positive.test(body)) invalid();
  const rest = body.replace(deny ? negative : positive, '')
    .replace(/^(?:claude(?: code)?|codex|(?:the |my |a |an )?(?:coding |third-party )?agent) (?:to |from )?/i, '');
  if (deny && /(?:^| )only(?: |$)/i.test(rest)) invalid();
  if (deny && /^(?:(?:use|using|run|running) )?(?:the )?(?:bash|shell)(?: commands?)?$/i.test(rest))
    return { op: 'shell', deny: true, shell: /\bshell\b/i.test(rest) };
  const action = rest.replace(/^only /i, '');
  const cmd = literal(action.replace(/^(?:run|running|execute|executing) (?:only )?/i, ''));
  if (COMMANDS.includes(cmd) || (deny && cmd === 'git push')) {
    if (!deny && action === rest && rest === body && cmd === rest) invalid();
    return { op: 'shell', deny, command: cmd };
  }
  const match = action.match(/^(read|reading|edit|editing|write|writing|modify|modifying) (.+)$/i);
  if (!match && !deny) invalid();
  const op = !match || /^read/i.test(match[1]) ? 'read' : 'write';
  const value = match ? match[2].replace(/^only /i, '').replace(/^to /i, '') : action.replace(/^access to /i, '');
  const inside = value.match(/^(?:files )?(?:in|under|inside) (.+)$/i);
  let scope = value;
  if (inside) {
    const name = inside[1];
    scope = PROJECT.test(name) || /^(?:the )?(?:folder|directory) /i.test(name) ? name : 'folder ' + name;
  }
  return { op, deny, path: target(scope), onlyRead: op === 'read' && action !== rest };
}

function parse(text) {
  if (typeof text !== 'string' || text.length > 1500 || /[^\x20-\x7e\n]/.test(text)) invalid();
  const clauses = text.trim().replace(/\.$/, '').replace(/ +/g, ' ')
    .split(/(?:[,;\n]|\. | (?:and|but) ) *(?:(?:and|but) )?/i);
  if (!clauses.length || clauses.length > 8) invalid();
  const named = new Set(clauses.flatMap(clause =>
    [...clause.matchAll(/(?:^| )(codex|claude)(?= |$)/gi)].map(match => match[1].toLowerCase())));
  if (named.size > 1) invalid('One project policy applies to all connected agents. Describe a single shared set of permissions.');
  const rules = [];
  for (const clause of clauses) {
    const position = rules.length + 1;
    let rule;
    try {
      rule = parseClause(clause.trim(), rules.at(-1)?.deny);
    } catch (error) {
      if (error.code !== 'POLICY_COMPILE_INVALID') throw error;
      invalid('Clause ' + position + '. ' + error.message);
    }
    if (!rule.deny && rules.some(item => !item.deny && item.op === rule.op)) {
      const scope = rule.op === 'read' ? 'read scope' : rule.op === 'write' ? 'edit scope' : 'command';
      invalid('Clause ' + position + '. Choose one ' + scope + ' for this draft.');
    }
    rules.push({ ...rule, position });
  }
  return rules;
}

function add(list, ...entries) {
  for (const value of entries) if (!list.includes(value)) list.push(value);
}
function pathPattern(path) {
  return path === 'project' ? '**' : path.endsWith('/') ? path + '**' : path;
}
function example(path) {
  return path === 'project' ? 'README.md' : path.endsWith('/') ? path + 'example.js' : path;
}
function within(path, allowed) {
  // Require a proof of containment for a whole subtree. A single successful
  // probe cannot authorise replacing src/public/** with src/**.
  return allowed.some(pattern => pattern === '**' || pattern === pathPattern(path) ||
    (pattern.endsWith('/**') && !/[*?]/.test(pattern.slice(0, -3)) && path.startsWith(pattern.slice(0, -2))) ||
    (path !== 'project' && !path.endsWith('/') && glob.globMatch(path, pattern)));
}
function builtins(family) {
  return selfProtection.HARD_MINIMUM.filter(rule => rule.family === family && rule.pattern).map(rule => rule.pattern);
}
function blocked(path, access, tools, write) {
  const patterns = [...access.readDeny, ...builtins('read')];
  if (write) patterns.push(...access.writeDeny, ...tools.edit.denyPaths, ...builtins('write'));
  return glob.matchAny(path, patterns, { caseInsensitive: true });
}
function commandMatch(command, list, deny) {
  return glob.matchAny(command, list, { commandMode: true, caseInsensitive: deny });
}

function compile(base, rules) {
  const policy = structuredClone(loadPolicy(base));
  const { dataAccess: access, toolActions: tools } = policy;
  if (!['audit', 'enforce'].includes(policy.mode) || access.agentState || access.readExceptions?.length ||
      access.writeExceptions?.length || tools.bash.exceptions?.length)
    invalid('Use audit or enforce mode without agent state grants or exact exceptions.');
  const summary = [], probes = [];
  const probe = (tool, value, expect) => {
    const call = tool === 'shell' ? { tool, command: value } : { tool, path: value };
    probes.push({ call, expect });
  };
  const grants = new Map(rules.filter(rule => !rule.deny).map(rule => [rule.op, rule]));
  const read = grants.get('read'), write = grants.get('write'), shell = grants.get('shell');
  const files = rules.some(rule => rule.op !== 'shell');
  if (read?.onlyRead && (write || shell)) {
    const position = Math.max(read.position, (write || shell).position);
    invalid('Clause ' + position + '. Keep the request read-only by removing edits and commands.');
  }
  if (shell && files && shell.command !== 'pwd') {
    const position = Math.max(shell.position, rules.find(rule => rule.op !== 'shell').position);
    invalid('Clause ' + position + '. File rules cannot limit this command. Remove the command to draft file permissions.');
  }
  for (const rule of rules.filter(item => item.deny)) {
    if (rule.op === 'shell') {
      if (rule.command) {
        add(tools.bash.deny, rule.command, rule.command + ' *');
        summary.push('Deny Bash segments starting with ' + rule.command + ' and optional arguments.');
      } else {
        add(tools.denied, 'Bash');
        if (rule.shell) add(tools.denied, 'PowerShell');
        summary.push(rule.shell ? 'Deny Bash and PowerShell tools.' : 'Deny the Bash tool.');
      }
      probe('shell', rule.command || 'pwd', 'deny');
    } else {
      const secrets = rule.path === 'secrets';
      const list = rule.op === 'read' ? access.readDeny : access.writeDeny;
      if (secrets) add(list, ...SECRET_NAMES);
      else add(list, pathPattern(rule.path));
      const what = secrets ? '.env, .env.*, secrets/ and credentials/ trees, secret.*, secrets.*, credentials.*, .pem and .key files at any depth' : rule.path;
      summary.push('Deny ' + (rule.op === 'read' ? 'reads and writes for ' : 'writes for ') + what + '.');
      if (secrets) summary.push('Secret rules match names only. File contents are not scanned.');
      probe(rule.op, secrets ? '.env' : example(rule.path), 'deny');
    }
  }
  if (files || shell) {
    // Unknown-tool settings only apply to generic tools. The gate dispatches
    // file, web and Bash calls separately, even when absent from allowed.
    const direct = [];
    if (read || !grants.size) direct.push('Read');
    if (write || !grants.size) direct.push(...FILE_WRITERS);
    if (shell) direct.push('Bash');
    tools.allowed = tools.allowed.filter(tool => direct.includes(tool));
    policy.unknownTools = 'deny';
    for (const tool of SPECIAL_TOOLS) if (!direct.includes(tool)) add(tools.denied, tool);
    summary.push('Limit routed calls to ' + direct.join(', ') + ' under existing restrictions. Block other tools including MCP.');
    if (!shell && !probes.some(item => item.call.tool === 'shell')) probe('shell', 'pwd', 'deny');
    if (!direct.includes('Write')) probe('write', 'README.md', 'deny');
    if (!direct.includes('Read')) probe('read', 'README.md', 'deny');
  }
  for (const rule of [read, write]) {
    if (!rule) continue;
    const editing = rule.op === 'write';
    const allowed = editing ? access.writeAllow : access.readAllow;
    const samples = [example(rule.path)];
    if (rule.path === 'project' || rule.path.endsWith('/')) {
      const prefix = rule.path === 'project' ? '' : rule.path;
      samples.push(prefix + 'notes.txt', prefix + 'guide.md');
    }
    const name = samples.find(path => !blocked(path, access, tools, editing));
    if (rule.path === 'secrets' || !within(rule.path, allowed) || !name ||
        commandMatch(editing ? 'Write' : 'Read', tools.denied, true) ||
        (editing && commandMatch('Edit', tools.denied, true)) ||
        (editing && ['read-only', 'monitor-only'].includes(policy.identity.authorityLevel))) invalid('Clause ' + rule.position + '. ' + CONFLICT + ' Choose a narrower path.');
    const pattern = pathPattern(rule.path);
    if (editing) {
      access.writeAllow = [pattern];
      // The engine combines edit.allowPaths with writeAllow as a union.
      tools.edit.allowPaths = [];
    } else {
      access.readAllow = [pattern];
      access.requireExplicitAllow = true;
    }
    summary.push((editing ? 'Edit' : 'Read') + ' only ' + (rule.path === 'project' ? 'inside the project' : rule.path) + ' where the existing policy permits it.');
    probe(rule.op, name, 'allow');
    if (rule.path !== 'project') probe(rule.op, name === 'README.md' ? 'outside.txt' : 'README.md', 'deny');
  }
  if (shell) {
    if (commandMatch('Bash', tools.denied, true) || commandMatch(shell.command, tools.bash.deny, true) ||
        !commandMatch(shell.command, tools.bash.allow, false) || ['read-only', 'advisory-only'].includes(policy.identity.authorityLevel) ||
        (shell.command !== 'pwd' && policy.subprocessPolicy !== 'audit')) invalid('Clause ' + shell.position + '. ' + CONFLICT + ' Remove the command.');
    // Redirections are separate from the normalised command segment.
    // Deny them on the whole line so a command cannot add a file operation.
    add(tools.bash.deny, '*<*', '*>*');
    tools.bash.allow = [shell.command];
    summary.push('Allow only the normalised Bash segment "' + shell.command + '". Block redirections. Multiple matching segments can run.');
    probe('shell', shell.command, 'allow');
    probe('shell', shell.command + ' > outside.txt', 'deny');
    probe('shell', shell.command === 'pwd' ? 'git status' : 'pwd', 'deny');
  }
  if (rules.some(rule => rule.command)) summary.push('Command matching cannot control subprocess effects or equivalent commands.');
  if (policy.mode !== 'enforce') summary.push('Preview only. These ordinary denials would block in enforce mode. The current mode is unchanged.');
  summary.push('Applies to calls routed through Secvelope. It does not sandbox the process.');
  return { policy: loadPolicy(policy), summary, probes };
}

function compilePolicy(basePolicy, text) {
  if (!basePolicy || typeof basePolicy !== 'object' || Array.isArray(basePolicy)) invalid();
  try { return compile(basePolicy, parse(text)); }
  catch (error) {
    if (error?.code === 'POLICY_COMPILE_INVALID') throw error;
    invalid('The current policy cannot be compiled safely. Review it manually.');
  }
}

// Keep the model's vocabulary alongside the compiler. Only public definitions
// enter its prompt. The caller's actual policy and local grants stay here.
const FILE_POLICY = Object.freeze({
  read: 'dataAccess.readAllow limits Read to the requested scope',
  write: 'dataAccess.writeAllow limits ' + FILE_WRITERS.join(', ') + ' to the requested scope',
  'deny-read': 'dataAccess.readDeny blocks both reading and writing the target',
  'deny-write': 'dataAccess.writeDeny blocks edits only, leaving existing read rights unchanged',
});
function describeFilePolicy() {
  return [
    'Secvelope policy definition for routed file tools. One project policy applies to all connected agents:',
    ...Object.entries(FILE_POLICY).map(([op,meaning]) => op + ' = ' + meaning + '.'),
    'project covers the repository. A trailing / covers a folder recursively. Other paths are literal files.',
    'secrets is a deny target matching these names at any depth: ' + SECRET_NAMES.join(', ') + '.',
    'Use the word secrets as the target. Never expand it to patterns or inspect file contents.',
    'A denial overrides a grant. A narrower edit ban inside a writable folder is deny-write, not deny-read.',
    'One read scope and one write scope at most. A new grant replaces that scope. Denials accumulate.',
    'Permission to read does not authorize editing. For explicit read and write, return separate rules.',
    'Existing hard rules and scope limits remain in force. Preserve audit or enforce mode.',
    'File policies disable Bash, search, web and MCP tools. They do not control network routes or sandbox a process.',
    'No commands, tool calls, approval, policy replacement, invented permissions or clearing previous exclusions.',
  ].join('\n');
}
module.exports = { compilePolicy, FILE_POLICY, describeFilePolicy };
