// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Defaults for sessions where the tool hook is the only layer. The hook checks
// a command, not what the command then does, so nothing here may run project
// code: a test or build the agent wrote could open a file the policy denies.
// Under a kernel sandbox, daily-developer can allow those commands safely.
const { dailyDeveloper } = require('./daily-developer.cjs');
// Each entry can execute, or quote in a compiler error, a file the agent wrote.
const RUNS_PROJECT_CODE = /^(?:node --test|npm test|npm run |python3 -m pytest|pytest|go |cargo )/;
const LIMITS = 'Commands that run project code are denied, because the hook cannot see what they open. Run tests yourself or with secvelope run. Content guardrails are on: local checks screen tool inputs for listed unsafe content, prompt injection and personal data in outbound requests. Tool outputs are not scanned.';
const READ_ONLY = ['docker ps', 'git log --oneline -10', 'git log --oneline -20', 'git show --stat', 'git branch'];
const DIRS = ['src', 'lib', 'app', 'components', 'pages', 'test', 'tests', '__tests__', 'spec', 'docs'];
// Codex has no file-read tool. It reads and searches through the shell. Both
// defaults carry these, because agents in one project share its policy.
const SHELL_READS = [...DIRS.flatMap(dir => ['rg -n * ' + dir, 'rg -n * ' + dir + '/*', 'sed -n * ' + dir + '/*',
  'head -n * ' + dir + '/*', 'tail -n * ' + dir + '/*', 'nl -ba ' + dir + '/*', 'wc -l ' + dir + '/*']), 'sed -n * README.md', 'sed -n * package.json'];

function hookBase(input) {
  const policy = dailyDeveloper(input);
  const bash = policy.toolActions.bash;
  bash.allow = [...bash.allow.filter(command => !RUNS_PROJECT_CODE.test(command)), ...READ_ONLY, ...SHELL_READS];
  return policy;
}
function claudeDefault(input) {
  const policy = hookBase(input), tools = policy.toolActions;
  policy.version = 'claude-default@1';
  policy.description = 'Claude Code with tool checks and no sandbox. Read project files and edit source, tests and docs. ' + LIMITS;
  // Subagent tool calls reach the same hook, so delegation adds no access.
  tools.denied = tools.denied.filter(name => name !== 'Agent' && name !== 'Task*');
  tools.allowed.push('Agent', 'Task');
  return policy;
}
function codexDefault(input) {
  const policy = hookBase(input), tools = policy.toolActions;
  policy.version = 'codex-default@1';
  policy.agentId = 'codex';
  policy.description = 'Codex with tool checks and no Secvelope sandbox. Read project files with shell commands and edit source, tests and docs with patches. ' + LIMITS;
  tools.allowed = ['Read', 'Write', 'Edit', 'Bash'];
  return policy;
}
module.exports = { claudeDefault, codexDefault };
