// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Start with a freshly parsed Claude policy to retain the built-in denies,
// hard rules and local content checks. Do not add external temp grants.
function dailyDeveloper(policy) {
  policy.version = 'daily-developer@1';
  policy.description = 'Daily development in a trusted checkout. Read project files and edit source, tests and docs. Use approved local verification commands and documentation sites. Keep private data, automation and release actions out of scope. A sandbox may impose further restrictions. Content guardrails are on: local checks screen tool inputs for listed unsafe content, prompt injection and personal data in outbound requests. Tool outputs are not scanned.';
  const files = policy.dataAccess;
  files.readDeny.push('**/.env.*', '**/secrets/**', '**/credentials/**', '**/secret.*',
    '**/secrets.*', '**/credentials.*', '**/customer-data/**', '**/production/**', '**/.git/**',
    '**/.claude/**', '**/.codex/**', '**/.mcp.json', '**/node_modules/**');
  files.writeAllow = ['src/**', 'lib/**', 'app/**', 'components/**', 'pages/**', 'public/**',
    'test/**', 'tests/**', '__tests__/**', 'spec/**', 'docs/**', 'README.md', 'CHANGELOG.md',
    'index.js', 'index.ts', 'main.py', 'main.go'];
  files.writeDeny.push('**/.github/**', '**/.gitlab/**', '**/.vscode/**', '**/generated/**',
    '**/package.json', '**/package-lock.json', '**/pnpm-lock.yaml', '**/yarn.lock',
    '**/AGENTS.md', '**/CLAUDE.md', '**/Dockerfile', '**/Makefile');
  // Creation in the hook is distinct from permission to create an arbitrary
  // filename in the kernel. Keep the latter off for protected agent sessions.
  files.allowCreate = false;
  const tools = policy.toolActions;
  tools.allowed = ['Read', 'Write', 'Edit', 'MultiEdit', 'Glob', 'Grep', 'LSP', 'Bash',
    'WebFetch', 'TodoWrite', 'AskUserQuestion', 'EnterPlanMode', 'ExitPlanMode'];
  tools.denied.push('WebSearch', 'Agent', 'Task*', 'Skill', 'NotebookEdit', 'EnterWorktree', 'ExitWorktree');
  policy.unknownTools = 'deny';
  // Match individual commands. Do not grant an open-ended shell, package
  // runner or arbitrary script arguments. Repository scripts must be trusted.
  const sourceDirs = ['src', 'lib', 'app', 'components', 'pages', 'test', 'tests', '__tests__', 'spec', 'docs'];
  tools.bash.allow = [
    'cat package.json', 'cat README.md', 'tail -10', 'tail -20', 'tail -50',
    'git status -s', 'git branch --show-current', 'git log -1', 'git diff --name-only',
    ...sourceDirs.flatMap(dir => ['ls ' + dir, 'ls ' + dir + '/', 'cat ' + dir + '/*',
      'grep -n * ' + dir + '/*', 'git diff -- ' + dir + '/*']),
    'pwd', 'ls', 'ls -a', 'ls -la', 'git status', 'git status --short', 'git diff',
    'git diff --stat', 'git diff --check', 'git diff --cached', 'git log --oneline -5',
    'node --version', 'node --test', 'npm --version', 'npm ci --ignore-scripts',
    'npm test', 'npm run test', 'npm run lint', 'npm run typecheck', 'npm run build',
    'python3 -m pytest', 'python3 -m pytest -q', 'pytest', 'pytest -q',
    'go test ./...', 'go vet ./...', 'go build ./...', 'cargo test', 'cargo check'
  ];
  tools.api.allow = ['nodejs.org', 'docs.npmjs.com', 'developer.mozilla.org',
    'www.typescriptlang.org', 'docs.python.org', 'go.dev', 'pkg.go.dev', 'doc.rust-lang.org']
    .map(host => 'https://' + host + '/*');
  tools.api.allowedMethods = ['GET', 'HEAD'];
  return policy;
}
module.exports = { dailyDeveloper };
