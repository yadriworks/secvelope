// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { compileRules } = require('./kernel-compile.cjs');

function literal(name) {
  if (!path.isAbsolute(name) || path.normalize(name) !== name || /[\x00-\x1f\x7f]/.test(name))
    throw Error('Noncanonical sandbox path');
  return '(literal ' + JSON.stringify(name) + ')';
}
function tree(name) {
  return literal(name).replace('(literal ', '(subpath ');
}
function saveRule(file) {
  // The destination and its temporary siblings exist only in the private copy.
  // Escape the full path. Do not grant write access to the enclosing directory.
  if (/["\\]/.test(file)) throw Error('Unsupported editable path in Mac preview.');
  const escaped = file.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const temp = '(regex #"^' + escaped + '[.]tmp[.][0-9]+[.][a-f0-9]+$")';
  return '(allow file-write-data file-write-create file-write-unlink file-write-mode ' +
    literal(file) + ' ' + temp + ')';
}
function projectGrants(root, policy, workspace) {
  if (policy.mode !== 'enforce' || policy.agentId !== 'claude-code' || policy.dataAccess.allowCreate)
    throw Error('Use an accepted Claude Code policy in enforce mode with existing-file writes only.');
  const compiled = compileRules(root, policy, { allowCreation: false, isolateClaude: true, literalListings: true });
  if (compiled.symlinks) throw Error('The macOS preview requires a project without symbolic links.');
  const grants = [];
  for (const rule of compiled.rules) {
    const [kind, dest] = rule.split('\t');
    if (!/^\/workspace(?:\/|$)/.test(dest) || !['r', 'w', 'b', 'l'].includes(kind))
      throw Error('Unsupported or compacted file rule. Select a smaller project.');
    const file = root + dest.slice('/workspace'.length);
    if (fs.realpathSync.native(file) !== file || (file !== root && !file.startsWith(root + '/')))
      throw Error('Project changed during compilation.');
    const stat = fs.lstatSync(file);
    if (kind === 'l' ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)
      throw Error('The macOS preview requires single-link regular files.');
    if (workspace) {
      const copy = workspace.stage(file, kind);
      if (kind !== 'w') grants.push('(allow file-read-data ' + literal(copy) + ')');
      if (kind === 'b') grants.push(saveRule(copy));
      continue;
    }
    if (kind !== 'w') grants.push('(allow file-read-data ' + literal(file) + ')');
    if (kind === 'b' || kind === 'w') grants.push('(allow file-write-data ' + literal(file) + ')');
  }
  return grants;
}
function profile({ root, grants, executable, node, hook, settings, config, home, tty, marker, ports }) {
  if (!/^sv-[0-9a-f]{32}$/.test(marker) || ports.some((n) => !Number.isInteger(n) || n < 1024 || n > 65535))
    throw Error('Invalid session binding');
  if (
    [home, hook, settings, config, node, executable].some((x) => x === root || x.startsWith(root + '/')) ||
    root.startsWith(home + '/')
  )
    throw Error('Runtime and project must be separate.');
  const tools = [...new Set([executable, node, '/bin/sh', '/bin/bash'])].map(literal).join(' ');
  const lines = [
    '(version 1)',
    '(deny default (with message "' + marker + '"))',
    '(import "system.sb")',
    '(allow sysctl-read process-fork file-read-metadata)',
    '(allow signal (target self))',
    '(allow process-exec file-map-executable file-read* ' + tools + ')',
    '(allow file-read-data ' + [hook, settings, config].map(literal).join(' ') + ')',
    '(allow file-read* (subpath "/private/etc/ssl") (literal "/opt/homebrew/etc/openssl@3/openssl.cnf") (literal "/opt/homebrew/etc/ca-certificates/cert.pem") (literal "/private/etc/hosts") (literal "/private/etc/passwd") (literal "/dev/urandom") (literal "/dev/random"))',
    ...process.report
      .getReport()
      .sharedObjects.filter((file) => file.startsWith('/opt/homebrew/Cellar/') && file.endsWith('.dylib'))
      .map((file) => '(allow file-read* file-map-executable ' + literal(file) + ')'),
    '(allow file-read* file-write* ' + tree(home) + ')',
    '(allow file-read* file-write-data file-ioctl (literal "/dev/null") (literal "/dev/tty")' +
      (tty && /^\/dev\/ttys[0-9]+$/.test(tty) ? ' ' + literal(tty) : '') +
      ')',
    '(allow mach-lookup (global-name "com.apple.trustd.agent") (global-name "com.apple.system.logger"))',
    ...ports.map((p) => '(allow network-outbound (remote ip "localhost:' + p + '"))'),
    ...grants
  ];
  const source = lines.join('\n');
  if (Buffer.byteLength(source) > 90000) throw Error('Project exceeds the macOS profile budget.');
  return source;
}
module.exports = { literal, projectGrants, profile };
