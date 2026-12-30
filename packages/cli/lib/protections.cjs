// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Show the exact configured values, including exceptions and explicit grants.
// Encoding each value also keeps terminal control characters out of the display.
function describe({ source, template, policy, changedOutsideCli }) {
  const starter = source === 'starter';
  const lines = [
    starter ? 'Starter rules · ' + template : 'Project rules',
    'Mode  ' + policy.mode,
    starter ? 'Before project-specific grants or edits.' : 'These rules apply to requests routed through Secvelope.',
  ];
  if (changedOutsideCli) lines.push('Warning: the policy differs from the last accepted version.');
  if (policy.mode !== 'enforce') lines.push('Ordinary denials are not enforced in this mode.');
  lines.push('Process isolation requires secvelope run. The offline preview restricts files and system calls.',
    'Tool and content rules are separate from kernel enforcement. Use secvelope doctor to check this host.');
  const titles = new Map([
    ['dataAccess', 'File access'], ['toolActions', 'Tools and commands'],
    ['unknownTools', 'Unknown tools'], ['subprocessPolicy', 'Subprocesses'],
    ['contentGuardrails', 'Content checks'], ['hard', 'Non-overridable rules'],
    ['identity', 'Identity']
  ]);
  function show(name, value, indent) {
    const pad = ' '.repeat(indent);
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      lines.push(pad + name);
      for (const [key, child] of Object.entries(value)) show(JSON.stringify(key), child, indent + 2);
    } else if (Array.isArray(value)) {
      lines.push(pad + name + ' (' + value.length + ')');
      for (const item of value) lines.push(pad + '  ' + JSON.stringify(item));
    } else lines.push(pad + name + '  ' + JSON.stringify(value));
  }
  const sections = new Map(Object.entries(policy));
  for (const [field, title] of titles) {
    if (!sections.has(field)) continue;
    lines.push('');
    show(title, sections.get(field), 0);
  }
  return lines.join('\n');
}
module.exports = { describe };
