// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Claude saves via a temporary sibling and rename. Permit those operations only
// in a disposable view. Never rename, create or unlink a host project file.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { O_NOFOLLOW, O_RDONLY, O_RDWR, O_NONBLOCK } = fs.constants;
const limit = 8 * 1024 * 1024;
const digest = data => crypto.createHash('sha256').update(data).digest('hex');
const refuse = () => { throw Error('Cannot verify the edit. Original project file was not updated.'); };

function withFile(file, flags, action) {
  if (fs.realpathSync.native(file) !== file) refuse();
  const fd = fs.openSync(file, flags | O_NOFOLLOW | O_NONBLOCK);
  try {
    const s = fs.fstatSync(fd, { bigint: true });
    if (!s.isFile() || s.nlink !== 1n || s.size > limit) refuse();
    const data = fs.readFileSync(fd);
    if (data.length > limit) refuse();
    return action(fd, s, data);
  } finally {
    fs.closeSync(fd);
  }
}
function replaceBytes(fd, data) {
  let pos = 0;
  while (pos < data.length) {
    const count = fs.writeSync(fd, data, pos, data.length - pos, pos);
    if (!count) throw Error('Short project write');
    pos += count;
  }
  fs.ftruncateSync(fd, pos);
  fs.fsyncSync(fd);
}

// Bind the post-tool result to the exact approved text operation. Reject
// ambiguous replacements, binary files, and any unrelated change to the copy.
function expectedEdit(tool, input, bytes) {
  const text = bytes.toString('utf8');
  if (!Buffer.from(text).equals(bytes) || text.includes('\0')) refuse();
  if (tool === 'Write' && typeof input.content === 'string') return Buffer.from(input.content);
  const {old_string: from, new_string: to, replace_all: all = false} = input;
  if (tool !== 'Edit' || !from || typeof from !== 'string' || typeof to !== 'string' ||
      typeof all !== 'boolean' || !text.includes(from)) refuse();
  const parts = text.split(from);
  if ((!all && parts.length !== 2) || bytes.length + (parts.length - 1) *
      (Buffer.byteLength(to) - Buffer.byteLength(from)) > limit) refuse();
  return Buffer.from(parts.join(to));
}

function editWorkspace(root, dir) {
  const view = path.join(dir, 'project');
  fs.mkdirSync(view, { mode: 0o700 });
  const targets = new Map(), pending = new Map();
  let total = 0;
  function stage(file, kind) {
    const copy = view + file.slice(root.length);
    if (kind === 'l') {
      fs.mkdirSync(copy, {recursive: true, mode: 0o700});
    } else if (kind !== 'w') {
      fs.mkdirSync(path.dirname(copy), {recursive: true, mode: 0o700});
      withFile(file, O_RDONLY, (_, s, bytes) => {
        total += bytes.length;
        if (total > 128 * 1024 * 1024) throw Error('Project exceeds the protected workspace budget.');
        fs.writeFileSync(copy, bytes, { flag: 'wx', mode: 0o600 });
        if (kind === 'b') targets.set(file, {copy, ino: s.ino, dev: s.dev, hash: digest(bytes)});
      });
    }
    return copy;
  }
  function binding(payload) {
    const {session_id, tool_use_id, tool_name, tool_input} = payload;
    if (!session_id || !tool_use_id || typeof session_id !== 'string' || typeof tool_use_id !== 'string' ||
        typeof tool_input?.file_path !== 'string') refuse();
    const file = path.resolve(root, tool_input.file_path);
    return {file, key: JSON.stringify([session_id,tool_use_id,tool_name,file])};
  }
  function prepare(payload) {
    if (!['Edit','Write'].includes(payload.tool_name)) return;
    const {file, key} = binding(payload);
    const target = targets.get(file);
    // New paths have no creation grant in the view or any route back to the host.
    if (!target) return;
    if (pending.has(key) || pending.size >= 64) refuse();
    const expected = withFile(target.copy, O_RDONLY, (_, s, bytes) => {
      if (target.hash !== digest(bytes)) refuse();
      const next = expectedEdit(payload.tool_name, payload.tool_input, bytes);
      if (next.length > limit || next.includes(0)) refuse();
      return digest(next);
    });
    pending.set(key, {before:target.hash, expected});
  }
  function complete(payload) {
    const {file, key} = binding(payload);
    const target = targets.get(file), permit = pending.get(key);
    pending.delete(key);
    if (!target || !permit || permit.before !== target.hash) refuse();
    const next = withFile(target.copy, O_RDONLY, (_, s, bytes) => bytes);
    if (digest(next) !== permit.expected) refuse();
    withFile(file, O_RDWR, (fd, s, prior) => {
      if (target.ino !== s.ino || target.dev !== s.dev || digest(prior) !== permit.before) refuse();
      try {
        replaceBytes(fd, next);
      } catch (err) {
        replaceBytes(fd, prior);
        throw err;
      }
      target.hash = permit.expected;
    });
  }
  function failed(payload) {
    if (!['Read','Edit','Write'].includes(payload.tool_name)) return '';
    if (payload.tool_name !== 'Read') pending.delete(binding(payload).key);
    // An OS error is not proof of which layer denied the action. Never forward
    // paths, tool arguments or untrusted error text as instructions to the model.
    if (payload.is_interrupt || typeof payload.error !== 'string') return '';
    const code = /^(?:Error: )?(EPERM|EACCES)\b/.exec(payload.error)?.[1];
    if (!code) return '';
    const action = payload.tool_name === 'Read' ? 'read' : 'save';
    const scope = action === 'save'
      ? 'This Mac preview can update permitted existing text files only. A policy change alone cannot enable new files.'
      : 'The protected workspace includes only files available at launch under the read policy.';
    const message = 'Secvelope · The operating system refused the ' + action + ' (' + code + '). ' + scope +
      ' Check Trust View for a matching denial.';
    const guidance = 'Tell the user what failed. Keep the original error. Do not retry, work around the denial or change settings. ' +
      'Continue independent permitted work. If this step is essential, ask whether the user wants to review the active policy ' +
      'with secvelope policy explain in their own terminal. Do not assume that the policy caused this error.';
    return JSON.stringify({
      systemMessage: message,
      hookSpecificOutput: {hookEventName: 'PostToolUseFailure', additionalContext: message + ' ' + guidance}
    }) + '\n';
  }
  return { view, stage, prepare, complete, failed };
}
module.exports = { editWorkspace };
