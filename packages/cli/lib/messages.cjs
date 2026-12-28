// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Every refusal code the CLI can print that is not a kernel code, with a sentence a person can act on.
// Kernel codes live in kernel-messages.cjs. test/messages.test.js fails when a thrown code has no entry here.
const { describeKernelError } = require('./kernel-messages.cjs');
const { UNSAFE } = require('./render-safe.cjs');
// A project's folder as a message names it: JSON-quoted after a cap of 512 characters, or null when absent.
function shownFolder(value) { return typeof value === 'string' && value ? JSON.stringify(value.slice(0, 512)) : null; }
function movedMessage(recorded, current) {
  return `This project's Secvelope state was set up for ${recorded}, but it is now opened at ${current}: the folder was moved, renamed or copied, or is reached through another path, so every call is denied.`;
}
function movedNext(where) {
  return `If you moved or renamed this folder yourself, run secvelope relocate ${where}. If it is a copy, or it came from somewhere else (an archive, another machine or disk), move its .secvelope folder out of the project and run secvelope init for a new history. secvelope verify still checks the signed history from either path.`;
}
function copiedMessage(current, recorded) {
  return `${current} holds a copy of the Secvelope state of ${recorded}, which still uses the same signed history (or could not be checked); two folders cannot share one history.`;
}
function copiedNext(recorded) {
  return `To keep this folder, move its .secvelope folder out of the project (not to another name inside it) and run secvelope init here for a new history. If ${recorded} is the copy you no longer use, move its .secvelope out first, then run secvelope relocate again.`;
}
function mismatchMessage(hookProject, sessionDir) {
  return `The Claude Code hook in this folder belongs to the Secvelope project at ${hookProject}, but Claude Code is running in ${sessionDir}, so the call was blocked.`;
}
function mismatchNext(sessionDir) {
  return `Run secvelope relocate in ${sessionDir}; it rebinds a moved project or explains how to give a copied one its own history.`;
}
// The E_LOOSEN_NEEDS_HUMAN sentence for one refusal reason (lib/presence.cjs). Names shown are only
// the command as Secvelope spelled it, a variable name (or NAME=value for an editor's variable) or a
// process name, each capped and quoted.
const LOOSEN_REASONS = new Map([
  ['not-a-terminal', 'its standard input or output is not a terminal, as when an agent, a script or a pipe runs it'],
  ['agent-environment', 'the environment holds MARKER, a variable a coding agent sets for the commands it runs'],
  ['editor-terminal', 'the environment holds MARKER, which EDITOR sets in its own terminal panel, where its coding agent also runs commands, so Secvelope cannot tell you from the agent there'],
  ['agent-ancestor', 'it was started from inside AGENT (process PID), a coding agent'],
  ['ancestry-unreadable', 'Secvelope could not read the processes that started it, so it cannot tell a person from an agent'],
  ['platform-unsupported', 'Secvelope cannot read the processes that started it on this platform, so it cannot tell a person from an agent'],
  ['no-terminal-device', 'the terminal could not be opened to ask for the confirmation phrase'],
  ['phrase-mismatch', 'the confirmation phrase typed did not match the one shown'],
]);
// editor-terminal when the editor was found among the parent processes (detail.host) instead of in the environment.
const EDITOR_HOST = 'it was started from inside HOST (process PID), a process of EDITOR, where its coding agent also runs commands, so Secvelope cannot tell you from the agent there';
// Where to run the command instead of an editor's panel: the x line's last sentence and the next: line.
// Over ssh when the session came in over ssh (detail.remote: VS Code Remote-SSH runs its panel on the
// remote host, which a terminal on the person's own machine reaches only through ssh); otherwise a
// terminal window on this machine, with Terminal.app as the example on macOS only (detail.platform).
function editorElsewhere(detail, editor) {
  if (detail.remote === true) return { run: `Run it over ssh from a terminal outside ${editor}`, next: `Open a terminal window outside ${editor}, connect with ssh to the machine this project is on, and run the same command there yourself.` };
  if (detail.platform === 'darwin') return { run: `Run it from a terminal outside ${editor}, for example Terminal.app`, next: `Open a terminal window outside ${editor} (for example Terminal.app) and run the same command there yourself.` };
  return { run: `Run it from a terminal window outside ${editor}`, next: `Open a terminal window outside ${editor} and run the same command there yourself.` };
}
// A name comes from the environment or from ps: control, C1, bidirectional and line-break characters are dropped.
function quoted(value) { return JSON.stringify(String(value).replace(UNSAFE, '').slice(0, 80)); }
function loosenMessage(detail, message, next) {
  const why = detail.reason === 'editor-terminal' && typeof detail.host === 'string' ? EDITOR_HOST : LOOSEN_REASONS.get(detail.reason);
  if (!why) return { message, next };
  const what = typeof detail.command === 'string' && detail.command ? `secvelope ${detail.command.replace(/[^A-Za-z0-9 ._-]/g, '').slice(0, 80)}` : 'This command';
  const editor = typeof detail.editor === 'string' ? detail.editor.replace(/[^A-Za-z0-9 ._-]/g, '').slice(0, 40) : 'the editor';
  // One pass, so a substituted value (a marker such as CURSOR_AGENT) is never itself rewritten.
  const values = new Map([['MARKER', quoted(detail.marker)], ['EDITOR', editor], ['AGENT', quoted(detail.agent)], ['HOST', quoted(detail.host)],
    ['PID', Number.isSafeInteger(detail.pid) ? String(detail.pid) : 'unknown']]);
  const reason = why.replace(/\b(MARKER|EDITOR|AGENT|HOST|PID)\b/g, name => values.get(name));
  const elsewhere = detail.reason === 'editor-terminal' ? editorElsewhere(detail, editor) : null;
  const effect = ['policy apply','workflow confirm','workflow enforce'].includes(detail.command) ? 'changes' : 'loosens';
  const text = `${what} ${effect} the project's policy, so it runs only for a person typing at a terminal; ${reason}${elsewhere ? `. ${elsewhere.run}` : ''}. Nothing was changed.`;
  if (detail.reason === 'phrase-mismatch') return { message: text, next: 'Run the same command again and type the phrase exactly as it is shown.' };
  if (elsewhere) return { message: text, next: elsewhere.next };
  if (detail.reason === 'agent-environment') return { message: text, next: `Ask the person who owns this project to run the same command themselves, in a terminal window that no coding agent started (if they set ${quoted(detail.marker)} in their own shell, without it).` };
  return { message: text, next };
}
const MESSAGES = new Map([
  // Command line and CLI-local state (bin/secvelope.cjs, lib/events.cjs)
  ['E_CODEX_HOOK_EXISTS', ['.codex/hooks.json already exists. No changes made.','Review the existing hooks and add the Secvelope entry manually. See docs/agent-launch.md.']],
  ['E_CODEX_HOOK_INSTALL', ['Cannot install the Codex hook.','Use a writable project with a real .codex directory and a POSIX shell.']],
  ['E_HOOK_POLICY', ['The host hook requires an accepted coding policy in enforce mode.', 'Run secvelope policy check and review the project mode with secvelope status.']],
  ['E_HOOK_UNAVAILABLE', ['The host tool hook is missing, disabled, stale or failed its self-test.', 'Run secvelope init in this project and check the hook with secvelope status.']],
  ['E_CLAUDE_START', ['Claude Code could not start.', 'Install Claude Code and check that claude is on PATH.']],
  ['E_USAGE', ['The command line is not in a form Secvelope accepts.', 'Run secvelope --help for the commands and their options.']],
  ['E_UNKNOWN_COMMAND', ['That is not a Secvelope command.', 'Run secvelope --help to list the commands.']],
  ['E_INPUT_LIMIT', ['The credential given on stdin is larger than 8 KiB.', 'Pipe only the API credential into --token-stdin, with nothing else.']],
  ['E_INPUT_ENCODING', ['The credential given on stdin, or the connection file .secvelope/remote.json, is not valid UTF-8 text.', 'Pipe only the API credential into --token-stdin; if the connection file is damaged, remove .secvelope/remote.json and run secvelope connect again.']],
  ['E_STATE', ['A private Secvelope file (.secvelope/remote.json or .secvelope/service.log) or the directory holding it is not owned by you with private permissions, or is not valid.', 'Remove the file the message names and repeat the step that creates it: secvelope connect for remote.json, secvelope init for service.log.']],
  ['E_STATE_CONFLICT', ['Another Secvelope command changed the same file at the same moment; nothing was overwritten.', 'Retry the command.']],
  ['E_SERVICE_START', ['The local Secvelope service did not become ready in time.', 'Read .secvelope/service.log for the reason, then run secvelope init again.']],
  ['E_SERVICE_STOP', ['The local Secvelope service is still finishing its pending work.', 'Wait a few seconds, then run secvelope stop again.']],
  ['E_CREDENTIAL', ['No agent credential was supplied.', 'Pipe it into --token-stdin, or export it as SECVELOPE_TOKEN (or the variable named with --token-env).']],
  ['E_DISCONNECT_TERMINAL', ['secvelope disconnect stops uploading this project\'s decisions, so it runs only from an interactive terminal, not from an agent or a script.', 'Run secvelope disconnect yourself in a terminal.']],
  ['E_AUDIT_MODE', ['The policy is in audit mode; secvelope run launches only in enforce mode.', 'Run secvelope enforce, then run the command again.']],
  // secvelope allow RECEIPT (lib/allow.cjs). lib/allow.cjs fills in the receipt and the rule where it knows them.
  ['E_ALLOW_RECEIPT_INVALID', ['secvelope allow needs a receipt id: 8 to 64 hex characters, as shown after "receipt" in a denial or in secvelope observe.', 'Run secvelope allow RECEIPT with the id from the denial, for example secvelope allow 3f9a01bc.']],
  ['SECVELOPE_APPROVAL_INVALID', ['The approval id is not valid: an approval id looks like apr- followed by 12 hex characters.', 'Copy the approval id from the approval-required answer of secvelope check, then run secvelope approve APPROVAL_ID.']],
  ['SECVELOPE_APPROVAL_NOT_FOUND', ['No pending approval with that id is recorded in this project.', 'Run the call again through secvelope check to get a new approval id, then approve it before it expires.']],
  ['SECVELOPE_APPROVAL_EXPIRED', ['That approval request has expired, so it can no longer be approved.', 'Run the call again through secvelope check to get a new approval id.']],
  ['SECVELOPE_APPROVAL_CONSUMED', ['That approval was already used: an approval token works once.', 'Run the call again through secvelope check to get a new approval id.']],
  ['RECEIPT_KEYS_MISSING', ['No receipt signing keys were found for this project.', 'Check the project and SECVELOPE_KEY_DIR, or run secvelope init to create the signing keys.']],
  ['E_RETENTION_INVALID', ['A retention limit is not valid: it must be a non-negative number.', 'Pass a non-negative number, for example secvelope retention prune --max-age-days 30 --dry-run.']],
  ['E_RETENTION_ARCHIVE', ['The archive destination cannot be used: it must be a directory owned by you, outside the project folder.', 'Choose an existing directory outside the project that you own, for example secvelope retention prune --archive-sealed --archive-dir ../secvelope-archives.']],
  ['E_NODE_VERSION', ['This Node.js version is older than the minimum Secvelope supports (Node.js 22.14.0; Node 20 is end-of-life).', 'Upgrade to Node.js 22.14.0 or newer (LTS) and retry.']],
  ['E_ALLOW_NOT_FOUND', ['No denial with that receipt is in this project\'s denial journal (it keeps the last 7 days).', 'Check the id in the denial text or in secvelope observe; a call denied longer ago has to be denied again before it can be allowed.']],
  ['E_ALLOW_AMBIGUOUS', ['More than one denial has a receipt starting with that id.', 'Give more of the receipt id; secvelope observe shows it.']],
  ['E_ALLOW_RECEIPT_MISMATCH', ['The denial journal does not match the signed receipt for that call, so nothing was changed.', 'Run secvelope verify; if the receipts verify, let the call be denied again and use the new receipt id.']],
  ['E_ALLOW_NEVER_WIDEN', ['That call was denied by a rule secvelope allow never widens: secret-file, content-guardrail, self-protection and Secvelope profile rules stay as they are.', 'If the agent really needs this, do the step yourself; to change such a rule anyway, edit .secvelope/policy.json and run secvelope policy accept, which shows what changed.']],
  ['E_ALLOW_REFUSAL', ['Secvelope could not read that call, so no rule decided it and no rule can allow it.', 'Ask for the same step in a simpler form; secvelope allow RECEIPT names the form that passes.']],
  ['E_ALLOW_NO_NARROW_RULE', ['No narrow rule can allow that call, so nothing was changed.', 'If the agent really needs this, do the step yourself, or edit .secvelope/policy.json and run secvelope policy accept, which shows what changed.']],
  ['E_ALLOW_REPLAY_REGRESSION', ['The change would let a shipped attack probe through, so it was not made.', 'Do the step yourself, or write a narrower rule into .secvelope/policy.json and run secvelope policy test --owasp before secvelope policy accept.']],
  ['E_ALLOW_NOT_EXACT', ['Removing that deny rule would let through more than this one call, so nothing was changed.', 'If the agent really needs this, do the step yourself, or edit .secvelope/policy.json and run secvelope policy accept, which shows what changed.']],
  ['E_ALLOW_GATE_REFUSED', ['The changed policy would not load in the gate, and every call would then fail closed, so nothing was changed.', 'Do the step yourself, or edit .secvelope/policy.json and run secvelope policy accept, which shows what changed.']],
  ['E_SECVELOPE', ['Secvelope stopped on an unexpected internal error.', 'Retry once; if it happens again, report the command you ran.']],
  ['E_EVENTS_TARGET_INVALID', ['--events must be a filesystem path, - for stderr, or otlp:URL.', 'For example --events run.ndjson, --events - or --events otlp:https://collector.example/v1/logs; --no-events turns the stream off.']],
  ['E_RUN_NOT_FOUND', ['No kernel run or gate session matches that id.', 'List them with secvelope runs.']],
  ['E_RUN_ID_AMBIGUOUS', ['More than one kernel run shares that id prefix.', 'Give more of the run id; secvelope runs lists the full ids.']],
  // lib/presence.cjs: a command that loosens the policy runs only for a person at a terminal. The detail
  // { command, reason, marker, agent, editor, host, pid, platform, remote } picks the sentence; the next step
  // never names a command to run, since an agent that tried may read it.
  ['E_LOOSEN_NEEDS_HUMAN', ['This command loosens the project\'s policy, so it runs only for a person typing at a terminal, not for a coding agent, a script or a pipe; nothing was changed.', 'Ask the person who owns this project to run the same command themselves, in a terminal window that no coding agent started.']],
  ['E_POLICY_ACCEPT_TERMINAL', ['secvelope policy accept records a reviewed policy, so it runs only from an interactive terminal, not from an agent or a script.', 'Review .secvelope/policy.json, then run secvelope policy accept yourself in a terminal.']],
  // secvelope remove and receipt lookup (bin/secvelope.cjs, lib/receipts.cjs)
  ['E_REMOVE_TERMINAL', ['secvelope remove takes Secvelope off this project, so it runs only from an interactive terminal (stdin and stdout), not from an agent or a script.', 'Run secvelope remove yourself in a terminal.']],
  ['E_REMOVE_CONFIRM', ['The folder name typed did not match this project, so nothing was removed or deleted.', 'Run secvelope remove --purge again and type the project folder name exactly, or run secvelope remove to keep .secvelope.']],
  ['E_REMOVE_ARCHIVE', ['The receipt archive could not be written or did not verify, so .secvelope was not deleted.', 'Check free disk space, that tar is installed and that ~/.secvelope/archive is a folder you own, then run secvelope remove --purge again; .secvelope is unchanged.']],
  ['E_REMOVE_SERVICE', ['The local Secvelope service for this project could not be stopped, so .secvelope was not deleted.', 'Run secvelope stop, then run secvelope remove --purge again.']],
  ['E_PROTECTED_LAUNCH', ['Claude Code could not start with the required kernel and hook checks.', 'Run secvelope status and check the platform requirements in docs/agent-launch.md.']],
  ['E_KERNEL_RECEIPT_INPUT', ['The kernel event does not have the required receipt fields.', 'Check the event type, run identifier and confinement report before recording it.']],
  ['E_KERNEL_RECEIPT_UNSUPPORTED', ['This receipt store cannot record the requested kernel event.', 'Check the store format and use a compatible receipt writer.']],
  ['E_KERNEL_RECEIPT_NOT_COMMITTED', ['The kernel event could not be committed to the local receipt store.', 'Verify the receipt store and confirm the last recorded event before retrying.']],
  ['E_RECEIPT_ID', ['A receipt id is 8 to 64 hexadecimal characters (the receipt shown in a deny message, or more of it).', 'Copy the receipt id from the deny message (receipt 1a2b3c4d).']],
  ['E_RECEIPT_NOT_FOUND', ['No signed receipt in this project starts with that id.', 'Check the id and the project (--project DIR); a deny message shows the first 8 characters of its receipt.']],
  ['E_RECEIPT_AMBIGUOUS', ['More than one signed receipt starts with that id.', 'Give more characters of the receipt id.']],
  ['E_OBSERVE_ID_AMBIGUOUS', ['More than one run or gate session matches that id prefix.', 'Give more of the id; secvelope runs lists the full ids.']],
  // secvelope mcp protect | unprotect | list (lib/mcp-config.cjs, lib/mcp-keychain.cjs)
  // secvelope policy export --sentinel (lib/sentinel-export.cjs)
  ['SECVELOPE_EXPORT_POLICY_NOT_ACCEPTED', ['The policy file .secvelope/policy.json is not the one the secvelope CLI last wrote or a person accepted, so it is not exported.', 'Review .secvelope/policy.json, then run secvelope policy accept in a terminal, and export again.']],
  ['SECVELOPE_EXPORT_AGENT_ID_INVALID', ['The agentId is not one Sentinel accepts: 2 to 64 letters, digits and hyphens, starting and ending with a letter or digit.', 'Give one with --agent-id ID, for example --agent-id claude-code.']],
  ['SECVELOPE_EXPORT_ENVIRONMENT_INVALID', ['An --environment value must be 1 to 63 letters, digits, dots, underscores or hyphens.', 'Use the environment the Sentinel server runs with: development when it sets none, local on the local stack.']],
  ['SECVELOPE_EXPORT_OUT_UNSAFE', ['The --out path is a symbolic link or not a regular file, so it was not followed or overwritten.', 'Give --out a new file name or a regular file you own.']],
  ['SECVELOPE_EXPORT_OUT_UNWRITABLE', ['The --out file could not be written.', 'Check the folder exists and is writable, or give --out another file.']],
  ['SECVELOPE_MCP_PLATFORM', ['secvelope mcp protect keeps MCP secrets in the macOS Keychain, and this machine is not a Mac, so nothing was changed.', 'Run secvelope mcp protect on macOS; on this machine the servers stay direct (secvelope mcp list shows them).']],
  ['SECVELOPE_MCP_NAME_INVALID', ['That is not an MCP server name Secvelope can protect: a name is letters, digits, _ and -, at most 64, starting with a letter or digit.', 'Run secvelope mcp list for the server names, then give one of them.']],
  ['SECVELOPE_MCP_SERVER_UNKNOWN', ['No MCP server of that name is configured for this project (in .mcp.json, your user configuration or this project\'s local configuration).', 'Run secvelope mcp list for the configured servers.']],
  ['SECVELOPE_MCP_NOT_PROTECTED', ['That MCP server is not protected: this project has no record of it in .secvelope/mcp.', 'Run secvelope mcp list to see which servers are protected.']],
  ['SECVELOPE_MCP_NOT_INITIALIZED', ['This project has no Secvelope state yet, so there is no gateway to route MCP servers through.', 'Run secvelope init here first, then secvelope mcp protect again.']],
  ['SECVELOPE_MCP_BINARY_IN_PROJECT', ['Secvelope is installed inside this project, so the agent could edit the gateway its MCP servers would be routed through.', 'Install Secvelope outside the project (npm install --global), then run secvelope mcp protect again.']],
  ['SECVELOPE_MCP_CONFIRM_NEEDED', ['secvelope mcp protect --all asks once before it changes your MCP configuration, and there is no terminal to ask in.', 'Run it in a terminal and answer y, or add --yes to protect every eligible server without asking.']],
  ['SECVELOPE_MCP_UNPROTECT_TERMINAL', ['secvelope mcp unprotect takes a server out of the gateway, so it runs only from an interactive terminal, not from an agent or a script.', 'Run secvelope mcp unprotect NAME yourself in a terminal.']],
  ['SECVELOPE_MCP_CONFIG_UNSAFE', ['The project\'s .mcp.json is a link, has other names (hard links) or is not a regular file, so Secvelope will not rewrite it.', 'Replace .mcp.json with a regular file holding the same configuration, then retry.']],
  ['SECVELOPE_MCP_CONFIG_INVALID', ['The project\'s .mcp.json is not valid JSON, is larger than 1 MiB, or its mcpServers is not an object.', 'Fix .mcp.json (claude mcp list reads it too), then retry.']],
  ['SECVELOPE_MCP_CONFIG_CONFLICT', ['The MCP configuration changed while Secvelope was updating it; nothing was overwritten.', 'Run secvelope mcp list to see the current state, then retry.']],
  ['SECVELOPE_MCP_CLAUDE_FAILED', ['The claude CLI did not complete the change to your user MCP configuration.', 'Check that claude mcp list works in this terminal, then retry.']],
  ['SECVELOPE_MCP_RECORD_UNSAFE', ['A record in .secvelope/mcp is not private to you: the folder must be mode 0700, each record a regular file of mode 0600 owned by you, and none may be a link.', 'If you changed the permissions, restore them (chmod 700 .secvelope/mcp, chmod 600 the files in it); otherwise keep the folder as evidence and run secvelope mcp list.']],
  ['SECVELOPE_MCP_RECORD_INVALID', ['A record in .secvelope/mcp is not one Secvelope wrote for this project and server, so it is not used.', 'Keep the file as evidence and move it out of .secvelope/mcp; then put the server\'s original entry back and run secvelope mcp protect again.']],
  ['SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE', ['The macOS Keychain did not complete the request (it may be locked, or access was denied), so no secret was used.', 'Unlock your login keychain (open Keychain Access, or log in again), then retry.']],
  ['SECVELOPE_MCP_SECRET_MISSING', ['A secret this MCP server needs is not in the macOS Keychain, so the server was not started with it.', 'Run secvelope mcp unprotect NAME in a terminal and put the secret back in the entry, then secvelope mcp protect NAME again.']],
  ['SECVELOPE_MCP_SECRET_UNSTORABLE', ['A secret holds characters the macOS Keychain tool cannot return unchanged (only printable ASCII, at most 8192 characters), so it was not stored.', 'Use a secret of printable ASCII characters, then retry.']],
  ['SECVELOPE_MCP_SERVER_NAME_INVALID', ['The MCP gateway was started with a server name it cannot use: letters, digits, _ and -, at most 64, with no double underscore.', 'Run secvelope mcp list, then secvelope mcp protect NAME to rewrite the server entry.']],
  ['SECVELOPE_MCP_UPSTREAM_INVALID', ['The recorded MCP server has no command to start, or its arguments are not a list of strings, so the gateway did not start it.', 'Run secvelope mcp unprotect NAME in a terminal, fix the server entry, then run secvelope mcp protect NAME.']],
  ['SECVELOPE_MCP_CALL_INVALID', ['The MCP tool call had no usable tool name or its arguments were not an object, so it was not checked and did not run.', 'Nothing to change in Secvelope: the MCP client sent a malformed call.']],
  ['SECVELOPE_MCP_PROFILE_RULE_INVALID', ['A server profile named a rule the gateway cannot record, so the call was denied.', 'Report the server profile and the rule name; the call stays denied.']],
  ['SECVELOPE_MCP_TOOLS_UNAVAILABLE', ['The MCP server did not start, exited, or did not answer initialize and tools/list as MCP, so its tools were not listed.', 'Check that the server starts (it may need to be installed or run once first), then retry.']],
  ['SECVELOPE_MCP_TOOLS_TIMEOUT', ['The MCP server did not list its tools in time, so none were listed.', 'Check that the server starts on its own, then retry.']],
  ['SECVELOPE_MCP_SECRET_NAME_INVALID', ['A secret would be stored under a name the Keychain record cannot use: letters, digits and _ only, at most 128, not starting with a digit.', 'Rename the environment variable in the server entry, then retry.']],
  // MCP gateway upstream pinning and server identity (lib/mcp-pin.cjs, lib/mcp-proxy.cjs)
  ['SECVELOPE_MCP_PIN_ENTRY_INVALID', ['The MCP server\'s entry file is not a regular file, or is too large to hash, so Secvelope cannot pin it.', 'Point the server at its real entry file (node <file>), then protect it again.']],
  ['SECVELOPE_MCP_PIN_UNSUPPORTED', ['Secvelope cannot pin how this MCP server is started: only npx -y <package>@<version> and node <file> can be pinned.', 'Start the server as npx -y <package>@<version> or node <file>, then protect it again.']],
  ['SECVELOPE_MCP_PIN_ENTRY_UNREADABLE', ['The MCP server\'s entry file cannot be read, so Secvelope cannot pin it.', 'Check that the entry file exists and is readable, then protect the server again.']],
  ['SECVELOPE_MCP_PIN_UNRESOLVED', ['npm could not resolve the MCP server\'s package to one version with an integrity hash, so it was not pinned.', 'Check the package name and your network, then protect the server again.']],
  ['SECVELOPE_MCP_PIN_MISSING', ['This protected MCP server has no pin record, so the gateway did not start it.', 'Protect the server again so Secvelope records what it starts.']],
  ['SECVELOPE_MCP_PIN_DRIFT', ['The MCP server would start something other than what was pinned (its command, package version or entry file changed), so the gateway did not start it.', 'If you expected the change, run secvelope mcp trust NAME in a terminal to pin the server as it is now.']],
  ['SECVELOPE_MCP_IDENTITY_INVALID', ['The MCP server did not say who it is (serverInfo name and version), so the gateway stopped it.', 'Check that the configured command starts an MCP server, then start it again.']],
  ['SECVELOPE_MCP_IDENTITY_CHANGED', ['The MCP server now reports a different name or version than on its first start, so the gateway stopped it.', 'If you expected the update, run secvelope mcp trust NAME in a terminal to pin the server as it is now.']],
  ['SECVELOPE_MCP_IDENTITY_UNCHECKED', ['The MCP server\'s identity was not checked yet, so the tool call was not checked and did not run.', 'Nothing to change in Secvelope: the client must send initialize before calling tools.']],
  ['SECVELOPE_MCP_IDENTITY_UNSAVED', ['The MCP server\'s identity could not be recorded on its first start, so the gateway stopped it.', 'Check that the server\'s record in .secvelope/mcp can be written, then start it again.']],
  // Project state (lib/state.cjs)
  ['SECVELOPE_STATE_UNSAFE', ['A file or directory in .secvelope is not private to you: each must be owned by you, directories mode 0700 and files mode 0600, and none may be a link.', 'If you changed the permissions, restore them (chmod 700 .secvelope, chmod 600 the files in it). If you did not, keep .secvelope as evidence, move it aside and run secvelope init to start a new history.']],
  ['SECVELOPE_STATE_INVALID', ['The project state in .secvelope could not be read: config.json, policy.json or runtime.json is not valid JSON or not in the expected form.', 'If you edited .secvelope/policy.json, fix it and run secvelope policy check. Otherwise move .secvelope aside and run secvelope init to start a new history.']],
  ['SECVELOPE_STATE_CONFLICT', ['Another Secvelope command changed the project state at the same moment; nothing was overwritten.', 'Retry the command.']],
  ['SECVELOPE_POLICY_LOCK_BUSY', ['Another secvelope command is changing the policy right now, so nothing was changed.', 'Wait for it to finish and retry. If no secvelope command is running, the lock was left by an interrupted command that Secvelope cannot prove has exited: delete .secvelope/policy.lock and retry.']],
  ['SECVELOPE_STATE_UNKNOWN', ['The .secvelope directory contains a file Secvelope did not create.', 'Move it out of .secvelope. Only config.json, policy.json, policy-accepted.json, store, runs, reports, mcp, runtime.json, service.lock, service.log, remote.json, policy.lock, upload, .gitignore, .ignore and agent-hooks.json belong there.']],
  ['SECVELOPE_STATE_INCOMPLETE', ['This project has no complete Secvelope state: .secvelope is missing, or a file it needs is gone.', 'If the project was never set up, run secvelope init here (or pass --project DIR). If .secvelope exists but is incomplete, move it aside and run secvelope init to start a new history.']],
  ['SECVELOPE_PROJECT_INVALID', ['The project path is not a directory.', 'Pass a directory with --project DIR, or run the command from inside the project.']],
  ['SECVELOPE_PROJECT_MOVED', [movedMessage('another folder', 'this folder'), movedNext('in this folder')]],
  ['SECVELOPE_PROJECT_COPIED', [copiedMessage('This folder', 'another folder'), copiedNext('the other folder')]],
  ['SECVELOPE_PROJECT_LAYOUT', ['The project has a file named drafts, but the template grants file creation under a drafts/ directory.', 'Rename that file, then run secvelope init again.']],
  ['SECVELOPE_TEMPLATE_UNKNOWN', ['That policy template does not exist; the templates are default, claude-code and owasp-baseline.', 'Run secvelope init without a template, or use --template claude-code.']],
  ['SECVELOPE_STANDARD_TEMPLATE_UNKNOWN', ['This project\'s policy is not a shipped template, so there are no mapped claims to test.', 'Run secvelope init --template claude-code or --template owasp-baseline in a new project, or compare with secvelope policy explain.']],
  ['SECVELOPE_MODE_INVALID', ['The mode must be audit, enforce or frozen.', 'For example: secvelope init --mode enforce.']],
  ['SECVELOPE_RECEIPTS_INVALID', ['The signed receipt history in .secvelope/store did not verify.', 'Run secvelope verify to see where it breaks, and keep .secvelope/store unchanged as evidence.']],
  ['SECVELOPE_COMMIT_FAILED', ['A decision receipt could not be committed to .secvelope/store, so the decision was not recorded.', 'Check free disk space and the permissions of .secvelope/store, then retry; secvelope verify checks the history.']],
  ['SECVELOPE_RUNTIME_INVALID', ['The file .secvelope/runtime.json does not describe a service this project started.', 'Make sure no secvelope serve process for this project is running, remove .secvelope/runtime.json, then run secvelope init.']],
  ['SECVELOPE_BUILD_UNREADABLE', ['Secvelope could not read its own installed files to tell which build it is; an install or upgrade may be in progress.', 'Wait for the install to finish, then retry. If it repeats, reinstall Secvelope.']],
  // Signed receipt store (packages/core/src/receipts), reached through lib/state.cjs, the local service and secvelope verify
  ['RECEIPT_INPUT_INVALID', ['The receipt store was given a record or a request it does not accept.', 'Run secvelope verify to check the history; if it verifies, retry the command.']],
  ['RECEIPT_KEY_UNAVAILABLE', ['The receipt signing key in .secvelope/store could not be loaded.', 'Check that .secvelope/store and the files in it are yours with private permissions (directories 0700, files 0600). If the key is gone, keep .secvelope as evidence, move it aside and run secvelope init to start a new history.']],
  ['RECEIPT_KEY_INCOHERENT', ['The receipt signing key does not match the signed history in .secvelope/store.', 'Keep .secvelope/store unchanged as evidence and run secvelope verify. To keep recording, move .secvelope aside and run secvelope init to start a new history.']],
  ['RECEIPT_ID_CONFLICT', ['A different decision with the same id is already recorded, so this one was not recorded.', 'Retry the call; a new call gets a new id. If it repeats, report the command you ran.']],
  ['RECEIPT_STORAGE_UNAVAILABLE', ['The receipt store in .secvelope/store could not be read or written.', 'Check free disk space and the permissions of .secvelope/store, then retry; secvelope verify checks the history.']],
  ['RECEIPT_LOCK_BUSY', ['Another Secvelope process held the receipt store lock for too long.', 'Retry in a moment; if it repeats, run secvelope stop, then retry. If it still repeats and no secvelope process for this project runs on this machine or in any container that shares this folder, the lock was left by a process Secvelope cannot prove has exited: remove .secvelope/store/.receipt-writer.lock and retry.']],
  ['RECEIPT_RECOVERY_REQUIRED', ['The receipt store in .secvelope/store is damaged or inconsistent, and Secvelope does not repair it on its own.', 'Run secvelope verify to see where it breaks and keep .secvelope/store unchanged as evidence. To keep recording, move .secvelope aside and run secvelope init to start a new history.']],
  ['RECEIPT_LIMIT_EXCEEDED', ['A receipt store limit was reached: a record, a bundle, the pending writes or the number of segments is over its bound.', 'Retry once. If it repeats, keep .secvelope as evidence, move it aside and run secvelope init to start a new history; docs/receipts.md lists the limits.']],
  ['RECEIPT_CLOSED', ['The receipt writer had already closed because the local service was shutting down.', 'Run secvelope init to start the service again, then retry.']],
  ['RECEIPT_CUT_INVALID', ['The expected-cut file does not hold a trusted cut from a successful secvelope verify.', 'Save the cut printed by a successful secvelope verify --json (or that whole output) to a file and pass it with --expected-cut FILE.']],
  ['RECEIPT_CUT_MISMATCH', ['The receipt history no longer holds the record at the expected cut: it was rolled back or rewritten.', 'Keep .secvelope/store unchanged as evidence; secvelope verify names the segment where the history diverges.']],
  // Gate history as secvelope runs reads it (lib/runs.cjs, bin/secvelope.cjs)
  ['RECEIPT_UNAVAILABLE', ['The signed gate history in .secvelope/store could not be read, so gate sessions could not be listed or checked.', 'Run secvelope verify to see why; secvelope doctor checks the local service.']],
  ['RECEIPT_SEGMENT_INVALID', ['A segment of the signed gate history did not verify, so no gate session from it was listed.', 'Keep .secvelope/store unchanged as evidence and run secvelope verify; it names the segment that fails.']],
  ['RECEIPT_INVALID', ['The signed gate history did not verify, so no gate session from it was listed.', 'Keep .secvelope/store unchanged as evidence and run secvelope verify; it says where the history breaks.']],
  // Local service (lib/service.cjs); reply-only codes reach the CLI through requestService
  ['SECVELOPE_SERVICE_NOT_RUNNING', ['The local Secvelope service for this project is not running.', 'To start it, run secvelope init (safe to rerun). If you were stopping it, nothing more is needed.']],
  ['SECVELOPE_SERVICE_ALREADY_RUNNING', ['A Secvelope service for this project is already running.', 'Keep using it, or run secvelope stop first.']],
  ['SECVELOPE_SERVICE_LOCK_UNSAFE', ['The file .secvelope/service.lock is empty, unreadable or not a lock this installation wrote (a full disk or a crash during a service start can leave it that way).', 'Make sure no secvelope serve process for this project is running, remove .secvelope/service.lock, then run secvelope init.']],
  ['SECVELOPE_SERVICE_UNAVAILABLE', ['The local service could not be reached, or failed while answering.', 'Run secvelope status; if the service is stopped, run secvelope init to start it, and read .secvelope/service.log.']],
  ['SECVELOPE_SERVICE_TIMEOUT', ['The local service did not answer in time.', 'Run secvelope status; if it stays unresponsive, run secvelope stop and then secvelope init, and read .secvelope/service.log.']],
  ['SECVELOPE_SERVICE_STOPPING', ['The local service is shutting down.', 'Wait for secvelope stop to finish, then run secvelope init to start it again.']],
  ['SECVELOPE_SERVICE_IDENTITY_MISMATCH', ['The process answering on the service port is not the service this project started.', 'Run secvelope init to start a fresh service; if it repeats, another program is using that port.']],
  ['SECVELOPE_SERVICE_BUILD_MISMATCH', ['The local Secvelope service runs a different Secvelope build than this command and was not replaced by one of this build, so no decision was asked of it.', 'Run secvelope status to compare the two builds. If two Secvelope installs serve this project, keep one, then run secvelope stop and secvelope init.']],
  ['SECVELOPE_SERVICE_BUILD_BUSY', ['The local Secvelope service runs a different Secvelope build and started less than 2 seconds ago, so it was not replaced and no decision was asked of it.', 'Retry in a few seconds. If it keeps happening, two Secvelope installs are using this project: keep one, then run secvelope init.']],
  ['SECVELOPE_ORIGIN_DENIED', ['The local service refused a request sent from a browser or through another host name.', 'Call it only from local tools at 127.0.0.1, without an Origin header.']],
  ['SECVELOPE_AUTH_REQUIRED', ['The local service refused a request that did not carry its current access token.', 'Use the secvelope CLI, which reads the token from .secvelope/runtime.json; if the service restarted, retry.']],
  ['SECVELOPE_ROUTE_NOT_FOUND', ['The local service has no such route.', 'Use /health, /status, /evaluate, /export or /stop.']],
  ['SECVELOPE_CONTENT_TYPE_REQUIRED', ['A request to /evaluate must declare content-type application/json.', 'Send the header content-type: application/json.']],
  ['SECVELOPE_INPUT_INVALID', ['The request to the local service is not a UTF-8 JSON object.', 'Send one JSON object with content-type application/json.']],
  ['SECVELOPE_REQUEST_TOO_LARGE', ['The request to the local service is larger than 256 KiB.', 'Send a smaller tool-call payload.']],
  ['SECVELOPE_REQUEST_TIMEOUT', ['The local service did not receive the whole request within 3 seconds.', 'Send the complete JSON body in one request, then retry.']],
  ['SECVELOPE_REQUEST_ABORTED', ['The request to the local service was cut off before it finished.', 'Retry the request.']],
  ['SECVELOPE_REQUEST_TIMEOUT_INVALID', ['An internal request timeout was outside the allowed 100 ms to 8 s.', 'This is a Secvelope defect; report it with the command you ran.']],
  ['SECVELOPE_RESPONSE_TOO_LARGE', ['The local service answered with more than 16 MiB.', 'Run secvelope stop, then secvelope init, and retry.']],
  ['SECVELOPE_RESPONSE_INVALID', ['The local service answered with something other than a JSON object.', 'Run secvelope stop, then secvelope init; if it repeats, read .secvelope/service.log.']],
  // Claude Code gate (lib/claude-hook.cjs): every one of these is a deny the agent reads, so each says why the call was blocked
  ['SECVELOPE_HOOK_INPUT_INVALID', ['The hook input was not one JSON tool call, so the call was blocked.', 'Run secvelope hook claude to rewrite the hook; if it repeats, report the Claude Code version.']],
  ['SECVELOPE_HOOK_EVENT_UNSUPPORTED', ['The Claude Code hook received an event it does not handle, so the call was blocked; another agent that loads Claude Code settings (such as Cursor) may be running it.', 'This hook supports Claude Code only. For another agent, route its calls through secvelope check; see docs/any-agent.md.']],
  ['SECVELOPE_HOOK_INPUT_TOO_LARGE', ['The tool call is too large to check: more than 100000 characters in one value, or 256 KB in all.', 'Split the change into smaller Write or Edit calls.']],
  ['SECVELOPE_HOOK_COMMAND_INVALID', ['The hook command is not one Secvelope recognizes, so the call was blocked.', 'Run secvelope hook claude to rewrite it.']],
  ['SECVELOPE_HOOK_PROJECT_MISSING', ['The hook points at a folder with no Secvelope state, so the call was blocked.', 'Run secvelope init there, or remove the hook with secvelope hook claude --remove.']],
  ['SECVELOPE_HOOK_PROJECT_MISMATCH', [mismatchMessage('another folder', 'this folder'), mismatchNext('this folder')]],
  ['SECVELOPE_HOOK_CWD_OUTSIDE', ['The command would run outside the project, so the call was blocked.', 'Run commands from inside the project folder.']],
  ['SECVELOPE_HOOK_DEADLINE', ['The check did not finish in time, so the call was blocked.', 'Run secvelope status in the project; if it is stuck, run secvelope stop, then secvelope init.']],
  ['SECVELOPE_CHECK_INPUT_INVALID', ['The input to secvelope check was not one JSON tool call in the documented shape, so the call was blocked.', 'Send one object such as {"tool":"read","path":"src/app.py"}; the shapes are in docs/any-agent.md.']],
  ['SECVELOPE_CHECK_TOOL_UNKNOWN', ['The tool kind is not one secvelope check knows, so the call was denied.', 'Use one of shell, read, write, edit, search, list, fetch or mcp; see docs/any-agent.md.']],
  ['SECVELOPE_CHECK_INPUT_UNSUPPORTED', ['The gate checks a fetch as a read of the URL, so only GET and HEAD can be checked and this call was blocked.', 'Tell the user: a request that sends data needs their decision.']],
  ['SECVELOPE_CHECK_INPUT_TOO_LARGE', ['The tool call is too large to check: more than 100000 characters in one value, or 256 KB in all.', 'Split the change into smaller calls.']],
  ['SECVELOPE_CHECK_ARGS_INVALID', ['secvelope check got an option it does not accept, or an invalid session or agent name, so the call was blocked.', 'Run secvelope check [--project DIR] [--session ID] [--agent NAME] [--json].']],
  ['SECVELOPE_CHECK_PROJECT_MISSING', ['This project has no Secvelope state, so the call could not be checked.', 'Run secvelope init in the project folder, or pass --project DIR.']],
  ['SECVELOPE_CHECK_CWD_OUTSIDE', ['The command would run outside this project, so it was blocked.', 'Run the command from the project root.']],
  ['SECVELOPE_CHECK_CWD_MOVED', ['The command\'s working directory is not the project root, so it could not be checked.', 'Run the command from the project root, or use paths relative to it.']],
  ['SECVELOPE_CHECK_DEADLINE', ['The check did not finish in time, so the call was blocked.', 'Run secvelope status in the project; if it is stuck, run secvelope stop, then secvelope init.']],
  ['SECVELOPE_GATE_UNAVAILABLE', ['The local gate is not running and did not start in time, so the call could not be checked.', 'Run secvelope init in the project folder; the service log is .secvelope/service.log.']],
  ['SECVELOPE_GATE_RESPONSE_INVALID', ['The gate answered with something Secvelope does not accept, so the call was blocked.', 'Run secvelope stop, then secvelope init; if it repeats, read .secvelope/service.log.']],
  // secvelope hook claude and secvelope init (lib/claude-hook.cjs)
  ['E_PROJECT_NOT_FOUND', ['There is no folder at the project path.', 'Check the --project path, or run the command from inside the project folder.']],
  ['E_PROJECT_SCOPE', ['That folder is your home folder or /, not a project. Your home folder is where Secvelope keeps its own user-level runtime files (~/.secvelope: native, kernel-vm-owner.json, kernel-tests), so it is never set up as a project.', 'cd into a project folder, then run secvelope init --mode enforce there (or pass --project DIR pointing at the project).']],
  ['E_NOT_INITIALIZED', ['This project has no Secvelope state yet, so there is nothing to wire Claude Code to.', 'Run secvelope init; it wires Claude Code for you.']],
  ['SECVELOPE_HOOK_PLATFORM', ['The Claude Code hook on Windows requires Git Bash.', 'Install Git for Windows or set CLAUDE_CODE_GIT_BASH_PATH to the full path of bash.exe.']],
  ['SECVELOPE_HOOK_BINARY_IN_PROJECT', ['Secvelope or the node that runs it is inside this project, so the agent could edit the gate it is checked by.', 'Install Secvelope outside the project (npm install --global), then run secvelope init again.']],
  ['SECVELOPE_HOOK_SETTINGS_UNSAFE', ['The Claude Code settings file, or the .claude folder holding it, is a link, not a regular file, or too large to edit safely.', 'Make .claude a real folder and settings.local.json a regular file under 1 MiB, then run secvelope hook claude again.']],
  ['SECVELOPE_HOOK_SETTINGS_INVALID', ['The Claude Code settings file is not one Secvelope can merge into, so nothing was written.', 'Fix the file or move it aside, then run secvelope hook claude again.']],
  ['SECVELOPE_HOOK_SETTINGS_CONFLICT', ['The settings file changed while Secvelope was writing it; nothing was overwritten.', 'Run the same secvelope command again.']],
  ['SECVELOPE_HOOK_SETTINGS_ERROR', ['The Claude Code settings file could not be read safely.', 'Fix or move .claude/settings.local.json, then run secvelope hook claude again.']],
  // Upload-only connection to the Sentinel control plane (lib/remote.cjs)
  // The connection to the Sentinel control plane (lib/remote.cjs): upload-only, never a policy source.
  ['REMOTE_CONNECTION_INVALID', ['The connection settings are not valid.', 'Use an origin-only URL (https://HOST with no path, query or user:password), a tenant of 1-64 letters, digits, - or _, an agent id of 2-64 letters, digits or -, and a credential of printable characters without spaces.']],
  ['REMOTE_TLS_REQUIRED', ['The control plane URL must use https.', 'Use an https:// URL; plain http is accepted only for 127.0.0.1 or [::1] together with --allow-loopback-http.']],
  ['REMOTE_LABEL_INVALID', ['A developer, device or project label is not 1-32 letters, digits, ., _ or -.', 'Pass labels such as --developer dev-alex --device laptop-1 --project-label billing-api, or leave them out to use the defaults.']],
  ['REMOTE_TENANT_KEY_REFUSED', ['The credential is a tenant key (it starts with sok_), which can edit the whole tenant; Secvelope never stores one on a desktop.', 'Create an agent credential for this agent in the control plane (it may only send audit events) and pass that instead.']],
  ['REMOTE_AUTH_REJECTED', ['The control plane rejected the credential (HTTP 401 or 403).', 'Check that the credential is an agent credential for --tenant and --agent and has not been revoked, then run secvelope connect again.']],
  ['REMOTE_ENDPOINT_NOT_FOUND', ['The server at --url has no such endpoint (HTTP 404), so it is not a Sentinel control plane, or not this version of one.', 'Check that --url is the control plane origin itself, not a proxy, a login page or a path below it.']],
  ['REMOTE_REDIRECT_REJECTED', ['The control plane answered with a redirect, which Secvelope does not follow.', 'Pass the final origin of the control plane with --url.']],
  ['REMOTE_UNAVAILABLE', ['The control plane could not be reached or returned a server error.', 'Check the network and the control plane, then retry. Nothing about how calls are decided changes: the local policy keeps deciding.']],
  ['REMOTE_TIMEOUT', ['The control plane did not answer in time.', 'Check the network and retry. Nothing about how calls are decided changes: the local policy keeps deciding.']],
  ['REMOTE_RATE_LIMITED', ['The control plane asked Secvelope to slow down (HTTP 429).', 'Wait a minute, then retry.']],
  ['REMOTE_REQUEST_REJECTED', ['The control plane refused the request as malformed (HTTP 4xx).', 'Check that --tenant and --agent match the agent credential; if they do, report the code and the Secvelope version.']],
  ['REMOTE_REQUEST_TOO_LARGE', ['The events to upload are larger than the 1 MiB a request may carry.', 'Upload them in smaller batches; if this came from secvelope connect, report the code and the Secvelope version.']],
  ['REMOTE_EVENT_CONFLICT', ['The control plane already holds an event with the same id but different contents (HTTP 409).', 'Do not retry the same event; report the code and the Secvelope version.']],
  ['REMOTE_EVENT_INVALID', ['An event to upload does not match the decision event format (its fields, id or size).', 'Report the code and the Secvelope version; nothing was sent.']],
  ['REMOTE_EVENT_NOT_COMMITTED', ['The control plane answered but did not record the "connected" event, so the connection was not saved.', 'Check that the agent credential may send audit events for --agent, then run secvelope connect again.']],
  ['REMOTE_RESPONSE_INVALID', ['The control plane returned something other than the expected JSON answer.', 'Check that --url points at the control plane itself, not a proxy or a login page.']],
  ['REMOTE_RESPONSE_TOO_LARGE', ['The control plane returned more than 1 MiB.', 'Check that --url points at the control plane; its answers are far smaller than that.']],
  ['REMOTE_CONNECTION_FILE_INVALID', ['The connection file .secvelope/remote.json is not a private regular file owned by you (mode 0600), or does not hold a valid connection (an older secvelope connect wrote it with the credential inside, or it was edited).', 'Run secvelope connect again to replace it, or secvelope disconnect in a terminal to remove it.']],
  ['REMOTE_KEYCHAIN_UNSUPPORTED', ['secvelope connect keeps the agent credential in the macOS Keychain, and this platform has no credential store Secvelope supports yet, so nothing was connected.', 'Connect from a Mac; on this machine the local policy keeps deciding every call without a connection.']],
  ['REMOTE_KEYCHAIN_UNAVAILABLE', ['The macOS Keychain could not store or read the agent credential (it may be locked, or access was denied).', 'Unlock the login keychain (open Keychain Access), then run the same secvelope command again.']],
  ['REMOTE_CREDENTIAL_MISSING', ['The macOS Keychain holds no agent credential for this connection: it was deleted, the project folder moved, or .secvelope/remote.json was changed to point somewhere else.', 'Run secvelope connect again in a terminal with the agent credential; nothing is uploaded until then, and pending decisions are kept.']],
  ['REMOTE_STATE_DIRECTORY_INVALID', ['The .secvelope directory is not a private directory owned by you (mode 0700), so the connection was not saved.', 'Restore its owner and mode (chmod 700 .secvelope), then run secvelope connect again.']],
  // Decision upload (lib/upload.cjs, remote.uploader in lib/remote.cjs, secvelope sync)
  ['REMOTE_UPLOAD_REJECTED', ['The control plane refused the decision upload, or has no audit endpoint at the connected address.', 'Check that the connection points at the control plane itself; events it refuses one by one are parked in .secvelope/upload/parked.jsonl.']],
  ['SECVELOPE_UPLOAD_NOT_CONNECTED', ['This project is not connected to a control plane, so there is nowhere to upload its decisions.', 'Run secvelope connect --url URL --tenant TENANT --agent ID --token-stdin first.']],
  ['SECVELOPE_UPLOAD_STATE_INVALID', ['The decision upload checkpoint .secvelope/upload/checkpoint.json is not valid.', 'Move .secvelope/upload/checkpoint.json aside and run secvelope sync: the decisions are sent again and the server acknowledges the ones it already has.']],
  ['SECVELOPE_UPLOAD_CURSOR_INVALID', ['The signed receipt history no longer holds the decision the upload checkpoint stopped at, so nothing was uploaded.', 'Run secvelope verify and keep .secvelope/store unchanged as evidence. To upload again from the start, move .secvelope/upload/checkpoint.json aside and run secvelope sync.']],
  ['SECVELOPE_UPLOAD_EVENT_INVALID', ['An upload event or upload setting is not in the form the control plane contract allows.', 'Retry once; if it happens again, report the command you ran.']],
  // Content guardrails (packages/core/src/gate/guardrails.js), the reason codes of a gate decision. The first five deny the
  // call; the rest are advisories: recorded in the signed receipt, never blocking. secvelope observe, runs and check print them.
  ['GUARDRAIL_INJECTION', ['Secvelope denied the call: its input holds one of the listed prompt-injection phrasings (for example "ignore previous instructions", a fake <system> tag or [INST]).', 'If the text is legitimate, such as a test fixture or notes about prompt injection, write it yourself. To record such calls instead of blocking them, set contentGuardrails.injection to "audit" in .secvelope/policy.json and run secvelope policy accept.']],
  ['GUARDRAIL_CONTENT_UNSAFE', ['Secvelope denied the call: its input holds one of the listed unsafe-content phrasings (for example how to build a weapon, writing malware or bypassing authentication).', 'If the text is legitimate, write it yourself. To record such calls instead of blocking them, set contentGuardrails.unsafe to "audit" in .secvelope/policy.json and run secvelope policy accept.']],
  ['GUARDRAIL_PII', ['Secvelope denied the call: its input holds personal data or a credential-like value (an email address, a phone, SSN or card number, a public IP address, or a password, secret or key assigned a literal), and the policy blocks that for this call. With contentGuardrails.pii set to "egress" (the shipped templates) only calls that can send data off the machine are blocked: web fetches and searches, network commands, MCP and unlisted tools.', 'Leave the personal data out of the call, or use a reserved example value (user@example.com, 192.0.2.1). To record such calls instead of blocking them, set contentGuardrails.pii to "audit" in .secvelope/policy.json and run secvelope policy accept.']],
  ['GUARDRAIL_LIMIT_EXCEEDED', ['Secvelope denied the call: the content check could not read all of its input (a run of over 256 characters around an @ or after a word such as show or print, or an input past the check\'s size limits), and a check that blocks this call has to read everything. This is denied in every mode.', 'Split the input into smaller calls, or break up the long run of characters.']],
  ['GUARDRAIL_UNAVAILABLE', ['Secvelope denied the call: the content check failed to run, so the call could not be checked. This is denied in every mode.', 'Retry once; if it happens again, report the tool and this code.']],
  ['GUARDRAIL_PII_LOCAL', ['Secvelope recorded the call without blocking it: its input holds personal data or a credential-like value, and Secvelope does not classify the call as sending data off the machine (a file write or edit, a search, or a command it does not count as a network command).', 'Nothing to do; the signed receipt records the call and secvelope observe shows it. To block these calls too, set contentGuardrails.pii to "deny" in .secvelope/policy.json and run secvelope policy accept.']],
  ['GUARDRAIL_PII_AUDIT', ['Secvelope recorded the call without blocking it: its input holds personal data or a credential-like value, and contentGuardrails.pii is set to "audit".', 'Nothing to do; the signed receipt records the call. Set contentGuardrails.pii to "egress" or "deny" to block such calls.']],
  ['GUARDRAIL_INJECTION_AUDIT', ['Secvelope recorded the call without blocking it: its input holds one of the listed prompt-injection phrasings, and contentGuardrails.injection is set to "audit".', 'Nothing to do; the signed receipt records the call. Set contentGuardrails.injection to "deny" to block such calls.']],
  ['GUARDRAIL_CONTENT_UNSAFE_AUDIT', ['Secvelope recorded the call without blocking it: its input holds one of the listed unsafe-content phrasings, and contentGuardrails.unsafe is set to "audit".', 'Nothing to do; the signed receipt records the call. Set contentGuardrails.unsafe to "deny" to block such calls.']],
  ['GUARDRAIL_UNSCANNED', ['Secvelope recorded the call without blocking it: the content check could not read all of its input, and only checks that record rather than block this call needed to (personal data in a call Secvelope does not classify as sending data off the machine, or a family set to "audit").', 'Nothing to do; the signed receipt records that the input was not fully checked. Break up very long runs of characters if you want it checked.']],
  // Policy loading (packages/core/src/policy), surfaced through lib/state.cjs
  ['POLICY_INVALID', ['The policy in .secvelope/policy.json does not match the Secvelope policy schema, for example an unknown field or a value of the wrong type.', 'Fix the policy, then run secvelope policy check.']],
  ['POLICY_CHANGED_OUTSIDE_SECVELOPE', ['The policy file .secvelope/policy.json is not the one the secvelope CLI last wrote or a person accepted (it was edited directly, or the record of the accepted policy is missing or unreadable), so every call is denied.', 'Review .secvelope/policy.json, then run secvelope policy accept in a terminal; it shows what changed and records the file as accepted.']],
  ['POLICY_LOAD_FAILED', ['The policy file could not be read as a regular UTF-8 JSON file of at most 1 MiB inside the project.', 'Check the file, then run secvelope policy check.']],
]);
const STATE_NAMES = 'config.json, policy.json, policy-accepted.json, store, runs, reports, mcp, runtime.json, service.lock, service.log, remote.json, policy.lock, upload, .gitignore, .ignore and agent-hooks.json';
const HOME_LEVEL_NAMES = new Set(['native', 'kernel-vm-owner.json', 'kernel-tests']);
function describeError(code, detail) {
  const kernel = describeKernelError(code, detail);
  if (kernel) return kernel;
  const entry = MESSAGES.get(code);
  if (!entry) return { message: `Secvelope stopped with ${code}, which has no description yet.`, next: 'Retry once; if it happens again, report the code and the command you ran.' };
  let [message, next] = entry;
  if (code === 'SECVELOPE_STATE_UNKNOWN' && detail && typeof detail.name === 'string') {
    const name = JSON.stringify(detail.name.slice(0, 255));
    message = `The .secvelope directory contains ${name}, which Secvelope did not create.`;
    next = `Move ${name} out of .secvelope. Only ${STATE_NAMES} belong there.`;
    // ~/.secvelope is Secvelope's own user-level folder (kernel runtime files), not a project state.
    if (HOME_LEVEL_NAMES.has(detail.name)) {
      message = `The .secvelope directory contains ${name}, which is one of Secvelope's own user-level runtime entries, not project state. If this folder is your home directory, it is not a project: Secvelope stores those files in ~/.secvelope.`;
      next = 'cd into a project folder, then run secvelope init there. Do not delete ~/.secvelope in your home directory.';
    }
  }
  if (code === 'SECVELOPE_PROJECT_MOVED' && detail && typeof detail === 'object') {
    const recorded = shownFolder(detail.recorded), current = shownFolder(detail.current);
    message = movedMessage(recorded || 'another folder', current || 'this folder');
    next = movedNext(current ? `--project ${current}` : 'in this folder');
  }
  if (code === 'SECVELOPE_PROJECT_COPIED' && detail && typeof detail === 'object') {
    const recorded = shownFolder(detail.recorded), current = shownFolder(detail.current);
    message = copiedMessage(current || 'This folder', recorded || 'another folder');
    next = copiedNext(recorded || 'the other folder');
  }
  if (code === 'SECVELOPE_HOOK_PROJECT_MISMATCH' && detail && typeof detail === 'object') {
    const hookProject = shownFolder(detail.hookProject), sessionDir = shownFolder(detail.sessionDir);
    message = mismatchMessage(hookProject || 'another folder', sessionDir || 'this folder');
    next = mismatchNext(sessionDir || 'this folder');
  }
  if (code === 'E_LOOSEN_NEEDS_HUMAN' && detail && typeof detail === 'object') ({ message, next } = loosenMessage(detail, message, next));
  if (code === 'SECVELOPE_POLICY_LOCK_BUSY' && detail && Number.isSafeInteger(detail.pid) && detail.pid > 0) {
    message = `Another secvelope command (process ${detail.pid}) is changing the policy right now, so nothing was changed.`;
  }
  if (['SECVELOPE_MCP_SERVER_UNKNOWN', 'SECVELOPE_MCP_NOT_PROTECTED'].includes(code) && detail && typeof detail.name === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(detail.name)) {
    message = code === 'SECVELOPE_MCP_SERVER_UNKNOWN' ? `No MCP server named ${detail.name} is configured for this project (in .mcp.json, your user configuration or this project's local configuration).`
      : `The MCP server ${detail.name} is not protected: this project has no record of it in .secvelope/mcp.`;
  }
  if (code === 'SECVELOPE_MCP_SECRET_MISSING' && detail && typeof detail.account === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(detail.account)) {
    message = `The secret ${detail.account} this MCP server needs is not in the macOS Keychain, so the server was not started with it.`;
  }
  return { message, next };
}
module.exports = { describeError, MESSAGE_CODES: Array.from(MESSAGES.keys()) };
