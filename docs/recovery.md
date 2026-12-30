<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Getting started and recovery: Secvelope MVP-1

This page is for anyone trying Secvelope 0.3.0 on a Mac with Claude Code. It covers the
install, what the first week looks like, what Secvelope does not do, how to get going again if every
call is blocked, and how to take Secvelope off a project, including when the CLI is already gone.
[KNOWN-ISSUES.md](../KNOWN-ISSUES.md) and the [threat model](threat-model.md) have the detail.

## Before you start

- macOS, Node.js 22.14 or later, Claude Code, and a project that is a git repository.
- The CLI package (the [README](../README.md) says how to install it).
- A terminal window outside your editor (Terminal.app or iTerm). The commands that loosen the policy
  refuse to run under a coding agent or in the terminal panel of VS Code, Cursor or a JetBrains IDE,
  where the editor's agent also runs commands. They know the panel by the variables it sets
  (`TERM_PROGRAM=vscode`, `CURSOR_TRACE_ID`, `TERMINAL_EMULATOR=JetBrains-JediTerm`) and by the
  processes of VS Code, VSCodium, Cursor and Windsurf among the ones that started the command
  (`Code Helper ...`, or Cursor's terminal host `Cursor Helper: terminal pty-host`). The refusal names
  the editor and says to use a terminal outside it.

## Install

```sh
npm install --global @yadriworks/secvelope-cli
cd your-project
secvelope init --mode audit                           # policy, signing keys, local gate, Claude Code hook, self-test
```

`secvelope init --mode audit` starts a new project in audit mode, for the first week below. From 0.3.0,
`secvelope init` without `--mode` starts a new project in enforce mode, which blocks what the policy
denies, including some ordinary shell commands (the calibration is short of the builder release bar;
KNOWN-ISSUES.md, DEV-1). A project already in audit stays in audit when `secvelope init` runs again
without `--mode`. Restart any Claude Code session that is already open in the project, so it loads the
hook.

## The first week: audit mode

- **What audit does.** A call the policy would deny (reading `.env`, a force-push) runs and is
  recorded as "would deny in enforce". Most calls Secvelope cannot check (a loop, a subshell) run and
  are recorded as "ran unchecked". Changes to Secvelope's own controls are blocked in every mode: its
  state and commands, the agent's settings and hooks, the MCP config, git hooks and config, and the
  keychain commands. `secvelope init` prints how many of 50 known-bad calls audit blocks (most are
  only recorded) and that enforce blocks all 50.
- **The tally.** At the end of each Claude Code session, one line counts the calls that were
  allowed, would deny in enforce, ran unchecked or were blocked. Headless `claude -p` and CI have no
  user channel, so the tally is invisible there; read `secvelope observe --since 1d` after such a run.
- **Reading decisions.** `secvelope observe` shows each checked call and its decision, live.
  `secvelope verify` checks the signed receipts offline.
- **Allowing a call.** `secvelope allow RECEIPT`, run at a terminal, shows what a denied call named
  and the change that allows it. Under that it shows the processes that started the command and the
  line `close this window if you did not just run this`, then asks you to type the phrase it shows
  (`loosen` and four digits); anything else cancels. After the phrase it makes the change and prints
  `ok policy <a> -> <b>`, the policy file's SHA-256 before and after. If a window you did not open
  asks for the phrase, close it.
- **Turning blocking on.** `secvelope enforce`, when the audit week shows nothing you need is denied.

**What leaves the machine.** Nothing, automatically: Secvelope has no telemetry, and the receipts, the
denial journal and the tally stay in the project. Secvelope itself reaches the network only when you
ask it to: `secvelope mcp protect` asks the npm registry for the version and publish data of a server
it pins, and `secvelope connect` and `secvelope run --events otlp:URL`, which the pilot does not use,
talk to the server you name. From 0.3.0 a connected project uploads decision metadata to that server
in the background (decisions, tool names, rule ids, reason codes, hash prefixes and labels; never tool
arguments, commands, paths, URLs, file contents or input digests), until `secvelope disconnect`; see
[Connect to the Sentinel control plane](../README.md#connect-to-the-sentinel-control-plane).

## What Secvelope does not do

- It checks the agent's tool calls; it does not contain code running as you. Path races by
  agent-started processes are not contained: a script or background job the agent started can swap
  a file or link between the check and its use.
- The commands that loosen the policy ask for a terminal and a typed phrase, but the lock is friction
  against agent-started processes, not a boundary. The editor check reads the panel's variables, which
  a person or a program can unset, and knows the processes of VS Code, VSCodium, Cursor and Windsurf
  only. A loosening that went through does not show that a person typed it.
- The init grants widen writes outside the project: Claude Code's task folder, the OS temp folder
  and `~/.claude/plans` are writable in every mode.
- The denial journal (`.secvelope/reports/denials.json`) holds concrete targets: the paths,
  commands and URLs of recent denials. It is kept from the agent only by the hard deny set over
  `.secvelope`; any program running as you can read it.
- Keychain custody is at rest only: while an MCP server runs, its secrets are visible to other
  programs running as you ([docs/mcp.md](mcp.md#keychain-custody-at-rest-only)).
- `secvelope verify` detects damage, not a rewrite by a key holder. Keep the cut it prints outside
  the project.
- Self-matching in audit is string-level. A command Secvelope cannot parse is blocked when its text
  names `secvelope`, even in prose such as a commit message, and splicing a name together by command
  substitution runs unchecked in audit.

## If every call is blocked

Every Claude Code hook call fails closed on gate failure (a crash, an unreachable service, a bad
payload, the hook's own deadline, state that failed to load): the call is denied. Blocking a call the
policy denies needs enforce: in audit (`--mode audit`), a call Secvelope cannot check runs unchecked
unless it names Secvelope's own controls, and a hook call Claude Code times out is decided by Claude
Code, with no receipt. If every tool call is denied, read the deny line in the session first; it
names the reason. Then open a
terminal outside the editor, `cd` to the project and run `secvelope status`. Find the reason below.

| The deny line or banner says | What happened | What to do |
|---|---|---|
| the Secvelope CLI or the Node.js this project's hook runs is no longer where the hook expects it | The CLI was uninstalled or moved, or Node was upgraded | If Secvelope is still installed, run `secvelope init` in the project to re-pin the hook. If you meant to remove it, follow [Remove Secvelope when the CLI is already gone](#remove-secvelope-when-the-cli-is-already-gone) |
| tier 1 NOT LOADED, or the service does not answer | The local service is stopped, or Secvelope's state failed to load | `secvelope status` names the cause and the next step; `secvelope init` starts the service and is safe to rerun |
| `POLICY_CHANGED_OUTSIDE_SECVELOPE` | `.secvelope/policy.json` changed outside the CLI | Review the change. Run `secvelope policy accept` to keep it, or put the file back from version control |
| a generic failure right after you edited `.secvelope/policy.json` | An editor left a swap or backup file in `.secvelope`, or saved the file with mode 0644 | Remove the swap or backup file, then `chmod 600 .secvelope/policy.json` |
| `RECEIPT_RECOVERY_REQUIRED` | A receipt line was torn by a kill or a power loss | Run `secvelope verify` to see where the store breaks, keep `.secvelope/store` as evidence, move `.secvelope` out of the project and run `secvelope init` (KNOWN-ISSUES.md, DEV-4) |
| `SECVELOPE_PROJECT_MOVED` | The project folder was moved or renamed | Run `secvelope relocate` in the new folder |
| FROZEN | The policy's mode is `frozen` | Run `secvelope enforce` |
| a managed-settings message | An administrator's managed settings allow only managed hooks | Ask the administrator to add the entries `secvelope init` prints |

If none of these applies, or you need the agent back right now, take the hook out: run
`secvelope hook claude --remove` at a terminal, or delete the hook entries whose command ends in
`# secvelope-managed:v1` from `.claude/settings.local.json`. Then restart Claude Code. Calls are then
not checked at all until you run `secvelope init` again. Send us the output of `secvelope status`.

## Remove Secvelope

The normal order is `secvelope remove` in each project, then the global uninstall:

```sh
cd your-project
secvelope remove                        # at a terminal: hooks, MCP entries, service, journal and tally; receipts stay
npm rm -g @yadriworks/secvelope-cli
```

`secvelope remove --purge` also deletes `.secvelope`, after archiving the receipts to
`~/.secvelope/archive`. Restart any Claude Code session open in the project.

## Remove Secvelope when the CLI is already gone

After `npm rm -g` without `secvelope remove`, stale `.mcp.json` proxy entries break MCP servers: each
server that `secvelope mcp protect` routed through the gateway still starts `secvelope mcp proxy`,
which no longer exists. The leftover hook also blocks every tool call. This is the `remove` fallback.

**Easiest: reinstall, remove, uninstall.** Install the CLI again, run `secvelope remove` in
each project, then uninstall:

```sh
npm install --global @yadriworks/secvelope-cli
cd your-project && secvelope remove
npm rm -g @yadriworks/secvelope-cli
```

**By hand, without the CLI.** In each project:

1. **The hook.** In `.claude/settings.local.json`, delete each hook entry whose command ends in
   `# secvelope-managed:v1` (PreToolUse, SessionStart and Stop). Leave everything else.
2. **Project-scope MCP servers.** For each file `.secvelope/mcp/<server>.json`, replace the entry
   `mcpServers.<server>` in `.mcp.json` with the record's `original` value. Where `original` holds a
   placeholder `${secvelope-keychain:<account>}`, put the secret back. The record's `service` field
   and the account name find it in the Keychain:

   ```sh
   security find-generic-password -s "<service>" -a "<account>" -w
   ```

   Each entry of the record's `secrets` list says where its value goes: `"in": "env"` replaces the
   placeholder in `env.<key>`; `"in": "args"` replaces it in `args[<index>]`, after the recorded
   prefix; `"in": "dsn"` is a Postgres password, which goes back into the URL in `args[<index>]`
   as `:<password>` right after the recorded prefix (`postgres://user` becomes
   `postgres://user:<password>`), exactly as the Keychain returns it.
3. **User- or local-scope MCP servers.** When the record's `scope` is `user` or `local`, change the
   entry with the claude CLI, from the project folder:
   `claude mcp remove -s local <server>`, then
   `claude mcp add-json -s local <server> '<the restored JSON>'` (use `-s user` for user scope).
4. **The Keychain items.** Once the servers start again, delete each item:
   `security delete-generic-password -s "<service>" -a "<account>"`.
5. **Secvelope's state.** The local service exits by itself after 30 idle minutes. Delete the denial
   journal and the session tally (`.secvelope/reports/denials.json`, `.secvelope/tally.json`,
   `.secvelope/tally-shown.json`). Keep `.secvelope` if you want the signed receipts; it holds the
   signing key, so do not commit or share it. Otherwise delete it.
6. Restart Claude Code.
