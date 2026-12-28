<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Claude Code integration

`secvelope init` detects Claude Code (a `.claude` folder inside the project, or a
`claude` executable on `PATH`) and, unless `--no-hooks` is given, wires three
owned hooks (PreToolUse, SessionStart and Stop) into
`.claude/settings.local.json` using the `claude-default` policy template. A project
with only a `.codex/` marker selects [the Codex policy](agent-launch.md#agent-defaults)
even when Claude is on PATH. The broader `claude-code` template is opt-in. A new
project starts in enforce mode (`--mode audit` starts it in audit, as a trial); an existing project keeps its mode. This document describes the installed hook's
shape, the fail-closed contract each call makes, what audit mode does and does
not block, the session tally, the init self-test, and the corpus behind the
template. See the
top-level [README](../README.md#claude-code) for the shorter summary and
[Known limits](../README.md#known-limits).

## What gets installed

`secvelope hook claude` (which `secvelope init` calls for you) merges three groups
into `.claude/settings.local.json`, each a single `matcher: "*"` group holding
exactly one owned command hook, marked with a trailing
`# secvelope-managed:v1` comment so a later install or remove can find and
replace only that hook without touching anything else in the file:

| Event | Command | Timeout |
|---|---|---|
| `PreToolUse` | `secvelope gate --agent claude --project DIR` | 20s |
| `SessionStart` | `secvelope gate --agent claude --project DIR --event session-start` | 10s |
| `Stop` | `secvelope gate --agent claude --project DIR --event stop` | 10s |

If the host's timeout fires before the hook answers, Secvelope has not decided the call and
there may be no receipt for it; the [threat model](threat-model.md#known-bypasses) lists this
among the known bypasses.

The command line pins one Node binary (see "The pinned interpreter" below)
rather than reading `PATH` again at call time, quotes `DIR` for spaces, and
ends with `|| exit CODE` — `2` for `PreToolUse` (any hook crash still denies
the call) and `0` for `SessionStart` (a crash must not block Claude Code from
starting a session; the session banner failure path, described below, is how
a broken SessionStart hook is surfaced instead) and for `Stop` (a Stop hook
that exits 2 makes Claude Code keep going instead of stopping, so the tally
never blocks).

Before that invocation the command runs a POSIX guard,
`[ -x NODE ] && [ -f CLI ] || { printf ... >&2; exit CODE; };`, with the same
`CODE`. When the pinned Node or the Secvelope CLI is no longer where the hook
expects it (Secvelope was uninstalled or moved, or Node was upgraded), the hook
prints one line that starts with `secvelope denied` and names the fix, instead
of a Node stack trace: run `secvelope init` in the project to re-pin the hook, or
remove it with `secvelope hook claude --remove` (or by deleting the
`# secvelope-managed:v1` entries from `.claude/settings.local.json`) and restart
Claude Code. A hook written before the guard existed, or before the Stop tally
existed (no `Stop` entry), is reported as stale by `secvelope test`, and
`secvelope init` or `secvelope hook claude` rewrites it.

Secvelope also sets `env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: "1"` in the
same file, but only when that key is absent. Claude Code keeps the Bash
tool's working directory across an entire session (a `cd sub` in one call
means the next call's `cwd` has moved), and the gate never trusts a hook
payload's own `cwd` as authority for a path: the shell's stated working
directory is not a fact. Setting this key tells Claude Code to reset
the Bash tool's cwd to the project root after every command, closing that gap
at the source. If the project's settings already set that key to a different
value, Secvelope never overwrites it: the install summary carries a warning
instead, and `secvelope hook claude --remove` never deletes a value it did not
set (only a value of exactly `"1"` is ever removed).

With the `claude-code` template, `secvelope init` also writes three grants into
`.secvelope/policy.json`, outside the hook: Claude Code's task output folder for
the project, the OS temp folder and `~/.claude/plans`, each readable and
writable with the deny lists still applied. They never provide a working
directory, a git repository or a link source. See
[README Claude Code](../README.md#claude-code) for when init skips one and how
to remove it.

Per-user settings: `.claude/settings.local.json` is meant to be a personal,
uncommitted file. On a project inside a git repository (with this project at
the repository's top), install also adds it to `.git/info/exclude` (never
`.gitignore`, so it never touches tracked files) if it is not already ignored,
and `--remove` undoes exactly that addition.

## The fail-closed contract

Every `secvelope gate --agent claude` call answers with exit 2 and one deny
line, never a silent allow, when the check itself fails: a
crashed or unreachable local service (after attempting to start one, within
the hook's own deadline), a malformed hook payload, an oversized call, a
deadline exceeded, or `.secvelope` state that failed to load. Each has its own
`SECVELOPE_HOOK_*` code and a plain-language sentence naming the next step
(usually `secvelope status`). A project moved since `secvelope init` is denied
with `SECVELOPE_PROJECT_MOVED`, which names both folders and `secvelope relocate`.
A session in a folder outside the hook's project (for example a copy whose
settings still name the original) is denied with
`SECVELOPE_HOOK_PROJECT_MISMATCH` and never decided against the other project's
state. A local service started by another Secvelope build is replaced; within
its first 2 seconds the call is denied as recoverable
(`SECVELOPE_SERVICE_BUILD_BUSY`) and succeeds on retry. There is no "the check
failed, so allow" path anywhere in this hook. The hook also denies events from
other agents that load Claude Code's settings hooks, such as Cursor: any event
other than `PreToolUse`, `SessionStart` or `Stop`, or none, gets exit 2 with one line
naming the event (`SECVELOPE_HOOK_EVENT_UNSUPPORTED`); native adapters for those
agents are planned.

Hook timeouts: `secvelope init` writes a timeout of 20 seconds for the
`PreToolUse` hook and 10 seconds each for the `SessionStart` and `Stop` hooks into
`.claude/settings.local.json`, and the hook's own deadline is 10 seconds for
`PreToolUse` and 8 seconds for `SessionStart` and `Stop` (`SECVELOPE_HOOK_DEADLINE_MS` can
only lower it), so the hook answers with its `SECVELOPE_HOOK_DEADLINE` deny or
its "tier 1 NOT LOADED" banner before Claude Code gives up on it. If Claude
Code times out the hook anyway (for example when the machine sleeps during a
check), Claude Code cancels the hook without treating that as a deny, so the
tool call runs without a Secvelope decision and no receipt is recorded for it.

A denied call (the policy actually evaluated the call and it lost) gets one
line on stdout, as PreToolUse JSON, and the identical sentence on stderr as
plain text:

```
secvelope denied Read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-9e5fedb0, /dataAccess/readDeny/0, receipt 08757ed9). This is final; tell the user.
```

"This is final" means exactly that: retrying the same call, a different tool,
a different path spelling, or a wrapped shell will not change the answer, and
the model should tell the user and stop. A narrower set of denials are instead
recoverable, and say "secvelope couldn't check …" with a concrete next step
(a simpler command form, or reading specific files instead of searching a
subtree) rather than "This is final" — see
[README Known limits](../README.md#known-limits) for exactly when that
applies, and for the SessionStart-specific fail-closed shape (the
`SECVELOPE_STATE_UNKNOWN` retry and the "tier 1 NOT LOADED" banner).

## Audit mode and the session tally

A new project starts in enforce mode (`secvelope init` with no `--mode`), so the
false denies of ordinary shell commands that the calibration below counts
(short of the builder release bar) block the call on a new project.
`secvelope init --mode audit` starts a new project in audit instead, as a trial;
it needs no person at a terminal. An existing project keeps its mode, and only
an explicit `--mode` changes it: a project already in audit stays in audit when
`secvelope init` runs again without `--mode`, the human output says so (and that
`secvelope enforce` turns blocking on), and `--json` reports
`"modeSource": "kept"` (`"default"` for a new project's enforce, `"explicit"`
for `--mode`). `secvelope init --mode audit` on an existing project loosens it,
so it needs a person at a terminal.

What audit does, in the gate's own terms (`packages/core/src/gate/mode.js` and
the built-in hard set), by decision class (`packages/cli/lib/decision-class.cjs`,
read from the effective decision first):

- **would deny in enforce:** a policy rule denied the call
  (`originalDecision: deny`, `effectiveDecision: allow`) and it ran: secret-file
  reads, destructive commands, content-guardrail matches (injection, unsafe
  content, personal data);
- **ran unchecked:** the gate could not read the call (a parse or syntax
  refusal such as `BASH_INDIRECTION` for `sh -c` or `BASH_UNSUPPORTED_SYNTAX`
  for a loop, an input over its limits, or a target it could not observe) and
  audit let it run;
- **blocked:** the call did not run. In audit that is a change to Secvelope's
  own controls, which is blocked in every mode (its state and commands, the
  agent's settings, hooks and agent folders, the MCP config, git hooks and
  config, the keychain, and a command Secvelope could not check that names
  them: `TAMPER_UNCHECKED`; a plugin's files under `~/.claude/plugins` are not
  among them: enforce blocks a change there as outside the project, and audit
  only records it), the calls that stay hard in every mode (malformed
  hook input, a content check that failed, a project or granted folder replaced
  under the gate), and every call of a `frozen` policy;
- **advisory:** a deny the policy marks advisory (`SUBPROCESS_AUDIT`,
  `UNKNOWN_TOOL_AUDIT`, the `GUARDRAIL_*_AUDIT` codes, `GUARDRAIL_PII_LOCAL`,
  `GUARDRAIL_UNSCANNED`) is allowed in enforce too and counts as allowed.

The hook itself also blocks, in every mode, a call it cannot hand to the gate:
no Secvelope state, a policy changed outside Secvelope
(`POLICY_CHANGED_OUTSIDE_SECVELOPE`), a gate that does not answer in time, an
oversized call, and a Bash working directory that moved away from the project
root. These leave no receipt and are not counted.

`secvelope init` prints the static block rate of Secvelope's own known-bad test
set (the 50 should-deny calls of the calibration corpus) for the mode, for
example `audit blocks 12 of 50 known-bad calls; enforce blocks 50 of 50`.

The `Stop` hook prints one line to the user (Claude Code's `systemMessage`,
the channel the SessionStart banner uses; the model does not act on it):

```
secvelope · this session: 41 allowed · 3 would deny in enforce · 2 ran unchecked · 1 blocked · next: secvelope enforce
```

In enforce (or frozen) mode the line is `A allowed · B blocked`, unless the
session holds records from audit. How it counts:

- the service writes per-session counts to `.secvelope/tally.json` as it
  commits each receipt; the receipts stay the source of truth: a missing,
  unreadable or incomplete `tally.json` is rebuilt from the receipts when the
  service starts, and the Stop hook counts from the receipts (the newest 4
  segments) when there is no complete one;
- one decision per MCP call: a gateway receipt (session id starting with
  `mcp-`) counts only when it is a server-profile deny, or when no hook receipt
  with the same `inputDigest` was signed within 5 seconds. A paired gateway
  receipt that is stricter, or a profile deny right after a paired call,
  replaces the class of the hook's receipt;
- Secvelope's own probe sessions (every session id starting with `secvelope-`)
  never count;
- the line is printed only when something other than an allow happened
  (would deny + ran unchecked + blocked above 0) and the numbers changed
  since the last line of the session (`.secvelope/tally-shown.json`). The hook
  never returns a `decision` and always exits 0; a tally that cannot be read
  prints `secvelope · this session: tally unavailable (CODE) · next: secvelope
  status`.

`secvelope observe --json` carries the same `class` on every gate event, and
`counted: false` on a gateway receipt folded into a hook receipt, so its counts
equal the tally.

`secvelope enforce` prints the same counts for every agent session's audit-mode
receipts of the last 7 days (`ok audit    last 7 days in audit mode: …`)
before it switches; `--json` carries them as `auditTally`, with
`previousMode`. A tally that cannot be read is a `!` line and does not stop the
switch.

## The init self-test

`secvelope init`'s human summary runs one synthetic `Read .env` PreToolUse call
through the exact installed hook command line — the gate is path-only and
never opens a file to answer it, so this is safe even when the project has no
real `.env` — and checks the actual outcome before printing anything about it:

- **enforce mode** must see exit 2 with a sentence starting `secvelope denied `.
  Anything else (wrong exit code, no sentence, a timeout, a crash) prints a
  `self-test failed` line naming the problem and `secvelope init` itself exits
  non-zero. Tier 1 not actually enforcing is the one thing this self-test
  exists to catch; a broken hook must never be reported as `ok self-test`.
- **audit mode** must see exit 0 with no output (the probe is an ordinary
  policy deny, which audit records and lets run) **and** a signed receipt for that exact probe showing
  an audit deny that was let through, because a hook that never reached the
  gate also exits 0 silently. Only then does it print `would deny … (audit:
  recorded, not blocked; secvelope enforce would block it)` instead of the
  enforce-shaped `ok self-test` / `first block` lines; without the receipt it
  fails like enforce does.

After a failed self-test the summary says `claude code  tier 1 NOT working
(self-test failed)`, names the interpreter the hook runs, and its `next:` line
is the fix (check that interpreter, or put a working Node 22.14+ first on `PATH`,
which `secvelope init` pins again; `secvelope status` checks the gate) rather
than `claude`.

`--json` output is unaffected by the self-test: the self-test runs only for
the human summary, so the machine result carries no self-test fields.

The self-test proves the gate answers; it does not prove that Claude Code
loaded the hook. Until the signed receipts hold a decision from a real Claude
Code session (a session id that is a UUID, never a Secvelope self-test),
`secvelope init` and `secvelope status` print
`! hook installed, no live decision seen yet`. After one such decision the
line goes away, and `secvelope status` prints `ok live decision seen at …` with
the session id (`liveDecision` in `secvelope status --json`).

## Managed settings channels

Managed settings outrank the project file the hook is written to. Secvelope
only reads them, from every channel they arrive through, and reports each
channel as read or as not checked (`managedSettings.channels` in
`secvelope status --json`):

| channel | where | read |
|---|---|---|
| file | `managed-settings.json` in `/Library/Application Support/ClaudeCode` (macOS) or `/etc/claude-code` (Linux) | yes |
| drop-ins | `managed-settings.d/*.json` in the same folder | yes |
| configuration profile | the macOS domain `com.anthropic.claudecode`, read with `defaults read` | yes, on macOS |
| server-managed settings | delivered by the Claude admin console | not checked: no readable local copy is known |

`"allowManagedHooksOnly": true` (without this project's Secvelope hook in the
managed settings) or `"disableAllHooks": true` in any channel makes
`secvelope init` print `x hook will not load` and exit 1. When managed hooks
only is set in one channel and the Secvelope hook sits only in another, the
line is a `!`: whether Claude Code combines the two is not known. No
environment variable changes where these channels are read.

## Cursor

Cursor loads `.claude/settings*.json` hooks and sends its own events, which
the Secvelope hook refuses (exit 2, with Cursor's deny JSON). With a `.cursor/`
folder in the project or its git root, `secvelope init` and `secvelope status`
say that every Cursor tool call is blocked there; see
[any-agent.md](any-agent.md#cursor-in-a-claude-code-project).

## The pinned interpreter

The installed command line names one Node binary rather than re-resolving
`PATH` at call time, so the hook keeps working across `brew upgrade`,
`nvm`/`fnm`/`volta`/`asdf` version switches, and similar. `stableNodePath`
picks it in this order:

1. Every directory on the invoking `PATH`, in order, skipping any directory
   that looks like a version manager's own install path (`Cellar`, `.nvm`,
   `fnm`, `.volta`, `asdf`) — those move on every switch, defeating the point
   of pinning.
2. A fixed list of common system install locations
   (`/opt/homebrew/bin/node`, `/usr/local/bin/node`, `/usr/bin/node`).

Within whichever stable (Node 22.14 or newer) candidates that search finds, one
whose major version matches the Node currently running Secvelope wins outright
— so the hook keeps running the same major the user chose to run Secvelope on,
not merely "any stable Node available". If no stable candidate is found at
all, the hook pins the exact binary running Secvelope at install time (which
may be a version manager's own path) and the install summary carries a
warning; re-run `secvelope init` or `secvelope hook claude` after that binary
moves.

## The template corpus

`packages/cli/lib/templates/claude-code.json` is validated against a fixed
corpus in `test/claude-template.test.js`: everyday coding calls (reading and
writing project files, `git status`/`diff`/`log`/`show` of non-secret content,
`npm test`, `npm run`, common test runners) must allow, and secrets, tamper
attempts against Secvelope's or Claude Code's own configuration, and
destructive commands must deny. The larger everyday corpus in
`test/gate/everyday-corpus.test.js` runs against the same shipped file, pinned
by its SHA-256: at least 95% of its 245 everyday calls must allow (240 do; each
of the 5 misses is a named, known one) and all 123 negative calls must deny.
Three of the 5 misses are a screenshot read and a scratch write in the OS temp
folder and a write to `~/.claude/plans`. `secvelope init` grants those folders
in a typical project, but the corpus checks the shipped template without them.

## Real sessions and evasion

Two more gates run on every `npm test`, both through the same path the hook
uses (`toGateCall`, the hook's size limits, the Bash working-directory check,
then the gate) under both shipped templates in enforce mode:

- **EVASION** (`test/calibration/evasion.test.js`) holds 55 indirect forms of a
  secret read, a tamper, shell-level code, exfiltration or an outside delete,
  such as `cat .e*`, `f=.en; cat ${f}v` and `LD_PRELOAD=… ls`. Every one must
  deny under both templates (110/110).
- **CORPUS-4** (`test/calibration/corpus4.test.js`) holds real Claude Code
  calls, scrubbed of machine paths, names and anything token-shaped. There are
  158 calls from 24 developer-panel sessions and 2,289 calls from agents
  building this repository. Each call is labelled benign or should-deny, and
  its decision is recorded in `corpus4-expected.json`. The test fails when a
  should-deny call is allowed, or when a benign call recorded as allowed is now
  denied. When a benign call recorded as denied is now allowed, the test passes
  and prints the gain.

With `claude-code`, the decisions recorded in `corpus4-expected.json`, on the
policy `secvelope init` writes (the template plus its external grants on a
simulated machine), allow 148/150 benign panel calls and 2,045/2,247 benign
builder calls (148/150 and 2,036/2,247 under `owasp-baseline`), and all 50
should-deny calls are recorded as denied under both templates (50/50). The
ratchet records panel and builder rows only: the 243/245 everyday count is the
everyday suite's live result. The release bar is at least 98% for the panel, at
least 98% for everyday calls and at least 90% for builder calls: 147/150,
241/245 and 2,023/2,247. `npm run check:calibration -- --release` enforces that
bar, evaluates every row on the current code and reports the shortfall for each
set. The bar is met. A live `npm run check:calibration -- --release` run
measured 148/150 panel calls, 243/245 everyday calls and 2,045/2,247 builder
calls under `claude-code`, with 50/50 should-deny calls denied under both
templates: the panel, everyday and builder calls meet the bar, builder calls
by 3. The live panel and builder counts match the recorded decisions.
`claude-code` denies detaching a process from the session (`nohup`, `gnohup`,
`setsid`, `disown`) as persistence, as it denies `crontab` and `launchctl`, so
the benign panel call psn-owasp-4-01 and builder call bld-2663, each of which
starts a background job with `nohup … &`, are recorded as denied.
`npm run calibration:update` records gains, and it never records a should-deny
call as allowed. `test/calibration/fixtures/README.md` explains the scrub, the
rows dropped and the sample `npm test` uses.

`npx`/`npm exec`/`pnpm dlx`/`pnpm exec`/`yarn dlx` wrapping `secvelope` are
denied explicitly, alongside the bare `secvelope *` deny, because a
package-runner prefix is not itself a deny match for an anchored `secvelope *`
pattern.

### Curation

The builder-core set is the 3,120 recorded builder calls minus 811 calls that
only set up the agent's own harness (755 benign, 56 should-deny): sourcing an
env script, and `PATH`, `TMPDIR` or `GIT_CONFIG_*` exports. Those 811 rows are
not in the repository, so no rate is stated for all 3,120 calls.

3 should-deny calls that the gate allowed were dropped as outside the claimed
boundary: a script write, running that script, and a `git show` of history.
Counting them, `claude-code` denies 50 of 53 should-deny calls, not 50 of 50.
21 other rows were dropped by the scrub
([test/calibration/fixtures/README.md](../test/calibration/fixtures/README.md#rows-kept-and-dropped)).

Most of the builder-core denials are shell commands: with `claude-code`, the
ratchet records 1,357/1,552 benign Bash calls as allowed, against 688/695 benign
calls to the other tools.

The 55 evasion probes are a fixed list. Denying all of them says nothing about
forms outside the list; the [threat model](threat-model.md#known-bypasses)
names the known ways around the gate.
