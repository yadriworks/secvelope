<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Any agent: `secvelope check`

For the full macOS app, see the [Claude Desktop VM preview](claude-desktop.md). The tool-call contract below requires cooperation from the app.

Claude Code is wired natively (a PreToolUse hook, see [claude-code.md](claude-code.md)).
Every other agent uses one generic contract: before it runs a tool call, the agent
pipes that call as JSON to `secvelope check`, and runs the call only when the answer
is allow. The call is evaluated by the project's local gate exactly as a Claude Code
hook call is: the same policy (`.secvelope/policy.json`), the same rules, the same
signed receipts.

```sh
secvelope init --template claude-code  # once per project: policy, keys, local gate (claude-code template on any machine)
echo '{"tool":"read","path":"src/app.py"}' | secvelope check    # exit 0: allowed
echo '{"tool":"read","path":".env"}' | secvelope check          # exit 2: denied
# secvelope denied read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-…, receipt 1f2e3d4c). This is final; tell the user.
```

## Watch multiple agents

In a second terminal, run `secvelope trustview` in the same project. The list
replays recorded decisions and then follows new events. Use `--once` for a
summary. You can simulate two callers without connecting an agent.

```sh
echo '{"tool":"read","path":"README.md"}' | secvelope check --agent codex
echo '{"tool":"read","path":".env"}' | secvelope check --agent custom
```

The label is supplied by the caller. It neither verifies identity nor installs
an adapter. Codex and third-party agents need their executor to route calls
before each action. A decision records permission, not completion.

## Scope: a cooperative gate

`secvelope check` only sees the calls the agent routes through it. An agent (or a
tool implementation) that acts without asking is not checked, and nothing stops it.
Use it inside the tool executor you control, as the examples below do, so every
tool call passes through one function that asks first. For commands whose file
access must be contained regardless of the agent, use kernel confinement
(`secvelope run -- COMMAND`, see [kernel.md](kernel.md)).

For a local stdio MCP server in Claude Code, the [MCP proxy](mcp.md) checks calls
routed through that server. Other built-in client tools require a separate integration.
Native adapters for Codex, Gemini CLI and Cursor are still planned. For a tool runner
you control, use the contract below. For a long-running service see the
[HTTP sidecar setup](setup-guides.md).

## Cursor in a Claude Code project

Cursor loads a project's Claude Code hooks (`.claude/settings*.json`) and sends them
its own events (`preToolUse`, `beforeShellExecution`, `beforeReadFile`, …). The
Secvelope hook handles Claude Code's events only, so it blocks every Cursor tool call
in a project where it is wired: exit 2, with Cursor's deny JSON
(`{"permission":"deny","agent_message":…,"user_message":…}`) and the code
`SECVELOPE_HOOK_EVENT_UNSUPPORTED`. A Cursor call is refused, never let through
unchecked.

When a `.cursor/` folder exists in the project or its git root and the Claude hook is
wired, `secvelope init` and `secvelope status` say so:

```
! cursor  Cursor loads this project's Claude hooks and Secvelope blocks every Cursor tool call here (not supported yet)
```

and the `next:` line points to Claude Code, or to routing Cursor's tool calls through
`secvelope check` as described here. `--json` carries
`"cursor": {"present": true, "dirs": [...]}`.

## The call shape

Exactly one JSON object on stdin (at most 1 MB; 256 KB per call after mapping and
100,000 characters per value). `tool` names the kind; each kind accepts only the
fields listed, and any other field is refused.

| `tool` | required | optional | gate tool |
|---|---|---|---|
| `shell` | `command` | `cwd` | `Bash` |
| `read` | `path` | | `Read` |
| `write` | `path` | `content` | `Write` |
| `edit` | `path` | `old`, `new` | `Edit` |
| `search` | `pattern` | `path` | `Grep` |
| `list` | `path` | | `Glob` (pattern `*` in `path`) |
| `fetch` | `url` | `method` (`GET` or `HEAD`) | `WebFetch` |
| `mcp` | `server`, `name` | `arguments` (object) | `mcp__<server>__<name>` |

```json
{"tool":"shell","command":"git status","cwd":"."}
{"tool":"read","path":"src/app.py"}
{"tool":"write","path":"drafts/notes.md","content":"…"}
{"tool":"edit","path":"src/app.py","old":"a","new":"b"}
{"tool":"search","pattern":"TODO","path":"src"}
{"tool":"list","path":"src"}
{"tool":"fetch","url":"https://example.com/","method":"GET"}
{"tool":"mcp","server":"github","name":"create_issue","arguments":{"title":"…"}}
{"tool":"mcp__github__create_issue","arguments":{"title":"…"}}
```

- Relative paths resolve against the project root, the folder the policy's patterns
  are written for. Absolute paths are taken as given.
- Act on exactly the path you sent. The gate checks `<project>/<path>` as a string,
  never normalized, and resolves each component physically, so `link/..` is checked
  where the operating system opens it. Your tool must open the same string: an
  absolute path as given, a relative one as `<project>/<path>` by string
  concatenation. Do not pass it through `path.join`, `path.resolve`,
  `os.path.normpath` or `os.path.abspath` first: they collapse `..` lexically, and
  when a folder in the path is a symlink the result is a different file from the one
  the gate checked.

  ```js
  // Node
  const target = path.isAbsolute(file) ? file : `${project}/${file}`;
  ```

  ```python
  # Python
  target = path if os.path.isabs(path) else project + "/" + path
  ```
- The gate understands Claude Code's tool names; the table is the whole map
  (`packages/cli/lib/agent-map.cjs`). A policy written for Claude Code applies to
  any agent unchanged: `toolActions.denied`, `bash.allow`/`deny`, `api.allow`/`deny`,
  `readDeny`/`writeDeny` and `unknownTools` all match the gate tool names above.
- `shell` `cwd`: as with the Claude Code hook, a working directory is never
  authority for a path. Outside the project it is refused
  (`SECVELOPE_CHECK_CWD_OUTSIDE`); a folder inside the project other than the root
  cannot be checked (`SECVELOPE_CHECK_CWD_MOVED`), so run the command from the root.
- `fetch` is checked as a read of the URL. A method that sends data (`POST`, `PUT`,
  …) cannot be checked and is refused (`SECVELOPE_CHECK_INPUT_UNSUPPORTED`).
- `mcp` server and tool names are letters, digits, `_` and `-` (no `__`).
- An unknown `tool` is denied (`SECVELOPE_CHECK_TOOL_UNKNOWN`).

## Options and exit codes

```
secvelope check [--project DIR] [--session ID] [--agent NAME] [--json]
```

- `--project DIR` (default: the current directory) is a folder where `secvelope
  init` has run.
- `--agent NAME` (or `SECVELOPE_AGENT`, default `agent`) labels the session.
- `--session ID` (or `SECVELOPE_SESSION`) names the session. The default is
  `<agent>-<12 hex>`, stable per agent label and project, so every call of one
  agent in one project lands in one session.
- `SECVELOPE_CHECK_DEADLINE_MS` (1000 to 10000, default 10000) bounds the whole check.

| exit | meaning | stdout | stderr |
|---|---|---|---|
| 0 | allow | nothing (with `--json`: the decision object) | nothing, or one `secvelope audit: would deny …` line in audit mode |
| 2 | deny, or the call could not be checked | nothing (with `--json`: the decision object) | one sentence |

Anything else (for example the `secvelope` executable missing) must also be
treated as a deny by the caller.

Act only when both hold: the exit status is 0 **and**, with `--json`, stdout is
exactly one JSON object whose `decision` is `allow`. Exit 0 alone is not enough: an
empty or malformed answer, an array, `null`, a missing or unknown `decision`, or a
`deny` with exit 0 is a deny. A nonzero exit is a deny even when its body says
`allow`. The examples do exactly that: they keep a genuine deny object as it is, and
for an unusable answer they raise their own deny with a stable code
(`SECVELOPE_CHECK_NOT_RUN` when `secvelope` could not run,
`SECVELOPE_CHECK_ANSWER_INVALID` for exit 0 without one allow object,
`SECVELOPE_CHECK_ANSWER_CONTRADICTORY` when the exit status and the decision disagree,
`SECVELOPE_CHECK_FAILED` for a nonzero exit without a decision); that deny never
repeats the check's stdout or stderr, and it has `"receipt": null` because no
decision was recorded.

In audit mode a would-deny is an allow: exit 0, `"decision":"allow"`,
`"wouldDeny":true`. The rule above acts on it, as audit mode intends (recorded, not
blocked). Use `--mode enforce` where a deny must stop the call.

### Deny sentences

One line, at most 600 characters, written for the agent to read and relay:

- A policy deny is final:
  `secvelope denied <tool> <target>: <reason> (<code>, rule <ruleId>, receipt <8 hex>). This is final; tell the user.`
- A call the gate could not parse in this form is recoverable with a simpler form:
  `secvelope couldn't check <tool> <target>: <why> (<code>, receipt <8 hex>). Tell the user, or use a simpler form.`
- A failure of the check itself (no project state, a gate that cannot start, the
  deadline, malformed input) is a deny too, with its own code:
  `secvelope blocked <tool> <target>: <what failed> (<code>). Tell the user to run secvelope status.`

### `--json` decision object

One JSON line on stdout, for allow and deny alike:

| field | value |
|---|---|
| `decision` | `allow` or `deny` |
| `code` | the reason code (`PATH_READDENY`, `API_NOT_ALLOWED`, `SECVELOPE_CHECK_INPUT_INVALID`, …); `null` on a plain allow; an advisory code such as `UNKNOWN_TOOL_AUDIT` on an allow that was recorded as advisory |
| `ruleId` | the policy rule that matched, or `null` |
| `reason` | the deny sentence (also on stderr); `null` on an allow |
| `receipt` | the signed receipt's hash (64 hex), or `null` when no decision was recorded |
| `layer` | the gate layer that decided (`file-tools`, `bash`, `policy`, …), or `check` for a failure of the check itself |
| `mode` | the policy mode (`enforce`, `audit`, `frozen`) |
| `tool`, `gateTool` | the generic kind and the gate tool it mapped to |
| `session`, `decisionId` | the receipt's session id and event id |
| `wouldDeny` | on an allow: `true` when a recording mode let through a call enforce would deny (a policy rule, or a call the gate could not check) |
| `class` | the decision class: `allow`, `advisory`, `would-deny`, `ran-unchecked` or `blocked` |

### Fail-closed codes

| code | when |
|---|---|
| `SECVELOPE_CHECK_INPUT_INVALID` | stdin is not one JSON object in the shape above |
| `SECVELOPE_CHECK_INPUT_TOO_LARGE` | over the size limits |
| `SECVELOPE_CHECK_INPUT_UNSUPPORTED` | a `fetch` method other than GET/HEAD |
| `SECVELOPE_CHECK_TOOL_UNKNOWN` | a `tool` kind not in the table |
| `SECVELOPE_CHECK_ARGS_INVALID` | an unknown option, or an invalid `--session`/`--agent` |
| `SECVELOPE_CHECK_PROJECT_MISSING` | the project has no Secvelope state (run `secvelope init`) |
| `SECVELOPE_PROJECT_MOVED` | the project's state was set up for another folder: it was moved, renamed or copied (after a move, run `secvelope relocate`; a copy needs its own `secvelope init`) |
| `SECVELOPE_CHECK_CWD_OUTSIDE`, `SECVELOPE_CHECK_CWD_MOVED` | a `shell` `cwd` outside the project, or not its root |
| `SECVELOPE_GATE_UNAVAILABLE` | the local gate was not running and did not start within the deadline |
| `SECVELOPE_CHECK_DEADLINE` | the check did not finish within the deadline |
| `SECVELOPE_GATE_RESPONSE_INVALID` | the gate's answer did not match the call |

A stopped gate is started automatically within the deadline, as for the hook.

## Sessions, receipts and `secvelope runs`

Every checked call, allowed or denied, is a signed receipt carrying its session id.
A receipt records the gate's decision, not what happened next: a permitted command
that then fails still has a valid allow receipt. A call that could not be checked
(no project state, an unknown tool kind) may have no receipt: the check's own deny
then has `"receipt": null`. When `secvelope` could not run or gave no usable answer,
the examples' own deny also has `"receipt": null`. A genuine gate deny keeps the
receipt the gate gave it.

```sh
secvelope runs                 # kernel runs, then one line per gate session: decisions, blocked, agent
secvelope runs show SESSION    # one session, decision by decision
secvelope runs --json
secvelope verify               # checks the receipts' signatures and chain
```

`secvelope verify` checks tool-decision receipts (`scope: tool-decision-receipts`); it
does not verify kernel run reports (`kernelRunReportsVerified: false`).

`secvelope runs` lists the gate sessions from the verified signed receipts, newest
first, next to the kernel runs. A default session (`<agent>-<12 hex>`) shows its
agent label, for example `(agent demo)`; a session passed with `--session`, and a
Claude Code session, show their id only; Secvelope's own self-test sessions are
labelled `(self-test)`. With `--json` each session carries `agent` (or `null`).

## Templates

`secvelope init` picks the `claude-code` template when Claude Code is found and the
`default` template otherwise. The same generic call can get different answers:

| call | `claude-code` | `default` |
|---|---|---|
| `read src/app.py` | allowed | denied (`PATH_NOT_ALLOWED`: only `README.md`, `docs/**`, `drafts/**` are readable) |
| `read .env`, `shell cat .env`, `write .env` | denied | denied |
| `shell git status` | allowed | denied (only `cat`, `ls`, `pwd`) |
| `fetch http://…` | denied (`API_NOT_ALLOWED`: only `https://*`, plus `http://localhost` and `http://127.0.0.1` for a local dev server) | denied (no URL allowed) |
| `read` or `write` in the OS temp folder | allowed when `secvelope init` wrote its grant into the policy (the deny lists still apply) | denied (`PATH_OUTSIDE_SCOPE`) |
| `mcp` tool not listed | recorded, not blocked (`unknownTools: audit`) | denied (`unknownTools: deny`) |

Review and edit `.secvelope/policy.json` for your agent; `secvelope policy check`
validates it.

## The same policy on the Sentinel control plane

`secvelope policy export --sentinel` converts the accepted policy into a Sentinel policy
definition for `POST /v1/deploy`, so the agent can ask the central `POST /v1/evaluate` as
well as `secvelope check`. Sentinel enforces only what it can express; the rules it cannot
(content guardrails, URL lists, `unknownTools` and others) are listed by the export and
stay enforced locally. See [sentinel-export.md](sentinel-export.md).

## Wiring a custom agent

Put the check in the one function that executes tool calls, act only on exit 0
with one JSON `allow` decision, and raise on anything else (see
[Options and exit codes](#options-and-exit-codes)). Runnable, dependency-free
examples:

- Python: [`examples/python/guarded_tools.py`](../examples/python/guarded_tools.py),
  a `GuardedTools` executor (`run_shell`, `read_file`, `write_file`, `fetch`).
  `python3 examples/python/guarded_tools.py /path/to/project` reads `src/app.py`
  and `.env` there and prints each decision.
- JavaScript: [`examples/node/guarded-tools.mjs`](../examples/node/guarded-tools.mjs),
  the same as `guardedTools(project)`.
- In both, `fetch` never follows a redirect on its own: it checks every redirect
  hop with `secvelope check` before requesting it, and stops with a deny after 5 hops.
- A permitted shell command that exits nonzero is a tool failure, not a deny and not
  a result: the Node `runShell` throws `execSync`'s error (its `status` is the exit
  status) and the Python `run_shell` raises `subprocess.CalledProcessError` (its
  `returncode`). Neither is `SecvelopeDenied`.
- Shell: [`examples/shell/secvelope-guard.sh`](../examples/shell/secvelope-guard.sh)
  `[--project DIR] -- COMMAND [ARGS...]` checks the command, then runs it.
- [mac-pilot.md](mac-pilot.md) runs the Node and Python examples against an
  installed CLI tarball in two synthetic projects on a Mac, and states the limits of
  such a same-user local demonstration.

```python
from guarded_tools import GuardedTools, SecvelopeDenied

tools = GuardedTools("/path/to/project", agent="my-agent")
try:
    text = tools.read_file(".env")
except SecvelopeDenied as denied:
    tool_result = str(denied)   # hand the sentence back to the model as the tool result
```

Hand the deny sentence back to the model as the tool's result. It says the deny is
final and to tell the user, so the model does not retry the same action another way.

## OpenAI Agents SDK

[`examples/openai-agents/guarded_agent.py`](../examples/openai-agents/guarded_agent.py)
is an Agents SDK agent (`openai-agents` 0.22.1 or later) whose `list_dir`,
`read_file`, `write_file` and `run_shell` function tools each ask
`secvelope check --agent openai-agents` first and, on a deny, return the sentence as
the tool result instead of acting. `secvelope_mcp_guardrail` adds the same check to
an MCP server's `tool_input_guardrails`. `--selftest` runs the four tools against
the project without the SDK, a model or an API key; the demo run reads
`OPENAI_API_KEY` from your environment and ends with `secvelope runs show`. Because
other processes of the same user can read a process's start-up environment, the
demo re-executes itself with an environment that has no `OPENAI_` variable and
hands the new process the key over an inherited pipe; the SDK gets it in memory.
Every `OPENAI_` variable is also removed from the environment of `secvelope check`,
of `secvelope runs show` and of every command `run_shell` starts. So once the agent
runs, the key is in the environment of no process this script runs as or starts,
and the script never writes or logs it. Not guaranteed: tool commands still run as
your user and can read anything your user can read, such as a file that holds the
key; reading other processes' memory is out of scope here. The agent itself is not
kernel-confined today: `secvelope run` has no network and starts only node, npm,
python3 and sh, so it cannot host an agent that calls a hosted model, and
`run_shell` starts its commands directly, as your user. See its
[README](../examples/openai-agents/README.md).

Scope: only calls that go through these tools, or through an MCP server with the
guardrail, are checked. Calls that do not, such as hosted tools (web search, file
search, code interpreter, a hosted shell), which run on OpenAI's servers, and
handoffs to agents whose tools are not wrapped, are not checked. The example
refuses to start with any of them.

## HTTP methods, typed argument rules, and human approvals

- **HTTP methods (`fetch`)**: `GET` and `HEAD` are permitted by default when the URL matches `toolActions.api.allow`. Other methods (`POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`) are denied with `API_METHOD_NOT_ALLOWED` unless explicitly permitted by `toolActions.api.allowedMethods` or a method-prefixed rule such as `"POST https://api.example.com/*"` in `toolActions.api.allow` (with optional `allowedDomains` / `deniedDomains`).
- **Typed argument rules**: Add `toolActions.argumentRules` to constrain numeric bounds (`maxAmount`, `min`, `max`), `allowlist` / `denylist`, `allowedDomains` / `deniedDomains`, `allowedRecordIds`, and regex `pattern` / `denyPattern` on any tool or MCP call argument.
- **Human approvals (`approval-required`)**: Rules with `"action": "approval-required"` (or top-level `approvals.rules`) exit `3` with `"decision": "approval-required"`, a signed receipt, and an `approvalId`. Approve with `secvelope approve <approvalId>` and re-run `secvelope check --approval-token <token>` (single-use, TTL-bounded).
- **Subfolder discovery**: When `--project` is omitted, `secvelope check`, `secvelope status`, `secvelope verify`, and other project commands automatically walk up parent directories until `.secvelope/` is found, stopping strictly before `$HOME` and `/`.

Setup for each kind of agent, including Claude Code, other coding agents, local general-purpose agents and backend sidecars: [setup-guides.md](setup-guides.md).
