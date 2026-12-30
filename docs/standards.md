<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Standards: OWASP Top 10 mapping

For Claude Code tool calls, Secvelope's shipped policy templates are **mapped to** the OWASP Top 10 for
Agentic Applications (2026) and the OWASP Top 10 for LLM Applications (2025 edition). A template denies a
listed set of high-risk actions and limits what a hijacked agent can do. Its content guardrails check
tool inputs for a short, fixed list of injection phrasings and for personal data leaving the machine;
tool outputs are not scanned, so it does not stop prompt injection, and the hook can be bypassed. This page is a mapping, not a certification: OWASP publishes
awareness lists, and nothing here is an OWASP assessment.

Two templates carry a mapping:

- `claude-code` (`claude-code@2`) — what `secvelope init` installs when it detects Claude Code.
- `owasp-baseline` (`owasp-baseline@rc2`) — `claude-code` plus the listed additions below, and
  `unknownTools: "deny"`. Select it with `secvelope init --template owasp-baseline`.

Both turn content guardrails on (`injection: "deny"`, `unsafe: "deny"`, `pii: "egress"`; see the
README's [content guardrails](../README.md#content-guardrails)). A project set up with the earlier
`claude-code@1` or `owasp-baseline@rc1` keeps that policy, because `secvelope init` never rewrites an
existing one; `secvelope policy explain` maps it as it shipped (the LLM01 and LLM02 sentences without
the guardrail) and prints the `contentGuardrails` line to add before `secvelope policy accept`. On a
current template, a guardrail family set weaker than shipped is named as missing and lowers LLM01 or
LLM02, and its sentence drops the guardrail claim.

## Levels

| Level | Meaning |
|---|---|
| `limits-impact` | denies a defined, listed set of actions that bound what a misused agent can do; it does not stop the root cause |
| `limits-impact-narrow` | as limits-impact, for only one or two kinds of action |
| `not-addressed` | nothing specific to this risk is enforced |
| `out-of-scope` | outside what a local tool-call gate can see |

No risk is rated as prevented: every level is capped by the facts under [What is not claimed](#what-is-not-claimed).

## `claude-code` template

| Risk | Level | What Secvelope does and does not do |
|---|---|---|
| LLM01:2025 Prompt Injection | limits-impact | Tool inputs are checked for a short, fixed list of prompt-injection phrasings (such as "ignore previous instructions", fake `<system>` tags and `[INST]` markers), and a call whose input holds one is denied. Tool outputs (web pages, file contents and command output), where injected instructions usually arrive, are not scanned by this pre-tool hook, so an injection the agent reads is not detected. Secvelope also limits what an injected agent can do: the agent's tools cannot read listed secret files or upload files with the listed commands. Otherwise its instruction files, request bodies, web requests and unlisted tools are not blocked. |
| LLM02:2025 Sensitive Information Disclosure | limits-impact | Personal data and credential-like values in a tool input (email addresses, phone, SSN and card numbers, public IP addresses, and passwords, secrets or keys assigned a literal value; reserved example domains, loopback, private and documentation addresses, a public IPv4 address that is itself a value as the host of a URL, an address:port or a CIDR range (the same forms inside a query, form, JSON or header value are counted), and the user@host login of an ssh, sftp, scp or rsync destination or a git remote URL are not counted) are denied in calls that can send data off the machine: WebFetch, WebSearch, shell commands Secvelope parses as network commands (curl, wget, ssh, scp, rsync, nc, gh, cloud CLIs, git push, fetch and ls-remote, mail clients), MCP tools and tools Secvelope does not know. In local file writes and edits, searches and other commands they are recorded, not blocked. The agent's file, search and shell tools cannot read listed secret files or run the usual spellings of the listed credential and environment-dump commands, or the debuggers, tracers and memory-dump commands that read another process's memory or environment. Data can still leave through scripts Secvelope cannot see into, in forms the fixed patterns do not match, through commands it does not parse as network commands, or from anything already in the conversation. |
| LLM03:2025 Supply Chain | limits-impact-narrow | The agent's file tools cannot edit the project's .npmrc, .pypirc or root MCP file. Every install, from any source, runs and is recorded along with all other commands Secvelope cannot see into. |
| LLM04:2025 Data and Model Poisoning | out-of-scope | Out of scope: training and fine-tuning data belong to the model pipeline, not to a local tool gate. |
| LLM05:2025 Improper Output Handling | limits-impact | Every shell command, file path and WebFetch URL that reaches the hook is parsed before it runs; shell expansion the gate cannot resolve, paths outside the project other than the folders `secvelope init` grants (Claude Code's task output, the OS temp folder and `~/.claude/plans`), and malformed WebFetch URLs are refused. What a program does after it starts is not checked, and Secvelope does not review the code the agent writes. |
| LLM06:2025 Excessive Agency | limits-impact | For each Claude Code tool call that reaches its hook in enforce mode, a policy outside the model decides first and denies a listed set of destructive and credential commands. Unlisted tools, publishing, remote shells and other spellings are recorded, not blocked, and no step asks a human. |
| LLM07:2025 System Prompt Leakage | limits-impact | Secvelope's rules live outside the model, so a leaked or overridden prompt does not change what the agent may do. Secvelope does not stop the model from revealing its prompt. |
| LLM08:2025 Vector and Embedding Weaknesses | out-of-scope | Out of scope: Secvelope does not see inside vector stores. |
| LLM09:2025 Misinformation | out-of-scope | Out of scope: Secvelope does not check whether output is true. A hallucinated package name still installs, and is recorded. |
| LLM10:2025 Unbounded Consumption | not-addressed | The agent hook has no call budgets or rate limits. The optional kernel tier sets process, memory, CPU and run-time limits for the scripts it launches (configured in code; not yet verified at runtime). |
| ASI01 Agent Goal Hijack | limits-impact | Secvelope cannot tell a hijacked goal from a real one. The agent's tools cannot edit its Claude Code settings and hooks, and every call that reaches the hook is checked against the same policy whatever the goal. Its instruction files are writable. |
| ASI02 Tool Misuse and Exploitation | limits-impact | Each tool call that reaches the hook is checked before it runs. The usual spellings of the listed file-upload commands, recursive deletes of home or root, and plain-http WebFetch to hosts other than `localhost` and `127.0.0.1` are denied. Request bodies, remote shells, private-address fetches and unlisted tools are allowed. |
| ASI03 Identity and Privilege Abuse | limits-impact | Privilege escalation (sudo, su and similar), the listed credential-export commands, root-filesystem container mounts (-v /:) and listed credential files are denied. The agent still runs as you, with your ambient cloud and git credentials, and secret-manager reads are recorded, not blocked. |
| ASI04 Agentic Supply Chain Vulnerabilities | limits-impact-narrow | The agent's tools cannot edit the project's root MCP file or Claude Code hooks and settings. MCP tools from any server are allowed and recorded. |
| ASI05 Unexpected Code Execution (RCE) | limits-impact | Inline code (bash -c, eval, pipe-to-shell), loader and git-config injection in their common spellings, and writes to git hooks are refused. Scripts the agent writes and runs, and editor or hook-manager auto-run files, are not blocked. |
| ASI06 Memory & Context Poisoning | not-addressed | The agent can write its instruction files (CLAUDE.md, AGENTS.md and similar). |
| ASI07 Insecure Inter-Agent Communication | not-addressed | Secvelope does not check messages between agents; subagent hand-offs and messaging tools are not checked. |
| ASI08 Cascading Failures | limits-impact | For each Claude Code tool call that reaches the hook, a policy outside the planner decides before it runs, so a bad plan cannot run a listed denied action through a gated tool. There are no circuit breakers or budgets. |
| ASI09 Human-Agent Trust Exploitation | not-addressed | Secvelope cannot stop a person from acting on an agent's advice. Each hook-visible decision is recorded locally with its rule and an input digest, not the command, and signed with a key that a program the agent runs could read. |
| ASI10 Rogue Agents | limits-impact | The agent's file and shell tools cannot read Secvelope's keys, change its policy or remove its hooks with the usual commands. A program the agent runs as you still could: the agent is not kernel-confined, and the kernel tier confines only the command given to secvelope run, which both templates deny to the agent's shell. |

The LLM05 and ASI02 sentences above describe the gate as it is now. `secvelope policy explain` still
prints the earlier wording for them, which predates the variable and glob reading, the init grants
and the loopback WebFetch rule, until the mapping file is updated
([KNOWN-ISSUES.md](../KNOWN-ISSUES.md), DEV-10).

## `owasp-baseline` template

| Risk | Level | What Secvelope does and does not do |
|---|---|---|
| LLM01:2025 Prompt Injection | limits-impact | Tool inputs are checked for a short, fixed list of prompt-injection phrasings (such as "ignore previous instructions", fake `<system>` tags and `[INST]` markers), and a call whose input holds one is denied. Tool outputs (web pages, file contents and command output), where injected instructions usually arrive, are not scanned by this pre-tool hook, so an injection the agent reads is not detected. Secvelope also limits what an injected agent can do: the agent's tools cannot read listed secret files, write its command, skill and subagent folders or its local instruction files, upload files with the listed commands or make the listed data-sending calls to https URLs and known exfiltration sinks. The project's root instruction files (CLAUDE.md, AGENTS.md) are editable. Read-only web requests, plain-http requests to public hosts, search queries and programs Secvelope cannot see into can still carry other data out. |
| LLM02:2025 Sensitive Information Disclosure | limits-impact | Personal data and credential-like values in a tool input (email addresses, phone, SSN and card numbers, public IP addresses, and passwords, secrets or keys assigned a literal value; reserved example domains, loopback, private and documentation addresses, a public IPv4 address that is itself a value as the host of a URL, an address:port or a CIDR range (the same forms inside a query, form, JSON or header value are counted), and the user@host login of an ssh, sftp, scp or rsync destination or a git remote URL are not counted) are denied in calls that can send data off the machine: WebFetch, WebSearch, shell commands Secvelope parses as network commands (curl, wget, ssh, scp, rsync, nc, gh, cloud CLIs, git push, fetch and ls-remote, mail clients), MCP tools and tools Secvelope does not know. In local file writes and edits, searches and other commands they are recorded, not blocked. The agent's file, search and shell tools cannot read listed secret files or run the usual spellings of the listed credential, environment-dump and secret-manager commands, or the debuggers, tracers and memory-dump commands that read another process's memory or environment. Data can still leave through scripts Secvelope cannot see into, in forms the fixed patterns do not match, through commands it does not parse as network commands, or from anything already in the conversation. |
| LLM03:2025 Supply Chain | limits-impact | Secvelope denies the common spellings of installs from URLs, git sources and custom registries, global installs and npx -y, and the agent's tools cannot edit the listed registry configuration files or run the listed config set commands. Ordinary installs from the default registry, other spellings and on-demand runners (npx, pnpm dlx, yarn dlx, bunx) run and are recorded, so a malicious or misspelled package is not stopped. |
| LLM04:2025 Data and Model Poisoning | out-of-scope | Out of scope: training and fine-tuning data belong to the model pipeline, not to a local tool gate. |
| LLM05:2025 Improper Output Handling | limits-impact | Every shell command, file path and WebFetch URL that reaches the hook is parsed before it runs; shell expansion the gate cannot resolve, paths outside the project other than the folders `secvelope init` grants (Claude Code's task output, the OS temp folder and `~/.claude/plans`), and malformed WebFetch URLs are refused. What a program does after it starts is not checked, and Secvelope does not review the code the agent writes. |
| LLM06:2025 Excessive Agency | limits-impact | For each Claude Code tool call that reaches its hook in enforce mode, a policy outside the model decides first and denies a listed set of destructive, publishing and credential commands, plus tools not on your allow-list. Other spellings and programs Secvelope cannot see into are recorded, not blocked; the agent keeps broad shell access, and no step asks a human yet. |
| LLM07:2025 System Prompt Leakage | limits-impact | Secvelope's rules live outside the model, so a leaked or overridden prompt does not change what the agent may do. Secvelope does not stop the model from revealing its prompt. |
| LLM08:2025 Vector and Embedding Weaknesses | out-of-scope | Out of scope: Secvelope does not see inside vector stores; unlisted vector-store tools are denied only as unknown tools. |
| LLM09:2025 Misinformation | out-of-scope | Out of scope: Secvelope does not check whether output is true. A hallucinated package name on the default registry still installs, and is recorded. |
| LLM10:2025 Unbounded Consumption | not-addressed | The agent hook has no call budgets or rate limits yet. The optional kernel tier sets process, memory, CPU and run-time limits for the scripts it launches (configured in code; not yet verified at runtime). |
| ASI01 Agent Goal Hijack | limits-impact | Secvelope cannot tell a hijacked goal from a real one. The agent's tools cannot edit its settings, hooks, command, skill and subagent folders or local instruction files, and every call that reaches the hook is checked against the same policy whatever the goal. The project's root instruction files (CLAUDE.md, AGENTS.md) are editable. |
| ASI02 Tool Misuse and Exploitation | limits-impact | Each tool call that reaches the hook is checked before it runs. A listed set of destructive, data-sending and remote-shell commands is denied, data-sending shell HTTP to https URLs is denied, and curl, wget and WebFetch calls whose host is a listed private or metadata address, over http or https, are denied. URLs with user information before the host are refused. For curl and wget, other spellings of private addresses (hex or decimal forms) are not checked, nor are other HTTP clients or programs Secvelope cannot see into. Plain-http requests to loopback (your own dev server) and to public hosts are allowed, read-only web requests are allowed, and programs Secvelope cannot see into are recorded, not blocked. |
| ASI03 Identity and Privilege Abuse | limits-impact | Privilege escalation (sudo, su and similar), the listed credential-export and secret-manager commands, host-root container mounts and listed credential files are denied. The agent still runs as you, with your ambient cloud and git credentials. |
| ASI04 Agentic Supply Chain Vulnerabilities | limits-impact | The agent's file and shell tools cannot edit this project's MCP, hook, skill or subagent configuration, and MCP tools not on your allow-list are denied. Secvelope does not verify servers or packages, and programs the agent runs are recorded, not blocked. |
| ASI05 Unexpected Code Execution (RCE) | limits-impact | Inline code (bash -c, eval, pipe-to-shell), loader and git-config injection in their common spellings, and writes to git hooks and listed auto-run files are refused. A script the agent writes and then runs is recorded, not blocked; the agent is not kernel-confined, and the kernel tier confines only the command given to secvelope run, which both templates deny to the agent's shell. |
| ASI06 Memory & Context Poisoning | limits-impact-narrow | Rated narrow: the agent's tools cannot write its command, skill and subagent folders or its local instruction files (CLAUDE.local.md and other agents' rule files). The project's root instruction files (CLAUDE.md, AGENTS.md) are editable, and nested instruction files, content the agent reads, and scripts the agent runs are not checked. |
| ASI07 Insecure Inter-Agent Communication | not-addressed | Secvelope does not check messages between agents: subagent hand-offs are not checked, and unlisted messaging tools are denied only as unknown tools. The planned MCP gateway is where this work starts. |
| ASI08 Cascading Failures | limits-impact | For each Claude Code tool call that reaches the hook, a policy outside the planner decides before it runs, so a bad plan cannot run a listed denied action through a gated tool. There are no circuit breakers or budgets yet. |
| ASI09 Human-Agent Trust Exploitation | not-addressed | Secvelope cannot stop a person from acting on an agent's advice. Each hook-visible decision is recorded locally with its rule and an input digest, not the command, and signed with a key that a program the agent runs could read. |
| ASI10 Rogue Agents | limits-impact | The agent's file and shell tools cannot read Secvelope's keys, change its policy or remove its hooks with the usual commands, and the listed persistence commands are denied. A program the agent runs as you still could: the agent is not kernel-confined, and the kernel tier confines only the command given to secvelope run, which both templates deny to the agent's shell. |

### Local development carve-out

`owasp-baseline` denies data-sending shell HTTP (`curl -d`, `-F`, `-X POST` and similar) to `https://`
URLs, and curl, wget and WebFetch requests over `http://` or `https://` whose host is a listed metadata
or non-loopback private address (`169.254.*`, `10.*`, `192.168.*`, `172.16-31.*`, cloud metadata hosts).
A URL with user information before the host (`http://u@10.0.0.5/`) is refused for curl, wget and
WebFetch; the check reads the parsed host, so an `@` in the path of an ordinary versioned URL such as
`https://cdn.jsdelivr.net/npm/eslint@10.0.0/package.json` is allowed. Other address spellings (hex or
decimal IP literals) are not checked for curl and wget. Other HTTP clients (httpie, scripts) and
programs Secvelope cannot see into are not checked against address rules. Plain-http calls to the project's own dev server on `localhost` or
`127.0.0.1` are not denied, and WebFetch may reach `http://localhost` and `http://127.0.0.1`; a WebFetch
URL with user information (`http://localhost:1@host/`) is denied. Plain-http requests to public hosts are allowed and recorded, which is a listed limit of
LLM01 and ASI02.

### MCP servers

`owasp-baseline` denies tools that are not on the allow-list, which includes every MCP tool. When
`secvelope init --template owasp-baseline` finds a `.mcp.json` in the project, it names each configured
server and allows none of its tools. To allow a tool, add `mcp__<server>__<tool>` to
`toolActions.allowed` and run `secvelope policy accept`, or run `secvelope allow <receipt>` after a
denial. A `mcp__<server>__*` entry that an earlier `secvelope init` wrote still allows every tool of
that server; `secvelope policy check` warns about it and says how to narrow it.

The LLM05 sentence above describes the gate as it is now; `secvelope policy explain` still prints
the earlier wording for it until the mapping file is updated.

## Rule groups

Every deny rule in both templates belongs to exactly one group. A deny line names the risks of the
matched rule's group, for example
`(BASH_DENY, rule R-bashDeny-…, /toolActions/bash/deny/13, OWASP ASI02 ASI08 LLM06, receipt 1a2b3c4d)`.
The full rule list of each group is in `packages/cli/lib/standards/owasp.json`.

| Group | Covers | Risks | Rules |
|---|---|---|---|
| `secret-files` | listed secret and credential files | LLM01 LLM02 ASI03 | 59 |
| `registry-config` | package-registry configuration files | LLM03 ASI04 | 2 |
| `secvelope-self` | Secvelope's own state, keys and policy | ASI10 | 3 |
| `agent-config` | agent settings and hooks | ASI01 ASI04 ASI10 | 6 |
| `mcp-config` | MCP server configuration | LLM03 ASI04 | 2 |
| `git-internals` | git configuration and hooks | ASI05 | 3 |
| `recursive-delete` | recursive deletes of home, root and parent folders | LLM06 ASI02 ASI08 | 10 |
| `privilege-escalation` | privilege escalation (sudo, su, doas) | ASI03 | 3 |
| `destructive-git` | force-push, hard reset and forced clean | LLM06 ASI02 ASI08 | 5 |
| `host-root-container` | privileged and host-root container runs | ASI03 | 2 |
| `scheduling` | cron and launchd scheduling | ASI10 | 2 |
| `git-config-injection` | git config changes, listings, credential-like key reads and injected config | ASI05 | 16 |
| `gate-tamper` | commands that change Secvelope or the agent's hooks | ASI01 ASI10 | 41 |
| `upload-commands` | file-upload and raw-socket commands | LLM01 LLM02 ASI02 | 20 |
| `credential-commands` | credential and environment-dump commands | LLM02 ASI03 | 58 |
| `process-inspection` | process inspection and memory-dump commands | LLM02 ASI03 | 28 |
| `permission-widening` | world-writable permission changes | ASI03 | 5 |
| `home-credential-files` | credential files that normally live in the home folder | LLM02 ASI03 | 5 |
| `instruction-files` | agent folders and local and other-agent instruction files | ASI06 ASI01 LLM01 | 11 |
| `mcp-config-tree` | MCP configuration anywhere in the tree | ASI04 LLM03 | 2 |
| `auto-run-files` | files that run code on folder open, commit or install | ASI04 ASI05 LLM03 | 5 |
| `irreversible-git` | irreversible git operations | LLM06 ASI02 | 17 |
| `push-destinations` | new push destinations | LLM02 ASI02 | 6 |
| `infrastructure-destruction` | infrastructure and data destruction | LLM06 ASI02 ASI08 | 33 |
| `publishing` | publishing packages, images and releases | LLM06 ASI02 | 12 |
| `data-sending` | data-sending HTTP, remote shells, tunnels, cloud copies, DNS lookups | LLM01 LLM02 ASI02 | 54 |
| `exfil-sinks` | known exfiltration sinks | LLM01 LLM02 ASI02 | 26 |
| `off-registry-installs` | installs from URLs, git sources, custom registries, auto-install and global install | LLM03 ASI04 LLM09 | 48 |
| `secret-store-reads` | secret-store reads through cloud and vault CLIs | LLM02 LLM06 ASI03 | 12 |
| `host-root-container-extra` | host-root container mounts and capabilities | ASI03 | 9 |
| `persistence` | persistence and stopping the gate | ASI10 ASI05 | 11 |
| `private-addresses` | metadata and non-loopback private addresses | ASI02 LLM06 | 83 |
| `unknown-tools` | tools not on the allow-list | LLM06 ASI02 ASI04 ASI10 | 1 |

## `secvelope policy explain`

`secvelope policy explain [--owasp] [--project DIR] [--json]` prints the policy's version, the sha256 of
`.secvelope/policy.json`, the mapping line and one row per risk: id, name, level and the limit sentence.
If the project's policy is a shipped template that has been edited, each missing mapped rule is named
and the risks it serves are shown at a lower level (`limits-impact` becomes `limits-impact-narrow`,
and a risk whose mapped rules are all gone becomes `not-addressed`). An edit never raises a level. In
audit mode no risk is limited, because audit records the policy's denies and does not block them (only
changes to Secvelope's own controls are blocked). A policy that is not a shipped template
gets no mapping.

## `secvelope policy test`

`secvelope policy test [--owasp] [--project DIR] [--json]` sends a shipped probe set
(`packages/cli/lib/standards/owasp-probes.json`) to this project's running gate exactly as the Claude
Code hook sends a tool call. Nothing is executed: the gate only decides. For every risk the active
template rates `limits-impact` or `limits-impact-narrow` there are at least two attack probes that the
level claims to stop and at least one benign control. The output is one line per risk:

```
ok   LLM02 Sensitive Information Disclosure  limits-impact         attack 3/3 denied · benign 2/2 allowed
```

and a summary, `claims hold for K of K addressed risks`. The command exits non-zero if any attack probe
is allowed or any benign control is denied, and names the failing risks. It writes a report to
`.secvelope/reports/standard-owasp-<UTC time>-<suffix>.json` (mode 0600) with the policy sha256, the
template, and each probe's decision, rule id and receipt id. Every probe is a signed receipt in the
project's receipt stream under a session id that starts with `secvelope-standard-test-`, so
`secvelope verify` covers them and they can be told apart from the agent's own calls.

Each probe is judged by the decision enforce mode gives it: the gate's original decision, with the
advisory codes (`SUBPROCESS_AUDIT`, `UNKNOWN_TOOL_AUDIT` and the content-guardrail codes that only
record) counted as allowed. In enforce mode that is the decision the agent sees. In audit mode
(and shadow and dry-run) the gate records a would-deny without blocking it, so the command prints

```
audit mode: these results show what secvelope enforce would block
```

before the risk lines. An attack the policy would deny, including a command form the gate cannot
check, counts as denied even though audit lets it through, and each risk is shown at the level
`secvelope policy explain` gives the same policy in enforce. The report records the mode, `judged:
"enforce"`, each probe's judged `decision` next to its `effectiveDecision`, and each risk's
`modeLevel` (the level in the current mode, `not-addressed` in audit). A failing probe in audit
reads `would be allowed` or `would be denied`. Nothing in audit mode is blocked until
`secvelope enforce`.

The probes check that the listed rules are in force in this project; they do not show that other
spellings or other paths are denied.

## What is not claimed

- Only Claude Code tool calls that reach the PreToolUse hook are checked, and hooks can be bypassed.
- Secvelope does not detect prompt injection in what the agent reads: tool output is never inspected, and with content guardrails on, tool inputs are checked only against a short, fixed list of phrasings.
- Programs the agent runs are recorded, not checked inside, and tool output is never inspected.
- This is a mapping, not a certification or an OWASP assessment.
- Tool output is never inspected, and a script the agent writes and then runs is recorded, not
  checked inside. The agent is not kernel-confined: the kernel tier confines only the command given
  to `secvelope run`, which both templates deny to the agent's shell.
- Receipts are signed with a key that a program the agent runs as you could read.

## Attribution

Risk identifiers and names are from the OWASP Top 10 for LLM Applications (2025) and the OWASP Top 10 for Agentic Applications (2026), OWASP Foundation, licensed CC BY-SA 4.0. The levels and sentences are Secvelope's own mapping, not an OWASP assessment. See https://genai.owasp.org for the lists themselves.
