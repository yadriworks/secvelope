<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Observe live: `secvelope observe`

```
secvelope observe [<run or session id prefix>] [--since DURATION|ISO] [--project DIR] [--json]
```

`secvelope observe` streams, as they happen, the calls in the project that reach Secvelope:

- **Gate decisions** — every tool call the gate decided, allowed and denied, from the Claude Code
  hook, `secvelope check` and SDK integrations. They are read from the gate's signed receipt store,
  segment by segment, and every row is verified (signature, hash chain, seals) before any of its
  decisions is shown.
- **Run events** — every event a `secvelope run` workload writes to `.secvelope/runs/<runId>.ndjson`
  (the default events file), including runs that start after observe did.

Calls that never reach Secvelope are not shown: what a script does once running, an agent with no
hook and no `secvelope check`, and a call that ran without a hook answer (see the
[threat model](threat-model.md#known-bypasses)).

Ctrl-C stops it (exit 0).

| Form | Shows |
|---|---|
| `secvelope observe` | everything in the project, from now |
| `secvelope observe --since 10m` | the last 10 minutes first (`30s`, `2h`, `1d` or an ISO time), then live |
| `secvelope observe <prefix>` | one gate session or one run: its history so far, then live. A run exits when it finishes, after its final status line |

An id prefix matches gate session ids and run ids (hex). A prefix that matches more than one is
refused with the candidates listed (`E_OBSERVE_ID_AMBIGUOUS`, exit 1); one that matches nothing is
`E_RUN_NOT_FOUND` (exit 1). A session appears after its first call.

## What it shows, and what it never shows

Receipts record the tool, the decision and the rule — never the path or the command that was
checked — so a gate line has no target. When the receipt's policy digest is the current policy's,
observe adds the policy pattern the rule points at (`matched "**/.env"`) and the OWASP Top 10 ids
the mapping gives that rule; otherwise both are left out.

Run output text is never shown, in either view: it can be file contents. A
`workload.stdout`/`workload.stderr` event appears in `--json` with its stream and byte count, never
its text. In the human view only a `workload.stderr` event that is an
`EACCES`/`EROFS`/"Permission denied" line is shown as a hint. The workload can print or suppress this message. A hint has a null decision and cannot confirm a kernel denial. Stdout is never read for this. That line
names only the path found in the error (a path-shaped token, redacted and cut to a fixed width), or
`(path not recognised)` when there is none; nothing else from the line is shown. Every other
target, command or field value observe prints goes through the same redactor as the events stream
and is cut to a fixed width.

Event types that `secvelope run` does not write today are still shown: observe prints the type, a
target (`target`, `path`, `url`, `host:port` or `command`), a decision when the event carries one
(`decision`, `denied` or `allowed`), the values of `target`, `path`, `url`, `host`, `port`, `pid`,
`errno`, `code` and `rule`, and only the names of its other fields.

If the receipt store cannot be read, or a segment fails verification, observe prints one line
saying so (`observe.error` in `--json`) and exits 1. It never skips such a segment. Notices that do
not stop it (an events file that is not a private file, a malformed events line) are printed as
`observe.notice`.

Human lines (colour marks `DENIED` only; none with `NO_COLOR` or when output is not a terminal):

```
14:47:06  python-agent  Read  DENIED  secret files are off-limits to agents (PATH_READDENY · rule R-readDeny-9e5fedb0 · matched "**/.env" · OWASP LLM01 LLM02 ASI03 · receipt c13f39ba)
14:47:06  python-agent  Bash  allowed · receipt 0a22f63a
14:52:40  run 3fa2c1d0  started  14 kernel rules requested · local policy d5811138
14:52:41  run 3fa2c1d0  access  .env  HINT  unverified permission error on stderr
14:52:41  run 3fa2c1d0  finished  exit 1 · kernel ruleset confirmed · 1 permission error hint in workload output
14:53:02  run 8b41e7a9  started  14 kernel rules requested · local policy d5811138
14:53:03  run 8b41e7a9  finished  refused (KERNEL_REPORT_INVALID) · kernel ruleset not confirmed
```

### Run start and finish

The `started` line is the ruleset Secvelope **requested**: the run writes it before the launcher
binary is checked, the container starts and the launcher's report is read, so it is never a
confirmation. Only the `finished` line can confirm it: `kernel ruleset confirmed` appears when the
run's `run.finished` carries `kernel.restricted: true`, which the run writes only after the
launcher reported that the kernel restricted the workload.

A launch refused after the events target was chosen ends its stream with a `run.finished` that
carries `refused.code` (and `exitCode` and `signal` both `null`), shown as
`finished  refused (CODE) · kernel ruleset not confirmed` with no exit code and no count. A
refusal wins over everything else on that event. Access lines printed before a refused finish were
not produced under a confirmed ruleset. A refusal before the events target is chosen (the policy is not
in enforce mode) writes no stream at all;
`secvelope runs` still lists it from the run report.

The count on the `finished` line is the run's own count (`denials.count` in `run.finished`): every
line of the workload's stdout **and** stderr that reports EACCES, EPERM or EROFS. It is the same
number as the run summary and `secvelope runs`. So it can be larger than the number of `access`
lines above it, which come from stderr only. A stream written before `run.finished` carried
`denials` falls back to counting the stderr `access` lines seen.

## Mechanism

Observe watches `.secvelope` with `fs.watch` (recursive where the platform supports it) and falls
back to a 250 ms stat-only poll (a 1 s safety poll runs behind a working watch). The receipt store
is read only when its files changed, at most four times a second, with a lock-free reader: observe
never takes the store's writer lock, so the gate never waits for it, and it creates, writes and
fsyncs nothing in `.secvelope`. A read that overlaps a write is noticed (the store's files changed
during the read) and read again. A decision appended while a segment seals is picked up from the
sealed segment. A partly written events line waits until its newline arrives.

## `--json` fields

One JSON object per line. Every object has `schema` (`"secvelope.observe/1"`), `source`
(`gate`, `run` or `observe`), `type` and `at` (ISO time). Field names are stable; new fields may be
added at the end, never renamed.

### `source: "gate"`, `type: "gate.decision"`

| Field | Value |
|---|---|
| `sessionId` | the gate session id |
| `agent` | the agent label `secvelope runs` shows (the `<agent>` of a default `<agent>-<12 hex>` session id), else `null` |
| `selfTest` | `true` for a `secvelope test` / `secvelope init` self-test session |
| `runId` | always `null` |
| `tool` | the gate tool name recorded (`Read`, `Bash`, `WebFetch`, `mcp__server__name`, …) |
| `target` | always `null`: receipts do not record paths or commands |
| `decision` | `allow` or `deny` (what happened) |
| `originalDecision` | `allow` or `deny` (what the policy said; differs in audit mode) |
| `class` | `allow`, `advisory`, `would-deny`, `ran-unchecked` or `blocked`: the decision class the session tally counts (effective decision first) |
| `counted` | `false` for Secvelope's own probe sessions and for an MCP gateway receipt folded into the hook receipt of the same call; the tally counts the rest |
| `mode` | `enforce` or `audit` |
| `layer` | the gate layer that decided |
| `reasonCode` | the first reason code (`PATH_READDENY`, …) or `null` |
| `ruleId` | the rule id or `null` |
| `policyPointer` | JSON pointer into the policy, or `null` |
| `policyPattern` | the pattern at `policyPointer` in the current policy, when `policyCurrent`; else `null` |
| `policyCurrent` | `true` when the receipt's policy digest is the current policy's |
| `owasp` | OWASP Top 10 ids the mapping gives the rule (empty when not current or not mapped) |
| `reason` | one plain sentence for a deny or would-deny, else `null` |
| `receiptId` | the receipt hash (64 hex) |
| `decisionId` | the decision id |

### `source: "run"`

Every run event has `runId`, `sessionId: null`, `agent: null`, `decision` and `target`.

| `type` | Extra fields |
|---|---|
| `kernel.ruleset` | `rules` (count), `policySha256`, `policySource`, `confirmed` (always `false`: the ruleset was requested, not confirmed; only `run.finished` confirms it) |
| `workload.stdout`, `workload.stderr` | `stream`, `bytes`, `inferred` (`true` only for a `workload.stderr` EACCES/EROFS line); `decision` stays `null` for workload output, and `target` the path found in that line (redacted) or `null`. Never the text itself. |
| `kernel.macos.blocked` | Local sandbox denial with a bounded target label, operation and `complete: false`. The run file is unsigned. |
| `run.finished` | `exitCode`, `signal`, `inferredKernelBlocks`, `eventsRecorded`, `synthesized` (see below), `restricted` (`true` only when the event carries `kernel.restricted: true`), `refused` (`{ code }` for a refused launch, else `null`), `inferredFrom` (`"run"` when `inferredKernelBlocks` is the run's own `denials.count`, `"stderr-events"` when it counts the stderr access lines seen, `null` for a synthesized event whose report has no count). Only the count is read from `denials`; no path from it is shown. |
| any other type | `detail`: `key=value` (redacted) for `target`, `path`, `url`, `host`, `port`, `pid`, `errno`, `code` and `rule`; the name alone for any other field; content-like fields are left out |

A `run.finished` read from the events file has `eventsRecorded: true` and `synthesized: false`.
When `secvelope observe <run id>` follows a run that has a report (`<runId>.json`) but no events
file (events went elsewhere or were off), observe writes the run's one `run.finished` itself, so the
view still ends with a final line: that event has `synthesized: true` and `eventsRecorded: false`,
its `exitCode`, `signal` and `at` come from the run report (`null` when the report lacks them).
`inferredKernelBlocks` is the report's `denials.count` when it has one (`inferredFrom: "run"`), else
`0` (`inferredFrom: null`), and `restricted` and `refused` come from the report's
`kernel.restricted` and `refused.code`. The human line ends with "from the run report; no events
were recorded". It is in no events file.

### `source: "observe"`

`type` is `observe.error` (observe stopped, exit 1; `code` is the receipt store's error code) or
`observe.notice`, with `code` and `message`. Notice codes: `RUN_FILE_UNREADABLE` (an events file
that is not a private file; not read, `runId` given), `RUN_EVENT_MALFORMED` (one events line that
is not JSON; skipped, `runId` given), `OBSERVE_RECEIPT_UNDECODED` (verified rows that are not
decision records and are not shown; `count` gives how many — written before the replayed events for
history, and as they arrive when live) and `RECEIPT_LOCK_BUSY` (the store kept changing during three reads in a row;
still retrying).
