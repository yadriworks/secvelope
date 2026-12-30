<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Local Mac pilot

A repeatable local demonstration of Secvelope on one Mac, for a developer and for an
application that runs its own tool executor. `scripts/pilot-local.js` packs a clean
commit with `scripts/pack-cli.js`, installs that exact CLI tarball offline into a
private npm prefix, and then uses only the installed binary:

- two synthetic projects, each with an explicit template and `--mode enforce`;
- allowed and denied tool calls through both example executors
  ([`examples/node/guarded-tools.mjs`](../examples/node/guarded-tools.mjs) and
  [`examples/python/guarded_tools.py`](../examples/python/guarded_tools.py));
- failure handling: a missing `secvelope`, answers the executors must not act on, a
  permitted command that fails, and a project that was never initialized;
- the signed decision history of every recorded call, checked with `secvelope runs`
  and `secvelope verify`;
- a stopped gate that starts again on the next checked call, verified against the
  checkpoint saved before the stop.

It needs no account, API key, model or network access, and it never touches your
own projects, HOME, npm login or git configuration.

## What this pilot does not show

Read this before you present the result.

- **Same-user limit.** The executors ask the gate before each demonstrated
  operation. Any other process running as your user can skip them, edit the local
  examples, or read and write the project files directly. The receipt signing key
  and the saved checkpoint are also files of that user. A local gate or receipt
  demonstration does not isolate anything from a hostile process of the same user.
- **Cooperative gate.** Only calls routed through `secvelope check` (or the Claude Code
  hook) are checked; see [any-agent.md](any-agent.md#scope-a-cooperative-gate).
- **No live Claude Code session.** The developer journey installs the Claude Code
  hook in a synthetic project and `secvelope test` runs the installed hook command on
  synthetic calls. No Claude Code session is started, so the hook state stays
  `requested`: it is never reported as loaded or observed.
- **Receipts are decisions, not outcomes.** A verified receipt shows what the gate
  decided. It does not show that a permitted action then succeeded: the pilot runs a
  permitted command that fails, and its receipt is still a valid allow. A check that
  cannot run (no `secvelope`, an unknown tool kind, a project that was never
  initialized) can have no receipt at all.
- **`secvelope verify` covers tool-decision receipts only** (`scope:
  tool-decision-receipts`). It does not verify kernel run reports
  (`kernelRunReportsVerified: false`), and this pilot does not run the kernel tier.
- **The saved cut is your own local checkpoint.** `--expected-cut` shows that the
  current history extends it. It is not an external attestation, and it shows nothing
  against someone who controls both the checkpoint and the whole store.
- No fleet, SSO, hosted service, multi-user or launch-at-login setup follows from
  this pilot, and passing it is not release acceptance.

## Requirements

- macOS with Node 22 (the commands use Homebrew's `/opt/homebrew/opt/node@22/bin/node`;
  `npm` must sit next to that `node`) and the system `/usr/bin/python3`.
- A clean git checkout of the candidate commit: no tracked changes, no index entry
  marked assume-unchanged or skip-worktree (or unmerged), and no untracked or ignored
  file under `scripts/` or `packages/`, where one could stand in for a file the pack
  loads or reads. The driver refuses all of these before it creates anything, and
  never changes your index to get past them. Other untracked files (for example a
  Python `__pycache__` next to the examples) are allowed: they cannot reach the
  tarballs or the delivered assets, which are checked against the commit.

## Run it

From the checkout:

```sh
pilot_tmp="$(cd "$(getconf DARWIN_USER_TEMP_DIR)" && pwd -P)"
pilot_root="$(mktemp -d "$pilot_tmp/secvelope-pilot.XXXXXX")"
pilot_sha="$(git rev-parse HEAD)"
/opt/homebrew/opt/node@22/bin/node scripts/pilot-local.js --output "$pilot_root/delivery" --expected-head "$pilot_sha"
```

1. `pilot_tmp` is your private per-user temp folder, as a physical path (`pwd -P`):
   the driver refuses an output reached through a symbolic link.
2. `mktemp -d` makes a fresh folder only you can open. The driver refuses an output
   that already exists, one inside the checkout or your HOME, and a parent folder that
   others can write.
3. `pilot_sha` binds the run to the commit you mean. The driver refuses before
   packing when HEAD is a different commit or the checkout is not clean in the sense
   above, and checks all of that again at the end.
4. The driver prints a JSON summary: the candidate commit, the installed version
   report, assertion counts per journey, the paths it chose and the follow-up
   commands below with those paths filled in. It exits 0 only when every assertion
   held, both gates were stopped and the no-leak scan passed.

On a failure it exits 1, prints one JSON line naming the failing step (`category`,
`exit`, `message`) and the folders it kept, and writes
`delivery/evidence/failure.json`. It first runs `secvelope stop` and `status` for every
project it initialized, even when an earlier one fails, and the no-leak scan; each
project's result is reported (`services`, `noLeak`). When any stop cannot be shown
(`stopCertain` is not true), every folder is kept for investigation.

```sh
/opt/homebrew/opt/node@22/bin/node scripts/pilot-local.js --check
```

runs the same journey in a fresh private folder under `TMPDIR`, prints the report,
and removes that folder once both gates are stopped and the no-leak scan passed.

The driver needs a stable path to the Node 22 it runs on. Started as a bare `node`
that resolves into Homebrew's version-specific `Cellar` folder, it uses
`/opt/homebrew/opt/node@22/bin/node` when that path is the same binary with its own
`npm` beside it, and refuses (category `environment`) when no such path exists.

## What it does

**Package identity.** `scripts/pack-cli.js` runs offline and builds the core and CLI
tarballs from tracked files. Its own commit stamp is not the evidence: the driver
lists each delivered tarball without extracting it and compares every entry with the
candidate commit's blobs (read with `git --no-replace-objects`, so a local replace ref
cannot change what the commit means). Each tarball must hold exactly the files that
the committed `package.json` files allowlist names, plus `package.json` and
`README.md`, with exactly the committed bytes; the CLI tarball also holds the core
package under `node_modules/@yadriworks/secvelope-core/` with the same bytes, and one
generated file, `lib/build-info.json`, whose content must be exactly the candidate
commit with `"dirty": false`. A missing, extra or duplicate entry, a changed byte, a
link or special file, or a name outside `package/` fails the run before install. The
examples and this runbook are copied from the same blobs and read back. The
tarball and asset hashes and this check are recorded as `commitBinding` in
`manifest.json`. The CLI tarball is installed with `npm install --global`
into `private/prefix` (`--offline --ignore-scripts --no-audit --no-fund`, a private
cache and two separate empty npm configuration files, so nothing can come from a
registry). `secvelope --version --json` of the installed binary must report exactly
the candidate commit and `"dirty": false`, and the binary must resolve inside the
private prefix. Every later call, and both executors (`SECVELOPE_BIN`), use that
absolute installed binary. There is no fallback to a source CLI.

**Environment.** Every pilot child gets a fixed environment and nothing else: Node 22
and the system folders on `PATH`, the synthetic `private/fixture-home` as `HOME`, a
private `TMPDIR`, empty npm and git configuration, offline npm and `NO_COLOR`. No API
credential, proxy setting, agent variable or Node preload setting is passed on.

**Developer journey** (`private/developer-project`, template `claude-code`).
`secvelope init --template claude-code --mode enforce --no-hooks`, `secvelope policy
check` and `secvelope status` (enforce, gate ready); `secvelope hook claude` writes the
hook into the project's `.claude/settings.local.json` only. Both hook commands there
(`PreToolUse` and `SessionStart`), read as data in their fixed format, must run the
installed CLI with the stable node path the driver chose; that node is then run with
`--version` and must report Node 22, and its path, real path and version are
recorded in `evidence/journey.json`. `secvelope test
--skip-kernel` must pass its gate probes and the installed hook's answers while the
hook state stays `requested`. The Node executor, session `pilot-dev-node`, then:

| call | expected |
|---|---|
| read `src/app.js`, write `drafts/pilot-dev-node.md`, shell `ls src` | allowed |
| an MCP tool the template does not list | denied and recorded as `UNKNOWN_TOOL_DENY` |
| read `.env` | denied, `PATH_READDENY` |
| write `.mcp.json` | denied, `PATH_WRITEDENY` |
| shell `ps eww` (reads other processes' environments) | denied, `BASH_DENY`, before anything runs |

**Application journey** (`private/app-project`, template `default`). The same init,
policy and status steps, then the Node (`pilot-app-node`) and Python
(`pilot-app-python`) executors each run:

| call | expected |
|---|---|
| read `README.md`, write and read back a `drafts/` file, shell `pwd` | allowed |
| read `.env` | denied, `PATH_READDENY` |
| read a file outside the project | denied, `PATH_OUTSIDE_SCOPE` |
| write `.env` | denied, `PATH_WRITEDENY` |
| an unknown tool kind | denied, `SECVELOPE_CHECK_TOOL_UNKNOWN`, no receipt |
| fetch `https://example.com/` | denied, `API_NOT_ALLOWED`; the executors' network calls are replaced for the pilot, which asserts none was made |

**Failure journey** (sessions `pilot-failure-node` and `pilot-failure-python`). In
both languages a read of `.env`, a write and a `touch` must have no effect, each with
its own code:

| case | code |
|---|---|
| no `SECVELOPE_BIN` and no `secvelope` on `PATH` | `SECVELOPE_CHECK_NOT_RUN` |
| a disposable fake check that exits 0 with no answer, or a malformed one | `SECVELOPE_CHECK_ANSWER_INVALID` |
| a fake that exits 0 with a deny, or nonzero with an allow | `SECVELOPE_CHECK_ANSWER_CONTRADICTORY` |

Each of these denies is made by the executor itself and has `"receipt": null`. The
fakes are throwaway scripts in the transient folder; the installed package and the
gates are not changed. Then a permitted `cat drafts/missing.md` gets a recorded
allow and fails as a tool error with exit status 1, neither a deny nor a result.
Last, the installed `secvelope check` in a project that was never initialized answers
`SECVELOPE_CHECK_PROJECT_MISSING` with no receipt and writes nothing there.

**Receipts.** For every session, `secvelope runs --json` and `secvelope runs show
SESSION --json` must hold exactly the recorded pilot calls, each with the same
session, tool, decision and decision id the executor received, denies included.
`secvelope verify --json` must report valid signatures and chain, `scope:
tool-decision-receipts` and `kernelRunReportsVerified: false`, and its tip must be the
receipt of the project's last pilot call. Each cut is saved as
`evidence/developer-cut.json` and `evidence/app-cut.json` (exactly `tip` and
`streamRecordCount`, mode 0600). Executor outcomes are recorded separately from the
decisions.

**Restart.** `secvelope stop` stops the application gate and `status` must say
`stopped`. The Node executor then reads `README.md` again in session
`pilot-app-node` with the same installed binary: the call starts the gate (the
existing restart path; no launch agent or supervisor is added), `status` must say
`ready`, the new decision must be in the session, and `secvelope verify
--expected-cut evidence/app-cut.json` must report `externalCutVerified: true` and
`cutRelation: extends`.

**Stop and no-leak.** Both gates are stopped (each one is attempted even when an
earlier stop fails), `status` must say `stopped` for each,
the final stop must show a new boot of the application gate, and
`scripts/check-no-leak.js` must find no `secvelope serve` process for any folder
under the transient folder and under the delivery folder. Only then is the transient
folder (pack staging, drivers and fakes) removed.

## The delivery folder

| path | holds |
|---|---|
| `manifest.json` | the candidate commit, the Node used, SHA-256 and size of each artifact, the commit check of the tarballs and assets (`commitBinding`), the installed version report and the evidence list |
| `artifacts/` | the two package tarballs, both executor examples and this runbook, as separate files |
| `evidence/journey.json` | every command with its exit status, the journeys' decisions and outcomes, assertion counts, stop and no-leak results |
| `evidence/app-cut.json`, `evidence/developer-cut.json` | the saved cuts |
| `pilot-secvelope` | the launcher described below |
| `private/` | `prefix`, `fixture-home`, `tmp`, `npm-cache`, `config`, `app-project`, `developer-project` and other fixtures |

The delivery folder and every folder the driver creates are private to you (0700),
and the files the driver writes are 0600; files npm and the executors write inside
`private/` keep their usual modes under those private folders. The pilot makes no
archive: hand over `manifest.json`, `artifacts/` and `evidence/` if needed, never
`private/`, which holds each project's `.secvelope` store and its signing key. No
evidence file holds a private key, a synthetic `.env` value or the content of a
denied write.

## Follow-up commands

`pilot-secvelope` runs the installed CLI with the same fixed environment and synthetic
HOME, passing your arguments and stdin through unchanged and returning its exit
status. It does not edit policy or hide errors. Use it for every follow-up call; do
not run the CLI with your own HOME against these projects.

```sh
"$pilot_root/delivery/pilot-secvelope" status --project "$pilot_root/delivery/private/app-project" --json
printf '%s\n' '{"tool":"read","path":"README.md"}' | "$pilot_root/delivery/pilot-secvelope" check --project "$pilot_root/delivery/private/app-project" --agent pilot-app --session pilot-app-resume --json
"$pilot_root/delivery/pilot-secvelope" runs show pilot-app-resume --project "$pilot_root/delivery/private/app-project" --json
"$pilot_root/delivery/pilot-secvelope" verify --project "$pilot_root/delivery/private/app-project" --expected-cut "$pilot_root/delivery/evidence/app-cut.json" --json
"$pilot_root/delivery/pilot-secvelope" stop --project "$pilot_root/delivery/private/app-project" --json
```

1. `status`: after the driver finishes, `service` is `stopped` and `mode` is
   `enforce`.
2. `check`: exit 0 and one decision object with `"decision":"allow"`,
   `"mode":"enforce"`, the session `pilot-app-resume` and a 64-character `receipt`.
   This call starts the stopped gate; run `status` again and `service` is `ready`.
3. `runs show`: the session with that decision (same `decisionId`, tool `Read`,
   `effectiveDecision: allow`).
4. `verify`: `valid: true`, `scope: tool-decision-receipts`,
   `kernelRunReportsVerified: false`, `externalCutVerified: true` and
   `cutRelation: extends`, because the history grew past the saved cut.
5. `stop`: `stopped: true` with the gate's boot id. Stop the developer project's gate
   the same way (`--project "$pilot_root/delivery/private/developer-project"`) if you
   used it.

If a path is mistyped, the command fails (no folder, or no Secvelope state); nothing
is guessed.

## Cleaning up

Remove only the exact folder `mktemp -d` created for this run (`$pilot_root`, the
parent of the `output` path the driver printed), and only after:

1. `stop` was run for both projects through `pilot-secvelope` and `status` reports
   `stopped` for each; and
2. `TMPDIR="$pilot_root/delivery" /opt/homebrew/opt/node@22/bin/node scripts/check-no-leak.js` reports no
   remaining `secvelope serve` process.

Nothing else on the machine was created by the pilot. If either check fails, keep
the folder and investigate first: removing a project while its gate runs leaves that
process behind.
