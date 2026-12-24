<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Known open issues and target state

Secvelope 0.2 (MVP-1) is a pre-release. This file lists what is still open, grouped by who it affects:
developers on Claude Code, other agents that call `secvelope check`, enterprise and security teams,
and users of the kernel tier. Each item says what happens today, who it affects, the workaround, the
target state, and the threshold of the production bar it maps to. The threshold ids are listed at
the end: 1.x is the bar for a developer preview, 2.x the bar for production grade. Items closed by
the most recent changes are in [Closed on this branch](#closed-on-this-branch).

The [threat model](docs/threat-model.md) states what each tier enforces, records or does not
address, and lists the known bypasses. This file adds the usability, operations and release gaps,
and the target for each.

## Developers on Claude Code

### DEV-1: ordinary commands are still denied in enforce mode

- **Today:** The calibration ratchet, which the README states, evaluates the policy `secvelope init`
  writes: the template plus its external grants (Claude Code's task folder for the project, the OS
  temp folder, the system `/tmp` when it is root-owned and sticky, `~/.claude/plans`) on a simulated machine. It records 148/150 benign panel calls
  and 2,045/2,247 benign builder calls as allowed under `claude-code` (148/150 and 2,036/2,247
  under `owasp-baseline`), with all 50 should-deny calls denied under both templates. A live
  `npm run check:calibration -- --release` on the assembled source with guardrails on by default
  measured the same panel and builder counts, everyday 243/245 (the everyday suite's calls, not a
  ratchet row) and 50/50 should-deny denied under both templates. Panel, everyday and builder meet the
  release bar (builder by 22 calls); 202 builder calls are still false denies.
  The 202 builder calls still denied are, by first reason code: `BASH_INDIRECTION` 82,
  `BASH_UNSUPPORTED_SYNTAX` 58, `BASH_DENY` 24, `PATH_OUTSIDE_SCOPE` 17, `PATH_READDENY` 8,
  `PATH_WRITEDENY` 5, `GATE_TARGET_UNRESOLVED` 5, `GATE_INPUT_INVALID` 2 and `GATE_LIMIT_EXCEEDED` 1.
  Earlier measurements (panel 149/150 and builder 2,027/2,247 before `claude-code` denied `nohup`, `gnohup`, `setsid` and `disown`, which deny the panel call psn-owasp-4-01 and builder call bld-2663; panel 148/150 and builder 2,000/2,247 before the system `/tmp` grant; panel 148/150 and builder 1,985/2,247 before the two changes below; 145/240/1,797 on the
  integration-regression repairs, 145/240/1,897 and 145/240/1,926 on single components) are
  history, not the current result. Spellings the accepted changes now read include `cut` with a
  character, byte or field list and a one-character delimiter (`cut -c1-400`), read-only `sed` and
  `awk` programs in their closed grammars, alone or after a pipe (`sed -n '1,5p'`), `grep -o`,
  `node -c FILE` and `node --check FILE`, one finite literal `for` loop (DEV-2), a program named
  by its path in a standard system bin folder (`/usr/bin/openssl`, `/opt/homebrew/bin/git`,
  `/opt/homebrew/opt/node@22/bin/node`), checked exactly as its plain name, and a command joined to
  `cd DIR` by an all-`&&` chain, read as running in `DIR` only; spellings outside those closed grammars, such as `cut -w` or
  a `cut` bundle that mixes a value option with flags (`cut -sd: -f1`), are still refused. Shapes still refused include other loops and compound commands (DEV-2), `sed` and `awk`
  programs that run commands, read other files or write, inline code whose glob literal has more
  matches than the gate expands (`**/*` over a large project), paths under a `/tmp` that is not
  root-owned with the sticky bit, Claude Code's tool-result files under `~/.claude/projects`, absolute
  tool paths outside the project and the standard system bin folders, and variables set in an earlier call. The calibration evaluates
  the grants `secvelope init` adds but not the agent-state profile, so calls into Claude Code's
  tool-result files under `~/.claude/projects` still count as denied there.
- **Affects:** every Claude Code user in enforce mode, which is where `secvelope init` starts a new
  project from 0.3.0; shell-heavy sessions most.
- **Workaround:** `secvelope init --mode audit` on a new project records what would be denied without blocking it
  (compound syntax is still refused). Run the commands of a loop that writes, nests or loops over
  a computed list one at a time, and use the Read and Grep tools for file slices the readers above
  do not read.
- **Target:** panel at least 147/150, everyday at least 241/245 and builder at least 2,023/2,247
  allowed, with all 50 should-deny calls denied, measured in CI on the policy `secvelope init`
  writes.
- **Bar:** 1.7, 2.1.

### DEV-2: loops other than one finite `for` loop, conditionals and subshells are refused in every mode

- **Today:** One finite `for` statement over literal words is read
  (`for f in a.js b.js; do head -3 "$f"; done`): at most 16 words and 16 body commands, the body run once per word as ordinary
  commands of the same call, and one 4,096-token budget for the whole call, every copy of the body
  and every `$(…)` or `<(…)` it runs, within the call's 128-command and 16-glob-word limits. The
  body may only inspect files and run checks: a write, delete, copy, move or link, a directory,
  binding, option or control-flow change, one-line code, jq, a `sed` or awk program the closed
  grammars do not read as data, a here-document, `$(…)` or `<(…)`, and a network or privilege
  effect are refused there, and the loop value never names the program or an option that runs
  code. In a call holding a loop every command must be one the gate models, `node FILE`,
  `node --test`, `npm test`, `npm run NAME` (still recorded `SUBPROCESS_AUDIT`, because what they
  run is not checked), a closed git query or `git diff --no-index` with a `<(…)` operand; a git
  word holding a colon (`:pathspec`, `REV:PATH`) and `node inspect` are refused there. `while`,
  `until`, `if`, `case`, `{ … }`, `( … )`, function definitions, nested or second loops, a loop
  with a pipe, redirect or background job on it, and a word list that is not literal
  (`for f in $(ls src)`, `for f in src/*.js`) stay refusals: enforce mode denies them, and audit,
  shadow and dry-run mode record them as would-denies (the call runs unchecked) unless
  a hard deny applies (ENT-10), as for every refusal of a call holding a loop. In the calibration capture at
  commit `7b40a5f`, 4 benign panel calls and 303 benign builder calls are still denied under
  `claude-code`. This file does not say how many of them hold a shell loop or are refused because
  of one: a loop keyword in the command text shows neither, since it can sit inside quoted
  one-line code (`bld-1849` holds a JavaScript `for` inside `node -e`).
- **Affects:** agents that batch writes in loops, nest loops, loop over a computed list or poll in
  `while` loops.
- **Workaround:** run each command on its own, or write the list out literally in one loop whose
  body only reads and checks.
- **Target:** any wider loop model, and further evidence for the finite form, ships only with loop
  and glob forms added to the metamorphic test with every variant denied and a nightly fuzz run at
  a fresh seed with nothing allowed. Neither has run for the finite form; it is held by its own
  regressions (`test/gate/bounded-loops.test.js`) and the unchanged 50/50 should-deny result.
- **Bar:** 2.2, 2.10.

### DEV-4: a torn receipt line stops the gate until recovered by hand

- **Today:** A receipt line torn by a kill or a power loss, or a full disk during a new store's
  very first commit, makes every later call deny with `RECEIPT_RECOVERY_REQUIRED`. There is no
  repair command. Other faults recover on their own (see
  [Closed on this branch](#closed-on-this-branch)).
- **Affects:** anyone whose machine loses power or kills the service mid-write. It is rare.
- **Workaround:** run `secvelope verify` to see where the store breaks, keep `.secvelope/store` as
  evidence, then move `.secvelope` out of the project and run `secvelope init`. That starts a new
  history with a new key and a fresh policy from the template; copy a custom policy back and run
  `secvelope policy accept`.
- **Target:** `secvelope recover`, which moves the torn bytes to a quarantine folder, appends a
  signed incident record and continues the same chain.
- **Bar:** 2.6.

### DEV-5: no state migrations, and going back to an older CLI is not supported

- **Today:** A running service from another build is now replaced after an upgrade. State and
  store formats still change without versioned migrations, an older CLI refuses a newer project's
  state, and a CLI built before the build check cannot read the runtime file a newer service
  writes, so it denies calls until that service stops.
- **Affects:** anyone who downgrades, or runs two CLI builds against one project.
- **Workaround:** keep one CLI build per machine. Before going back, run `secvelope stop` with the
  newer CLI.
- **Target:** versioned state with forward migrations and N-1 read compatibility, tested from
  frozen fixtures of each published version, plus upgrade and rollback documentation.
- **Bar:** 1.10, 2.6.

### DEV-6: relocation has no installed recovery run on the final combined source yet

- **Today:** After a move, `secvelope relocate` rebinds the state, re-pins Secvelope's own Claude
  Code hooks, stops or clears the service that ran for the old folder (never signalling a live
  process it cannot prove is that service) and rewrites the grants `secvelope init` derived from the
  old path. The task-folder grant in `readAllow` and `writeAllow` is replaced, at the same place in
  each list, by the one init would write for the new folder, or removed when init would now skip
  it; an absolute folder grant that newly holds the project or lies inside it is dropped from
  `readAllow`, `writeAllow` and `editAllow`. A grant that already held the old folder, relative
  entries and every other grant are left as they were. An accepted policy is re-recorded as
  accepted, by `relocate`; a policy nobody accepted is rewritten and stays unaccepted, so calls stay
  denied with `POLICY_CHANGED_OUTSIDE_SECVELOPE` until `secvelope policy accept` shows the grant
  change beside any hand edit and a person accepts it. The move is one signed record in the
  project's history. Source regressions show these cases (MOVE-3, MOVE-4 and MOVE-13 in
  `test/cli/relocate.test.js`), including the re-pinned hook command reading the new task folder
  and not the old one, run from the source tree. Separately, a preliminary recovery run of an
  installed package built from the earlier pilot source `d647c82` passed on 2026-10-06 for a move
  with the service stopped and a move after the service idled out: a call in the moved folder was
  refused with `SECVELOPE_PROJECT_MOVED`, relocate replaced the task-folder grant in `readAllow` and
  `writeAllow`, re-pinned the hooks and extended the signed history, and cleanup left no service
  running. That run did not test reads of the new task folder against the old one through the
  hook, an abrupt crash or an unrelated process. The installed recovery run on the final combined
  source is still pending; neither the source regressions nor the preliminary run stand in for
  it. A folder whose original
  is gone, such as a project from another machine, is adopted with a notice: relocate cannot tell a
  move from a copy it cannot see.
- **Affects:** anyone who moves or renames a project that `secvelope init` set up with grants, and
  anyone who receives a project folder from elsewhere.
- **Workaround:** run `secvelope relocate` in the new folder. When it reports the policy as not
  accepted, review `.secvelope/policy.json` and run `secvelope policy accept` in a terminal. For a
  copy, or a project from another machine, move `.secvelope` out and run `secvelope init`.
- **Target:** the same relocation, including new against old task-folder reads through the hook,
  demonstrated on an installed package built from the final combined source, and a recorded decision
  on how far relocate may trust a folder whose original it cannot see.
- **Bar:** 2.1.

### DEV-7: git worktrees and subfolders are not enrolled on their own

- **Today:** A new git worktree or a fresh clone has no hook and no `.secvelope` state, so a Claude
  Code session started there is not checked, and nothing warns about it. A Bash call whose working
  directory is inside the project but not its root, such as a worktree under `.claude/worktrees`,
  gets a recoverable refusal. `secvelope init` in a subfolder silently creates a second, separate
  enrollment.
- **Affects:** anyone who runs parallel agents in worktrees, or works in one package of a
  monorepo.
- **Workaround:** run `secvelope init` in each worktree, and run commands from the project root.
- **Target:** enrollment that follows git's common directory, so worktrees share the accepted
  policy; a warning in `secvelope status` and the session banner for an unenrolled worktree; the
  nearest enclosing project used, as git does; nested init refused; a working directory anywhere
  inside the project accepted.
- **Bar:** 1.7.

### DEV-8: existing projects keep their old policy

- **Today:** The policy is fixed at the first `secvelope init`. Template changes, such as
  single-key `git config` reads, loopback WebFetch and the init grants, reach only projects set up
  after them. No command switches template or upgrades a policy, and a rerun of init reports the
  template it would pick now, not the one on disk.
- **Affects:** every project set up before a template change.
- **Workaround:** edit `.secvelope/policy.json` by hand and run `secvelope policy accept`, or move
  `.secvelope` out and run `secvelope init` for a new history.
- **Target:** `secvelope policy upgrade` and `secvelope policy use <template>`, each showing a diff
  and applied through the accept flow, with `secvelope status` and the session banner flagging a
  policy that is behind its template.
- **Bar:** 2.1.

### DEV-9: parallel sessions share one service

- **Today:** All sessions and subagents in a project share one single-threaded local service. Each
  request gets at most 5 seconds and a timeout is a deny, so a large directory walk in one session
  can make a cheap call in another session time out.
- **Affects:** users who run several sessions or subagents in one project.
- **Workaround:** keep whole-project searches narrow, and retry a call that timed out.
- **Target:** evaluation off the event loop with fair queuing per session, and a stated latency
  budget for N parallel sessions held by a CI benchmark.
- **Bar:** no latency threshold yet; the proposed hook p95 figure is an owner decision (3.7 uses
  it).

### DEV-10: some deny messages describe the old rules

- **Today:** The hook's `PATH_OUTSIDE_SCOPE` sentence says the policy only covers files inside the
  project, which no longer holds for granted folders. The `BASH_HEREDOC` sentence says
  here-documents are not supported, although many now are. `ENV_DUMP` and `INLINE_ENV` have no
  plain-language reason. `secvelope observe` shows `PATH_HARDLINK_ALIAS` and `PATH_LINKED_IN_CALL`
  denies with the generic reason of their code. The LLM05 sentence (both templates) and the
  `claude-code` ASI02 sentence that `secvelope policy explain` prints predate the variable and glob
  reading, the init grants and the loopback WebFetch rule.
- **Affects:** agents and people reading deny lines and policy reports.
- **Workaround:** the reason code and rule id in each line are accurate, and
  [docs/standards.md](docs/standards.md) has the current wording.
- **Target:** every message and limit sentence matches behaviour, with a test that ties each code's
  sentence to its rule.
- **Bar:** 1.8.

### DEV-11: one-line interpreter code is scanned, not contained

- **Today:** One-line `node -e` and `python -c` code is allowed and recorded after a scan. The scan
  does not see names built at run time (`open('.e'+'nv')`), a module loaded from a `data:` URL, or
  code reached through `constructor`. An awk program that calls `system()` or reads a file with
  `getline` is not checked for what it runs or reads, and runners such as `uv run` and
  `bundle exec` skip the inline checks (package runners `npx`, `bunx`, `pnpx`, `uvx`, `npm exec`, `pnpm dlx`/`exec`, `yarn dlx`/`exec`, `bun x`, and `pipx run` are unwrapped). This is the same class as scripts the agent writes and runs
  (threat model, known bypass 1).
- **Affects:** anyone who relies on tier 1 to stop a secret read or exfiltration through a
  one-liner.
- **Workaround:** `subprocessPolicy: "deny"` in the policy, which also denies `git status`,
  `npm test` and `make`.
- **Target:** `import()` of `data:`, `blob:` and remote URLs refused, awk `system()` and `getline`
  refused, runners unwrapped to the command they run; containment of what allowed code does (ENT-1).
- **Bar:** 2.2.

### DEV-12: large single values are refused

- **Today:** The hook and `secvelope check` refuse a call with any value over 100,000 characters or
  over 256 KB in total before the policy is evaluated, so a Write of a large generated file fails.
- **Affects:** agents that write fixtures, snapshots or generated files of about 100 KB or more.
- **Workaround:** write the file in parts with Edit.
- **Target:** Write and Edit decided on the path, with the content scanned in chunks up to a stated
  bound.
- **Bar:** 1.7.

### DEV-13: a stray file in `.secvelope` blocks every call

- **Today:** Secvelope refuses any unknown file in `.secvelope` and requires mode 0600, so an editor
  swap or backup file (`.policy.json.swp`, `policy.json~`), a `.DS_Store`, or an editor that saves
  with mode 0644 blocks every tool call. The agent sees only a generic failure.
- **Affects:** anyone who edits `.secvelope/policy.json` in place.
- **Workaround:** edit with an editor that writes no swap or backup file in that folder, remove any
  that appear, and keep the file at mode 0600.
- **Target:** known editor and OS files ignored, the mode restored on accept, and a
  `secvelope policy edit` that edits a copy and swaps it in.
- **Bar:** 1.7.

### DEV-16: the accept record detects drift; a hollowed policy is named, not refused

- **Today:** `.secvelope/policy-accepted.json` records the SHA-256 of the policy the secvelope CLI
  last wrote or a person accepted. It detects a policy changed outside the CLI (drift). It is
  unsigned, and none of its fields (`by`, `recordedAt`, `weakerThanTemplate`) is authenticated: a
  program running as you can rewrite both files. A policy that still names a shipped template but
  lacks rules the template's OWASP mapping claims (for example `**/.env` removed from readDeny and
  the change accepted) is named by `secvelope status` and `secvelope init` as
  `! policy weaker than the template: <claims>`, and `secvelope enforce` switches it only for a
  person at a terminal, recording the missing claims in the accept record. A policy whose
  `version` no longer names a shipped template is not compared with anything.
- **Affects:** anyone who edits `.secvelope/policy.json`, and anyone who relies on the accept record.
- **Workaround:** keep `.secvelope/policy.json` under version control and review its history;
  `secvelope policy explain` lists the claims a policy holds and the rules it lacks.
- **Target:** a signed accept record kept outside the agent user's reach.
- **Bar:** 2.6.

### DEV-17: the session tally counts what the service signed

- **Today:** the Stop line reads per-session counts the service writes to `.secvelope/tally.json`
  as it signs each receipt. Receipts written without the service are not in those counts until
  `tally.json` is rebuilt (it is rebuilt from the newest 4 receipt segments when it is missing or
  unreadable at service start); without a complete `tally.json` the Stop hook counts from the
  receipts. An MCP gateway call with no hook receipt of the same input within 5 seconds (a client
  without hooks) counts in its own `mcp-` session, not in a Claude Code session's line. A call
  the gate cannot check runs in audit and counts as ran unchecked, except one that touches
  Secvelope's own controls, which is blocked; the calls that stay hard in every mode (malformed
  hook input, integrity failures) count as blocked.
- **Affects:** anyone reading the Stop line or `secvelope observe` counts as a full audit.
- **Workaround:** `secvelope verify` and `secvelope observe --since` read the receipts themselves.
- **Target:** the counts come from the receipts alone, with no counter file.
- **Bar:** 1.7.

### DEV-18: headless `claude -p` and CI have no user channel, so the tally is invisible there

- **Today:** The session tally is the Stop line Claude Code shows to the person in the session
  (its user channel, the same one as the SessionStart banner). Headless `claude -p` and CI have no
  user channel, so the tally is invisible there: nobody sees that calls would have been denied, ran
  unchecked or were blocked. The receipts are still written.
- **Affects:** anyone who runs Claude Code headless or in CI in audit mode.
- **Workaround:** after the run, read `secvelope observe --since` or run `secvelope verify` in the
  project; in CI, run in enforce mode so a denied call is denied, not only recorded.
- **Target:** a tally written to a file or printed by a command a CI step can run.
- **Bar:** 1.7.

### DEV-19: removing the CLI without `secvelope remove` leaves stale entries behind

- **Today:** `npm rm -g @yadriworks/secvelope-cli` does not run `secvelope remove`. After `npm rm -g`
  without `secvelope remove`, stale `.mcp.json` proxy entries break MCP servers: each server that
  `secvelope mcp protect` routed through the gateway still starts `secvelope mcp proxy`, which is
  gone, so the server does not start (entries in user or local scope in `~/.claude.json` break the
  same way). The hook entries in `.claude/settings.local.json` stay too, and every tool call is
  then blocked with a message that the Secvelope CLI is no longer where the hook expects it. The
  original server entries are in `.secvelope/mcp/<server>.json`, their secrets in the Keychain.
- **Affects:** anyone who uninstalls the CLI before taking Secvelope off each project.
- **Workaround:** the recovery guide has a `remove` fallback: [docs/recovery.md](docs/recovery.md#remove-secvelope-when-the-cli-is-already-gone)
  reinstalls the same CLI to run `secvelope remove`, or restores the hook and MCP entries by hand.
- **Target:** an uninstall that names the projects still routed through the gateway, and a restore
  that needs no CLI.
- **Bar:** 1.10.

### DEV-20: the init grants widen writes outside the project

- **Today:** `secvelope init` writes grants for folders outside the project into `readAllow` and
  `writeAllow`: Claude Code's task output folder for this project, the OS temp folder, the system
  `/tmp` (only when root-owned with the sticky bit) and `~/.claude/plans`. They apply in every mode, so the init grants widen writes outside the project.
  The deny lists still apply there, but anything else in those folders, other programs' files in a
  shared temp folder included, is readable and writable by the agent's tools.
- **Affects:** anyone who expects the agent's tools to write only inside the project.
- **Workaround:** remove the grants from `.secvelope/policy.json` and run `secvelope policy accept`
  in a terminal; Claude Code's own task output is then denied.
- **Target:** a private per-session temporary folder in place of the shared OS temp folder.
- **Bar:** none yet; an owner decision.

### DEV-21: an agent can stage a secret with `git add` and read it through git

- **Today:** Under either shipped template in enforce mode, the agent can stage a secret file in
  the project itself with `git add` forms the gate allows, after which git prints it.
  `git add -A`, `git add .`, `git add --all`, `git add -- .`, `git add <folder>`, `git add ':/'`
  and `git add -N .` stage an untracked secret such as `.env` or `keys/deploy.pem`; `git add -f`,
  `git add -Af` and `git add --force --all` stage an ignored one. Outside any repository the agent
  can run `git init` first. Afterwards `git grep` and `git diff --cached` print the secret (after
  `git add -N .`, `git grep` and `git diff`), and once `git commit`, also allowed, records it,
  `git log -p` and `git show HEAD` print it too. The gate checks the words of a `git add` as paths
  and does not look inside the folders it stages, so only a word a deny pattern matches is refused
  (`git add .env`, `git update-index --add .env`); and in its default mode `git grep` searches the
  files git tracks, which the gate does not see, so a secret committed earlier is readable the
  same way.
- **Affects:** anyone who keeps a secret file inside the project tree and relies on enforce mode to
  keep it from the agent.
- **Workaround:** keep secrets outside the project tree, so no `git add` in the project can stage
  them. Review `git status` before each commit and unstage what should not be there. Enforce mode
  does not stop this path.
- **Target:** a `git add` that stages a folder read as a read of what it stages (without `-f`,
  refused while the folder holds an unignored denied file; with `-f`, while it holds any denied
  file), with evasion rows for `git add -A`, `git add .`, `git add -N .` and `git add -Af`, after
  a calibration study of how often benign sessions stage such a folder.
- **Bar:** 2.2.

### DEV-14: Windows is unsupported, and the Node floor is past end of life

- **Today:** Windows is not supported, and the packages install there without a warning; state
  checks then fail on POSIX file modes. The supported floor is Node 20, which reached end of life
  on 2026-04-30, and CI tests Node 20 and 22. Below Node 22.14 the service that holds the signing
  key runs without `--disable-sigusr1`.
- **Affects:** Windows users, and anyone on Node 20.
- **Workaround:** use Linux or macOS with Node 22.14 or later.
- **Target:** a stated platform list, a first-run refusal with a named code on Windows, the floor
  raised to Node 22.14, and CI on Node 22 and 24.
- **Bar:** 1.9.

### DEV-15: nothing is published

- **Today:** Both packages are version 0.3.0 and marked private. The only install path is a
  checkout, `npm ci`, `scripts/pack-cli.js` and a local tarball.
- **Affects:** everyone.
- **Workaround:** follow the checkout steps in the [README](README.md#install-and-start).
- **Target:** a tag-triggered release with npm provenance and an SBOM, and a smoke test that
  installs the published package, runs `secvelope init` and checks one hook call.
- **Bar:** 1.10, 2.8.

## Other agents through `secvelope check`

### AGT-1: no native adapters

- **Today:** Only Claude Code is wired natively. An agent that loads Claude Code's settings hooks,
  as Cursor does by default, has every call in a project wired for Claude Code denied
  (`SECVELOPE_HOOK_EVENT_UNSUPPORTED`). The built-in tools of Codex, Gemini CLI and Cursor cannot be
  routed through `secvelope check`; it covers only tool executors you control.
- **Affects:** Cursor, Codex and Gemini CLI users.
- **Workaround:** route tool calls through `secvelope check` in an executor you control (see
  [examples/](examples/)). In a project opened by Cursor, remove the Claude Code hook with
  `secvelope hook claude --remove`.
- **Target:** adapters for Cursor, Gemini CLI and Codex and an MCP gateway, each with a fixture of
  recorded real calls: no attack call allowed and at least 95% of benign calls allowed.
- **Bar:** 2.7.

### AGT-2: without Claude Code, `secvelope init` installs a docs-only policy

- **Today:** When init does not detect Claude Code, it installs the `default` template: reads are
  limited to `README.md`, `docs/**` and `drafts/**`, and shell commands other than `cat`, `ls` and
  `pwd` are denied. `read src/app.py` and `shell git status` are then denied.
- **Affects:** users of other agents.
- **Workaround:** `secvelope init --template claude-code`; its rules apply to every agent's calls,
  which are mapped to Claude Code's tool names.
- **Target:** a coding-agent default, or a required `--template` when no agent is detected.
- **Bar:** 2.7.

### AGT-3: a `shell` call must run from the project root

- **Today:** A `cwd` inside the project but not at its root is refused
  (`SECVELOPE_CHECK_CWD_MOVED`). Run from a subfolder without `--project`, `secvelope check` finds no
  state, because it does not search upward for the project.
- **Affects:** agents that work inside one package of a larger project.
- **Workaround:** pass `--project` and run commands from the root.
- **Target:** the nearest enclosing project used, and a working directory anywhere inside it
  accepted, with relative paths read from there.
- **Bar:** 2.7.

### AGT-4: MCP calls are checked by name and argument strings only

- **Today:** Both shipped templates deny MCP tools that the policy does not name. `claude-code@3` uses
  `"unknownTools": {"mcp": "deny", "other": "audit"}`, and `owasp-baseline@rc3` denies every unlisted
  tool. `secvelope init` names the servers already in `.mcp.json` but allows none of their tools: a
  tool is allowed once you add `mcp__<server>__<tool>` to `toolActions.allowed` and run `secvelope
  policy accept`, or run `secvelope allow <receipt>` after a denial. A `mcp__<server>__*` entry that an
  earlier `secvelope init` wrote still allows every tool of that server, and `secvelope policy check`
  warns about it. `secvelope mcp
  protect` routes a local (stdio) server through the gateway, moves its secrets to the macOS Keychain
  and replaces that entry with one entry per kept tool: the `readOnlyHint` tools by default, the
  others only when confirmed at a terminal. The gateway denies a call before it reaches the server,
  with a receipt, and hides tools the gate would deny from `tools/list`. Arguments are checked only
  by the content guardrails and for path-like and secret-keyword strings against the deny lists.
  There are no per-tool argument rules. Tool results are never inspected. Server identity is not
  pinned, and a changed tool description is not flagged. Remote (http/sse) servers, including OAuth
  ones, stay direct and ungated, and the hook sees their calls by name only. The gateway is macOS
  only, and the Keychain is cooperative custody for the same OS user (see [docs/mcp.md](docs/mcp.md)).
  A policy installed from `claude-code@2` or earlier keeps allowing and recording unlisted MCP calls
  until a person updates and accepts it.
- **Affects:** agents that use MCP servers.
- **Workaround:** protect each local server, keep only the tools you need, check the result with
  `secvelope mcp test NAME`, and leave out untrusted and remote servers.
- **Target:** per-tool argument rules in the policy, server identity pinning, flagged description
  changes, and remote servers through the gateway.
- **Bar:** 2.7.

## Enterprise and security teams

### ENT-1: nothing contains what tier 1 lets start

- **Today:** Both templates set `subprocessPolicy: "audit"`, so a script the agent writes and runs,
  and any command the gate cannot see into, is allowed and recorded. Such code can read `.env` and
  the signing keys, rewrite `.secvelope/policy.json` and its unsigned acceptance record, remove the
  hook and use the network. `subprocessPolicy: "deny"` also denies `git status`, `npm test` and
  `make`.
- **Affects:** anyone who needs a boundary against a hijacked agent, rather than a record of it.
- **Workaround:** none practical in tier 1. Review receipts, and run specific commands under
  `secvelope run`.
- **Target:** a per-command subprocess policy checked after `bash.allow`; allowed commands, or the
  whole agent, confined by default; and the acceptance record signed with a key the agent's user
  cannot read.
- **Bar:** 2.4, 2.8.

### ENT-2: receipts are not independent audit evidence

- **Today:** A receipt records the tool, the decision, the rule and digests, never the path or the
  command. The signing keys sit in `.secvelope/store`, readable by the agent's user, so code it runs
  can forge receipts that verify. The CLI has no export or key-rotation command, and
  `secvelope verify` needs the project's own private state. A call denied before it reaches the gate (bad payload,
  deadline, unreachable service, a policy changed outside Secvelope) leaves no receipt. Only the
  latest accepted policy is kept, and records carry no gate version.
- **Affects:** auditors and security teams.
- **Workaround:** keep the `cut` that `secvelope verify` prints outside the project and pass it back
  with `--expected-cut`, and keep policy files under version control.
- **Target:** a signed export with public keys and a standalone verifier; `secvelope keys rotate`;
  signing keys outside the agent user's reach; a signed record for every fail-closed denial; every
  accepted policy archived and the gate version in each record.
- **Bar:** 2.6.

### ENT-3: no central policy, managed install or fleet inventory

- **Today:** The policy lives in each checkout, is git-ignored, mode 0600 and bound to one path.
  There is no team baseline, and the CLI passes no resolver, so a policy that uses `extends` is
  refused. `secvelope connect` only uploads decision metadata to the Sentinel control plane; no policy comes from it, so a control-plane change never reaches a machine. Hooks are
  written per checkout with absolute paths. There is no record of enrolled projects and no fleet
  stop, uninstall or re-pin. `secvelope policy accept` needs a terminal, writes an unsigned record,
  and `secvelope status` still says the service is ready while a changed policy denies every call.
- **Affects:** teams rolling Secvelope out to many machines or repositories.
- **Workaround:** script `secvelope init` per checkout, then copy the policy into each and accept it
  there from a terminal.
- **Target:** a signed team baseline composed with the restrictive `extends` rules; a hook deployable
  through managed settings; an enrollment registry with list, re-pin, stop and uninstall; headless
  signed acceptance; and a policy-current field in status.
- **Bar:** 2.7.

### ENT-4: no telemetry or SIEM export

- **Today:** `secvelope run --events otlp:URL` posts a plain JSON array, which is not OTLP, ignores
  the HTTP status and sends no auth headers. It covers only `secvelope run`; tier 1 decisions are
  never forwarded. `secvelope observe --json` prints verified NDJSON locally.
- **Affects:** teams that collect agent activity centrally.
- **Workaround:** ship `secvelope observe --json` output with a local log shipper.
- **Target:** an OTLP/HTTP logs exporter tested against the OpenTelemetry Collector, carrying tier 1
  decisions, over https outside loopback.
- **Bar:** 2.7.

### ENT-5: no retention or data-handling statement

- **Today:** Nothing is pruned or rotated: receipts, run events, reports and `service.log` all grow,
  up to a ceiling of 65,535 receipt segments. `secvelope run` writes workload output to
  `.secvelope/runs` with pattern-based redaction that misses some secrets, such as an
  `AWS_SECRET_ACCESS_KEY` value.
- **Affects:** teams with retention or data-handling rules.
- **Workaround:** `secvelope run --no-events` turns the event stream off; prune `.secvelope/runs` by
  hand.
- **Target:** metadata-only run events by default, retention by age and size with export before
  pruning, log rotation, and a statement of what each file holds.
- **Bar:** 2.6.

### ENT-6: diagnostics are thin

- **Today:** The service writes no operational log. `secvelope doctor` checks only the kernel tier,
  and as root it reports that Secvelope must not run as root, although tier 1 works as root. There
  is no support bundle.
- **Affects:** whoever supports Secvelope for other people.
- **Workaround:** `secvelope status --json` and `secvelope verify`.
- **Target:** a structured, rotated log; `secvelope doctor --project` with tier 1 checks; a redacted
  support bundle.
- **Bar:** none yet; the closest is the post-publish smoke test in 2.8.

### ENT-7: release, review and intake are not in place

- **Today:** Nothing is released, and there is no release workflow, provenance, SBOM or support
  window. Private vulnerability reporting is not enabled yet and counsel has not reviewed
  SECURITY.md. There has been no external security review, and no branch rule or required check
  on `main` is claimed.
- **Affects:** anyone who must approve a dependency before using it.
- **Workaround:** build from a reviewed checkout with `scripts/pack-cli.js`; report issues as
  [SECURITY.md](SECURITY.md) describes.
- **Target:** an attested release pipeline, an independent review of tier 1, receipts and the
  kernel tier, private reporting enabled with a watched mailbox, and branch rules on `main` with
  required checks.
- **Bar:** 1.3, 1.4, 2.8, 2.9.

### ENT-8: licence terms and contributions

- **Today:** The engine and CLI are AGPL-3.0-only, with commercial terms on request. The integration
  examples under `examples/` and the policies under `policies/` are Apache-2.0, as `NOTICE`,
  `examples/LICENSE`, `policies/LICENSE` and `CONTRIBUTING.md` state. External contributions are
  closed, and the Contributor License Agreement for the AGPL parts ([CLA.md](CLA.md)) is still a
  draft under owner and counsel review, not yet in effect.
- **Affects:** companies embedding the examples in proprietary agents, and would-be contributors.
- **Workaround:** ask for the commercial licence ([COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)).
- **Target:** the examples licence is settled (Apache-2.0); the owner and counsel still need to
  finalize the CLA or an explicit grant before contributions open.
- **Bar:** 1.5.

### ENT-9: no control mapping beyond OWASP

- **Today:** The only framework mapping is the OWASP Top 10 card in
  [docs/standards.md](docs/standards.md). Nothing maps the gate, receipts or data handling to NIST
  AI RMF, SP 800-53, ISO 27001 or 42001, SOC 2 or the EU AI Act's record-keeping article.
- **Affects:** governance, risk and audit teams.
- **Workaround:** use the OWASP card and the threat model as inputs to your own mapping.
- **Target:** mappings for those frameworks at the same claim-level honesty as the OWASP card.
- **Bar:** none yet; an owner decision.

### ENT-10: the hard deny set matches text, and same-user code is not contained

- **Today:** A built-in set that no policy can drop, plus the entries a policy lists under `hard`,
  is denied in every mode, audit included: Secvelope's own state (`.secvelope`, `~/.secvelope`), the
  agent's hook, settings, command and MCP files, `.git/config` and `.git/hooks`, the `secvelope`
  command forms, the `claude` forms that skip hooks or settings or change plugins and MCP servers,
  the keychain commands, `osascript`, and opening a terminal. A command Secvelope cannot check
  whose text names one of these (for example `sh -c "secvelope init"`) is denied as
  `TAMPER_UNCHECKED`. Both match paths and command text as written: an interpreter that builds a
  name at run time (string splicing, encodings), or a program the agent wrote earlier and runs
  now, still passes: this is string-level self-protection, and same-user code is not contained.
  In audit, shadow and dry-run mode every call the gate cannot check runs
  unchecked, so the `TAMPER_UNCHECKED` name list is the only check of such a call. It names
  `.git/hooks` and `.git/config`, and reads `git config` forms that write and `ps` forms that
  print another process's environment (BSD `e`, `-E`) from the refused text where a command
  starts (after `sh -c`, `eval`, `sudo` or `env` too). A loop, compound command or
  substitution that reaches the `.claude` command, agent, skill or helper folders, `.cursor`
  files, `secret-tool`, `claude plugin` or `open -a Terminal`, or a second name of one of these
  files made earlier, is not named by that list and runs (enforce mode denies it). Code running as the same user can change these files directly. Projects set
  up before the `hard` section keep their policy (DEV-8); the built-in set applies to them too.
  Two known gaps in audit mode: a `Glob` over `.secvelope/**` returns the file names there (never
  their contents), and a command that builds a protected word by command substitution (for
  example `$(printf secv)elope`) runs unchecked rather than as `TAMPER_UNCHECKED`. In both cases
  `secvelope policy accept` and `secvelope mcp unprotect` still run only from an interactive
  terminal, and a policy file changed outside Secvelope still blocks every call with
  `POLICY_CHANGED_OUTSIDE_SECVELOPE`. A policy that extends another keeps every `hard` entry of
  its parent: the `hard` lists only grow down the chain, like the deny lists.
- **False positives:** the token check is deliberately fail closed. A command Secvelope cannot
  check is denied whenever its text names a protected word, even in prose (for example a commit
  message or an `echo` inside `sh -c` that mentions `secvelope`), and reading `.secvelope` or
  running the `secvelope` command by path is denied in audit too. Work on Secvelope itself hits
  this most: replaying the everyday corpus in audit, 41 benign rows that were allowed before are
  now denied, all from Secvelope's own development (6 reads of `.secvelope`, 11 runs of the
  `secvelope` command by path, 24 unchecked commands that name `secvelope`). Other projects are
  rarely affected; the 150-row panel is unchanged. That is over the release target of at most 2
  benign rows newly blocked in audit. This false-positive class (self-protection text matches in
  Secvelope's own development, such as prose that mentions `secvelope` inside a command the gate
  cannot parse) is waived for this release and listed here instead of being fixed; a benign row
  newly blocked outside this class still counts against the target.
- **String-level limit:** the matching is on the command text, so splicing a name together by
  command substitution (`$(printf secv)elope init`) runs unchecked in audit, as stated above. Only
  enforce mode denies such a command, as a command the gate cannot check.
- **Affects:** anyone who relies on audit mode to keep an agent from changing Secvelope's settings,
  hooks or keys.
- **Workaround:** use enforce mode with `subprocessPolicy` set to `deny` for the strictest
  hook-level check, and look for `TAMPER_UNCHECKED` in `secvelope observe`.
- **Target:** operating-system containment of the state and key files, so the hook is not the only
  line.
- **Bar:** none yet; an owner decision.

### ENT-11: exact-match exceptions cover one named target, not folders or copies

- **Today:** An exception (`readExceptions`, `writeExceptions`, `toolActions.bash.exceptions`)
  lifts the policy's own deny patterns for exactly the path or command line it names. A search,
  listing, recursive copy, archive or extraction that reaches the excepted file through a folder
  is still decided by the deny patterns, so it may be denied while a direct read is allowed. A
  bash exception lifts only `toolActions.bash.deny`: the files the command reads or writes are
  still checked. An allowed call's receipt does not name the exception that let it through.
  `secvelope run` refuses a policy with exceptions.
- **Affects:** teams that use exceptions to unblock one file or command.
- **Workaround:** name the file directly, or remove the exception for kernel runs.
- **Target:** exceptions honoured by folder-level checks, and the exception named in the receipt.
- **Bar:** none yet; an owner decision.

### ENT-12: path races by agent-started processes are not contained

- **Today:** The gate decides on a path as the call names it, when the call is made. A process the
  agent started earlier (a script, a background job, a watcher) keeps running as you and can
  replace that file, folder or link between the check and the tool's use of it. Path races by
  agent-started processes are not contained.
- **Affects:** anyone who relies on a path deny against an agent that can start long-running
  processes.
- **Workaround:** none in tier 1; review `SUBPROCESS_AUDIT` receipts for processes that keep
  running.
- **Target:** operating-system containment of what the agent starts (ENT-1).
- **Bar:** 2.4.

### ENT-13: the denial journal holds concrete targets

- **Today:** `secvelope allow` needs to know what a denied call named, and receipts never hold it, so
  the service keeps a denial journal, `.secvelope/reports/denials.json` (mode 0600, at most 256
  entries, none older than 7 days). The denial journal holds concrete targets: project paths,
  absolute paths outside the project, commands, and URLs without query or user information; a
  command holding a credential is kept only redacted. It never leaves the machine, and
  `secvelope remove` deletes it. It is guarded only by the hard deny set over `.secvelope/**`
  (ENT-10), which keeps the agent's own tool calls out; any program running as you can read it.
- **Affects:** anyone whose denied commands or paths are sensitive.
- **Workaround:** run `secvelope remove` on projects you stop using, and do not copy `.secvelope`
  into shared or backed-up folders.
- **Target:** the journal kept outside the agent user's reach.
- **Bar:** 2.6.

### ENT-14: the lock is friction against agent-started processes, not a boundary

- **Today:** The commands that loosen the policy (`secvelope policy accept`, `secvelope allow`,
  `secvelope remove`, `secvelope mcp unprotect`, `secvelope mcp trust`, `secvelope hook claude --remove`,
  `secvelope disconnect`, `secvelope init --mode audit` on an existing project) refuse to run without
  real terminals, with an agent marker in the environment, with an agent among the parent processes,
  or in the terminal panel of VS Code, Cursor or a JetBrains IDE (`TERM_PROGRAM=vscode`,
  `CURSOR_TRACE_ID`, a `TERMINAL_EMULATOR` starting with `JetBrains`, or a process of VS Code,
  VSCodium, Cursor or Windsurf among the parents). They ask for a typed phrase under the process
  chain that started them and the line `close this window if you did not just run this`. The lock is
  friction against agent-started processes, not a boundary: a program that opens a pseudo-terminal,
  clears the agent and editor variables and leaves the agent's process tree passes it, and same-user
  code can edit the policy files without the CLI (ENT-1, DEV-16). The chain cannot name an agent that
  had a window opened for it: `open -a Terminal` on a `.command` file starts a window under Terminal
  and launchd. A loosening that went through does not show that a person typed it.
- **Affects:** anyone who reads the lock as proof that a person approved a change.
- **Workaround:** keep `.secvelope/policy.json` under version control and review its history.
- **Target:** a confirmation outside the agent user's reach, such as a key whose every use asks the
  person.
- **Bar:** none yet; an owner decision.

### ENT-15: Keychain custody is at rest only

- **Today:** `secvelope mcp protect` moves an MCP server's secrets to the macOS Keychain. Keychain
  custody is at rest only: while the server runs, its environment (`PGPASSWORD` included) is
  visible to same-user processes (`ps eww`), secrets it takes as arguments are visible in `ps`, and
  any program you run can read the items with the `security` tool while the keychain is unlocked
  ([docs/mcp.md](docs/mcp.md#keychain-custody-at-rest-only)).
- **Affects:** anyone who expects the Keychain to keep secrets from other programs running as them.
- **Workaround:** give MCP servers credentials with the least access they need, for example a
  read-only database role.
- **Target:** credentials held off the machine by a gateway (planned).
- **Bar:** none yet; an owner decision.

### ENT-16: verify detects damage, not a rewrite by a key holder

- **Today:** `secvelope verify` detects damage: altered, reordered or torn receipts. It does not
  detect a rewrite by a key holder: the signing key sits in `.secvelope/store`, so a program running
  as you can write a new history that verifies. Such a rewrite, or a removed tail, shows only
  against a cut saved earlier and passed back with `--expected-cut` (ENT-2).
- **Affects:** anyone who reads a passing `secvelope verify` as proof that nothing was changed.
- **Workaround:** keep the cut that `secvelope verify` prints outside the project.
- **Target:** signing keys outside the agent user's reach (ENT-2).
- **Bar:** 2.6.

## Kernel tier (`secvelope run`, preview)

### KRN-1: the kernel tier is not qualified

- **Today:** Every run report carries `qualified:false`, and no qualification criteria are written.
- **Affects:** anyone who would rely on `secvelope run` as a boundary.
- **Workaround:** treat runs as a preview.
- **Target:** written qualification criteria, checked against a release candidate.
- **Bar:** 2.4, 2.8.

### KRN-2: ordinary repositories may refuse to launch

- **Today:** Launch is refused before any container starts when a project needs more mounts than
  the budget allows (`.secvelope` at the root splits the root into one mount per top-level entry),
  holds more than 16,384 entries in the walk whatever the grants, or needs more than 4,096 rules.
  This repository refuses.
- **Affects:** anyone running `secvelope run` on a real project.
- **Workaround:** keep runs to small projects.
- **Target:** the walk limited to granted folders, folder-level grants, a mount budget sized to the
  runtime's real limit, and `secvelope run -- npm test` giving the same result as outside for at
  least 18 of 20 pinned real repositories.
- **Bar:** 2.4.

### KRN-3: runs have no network, no /tmp and a fixed deadline

- **Today:** The container has no network and no egress allowlist. Every run gets a 30 second
  deadline with no option to change it. There is no writable `/tmp`, and `TMPDIR` and `HOME` point
  at the project. The sandbox never grants delete, rename or symlink creation. Only node, npm,
  python3 and sh start, without git or compilers.
- **Affects:** test suites and builds run under `secvelope run`.
- **Workaround:** run such work through tier 1 instead.
- **Target:** a timeout option, a private size-limited `/tmp`, delete and rename inside writable
  folders, a policy-driven egress allowlist, and pinned runtime images per project.
- **Bar:** 2.4.

### KRN-4: no live macOS run in CI

- **Today:** The live kernel job runs on Linux x64 and arm64 only. The macOS paths are tested
  against a fake runtime.
- **Affects:** macOS users of `secvelope run`.
- **Workaround:** run `secvelope test` on your Mac after `secvelope setup`.
- **Target:** a live macOS kernel job, or an owner-recorded run bound to each release candidate.
- **Bar:** 2.4.

### KRN-5: run reports are unsigned and denial counts are inferred

- **Today:** Run reports and event streams are plain JSON outside the receipt chain, and
  `secvelope verify` does not check them. The denial count is read from the workload's own output.
- **Affects:** anyone using run reports as evidence.
- **Workaround:** treat the count as a hint, as the run line says.
- **Target:** reports signed into the receipt chain, and a complete per-access denial log from
  Landlock audit records where the kernel has them.
- **Bar:** 2.6.

### KRN-6: an agent cannot run inside `secvelope run`

- **Today:** There is no network, stdin is `/dev/null`, `HOME` is not writable, the deadline is 30
  seconds and only four runtimes start, so an agent cannot run confined. docs/any-agent.md and the
  OpenAI Agents example still call running the agent under `secvelope run` the real boundary.
- **Affects:** anyone planning to confine the agent itself.
- **Workaround:** confine individual commands, not the agent.
- **Target:** an agent run confined with terminal passthrough, a writable state folder and egress
  limited to the model API, or that wording withdrawn until it works.
- **Bar:** 2.4.

## Resolved or partly resolved by the enterprise readiness changes

Status of the entries above after [`47429a3`](https://github.com/yadriworks/secvelope/commit/47429a3cf7b4304475fe0b78bcb17d657f4673d2), [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2), [`dabeb87`](https://github.com/yadriworks/secvelope/commit/dabeb8728c57ff686bc34941785792f004ce1449), [`b3ec197`](https://github.com/yadriworks/secvelope/commit/b3ec197003b154a4e4f62bdfca0712983a29470f) and [`a9a05e0`](https://github.com/yadriworks/secvelope/commit/a9a05e07f4dfe0a6c0036e3f99ef83f81c9c4324). **Closed** means the entry's
"Today" no longer holds. **Partly resolved** means part of the target shipped and the rest is still
open, so the entry stays listed above. Entries not listed here are unchanged and still open.

| Entry | Status | What changed | Fixed in | Verified by | Still open |
|---|---|---|---|---|---|
| AGT-2: docs-only `default` template | Closed | Without Claude Code, `secvelope init` installs a usable `default` template: `read src/app.py`, writes under `src/` and `shell git status` are allowed, while secrets, destructive commands and unlisted MCP tools stay denied. | [`dabeb87`](https://github.com/yadriworks/secvelope/commit/dabeb8728c57ff686bc34941785792f004ce1449) | [test/any-agent.test.js](test/any-agent.test.js) | none |
| AGT-3: project discovery from a subfolder | Partly resolved | `secvelope check`, `status` and `verify` search upward for the enclosing project, and `examples/shell/secvelope-guard.sh` no longer pins `--project` to the subfolder. | [`dabeb87`](https://github.com/yadriworks/secvelope/commit/dabeb8728c57ff686bc34941785792f004ce1449), [`a9a05e0`](https://github.com/yadriworks/secvelope/commit/a9a05e07f4dfe0a6c0036e3f99ef83f81c9c4324) | [test/subfolder-discovery.test.js](test/subfolder-discovery.test.js) | A `shell` call whose `cwd` is inside the project but not its root is still refused (`SECVELOPE_CHECK_CWD_MOVED`). |
| AGT-4: per-tool argument rules | Partly resolved | `toolActions.argumentRules` adds typed argument rules (numeric bounds, allow/deny lists, domains, record ids, patterns), and `approvals.rules` adds `approval-required` with `secvelope approve` and a single-use `--approval-token`. | [`dabeb87`](https://github.com/yadriworks/secvelope/commit/dabeb8728c57ff686bc34941785792f004ce1449), [`a9a05e0`](https://github.com/yadriworks/secvelope/commit/a9a05e07f4dfe0a6c0036e3f99ef83f81c9c4324) | [test/typed-tools-approval.test.js](test/typed-tools-approval.test.js) | Server identity pinning, flagged description changes and remote servers through the gateway. |
| DEV-2: conditionals and loops refused | Partly resolved | Ordinary safe `if`/`else`, `while`/`until` polling loops and brace `for` loops are allowed, while a denied command inside any branch stays denied. | [`dabeb87`](https://github.com/yadriworks/secvelope/commit/dabeb8728c57ff686bc34941785792f004ce1449) | [test/gate/control-flow-usability.test.js](test/gate/control-flow-usability.test.js) | Subshells, `case`, nested loops and computed word lists; the "Today" text above still describes the older behaviour. |
| DEV-14: Windows and the Node floor | Partly resolved | The floor is Node 22.14.0, with Windows path helpers and `scripts/install.ps1`. CI now runs Node 22 and 24 on Ubuntu, macOS and Windows. | [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2) | [test/platform-windows.test.js](test/platform-windows.test.js), [test/ci-kernel-job.test.js](test/ci-kernel-job.test.js) | Windows support is not verified until a Windows CI run passes; DEV-14's "Today" still says CI tests Node 20. |
| ENT-2: receipts as audit evidence | Partly resolved | `secvelope keys rotate` (which stops the running service so the next check uses the new key), `secvelope export --signed`, the standalone verifier `secvelope-verify-standalone.cjs`, and signing from an external `SECVELOPE_KEY_DIR`. | [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2), [`a9a05e0`](https://github.com/yadriworks/secvelope/commit/a9a05e07f4dfe0a6c0036e3f99ef83f81c9c4324) | [test/audit-evidence.test.js](test/audit-evidence.test.js) | By default the keys still sit under `.secvelope/store`, readable by the agent's user; fail-closed denials before the gate and policy archiving. |
| ENT-3: fleet and central policy | Partly resolved | `secvelope fleet keygen`, `sign-policy`, `verify-policy`, `enroll`, `repin`, `status` and `uninstall`, signed baselines, and headless `init --accept-policy`. | [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2) | [test/fleet.test.js](test/fleet.test.js) | Policy `extends` composition and managed-settings hook deployment are not verified here. |
| ENT-4: telemetry and SIEM export | Partly resolved | An OTLP/HTTP logs exporter, off by default, with auth headers and retry/backoff. | [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2) | [test/otlp-exporter.test.js](test/otlp-exporter.test.js) | The tests use a local mock collector, not the OpenTelemetry Collector; tier 1 forwarding coverage should be confirmed. |
| ENT-5: retention and data handling | Closed for the CLI controls and statement | `secvelope retention status`, `rotate` and `prune` with verified receipt archival, plus [docs/data-handling.md](docs/data-handling.md). | [`47429a3`](https://github.com/yadriworks/secvelope/commit/47429a3cf7b4304475fe0b78bcb17d657f4673d2) | [test/cli/retention.test.js](test/cli/retention.test.js) | Secret redaction gaps in `secvelope run` output. |
| ENT-7: release, review and intake | Partly resolved | CycloneDX SBOM generator, a manual `workflow_dispatch` release workflow with provenance, and [docs/release-policy.md](docs/release-policy.md). | [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2), [`b3ec197`](https://github.com/yadriworks/secvelope/commit/b3ec197003b154a4e4f62bdfca0712983a29470f) | [test/release-sbom.test.js](test/release-sbom.test.js) | npmjs publish (DEV-15), the external security audit, and counsel review of `CLA.md`. |
| Track 4: multi-tenant sidecar and server SDK | Added | `secvelope sidecar` and the in-process `server-sdk`, with decision records naming `tenant:<tenant>`. The sidecar now requires a bearer token by default. | [`a12dc3d`](https://github.com/yadriworks/secvelope/commit/a12dc3d54b008db4a16e0560c3b3f76b66f311c2), [`a9a05e0`](https://github.com/yadriworks/secvelope/commit/a9a05e07f4dfe0a6c0036e3f99ef83f81c9c4324) | [test/server-sidecar.test.js](test/server-sidecar.test.js) | none known |
| Blind-test fixes: guard subfolder, key rotation restart, `approve` terminal check | Closed | See the fixes listed in the commit. | [`a9a05e0`](https://github.com/yadriworks/secvelope/commit/a9a05e07f4dfe0a6c0036e3f99ef83f81c9c4324) | [test/subfolder-discovery.test.js](test/subfolder-discovery.test.js), [test/audit-evidence.test.js](test/audit-evidence.test.js), [test/typed-tools-approval.test.js](test/typed-tools-approval.test.js) | none |
| Non-coding agent calibration | Open | [docs/non-coding-calibration.md](docs/non-coding-calibration.md) reports 30/30 should-deny blocked and 60/60 benign allowed, but its 90 rows are a **synthetic fixture set**, not recorded sessions from live third-party non-coding agents. | n/a | [test/calibration/non-coding.test.js](test/calibration/non-coding.test.js) | Recorded calls from real non-coding agents. |

## Closed on this branch

| Gap | What changed | Still open |
|---|---|---|
| N1: writes through hard-link aliases | Hard links from write- or read-denied files are denied; writes into a file with other hard-linked names are denied (`PATH_HARDLINK_ALIAS`); writes through a name another part of the same command links or moves are denied (`PATH_LINKED_IN_CALL`). | Reading an existing hard link to a read-denied file through its other name; commands the gate cannot see into (ENT-1). |
| N3: upgrades did not reach running services | The service reports its build in `runtime.json` and `/health`; a client replaces a service from another build; `secvelope status` shows both builds. | Migrations and rollback (DEV-5). |
| N4: searches refused past 10,000 entries | The bound is 100,000 entries per folder and 200,000 per call, with a prefilter that keeps large walks fast; ignore files are read as ripgrep reads them, nested files and negations included; the refusal names three ways to narrow the call. | `rm -rf` of a dependency folder that holds a denied file stays denied; brace globs in ignore files are not honoured; the walk still runs on the service's only thread (DEV-9). |
| N7: a moved project denied every call | A move is refused with `SECVELOPE_PROJECT_MOVED`, naming both folders; `secvelope relocate` rebinds the state, re-pins the hooks and records a signed relocation; `secvelope verify` works from any folder; the hook refuses a session outside its project. | The task-folder grant (DEV-6). |
| N8: ordinary faults stopped the gate | A clock that steps back is clamped; a failed write removes only what it added; service, policy and receipt locks whose process is proven gone are reclaimed, and the rest name the file to remove. | Torn receipt lines and a full disk on a new store's first commit (DEV-4). |
| A3: environment dumps allowed | Listed dump commands and one-line code that reads the environment are denied in every policy, with a rule id (`ENV_DUMP`, `INLINE_ENV`). | Package runners, `envsubst`, `php -i`, names built from strings, and reads that never name the environment (threat model, known bypass 6). |
| B1 and B2, in part: false denials | Here-documents as data, globs over project files, variables set in the command, read-only `$(…)`, scanned one-line code, an in-project virtualenv `activate`, single-key `git config` reads, loopback WebFetch, and init grants for Claude Code's task output, the OS temp folder and `~/.claude/plans`. | DEV-1, DEV-2. |
| Output operands read as reads | `uniq IN OUT`, `sort -o`, `base64 -o`, `diff --output`, `split` and `csplit` outputs and `unzip -d` folders are checked as writes; `sed` `w` and awk print redirection are refused; text attached to a short option is checked as a write. | Archive members are not listed before extraction. |
| DEV-3: zsh-only parameter forms read as the plain value | An unbraced `$NAME` followed by a zsh modifier (`:t`, `:r`, `:l` and the rest) or by `[`, and a `$` followed by `~`, `=`, `^` or `+`, are refused (`BASH_INDIRECTION`), in and out of double quotes. | The forms are not yet among the calibration evasion probes. |
| ripgrep ignore findings | Hidden-entry credit for `rg` honours whitelist lines, type filters and repository boundaries; ignore-file classes, lines ending in a dot and rules above the searched folder are read as both ripgrep 14 and 15 read them, and a `.jj` folder is a repository boundary. | None known. |
| FQ-4: package-runner deny bypass | `npx`, `bunx`, `pnpx`, `uvx`, `npm exec`/`npm x`, `pnpm dlx`/`pnpm exec`, `yarn dlx`/`yarn exec`, `bun x`, and `pipx run` are unwrapped (including package version specs) so `bash.deny` rules and built-in checks apply to the inner command; unparseable forms fail closed (`BASH_INDIRECTION`). | `uv run` and `bundle exec` remain unmodelled (DEV-11). |
| FQ-5: exec-wrapper deny bypass | `screen`, `dtach`, `abduco`, `cgexec`, `daemonize`, `proot`, `numactl`, `prlimit`, `setpriv`, `toybox`, `busybox`, and `docker compose run`/`docker-compose run` are unwrapped or refused (`screen -ls`, `numactl --hardware`, and benign `docker compose run` commands stay allowed); unknown opaque programs whose argv ends in a denied command sequence fail closed (`BASH_INDIRECTION`). | None known. |
| FQ-6: CLI secrets in denial journal | `redactErrorText` redacts `-p<pw>` (`mysql`/`mariadb`), `-u`/`--user user:pw`, space-separated `--token`/`--password` flags, and `aws … secret_access_key`/`session_token` so `.secvelope/reports/denials.json` stores them only redacted and flagged. | Journal still resides under `.secvelope/reports/` (ENT-13). |
| C2-FL: `secvelope check` MCP tool names | `secvelope check` accepts `{"tool":"mcp__<server>__<tool>","arguments":{…}}` as an alias for the documented `{"tool":"mcp","server":"…","name":"…"}` shape; ambiguous forms fail closed with `SECVELOPE_CHECK_INPUT_INVALID`. | None known. |

## Production bar thresholds referenced

| Id | Threshold |
|---|---|
| 1.3 | Security intake is live: private reporting enabled, mailbox watched, counsel review recorded. |
| 1.4 | `main` takes changes only through required checks, with path-scoped owners. |
| 1.5 | PR CI can go green and the contribution model is stated. |
| 1.6 | The tier 1 deny bar holds on `main` with exact floors (evasion, metamorphic, fuzz, negatives, OWASP probes, should-deny). |
| 1.7 | First-session usefulness for Claude Code: panel at least 147/150 and everyday at least 241/245. |
| 1.8 | Public claims equal live measurements. |
| 1.9 | Supported platforms match CI and upstream Node support. |
| 1.10 | The named install path works and stale installs fail safe. |
| 2.1 | The release bar passes as a required job on the policy `secvelope init` writes, plus an external holdout. |
| 2.2 | Deny efficacy holds with loops, globs and fresh adversarial input. |
| 2.4 | The kernel sandbox runs real repositories on Linux and macOS, with a network allowlist. |
| 2.6 | Evidence: receipts with export and key rotation, and upgrade durability. |
| 2.7 | Other agents, per-agent rules, team policy and OpenTelemetry. |
| 2.8 | An attested release pipeline, a first run from npm install, and qualification bound to a release candidate. |
| 2.9 | Independent security review and a response track record. |
| 2.10 | Target features follow recorded owner decisions. |
| 3.7 | The acceptance rule for automated changes, which includes hook latency. |
