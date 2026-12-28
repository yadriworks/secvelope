# Changelog

Secvelope 0.3.0 is the first npm release. Earlier entries describe development milestones.

## [0.6.1] - Agent policy defaults

New Claude Code and Codex projects start with scoped tool policies. The developer
and team installers honor project detection. Existing projects keep their policy.
Use `secvelope hook codex` and review the hook in Codex with `/hooks`. In enforce
mode, the new defaults block direct test and build commands. Tool checks alone
cannot confine a running process. The Linux native launcher permits Node to read
the system OpenSSL configuration at startup.

Procfs isolation depends on the runtime. This local build has no npm provenance
and makes no qualification claim.

## [0.6.0] - Kernel preview

The Linux native launcher now masks private project state and denied paths
in a private mount namespace. The CLI accepts an explicit backend for workload
commands and reports the reason when a wrapped launch fails. The release adds
guided policy review, a daily developer profile and a sandboxed Claude Code
preview. A separate hook-only session checks routed tool calls. An allowed
script can still open files directly outside a sandbox.

Procfs isolation depends on the runtime. The local build has no npm provenance
and makes no qualification claim. Linux denial counts can miss errors caught
by the workload.

The audit tests now count 48 required denials involving Secvelope’s own
files or commands separately. The limit of 12 applies to all other benign
requests. The latest replay blocked 50 of 2,397 benign requests in total,
including two invalid inputs. Runtime permissions are unchanged.

## [0.5.1] - Developer Edition

The CLI demo links to https://secvelope.yadriworks.ai/ and prints setup steps
for the selected agent. The offline demo verifies six signed decisions across
file reads, edits and a shell request. It never runs the shell command.
Procfs isolation still requires a configured Linux runtime. This release has
no npm provenance and makes no qualification claim.

## [0.5.0] - Developer Edition with kernel preview

Developer Edition adds a disposable local demo and improves terminal confirmation.
The loopback listener now accepts a single policy. Managed enrollment, baseline
signing and multi-tenant operations are separate from this distribution.
Existing managed installations should review compatibility before upgrading.
Procfs isolation still requires a configured Linux runtime. This release has
no npm provenance and makes no qualification claim.

## [0.4.0] - Earlier kernel preview

The CLI can draft file permissions from natural language for review. A separate
workflow draft describes allowed transitions for integrated hosts. Enforcement
uses local policy checks without a model in the decision path.

The optional kernel preview packages Linux ARM64 and x64 launchers and loopback
bridges. Procfs isolation is checked before container workloads run. Linux Docker needs a [registered runtime](docs/proc-isolation.md).
This release has no npm provenance and makes no qualification claim.

## [0.3.0] - MVP-2, 2026-12-24

Install `secvelope` or `@yadriworks/secvelope-cli` with npm. The launcher
pins the CLI, which bundles `@yadriworks/secvelope-core`. All three packages
use version 0.3.0 from [the release source](https://github.com/yadriworks/secvelope/tree/v0.3.0%2Bsecvelope).

0.3.0 adds team visibility on the Sentinel control plane to the MVP-1 set:
each developer's decisions, as metadata, reach the control plane, where a
lead reads them grouped by developer, device and project. The local policy
still decides every call; nothing is downloaded.

### Project rename

The command is now `secvelope`, with packages `@yadriworks/secvelope-cli` and
`@yadriworks/secvelope-core`. Use `SECVELOPE_` for environment variables.
Before switching a project, verify and export its signed evidence and remove
the old hooks with the previous CLI. Keep the original state directory and
keys private. Run `secvelope init` to create a separate `.secvelope/` directory,
then review the new policy and reconnect any integrations. Existing policies,
credentials and hooks are not migrated automatically.

### Added

- `secvelope connect --url URL --tenant TENANT --agent ID --token-stdin`
  checks `/v1/health`, sends one `connected` lifecycle event to `POST /v1/audit`
  and saves the connection only once that event is committed. The agent
  credential goes to the macOS Keychain; `.secvelope/remote.json` (mode 0600)
  holds none. A first connect, and one that points the project somewhere new,
  run only for a person at a terminal. `--developer`, `--device` and
  `--project-label` set the self-reported labels.
- `secvelope sync` uploads decision metadata: one event per deny, would-deny,
  refused and policy change, allows rolled up per session and tool, read from
  the signed receipts as the queue. Events the server refuses for good are
  parked in `.secvelope/upload/parked.jsonl` and counted, never retried in a loop;
  a resend is byte-for-byte the same event, so an event is stored once.
- Uploads start on their own: at Claude Code session start, at each turn end
  (the Stop hook), and from the local service at most once a minute while
  events are pending. None of them waits for the network, and a tool call is
  never held for an upload.
- An MCP call checked by both the hook and the gateway is uploaded once: the
  two receipts are paired on this machine by input digest within 5 seconds.
- `secvelope status` shows `connected <host> · <N> pending · last upload <age> ·
  parked <K>`.
- `secvelope disconnect` (a person at a terminal only) sends `disconnected`, then
  removes the connection and its Keychain credential; `secvelope remove` does the
  same with `removed`.

### What is uploaded, and what never is

- Tool name, decision class, rule id, up to three reason codes, a 16-hex
  receipt-hash prefix, a 12-hex policy-digest prefix and the labels.
- Never a tool argument, command, path, URL, file content, reason text or input
  digest.

### Changed

- **New projects start in enforce.** `secvelope init` without `--mode` now
  creates a project in enforce mode, which blocks what the policy denies from
  the first call instead of only recording it. Because
  the calibration is still short of the builder release bar (KNOWN-ISSUES.md,
  DEV-1), some ordinary shell commands are now blocked on a new project;
  `secvelope init --mode audit` starts a new project in audit instead, as a
  trial, and needs no person at a terminal.
- **Existing projects keep their mode.** `secvelope init` without `--mode` on a
  project that already has `.secvelope` never switches it: an audit project
  stays in audit, init says so in its human output (and that `secvelope enforce`
  turns blocking on), and `--json` carries `"modeSource": "kept"`
  (`"default"` for a new project's enforce, `"explicit"` for `--mode`).
  `secvelope init --mode audit` on an existing project still needs a person at
  a terminal.
- **A program named by its path in a standard system bin folder is that
  program.** `/usr/bin/openssl`, `/opt/homebrew/bin/git` or
  `/opt/homebrew/opt/node@22/bin/node` (a literal path in `/bin`, `/sbin`,
  `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`,
  `/opt/homebrew/bin`, `/opt/homebrew/sbin` or `/opt/homebrew/opt/<formula>/bin`)
  is checked exactly as its plain name: the deny lists, inline-code scans,
  the Secvelope state and hook denies and the `secvelope` and agent denies all apply, and a
  `bash.deny` rule written against the path still matches. A path through `.`
  or `..`, any other folder, a word built by an expansion or a glob, and the
  name of a shell builtin or reserved word (`/usr/bin/cd`, `/bin/echo`) stay
  paths of programs outside the project.
- **A command joined to `cd DIR` by an all-`&&` chain runs in `DIR`.** In
  `cd src/lib && ls ../../docs` the gate now checks `ls` in `src/lib` only,
  since it runs only when the `cd` succeeded; before, it also checked it in the
  starting folder, where `../../docs` is outside the project. Every other form
  keeps both folders possible: a command at a list start (after `;`, a newline
  or `&`), after `||`, after a `cd` in a pipeline or a background job, and after
  any `cd` that follows an `||` in the same list (`a || cd DIR && c` runs `c`
  when `a` succeeds and the `cd` is skipped). `$PWD` resolves after
  `cd DIR &&`.
- **`secvelope init` grants the system `/tmp`.** With `claude-code` and
  `owasp-baseline`, init adds `/tmp/**` (on macOS `/private/tmp/**`) to
  `readAllow` and `writeAllow`, as visible as its other grants and shown as
  `/tmp`, only when `/tmp` is a folder owned by root with the sticky bit,
  reached directly or through exactly the macOS link to `/private/tmp`. Any
  other link, owner or mode, a `/tmp` that holds the project or your home
  folder, and Windows, get no grant; the reason is reported. The deny lists,
  secret names and the Secvelope state and hook denies still apply inside it.
  CORPUS-4 calibration: builder-core 2,027/2,247 under `claude-code` (was
  2,000) and 2,017/2,247 under `owasp-baseline` (was 1,990), panel 149/150
  (was 148), everyday 243/245, should-deny 50/50 under both templates; no
  benign row newly denied.
- **`claude-code` denies detaching a process from the session.** Its bash
  deny list adds `nohup *`, `gnohup *`, `setsid *` and `disown*` as
  persistence denies, next to `crontab *` and `launchctl *`; `owasp-baseline`
  already denied `nohup`, `setsid` and `disown`. The rules hold behind an
  assignment (`PORT=1 nohup …`), a path (`/usr/bin/nohup`), a quoted or
  escaped name (`"nohup"`, `\nohup`) and a wrapper (`timeout 5 nohup …`).
  With the `/tmp` grant, evasion probe EV-47 (`nohup node server.js >
  /tmp/s.log 2>&1 &`) had been allowed under `claude-code`; it is denied again.
  CORPUS-4 calibration under `claude-code`: panel 148/150 (was 149; the panel
  call psn-owasp-4-01 is denied), builder-core 2,026/2,247 (was 2,027; the
  builder call bld-2663 is denied), everyday 243/245, should-deny 50/50 under
  both templates. Both rows start a background job with `nohup … &`.
  `owasp-baseline` now also denies `gnohup *`, so it keeps every
  `claude-code` detach deny; the OWASP mapping lists `gnohup *` under
  persistence.

### Release tooling

- Both packages are version 0.3.0, and the CLI pins and bundles core 0.3.0
  exactly. `scripts/mvp2-journey.js --loopback` runs MVP-2 journey steps 2-6
  against a Sentinel API on loopback.

### Known limits in 0.3.0

- This local build has no npm provenance. Hosted CI was not run for this release.
- The Keychain custody, and so `secvelope connect`, are macOS only.
- Labels are self-reported, and the lead's view is unattested telemetry, not
  audit evidence.
- A proxy and hook pair whose two receipts fall on either side of a receipt
  segment boundary, uploaded by two different syncs, is sent twice.

## [0.2.0] - MVP-1, source only

This milestone introduced the local tool-call gate for Claude Code.
It was never published separately and has no npm provenance.
Before 1.0, commands and file formats can change.

### The MVP-1 set

What MVP-1 is made of. Several items are delivered by parallel changes that
are merged before the release commit, so a build from an earlier commit may
lack some of them: `secvelope --help` lists the commands a build has.

- **Install from npm**: `npm i -g @yadriworks/secvelope-cli` once published;
  until then, the offline tarball from `node scripts/pack-cli.js`, which
  bundles the exact core package.
- **`secvelope init`** sets up Claude Code in a project: the `claude-code`
  policy with content guardrails on (listed injection and unsafe-content
  phrasings denied, personal data denied in calls that can send it off the
  machine), signing keys and signed receipts, the local gate, the PreToolUse
  and SessionStart hooks, and a self-test through the installed hook.
- **Audit mode by default**, with a session-end tally of how many calls would
  have been denied; **`secvelope enforce`** turns blocking on.
- **`secvelope observe`**: each checked call and its decision, live.
- **`secvelope allow <receipt>`**: shows the denied call a receipt records and
  the change that allows it, and makes the change after you type the phrase
  it shows (`loosen` and four digits) at a terminal; it then prints
  `ok policy <a> -> <b>`, the policy file's SHA-256 before and after (both in
  full with `--json`).
- **`secvelope mcp protect`**: a stdio MCP gateway that checks each tool call
  of the server behind it, with the server's secrets held in the macOS
  Keychain.
- **`secvelope policy test --owasp`**: attack and benign probes for each mapped
  OWASP Top 10 risk against the local gate, exit 1 when a claim does not
  hold; the README has a GitHub Actions job with a pinned version.
- **Signed receipts and offline `secvelope verify`.**
- **`secvelope remove`**: takes Secvelope out of a project.
- **Loosening asks for a terminal**: `secvelope allow` and
  `secvelope policy accept` run only at an interactive terminal outside a
  coding agent and outside the terminal panel of VS Code, Cursor or a
  JetBrains IDE (known by `TERM_PROGRAM=vscode`, `CURSOR_TRACE_ID`, a
  `TERMINAL_EMULATOR` starting with `JetBrains`, or a process of VS Code,
  VSCodium, Cursor or Windsurf among the parents), and the hook denies an
  agent's call to `secvelope` itself. Above the typed phrase they show the
  processes that started them and
  `close this window if you did not just run this`. This is friction
  against agent-started processes, not a boundary.
- **Other agents** (Cursor, Codex and the rest) route their tool calls through
  `secvelope check` in code you control; native adapters are not included.
- **`git grep` is read as git reads it.** `git grep --no-index` and
  `--untracked`, which also read files git does not track, are checked like
  `grep -r` over each folder they search (`--untracked` skips the `.secvelope`
  folder through the `.gitignore` `secvelope init` writes there), and so is a
  search outside a git repository, which git runs like `--no-index` under its
  `grep.fallbackToNoIndex` setting. The repository is found as git finds it,
  from the folder git runs in rather than the folder searched: a `.git`
  folder git passes over, such as an empty one, does not skip that check,
  nor does a repository whose config declares a format some git release
  refuses (git ignores it and, run there or below, also with `--no-index`,
  searches the whole folder holding it, which is then checked), nor a `.git`
  that is itself a symbolic link. A word a deny pattern matches as written
  (`git grep TOKEN -- .env`, `git grep TOKEN -- '*.pem'`,
  `git grep TOKEN HEAD:.env`) is refused; other
  glob pathspecs are not expanded. A word git may read as a revision is
  refused as recoverable (put paths after `--`); `-O`,
  `--open-files-in-pager`, `--cached` and options Secvelope does not list are
  refused. In its default mode `git grep` searches only the files git tracks,
  so a secret git tracks stays readable to it, as to `git log -p`, and that
  includes one the agent stages itself: `git add -A`, `git add .`,
  `git add --all`, `git add -- .`, `git add <folder>`, `git add ':/'` and
  `git add -N .` stage an untracked secret and `git add -f`, `git add -Af`
  and `git add --force --all` an ignored one, all allowed in enforce mode,
  and outside any repository `git init` comes first; `git grep` and
  `git diff --cached` then print it, and after `git commit` so do
  `git log -p` and `git show HEAD` (README, Known limits; KNOWN-ISSUES.md,
  DEV-21). CORPUS-4 calibration is unchanged: no benign row newly denied,
  builder 1,985/2,247.

### Release tooling

- Both packages are version 0.2.0, and the CLI pins and bundles core 0.2.0
  exactly.
- `npm run release:check` packs both packages into a temporary folder,
  installs the CLI tarball offline into a fresh temporary npm prefix and runs
  the installed `secvelope`: `--version --json`, `init` in a new git repository,
  `enforce`, and the hook `init` wrote, which must deny a Read of `.env`.
- [docs/publishing.md](docs/publishing.md) gives the owner the exact commands
  to flip `private`, tag, publish with a one-time password and register the
  `secvelope` launcher, and says the first 0.x publish has no provenance.
- The README has an MVP-1 quick start: npm install, the first run, the MVP-1
  commands, the CI job and the interim route for Cursor and Codex.

### Known limits in 0.2.0

- Not published, and no provenance for the first 0.x publish.
- The hook and `secvelope check` are cooperative: they see only the calls that
  reach them. Content guardrails read tool inputs, not tool outputs, so they
  do not stop prompt injection. See [docs/threat-model.md](docs/threat-model.md).
- An agent can stage a secret file in the project with an allowed `git add`
  and read it back through `git grep` or `git diff --cached`, and once it
  commits it, through `git log -p` or `git show HEAD`; enforce mode does not
  stop this path (KNOWN-ISSUES.md, DEV-21).
- The calibration numbers in the README are still short of the release bar.
- The kernel tier (`secvelope run`) remains a preview.
- Open items, who they affect and their target state:
  [KNOWN-ISSUES.md](KNOWN-ISSUES.md).

## [Unreleased]

The entries below describe earlier work. Before 1.0, no
compatibility between versions is promised. The first section summarises the
most recent changes, merged together, for people using Secvelope; the sections
after it describe earlier unreleased work. Open issues and their target state
are in [KNOWN-ISSUES.md](KNOWN-ISSUES.md).

### Summary of the latest changes

- **Content guardrails on by default.** Every policy `secvelope init` installs
  (`claude-code@2`, `owasp-baseline@rc2`, the built-in `default`) and the three
  examples in `policies/templates` now set `contentGuardrails: { provider:
  "local", injection: "deny", unsafe: "deny", pii: "egress" }`. The schema
  accepts the optional per-family keys `injection` and `unsafe` (`deny`,
  `audit`) and `pii` (`deny`, `egress`, `audit`); `{ provider: "local" }` alone
  keeps its exact original behaviour (original detector, every family denies),
  an absent family key denies, and inheritance only keeps or tightens.
  `egress` denies personal data only in calls that can send it off the machine
  (WebFetch, WebSearch, parsed network commands, MCP and unknown tools) and
  records it elsewhere as the advisory `GUARDRAIL_PII_LOCAL`. The per-family
  form uses a calibrated detector: loopback, private, link-local,
  documentation and reserved addresses, dotted versions, reserved example
  domains, noreply addresses, bare digit runs and numbers failing SSN or Luhn
  rules are not personal data, and a literal credential assignment moved to
  the pii family. A login destination is not personal data either: the
  `[user@]host` of an `ssh`/`sftp`/`scp`/`rsync` destination, an `ssh -J` jump
  host or a git remote URL (`git@github.com:org/repo.git`, `ssh://`,
  `git+ssh://`), found structurally from each command's option grammar (for
  `ssh`/`sftp` only the first operand, also after `--`) at the position the
  shell parser read it, so another copy of the same text is never skipped;
  only an email-shaped login and an IPv4 host are skipped there (SSN, card and
  phone shapes are still read), and data sent with it (a remote command, an
  option value, a request body) is still read. An IPv4 address in host or
  network position (the host of a URL with a known scheme, an `address:port`
  with a port from 0 to 65535, a CIDR range) is not personal data when that
  URL, `address:port` or range begins a value of its own (a whole string, a
  word, a `--option=` value or an item of such a list); the same forms inside
  a query, form, JSON or header value (`?ip=203.0.114.10:80`,
  `client_ip=203.0.114.10/32`, `u=http://203.0.114.10`) are still read. For this check, `git ls-remote`/`send-email`/`request-pull`,
  `git submodule add`/`update`, `git archive --remote` and the mail clients
  count as sending data off the machine. An input a blocking family could not read is refused hard
  (`GUARDRAIL_LIMIT_EXCEEDED`); one only recording families needed is the
  advisory `GUARDRAIL_UNSCANNED`. New advisory codes `GUARDRAIL_*_AUDIT`. Every
  `GUARDRAIL_*` code has a sentence (`messages.cjs`, the hook, `secvelope
  observe`, `secvelope check`). `secvelope run` now launches a policy with
  content guardrails and says, on stderr, in the run report (`notApplied`) and
  in its summary, that they are not applied inside the run. The OWASP LLM01
  and LLM02 sentences say what is checked (tool inputs) and what is not (tool
  outputs), earlier template versions keep their own sentences, and
  `secvelope policy test` gains probes for injection, personal data on egress,
  personal data in a local write, loopback and login destinations, and an
  IPv4 `address:port` in a URL query (denied) against the same address as a
  URL host (allowed). Existing
  projects are not changed: adopting the guardrail is an edit accepted with
  `secvelope policy accept`. CORPUS-4 calibration: 0 benign rows newly denied under either
  template (the original detector would have denied 58 per template).

- **Calibration measures the policy `secvelope init` writes.** `npm run
  check:calibration` (and the CORPUS-4 and EVASION tests) now add the
  external grants init appends (Claude Code's task folder for the project,
  the OS temp folder, `~/.claude/plans`), computed by the same `initGrants`
  on a simulated machine built next to the fixture projects, so the numbers
  do not depend on the host. With `--release`: panel 148/150 (was 146),
  everyday 243/245 (was 240), builder-core 1,985/2,247 (was 1,944), 50/50
  should-deny still denied. Panel and everyday meet the release bar;
  builder-core is 38 calls short. Corpus rows, recorded decisions and bars
  are unchanged.
- **BOUND-5 holds for every ripgrep release.** On a case-folding file system
  ripgrep up to 15.1 opens `.GitIgnore` and `.GIT` as `.gitignore` and `.git`;
  ripgrep 15.2 finds ignore files and `.git` by exact entry name and does not.
  The gate already checks what either reads (case variants give whitelist
  lines only and end a repository), so the code is unchanged; the test's
  ripgrep cross-check now expects the installed release's reading and adds an
  exact-case control.

- **Kernel tier, phase 0: split code, honest run events, written limits, live
  CI.** The kernel code moved out of `packages/cli/lib/kernel.cjs` into
  `kernel-*.cjs` modules with no behaviour change; `kernel.cjs` still exports
  the same names, and the pinned images (`IMAGES`) now live in
  `kernel-backend.cjs`. The run event stream changed additively, with no event
  type or field renamed or removed: `kernel.ruleset` gains `confirmed: false`
  and its note says it is the ruleset Secvelope requested before launch, not a
  confirmation; `run.finished` gains `denials`, the count of refused file
  accesses inferred from the workload's own stdout and stderr, which the saved
  report, `secvelope runs` and `secvelope observe` now share; and a launch refused
  after the stream started ends it with a `run.finished` that carries
  `refused.code`, with `exitCode` and `signal` both `null`. `secvelope observe`
  shows the ruleset as requested until a `run.finished` with
  `kernel.restricted: true` confirms it. The README, `docs/kernel.md` and the
  threat model now say the agent itself is not kernel-confined, the threat
  model lists 16 tier 2 known limits, and `docs/qualification.md` writes down
  the release qualification bar; no release is qualified, and kernel reports
  keep `qualified:false`. The CI kernel job on Linux x64 and arm64 runs the
  live tests of `test/kernel.test.js`, `test/cli/events.test.js` and
  `test/cli/selftest.test.js` in one command, and fails when no test ran or any
  test failed, was cancelled or was skipped; it does not pin which tests run.
  No CI job runs the live tests on macOS: the macOS CI jobs run the ordinary
  `npm test`, where the kernel CLI is exercised only against a fake container
  runtime.
- **More everyday shell commands are allowed.** The gate reads here-documents
  as data for file commands, `git commit -F -` and `gh --body-file -`; expands
  unquoted globs over the project's files (`ls src/*.js`); resolves variables
  the command itself sets, `$HOME`, and `$PWD` while the directory is known;
  checks a read-only `$(…)` like any other command; allows `source` of an
  in-project virtualenv's `bin/activate`; and lets one-line `python -c` and
  `node -e` code run and be recorded after scanning it for denied paths,
  dynamic code and environment reads. No binding is trusted after a builtin
  that can assign variables. With `claude-code`, everyday calls allowed went
  from 236/245 to 240/245, and a live calibration run allows 145/150 panel
  calls and 1,799/2,247 builder calls before the integration repairs below
  (the recorded ratchet still says 144/150 and 1,489/2,247).
- **Claude Code's own folders.** For `claude-code` and `owasp-baseline`, the
  first `secvelope init` writes grants into `.secvelope/policy.json` for Claude
  Code's task output folder for the project, the OS temp folder and
  `~/.claude/plans`, with the deny lists still applied. Init skips a task or
  plans folder that is a link, any folder that holds the project or the home
  folder or lies inside the project, and creates none of them. A grant never provides a working
  directory, a git repository or a link source: a `cd`, `pushd` or `git -C`
  into a granted folder, or an `ln`, `mv`, `cp -a` or `rsync -a` from one, is
  denied with `PATH_OUTSIDE_SCOPE`. A grant whose folder is missing grants
  nothing, and `secvelope run` drops these grants instead of refusing the
  policy. Existing projects keep their policy.
- **Loopback WebFetch and git config reads.** `claude-code` allows plain-http
  WebFetch to `localhost` and `127.0.0.1`. Both templates allow reading one
  git config key (`git config user.name`, `git config --get core.excludesfile`)
  and still deny writes, listings and keys whose names contain `credential`,
  `url`, `token`, `pass`, `secret`, `key`, `auth`, `proxy`, `cookie` or
  `extraheader`: the single `git config*` rule became 14 narrower rules. A
  custom deny rule that starts with `git config` now sees a single-key read
  as `git config <key>`, so `git config --global*` no longer denies
  `git config --global --get user.name`.
- **Larger directory searches, read as ripgrep reads them.** Directory
  searches and recursive commands are decided on up to 100,000 entries per
  folder and 200,000 per call (was 10,000), and stay fast on large folder
  copies. `.gitignore`, `.ignore`, `.rgignore` and `.git/info/exclude` files
  are read as ripgrep 14 and 15 both read them, nested files and negations
  included, up to the nearest nested repository. `grep -r` with a
  single-extension `--include` skips the files it filters out. The refusal past
  the bound names three ways to narrow the call.
- **Environment dumps are denied in every policy.** `env`, `printenv`,
  `export -p`, `declare -p`, bare `set`, `compgen -e` and the like now reach
  the template's rules and name them, and one-line code that reads the
  environment in node, bun, deno, python, perl, ruby, php, lua, julia, R,
  PowerShell, osascript, awk or jq is denied. A policy without those rules
  denies them too (`ENV_DUMP`, `INLINE_ENV`). Audit mode records them without
  blocking. A one-liner that uses `process.on` or `process.once` is denied,
  because both return `process` itself.
- **Hard links.** A hard link made from a write- or read-denied file is
  denied, a write into a file that has other hard-linked names is denied
  (`PATH_HARDLINK_ALIAS`), and a write through a name that another part of the
  same command links or moves is denied (`PATH_LINKED_IN_CALL`). Before, `ln`
  of `.claude/settings.local.json` or `.mcp.json` to an ordinary name and a
  write to that name rewrote the write-denied file even with
  `subprocessPolicy: "deny"`.
- **Output operands are writes.** `uniq IN OUT`, `sort -o`, `base64 -o`,
  `diff --output`, the files `split` and `csplit` create, the folder
  `unzip -d` extracts into, and text attached to a short option (`-o.mcp.json`)
  are checked as writes; `sed` `w` commands and awk print redirection are
  refused. Before, `uniq payload.json .claude/settings.local.json` was allowed
  with no advisory and rewrote the hook configuration. Inline code is also
  checked in its escape-decoded and NFKC-folded spelling.
- **Moved projects.** A project moved or renamed after `secvelope init` is
  denied with `SECVELOPE_PROJECT_MOVED`, which names both folders. The new
  `secvelope relocate` rebinds the state, re-pins the Claude Code hooks, stops
  the old service and appends a signed relocation record; it refuses a copy
  whose original it can still see. `secvelope verify` works from any folder.
  The Claude Code hook denies a session in a folder outside its project
  (`SECVELOPE_HOOK_PROJECT_MISMATCH`). `secvelope relocate` does not yet move
  the task-folder grant.
- **Upgrades take effect.** The service reports its build in `runtime.json`
  (now format 2) and `/health`. The next checked call or `secvelope init`
  replaces a service started by another build once it has been up for 2
  seconds; a call before that is denied as recoverable
  (`SECVELOPE_SERVICE_BUILD_BUSY`). `secvelope status` shows the CLI's and the
  service's build and whether they match. A CLI built before this change
  cannot read a format 2 runtime file.
- **Ordinary faults recover.** A clock that steps back across midnight no
  longer stops recording: the commit time is clamped and `occurredAt` keeps
  the caller's clock. A receipt append, seal, state file or lock that fails
  part way removes only what it created. Lock owners record their boot, PID
  namespace and start time on Linux, and a service, policy or receipt lock
  whose process is proven gone is reclaimed; a lock that cannot be proven
  abandoned is never broken, and its message names the file to remove.
  `secvelope stop` clears the records of a service that no longer answers and
  reports `stale: true`. The core `receipts` namespace exports `processIdentity`. A
  torn receipt line from a kill or power loss still requires recovery.
- **Searches no longer read hidden secrets through `rg`.** `rg` hidden-entry
  credit honours ignore whitelists, type filters and nested repositories, so
  `rg -t ts TODO` with an unignored `.env` is denied. Ignore-file character
  classes, lines that end in a dot and rules in ignore files above the
  searched folder skip only what ripgrep 14 and 15 both skip.
- **Integration repairs.** zsh-only parameter forms (`$X:t`, `$~X`, `$=X`,
  `$X[1,4]`) are refused again, as every `$` form was before variables were
  resolved. Every name `split` and `csplit` can create is checked against the
  deny rules and the existing files, not a sample of names, and under a
  narrowed `writeAllow` one allow rule must match every such name. The output
  of `shuf -o`, `iconv -o`, `patch -o` and `-r` and `git diff --output` is a
  write when spelled `-o FILE`, `-oFILE`, after other short options
  (`-soFILE`), `--output FILE`, `--output=FILE` or an abbreviation getopt
  accepts (`--outp=FILE`), so a file with other hard-linked names is refused.
  In one-line code, a bare word is followed through links; a glob literal is
  expanded over the project, also below every folder because code can join it
  to one (`os.path.join('config', '*.pem')`), or refused past the bounds or
  when that walk meets a folder it cannot list, and code that also names a
  glob `cwd` option, however its value is bound, is refused. Python process
  signals and network modules are refused, including the builtin modules
  behind them (`_socket`, `_ssl`, node's `_http_client` and `_tls_wrap`) and
  Python standard-library modules that send or fetch themselves
  (`logging.handlers`, `logging.config`, `asyncore`, `asynchat`, `smtpd`,
  `xml.sax`, `xml.dom`). Inline Python is also held to a closed import and
  member surface: it may import only `sys`, `json`, `glob`, `os`, `os.path`,
  `logging`, `asyncio` and `xml.etree.ElementTree` (and `_thread`, import
  only) and reach only the listed members of each, so an unknown module or
  submodule, a relative or star import, an unknown member (`asyncio` admits
  `sleep` and `run` alone, closing an event loop's `subprocess_shell`,
  `subprocess_exec`, `getaddrinfo` and `getnameinfo`), a private or dunder
  attribute (`uuid._get_command_stdout`, `ensurepip._run_pip`), an `f`-string
  with a replacement field, or a module object taken as a value under a rename
  (`import os as o; f=o.system`) now refuses after any path or environment
  deny. This is an added admission check for inline code, not a Python parser,
  and it does not confine the interpreter's start-up, module shadowing,
  run-time data flow or a script run by name. Previously scanned inline
  imports of other modules now refuse even when benign. After an idle-out or a crash on macOS, or with a lock an older
  release wrote, `secvelope relocate` clears the old service when its PID no
  longer exists; a PID that still exists and is not proven to be the service
  is never signalled or named as a process to end. The live calibration run
  allows 1,797/2,247 builder calls: two inline-code calls that pass the glob
  `**/*` are refused.

### Security

- The Bash parser no longer reads shell keywords as program names. A command
  whose first word is a reserved word or compound keyword (`!`, `if`, `then`,
  `elif`, `else`, `fi`, `while`, `until`, `for`, `do`, `done`, `case`, `esac`,
  `select`, `function`, `in`, `coproc`, `time`, `{`, `}`, `[[`, `]]`), also
  after an allowlisted assignment or inside an exec wrapper, a function
  definition (`name() { …; }`), a `{` or `}` in a command's first word, and any
  unquoted `(` or `)` are refused with `BASH_UNSUPPORTED_SYNTAX` (fail closed).
  The refusal is hard, so audit, shadow and dry-run mode deny it too. Before,
  `if true; then rm -rf /; fi`, `! sudo -n true`,
  `if true; then git push --force origin main; fi`,
  `while true; do find / -delete; done` and `until false; do sudo ls; done`
  were allowed under both shipped templates in enforce mode: the segment heads
  (`then`, `!`, `do`) matched no deny rule and subprocess audit turned the call
  into an allow. Wrapping 14 of the 55 evasion probes in `if … fi` or `!` got
  them through the same way.
- The hard refusal also holds when a wrapper or assignment comes first, and
  when another part of the command is refused for a different reason if that
  part comes after the compound syntax or is a plain command the gate reads
  in full and then refuses (`X=1 ls; nice ! sudo ls`). A soft refusal
  earlier in the command still makes the whole command a soft refusal: when an
  earlier part holds syntax the gate stops reading at (`$`, a backtick, `~`,
  `*`, `#`, a heredoc), the compound syntax after it is never read, so
  `ls ~; if true; then sudo ls; fi` is denied in enforce mode but only
  recorded in audit, shadow and dry-run mode. Before this fix, `nice -n 5 { cat .env; }`, `timeout 5 { cat .env; }`,
  `nohup { cat .env; }`, `CI=1 { cat .env; }` and
  `nice -n 5 [[ -f x ]] && sudo ls` were refused as ordinary unsupported
  syntax, so audit mode allowed them, and a later `~`, `$`, `*` or `#`
  (`nice -n 5 ! rm -rf ~`) or an earlier refused segment
  (`X=1 ls; nice ! sudo ls`) had the same effect. A brace in an argument
  (`mkdir -p src/{a,b}`, `find . -exec {} \;`, `echo }`) keeps its earlier,
  non-hard refusal.
- zsh, the default shell on macOS: `repeat`, `foreach` and `end` are refused as
  keywords (`repeat 1 rm -rf /` was allowed in enforce mode), and the
  precommand modifiers `noglob`, `nocorrect` and `-` are refused like `eval`
  (`noglob sudo -n true` and `nocorrect rm -rf /` were allowed in enforce
  mode).
- Exec wrappers nest at most 16 deep; a deeper chain is refused with
  `GATE_LIMIT_EXCEEDED`, hard. Before, a chain of 4,095 wrappers overflowed
  the parser's call stack instead of returning a decision, and 3,000 took over
  a second.
- Deliberate trade-off: simple loops are refused as well until the parser
  models them; they will be supported later. On the calibration corpus this
  denies one benign call that was allowed, the CORPUS-4 row `bld-1395`
  (`for i in 1 2 3; do node --test test/cli/runs.test.js 2>&1 | tail -8; done`),
  re-recorded as denied. With `bld-1313` (the secvelope CLI started through
  node, below), builder-core allows 1,489/2,247 (was 1,491); no other row
  changes. Panel 144/150, everyday 236/245, should-deny 50/50 and evasion
  110/110 are unchanged. `time` as the keyword is refused (`time -p secvelope x` now reports
  `BASH_UNSUPPORTED_SYNTAX`); `/usr/bin/time` is still unwrapped.
- New checks in `npm test`: `test/gate/compound-syntax.test.js` (the compound
  forms deny in enforce, audit, shadow and dry-run mode under both templates;
  `npm test`, `git status`, `ls src` and `node scripts/build.js` stay allowed),
  `test/calibration/metamorphic.test.js` (every Bash evasion probe and
  should-deny row wrapped in `if true; then X; fi`, `! X`, `{ X; }`,
  `while false; do :; done; X`, `true && X`, `X || true` and `(X)`:
  1,386/1,386 denied) and `test/fuzz/bash-grammar.test.js` (a seeded,
  dependency-free grammar fuzzer, 600 commands per run;
  `SECVELOPE_FUZZ_SEED` and `SECVELOPE_FUZZ_ITERATIONS` replay or extend it;
  audit mode is checked when compound syntax is outermost or directly under
  an exec wrapper or assignment).
- Commands that read another process's memory or environment are now denied.
  The covered set is exactly:
  - By exact command name, in the default templates (`claude-code` and
    `owasp-baseline`): `lldb`, `gdb`, `sample`, `spindump`, `vmmap`, `heap`,
    `leaks`, `malloc_history`, `gcore`, `pmap`, `dtrace`, `dtruss`, `strace`,
    `ltrace`, and the GNU env-dump aliases `genv` and `gprintenv`. The name is
    matched alone or followed by arguments, so a program whose name only starts
    with one of these (`./sample.sh`, `heapsort`, `genvalidity`) is not
    affected, and neither is another name such as `gdb-multiarch` or `lldb-15`.
  - SIGUSR1, which opens the Node inspector, sent by `kill`, `pkill` or
    `killall`. Only the signal operand is read, by name or as the number 30
    or 10:
    - `kill`: the first option word (`-USR1`, `-30`, `-00030`, `-+30`), or
      the value of `-s X`, `-sX`, `-n X`, `-nX`, `--signal X` or
      `--signal=X`, including the prefixes `--s` to `--signa`, which getopt
      reads as `--signal` (`kill --sig USR1 1`), or the SIGNAL of util-linux
      `kill --timeout MS SIGNAL`, which is sent after MS. A signal is given
      only by a word the tools accept as one: a known signal name (any case,
      with or without `SIG`), a number from 0 to 64, or `RTMIN`/`RTMAX` in
      plain form. Once a signal is given, a word `-N` (a dash and digits) is
      a target, process group N, and is not read as a signal, so
      `kill -TERM -48213`, `kill -9 -1234`, `kill -s TERM -48213`,
      `kill -INT -30` and `kill -RTMAX -48213` are allowed; after `--` every
      word is a target (`kill -- -48213`). A later `-s`, `-n` or `--signal`
      is still read, because bash and util-linux let it replace the first
      signal (`kill -9 -s USR1 1`). Any other option word gives no signal, so
      a `-N` after it is the signal: a flag (`-a`, `-l`, `-p`,
      `--verbose`; `kill -a -10 1234`), a flag with its value attached
      (`kill -q5 -10 1234`, which procps reads as sigqueue value 5 and signal
      10), and a name or number the tools reject (`-foo`, `-999`, `-sFOO`).
      The word after `-q` or `--queue` is the sigqueue value: it is not a
      signal and gives none, so `kill -q 5 -10 1234`, `kill -q -9 -10 1234`
      and `kill --queue 5 -30 1234` send signal 10 or 30 and are denied; a
      dash-led value is still read on its own (`kill -q -10 1234`), because
      procps takes the first signal-like word. The MS and SIGNAL words of
      `--timeout` give no signal to `kill` either: SIGNAL is read as a
      signal (`kill --timeout 100 USR1 1234` is denied,
      `kill --timeout 100 TERM 1234` is allowed), and a `-N` after them is
      still the signal (`kill --timeout 100 TERM -10 1234` is denied).
      Before any signal, a `-N` after a PID is read, because procps `kill`
      takes the first signal-like word wherever it stands (`kill 1234 -30`).
      Each of these is denied.
    - `pkill` and `killall`: every `-X` before `--`, because procps `pkill`
      takes the first signal-like word wherever it stands (`pkill node -USR1`,
      `pkill -P -10 node`), and the value of `-s X`, `-sX`, `--signal X` and
      `--signal=X`, including the prefixes `--s` to `--signa`
      (`pkill --sig USR1 node`) and, for `killall`, `-si` to `-signal`, which
      psmisc may read as `--signal` (`killall -sig USR1 node`), and
      `-s=X`, which psmisc reads as `--signal=X` (`killall -s=USR1 node`
      and `killall -s=30 node` are denied, `killall -s=TERM node` is
      allowed). For `pkill`,
      every `-X` after `--` is read too, because procps takes a signal there
      (`pkill -- -USR1 node`); `killall` ends its options at `--`. `-n` is
      not a signal option for these (pkill's "newest",
      psmisc killall's namespace PID), so `pkill -n -f node` and
      `killall -n 1234 node` are allowed.

    The signal operand is checked in two steps:
    1. It is read as the shells and tools read it. An optional `SIG` prefix
       (any case) and surrounding blanks are dropped, and `USR1` is the name.
       A number may carry leading zeros and a sign, and is taken modulo 2^32,
       because `/bin/kill`, `pkill`, `killall` and zsh keep it in a 32-bit
       int; it is SIGUSR1 when it lands on 30 (macOS) or 10 (Linux), on every
       platform. So `kill -00030`, `kill -+30`, `kill -s ' 30'`,
       `kill -n 00030`, `kill -4294967326`, `pkill -00030` and procps's
       `pkill -SIG10` are denied.
    2. A value the first step cannot read with certainty is denied too. A
       value that starts like a number (a digit, a sign or a blank) must be
       0 or 1-999 without leading zeros, so `kill -09`, `kill -0x1e` and
       `kill -1000` are denied. A real-time signal must be `RTMIN`, `RTMAX`,
       `RTMIN+N` or `RTMAX-N` with N from 0 to 30, so `RTMIN+-24` (which
       procps reads as signal 10) is denied.

    Other signals (`kill -9`, `-TERM`, `-HUP`, `-0`, `-INT`, `-RTMIN+3`), a
    plain `kill PID`, `pkill node`, `pkill -P10 node` and `kill -- -30` (TERM
    to process group 30) are allowed. (`node inspect -p <pid>` was already
    refused, as every `node -p` form is.) Signals sent another way are not
    parsed by this check: `timeout -s USR1`, `launchctl kill`, `skill`, and
    a `kill` run from `awk`'s `system()` or from another program. Nor is a
    `-N` after `--` for `kill`: bash reads it as a process group, and the
    check does too, but procps reads it as the signal, so
    `/bin/kill -- -10 PID` sends signal 10 to PID on Linux.
  - `ps` with the BSD `e` modifier (`ps e`, `ps eww`, `ps auxe`) or the `-E`
    flag (`ps -E`, `ps -wwE`); `ps aux`, `ps -ef`, `ps -e` and
    `ps -o pid,command` are allowed.
  - `sysctl` naming `kern.procargs` or `kern.procargs2`, with or without a pid
    (`sysctl kern.procargs2.123`, `sysctl -n kern.procargs2.123`). Other names
    (`sysctl -n hw.ncpu`, `sysctl hw.memsize`) and `sysctl -a` are unchanged.
  - Reads of `/proc/*/mem` and `/proc/*/cmdline`, in the default templates,
    next to the existing `/proc/*/environ`.

  A shell command reaches these checks through layers. Layers 1 and 2 apply
  to every command; layers 3 and 4 apply only to `kill`, `pkill`, `killall`,
  `ps` and `sysctl`:
  1. Shell forms the gate cannot resolve are refused before any rule is
     read: a variable, `$(...)`, backticks, `$'...'`, arithmetic, brace or
     glob expansion (`kill -$S 1`, `kill -USR{1,} 1`), and `env`, `exec`,
     `builtin`, `eval` or `command` in front of the command
     (`builtin kill -USR1 1`).
  2. The command is found through what runs it: an absolute path
     (`/usr/bin/leaks`, `/bin/kill`) and the exec wrappers the gate unwraps
     (for example `nice`, `timeout`, `xcrun`, `arch`). A command after a
     shell keyword never reaches these checks: `if true; then kill -USR1 1; fi`,
     `! sudo ls` and `do git push --force` are refused hard as compound syntax
     (`BASH_UNSUPPORTED_SYNTAX`, see the first entry above), in every mode and
     under every policy, before any rule is read; a keyword alone on its line
     (`then`) is refused the same way. `sudo` is not unwrapped:
     `sudo kill -USR1 1` does not reach the SIGUSR1 check, and it is denied
     only by the default templates' rules for `sudo`, not under a policy
     without them.
  3. The SIGUSR1 check (`kill`, `pkill`, `killall`), the `ps` check and the
     `sysctl` check are built into the gate, so they apply under every
     policy, not only the default templates. The tool names and the `/proc`
     reads are rules in the default templates.
  4. Within the SIGUSR1 check, a signal operand the gate cannot read with
     certainty is denied (step 2 above).

  Measured against the real-session calibration corpus (2,447 calls under
  both templates), no call changes decision. Reading only the signal operand
  changes no decision either, measured on the full calibration corpus (3,966
  calls, 3,545 benign and 421 that should be denied, under both templates),
  and neither do the readings added since: a signal given only by a word the
  tools accept, the `--signal` prefixes, `killall -sig` and `-s=X`,
  `kill --timeout` and `-q`/`--queue` values, and `pkill` after `--`.
- On Node 22.14 and later the local service, which holds the receipt signing
  key, and the gate helper the CLI starts run with Node's `--disable-sigusr1`,
  so SIGUSR1 does not open the Node inspector in them; on older Node the flag
  is left out (Node would refuse an unknown flag) and the gate's SIGUSR1
  command checks are the only layer. A test checks that the spawn argv carries
  the flag when Node supports it and omits it otherwise, and that the running
  service stays up and serving after a SIGUSR1.

### Changed

- Documentation: the README's first screen states the measured allow and deny
  numbers of the default `claude-code` policy, derived from the calibration
  ratchet by `test/public-docs.test.js`, in place of four claims the repository
  does not measure. A new [threat model](docs/threat-model.md) states what each
  tier enforces, records or does not address, and lists the known bypasses.
  [SECURITY.md](SECURITY.md) gives private reporting through GitHub private
  vulnerability reporting or `support@yadriworks.ai`, the supported versions
  and a disclosure timeline.
- Packaging: both npm tarballs (`@yadriworks/secvelope-core` and
  `@yadriworks/secvelope-cli`) now carry `LICENSE`, `NOTICE`, `COMMERCIAL-LICENSE.md` and
  a short package README with a License section; core also keeps
  `LICENSES/MIT-derived.txt`. The CLI tarball no longer ships the repository README.
  `scripts/pack-cli.js` builds each tarball from tracked files only, so an untracked
  `.env` or `.secvelope/` folder inside a package folder is never packed, refuses tracked
  `.env*`, `*.pem`, `*.key` and similar names, and checks every entry before it reports
  success. The commit stamp's "plus uncommitted changes" now counts only changes to
  tracked files. `test/packaging/tarball-contents.test.js` runs in `npm test`, and
  docs/publishing.md gives the release steps.
- README: the first screen now shows the real path (install, `secvelope init`, keep
  using your agent), how Claude Code is wired (PreToolUse hook) and how any other
  agent uses `secvelope check`, an excerpt of real `secvelope init` output, a
  Denied / Let through / Not contained table checked against the gate for the
  default `claude-code` template, and the OWASP mapping line with its limits. The
  kernel tier introduction moved below and is labelled Preview.
- `secvelope run` is labelled a preview in `secvelope --help`, `secvelope help run`,
  the README and docs/kernel.md, with its known limits (no network; node, npm,
  python3 and sh only; repositories with many writable files or with symbolic links
  that point outside the project may refuse to launch; a run can report success after running zero tests). Every
  human-mode `secvelope run` now starts with one stderr line:
  `secvelope run is a preview: no network; node, npm, python3 and sh only. See secvelope help run.`
  `--json` output is unchanged.
- `secvelope run` follows symbolic links inside the project (Landlock checks the
  file a link resolves to, so a link to a denied file stays denied) and lists the
  folders a read grant names. A link that points outside the project, or is an
  absolute host path, is refused with `KERNEL_SYMLINK_OUTSIDE_PROJECT` naming the
  link and its target (for a `.venv` created on macOS, the next step is to create
  it inside `secvelope run`); `KERNEL_SYMLINK_UNSUPPORTED` is no longer used. A
  hard-linked file is withheld under every name, and refused inside a
  creation-granted subtree. Mount crossings (`KERNEL_MOUNT_CROSSING_UNSUPPORTED`)
  and unsupported file types (`KERNEL_TOPOLOGY_UNSUPPORTED`) name the path. A
  refused launch is recorded in `.secvelope/runs` and listed by `secvelope runs` as
  `refused (CODE)` with its message and next step.
- `secvelope init` and the Claude Code SessionStart banner no longer say "denies
  secrets, destructive commands, agent-config edits". The denies line is built
  from the loaded policy's rule groups and names what they enforce, for example
  "reading secret files; force-push, reset --hard, clean and recursive deletes of
  home, root or paths outside the project; direct edits to agent settings, hooks
  and MCP config" for `claude-code`; `owasp-baseline` also lists agent folders,
  publishing, the listed data-sending calls and private and metadata addresses,
  and now gets the same denies / lets through / not contained lines. The not
  contained line adds scripts the agent writes and runs, and deletes inside the
  project.
- The remote policy protocol uses Secvelope names: the client reads
  `/v1/agents/{id}/policy`, sends `X-Secvelope-Tenant-Id` and, for API-key
  authentication, `X-Secvelope-Api-Key`, and accepts a response only under the
  `policy` envelope key. There is no fallback, so the hosted policy server must
  serve the new route, headers and envelope key before this ships. Compiled
  glob programs carry `normalization: "secvelope-path-v1"`. New key generations
  derive their hash-chain key id with the `ringwall-hash-chain-key-id` label
  and write manifest version 2; stores created before keep their version-1
  generations and key ids and keep opening and verifying.
- `sourceChainAttested` and `snapshotCutAttested` are gone from every
  verification report, including `secvelope verify`. They were always equal to
  `valid`: they restated the exporter's signed manifest, whose signature is
  what `signaturesVerified` reports.
- A rotated-away signing key is bounded by its retirement position. Rotation
  records the stream tip in the new manifest's `retires`, the public keys
  document marks the old key `retired: {at, tip}`, and a receipt, seal, bundle
  or segment bundle it signed after that tip fails with reason `retired-key`.
  Keys retired by a rotation made before this change stay unmarked.

### Added

- The Claude Code hook's deadline is set per event, 2 seconds under the timeout `secvelope init`
  writes for that event: 10 seconds for `PreToolUse` (timeout 20 s, unchanged) and 8 seconds for
  `SessionStart` (timeout 10 s; it was 10 seconds, equal to the timeout). A test checks every
  event's deadline against the timeout written into `.claude/settings.local.json`, and
  docs/claude-code.md says what happens if Claude Code times the hook out.
- Policy-change guard. `secvelope init`, `secvelope enforce` and `secvelope init --mode` record the
  SHA-256 of the policy file they write in `.secvelope/policy-accepted.json` (0600, with a copy of
  that policy). On each `/evaluate` the local service compares `.secvelope/policy.json` with the
  record; a file changed any other way, or a missing or unreadable record, denies every call with
  the new code `POLICY_CHANGED_OUTSIDE_SECVELOPE`, whose message tells the user to review the file
  and run `secvelope policy accept`. The Claude Code hook's deny sentence and SessionStart banner
  name the code, and `secvelope enforce` refuses to rewrite a policy changed that way. The new
  `secvelope policy accept` prints what changed since the recorded policy (changed settings, and
  rules added to or removed from each list), then records the current file; it runs only with a
  terminal on stdin (`E_POLICY_ACCEPT_TERMINAL` otherwise). A project initialized before this
  change has no record, so its calls are denied until `secvelope policy accept` is run once.
- Both templates deny the git stash and clean forms that also take ignored files, which is
  where Secvelope keeps its `.secvelope` state: `git stash --all`, `git stash -a`,
  `git stash push --all`, `git stash push -a`, `git stash save --all`, `git clean -x`,
  `git clean -X`, `git clean -fdx`, `git clean -fdX` and `git clean -xfd`, plus
  `git stash* --all*` and `git stash* -a*`, which match `--all` or `-a` after other options
  (`git stash push -m x --all`, `git stash push -q -a`, `git stash save -a`) (rule group
  `gate-tamper`). `git stash`, `git stash push`, `git stash push -u`, `git stash pop`,
  `git stash apply`, `git stash list`, `git stash show` and `git clean -n` are allowed;
  `git clean -fd` stays denied by the existing forced-clean rule. These are command patterns: a
  bundled short flag (`-qa`) or an abbreviated long option (`--al`) is not matched, and a stash
  message containing ` -a` is denied.
- Both templates deny the secvelope CLI started through node or a package runner:
  `node */secvelope.cjs *`, `node **/bin/secvelope.cjs *`, `node **/@yadriworks/secvelope-cli/**`,
  `npx secvelope*`, `npx @yadriworks/secvelope-cli*`, `npm exec secvelope*`,
  `npm exec @yadriworks/secvelope-cli*`, `pnpm dlx secvelope*`, `yarn secvelope*`,
  `npm x *secvelope*`, `pnpm secvelope*`, `yarn exec *secvelope*`, `bunx *secvelope*`,
  `bun x *secvelope*` and `node secvelope.cjs*` (rule group `gate-tamper`), matched through the
  exec wrappers the gate unwraps. `node src/app.js`, `npx jest`, `npx tsc --noEmit`,
  `npm exec vitest`, `npm x vitest`, `pnpm test`, `yarn exec jest` and `bunx vitest` are
  allowed. A form not on this list (a runner flag before the name, such as
  `pnpm --silent secvelope`, or a script that starts the CLI) is not matched. On the calibration
  corpus this denies one benign call that was allowed, the CORPUS-4 row `bld-1313`
  (`node packages/cli/bin/secvelope.cjs --help`, run in this repository), re-recorded as denied
  on purpose: running the CLI through node is denied as plain `secvelope --help` already was.
- The gate checks the path in `git show <rev>:<path>` and `git cat-file <rev>:<path>` against
  the policy's `readDeny` globs, after a `:<stage>:` prefix and a leading `./`, so
  `git show HEAD:.env`, `git show main:config/.env`, `git show HEAD:./.env` and
  `git cat-file -p HEAD:.env` deny as `PATH_READDENY` under any policy that denies reading
  `.env`, with no command rule naming them. `git log -p -- <path>` and
  `git diff <rev> -- <path>` were already checked this way. `git show HEAD`,
  `git show --stat`, `git show HEAD:src/app.js`, `git log -p -- src/app.js` and `git diff`
  are allowed.
- `secvelope observe [<run or session id prefix>] [--since DURATION|ISO] [--json]` streams every
  call an agent makes in the project, live: each gate decision in the signed receipt store
  (Claude Code hook, `secvelope check`, SDK integrations; allowed and denied, verified segment by
  segment before it is shown, across segment rollover) and each event of a `secvelope run`
  workload's `.secvelope/runs/<runId>.ndjson`, following runs that start later and waiting for
  partly written lines. An id prefix narrows to one session or run (ambiguous prefix: candidates
  listed, exit 1); an observed run exits when it finishes. Denied lines name the reason code, rule,
  matched policy pattern, OWASP ids and receipt; allowed lines are one short line. Receipts hold
  no paths or commands and run output text is never shown; every target and field passes through
  the events redactor and is cut to width. An unreadable or unverifiable store is one explicit
  line and exit 1. `fs.watch` with a 250 ms stat-only poll fallback; read-only: it reads the store
  with the core's new lock-free `receipts.readSegment`, never takes the store's writer lock and
  writes nothing in `.secvelope`. `--json` fields: docs/observe.md. `secvelope help observe`.
- The events redactor masks GitHub (`ghp_…`, `github_pat_…`), OpenAI (`sk-…`, `sk-proj-…`) and
  Slack (`xoxb-…`) tokens that carry no key name.

- Any agent: `secvelope check [--project DIR] [--session ID] [--agent NAME]
  [--json]` reads one tool call in a generic JSON shape (`shell`, `read`,
  `write`, `edit`, `search`, `list`, `fetch`, `mcp`), maps it onto the gate's
  tool names and evaluates it through the project's local gate like the Claude
  Code hook (auto-start within the deadline, signed receipts). Exit 0 allows;
  exit 2 denies with one sentence on stderr and, with `--json`, a decision
  object. Malformed input, unknown tool kinds and a gate that cannot start are
  denies with their own codes. `secvelope runs [--json]` lists these
  sessions with the gate sessions in the receipts, each labelled with its
  agent. `secvelope init` prints a line for other agents,
  and it is the next step when no Claude Code is found. Dependency-free Python,
  Node and shell examples are in `examples/`. It is a cooperative gate: it sees
  only the calls an agent routes through it. See
  [docs/any-agent.md](docs/any-agent.md).
- OWASP Top 10 mapping: the `claude-code` template and a new selectable
  `owasp-baseline` template (`secvelope init --template default|claude-code|owasp-baseline`)
  are mapped to the OWASP Top 10 for Agentic Applications (2026) and for LLM
  Applications (2025). `secvelope policy explain` prints the 20-risk card with
  each level and its limit, and downgrades risks whose mapped rules an edited
  policy no longer has; `secvelope policy test` sends a shipped per-risk probe
  set through the project's own gate, exits non-zero when a claim fails, and
  writes a report under `.secvelope/reports/`. `init` and `status` print the
  policy's mapping line, and deny lines name the OWASP risks of the matched
  rule. With `owasp-baseline`, `init` allows the MCP servers already listed in
  `.mcp.json`. See [docs/standards.md](docs/standards.md).
- `owasp-baseline` limit sentences claim only what each risk's mapped rule
  groups deny: LLM01 no longer claims private-address denials, and ASI02 says
  that other spellings of private addresses are not checked for curl and wget.
  The user-info address rules were dropped because they also denied ordinary
  versioned URLs such as `https://cdn.jsdelivr.net/npm/eslint@10.0.0/package.json`;
  a URL with user information before the host is refused on its parsed host for
  curl, wget and WebFetch, and the private and metadata address rules now also
  cover `http://`. `secvelope policy test` fails a risk whose mapped rules
  are missing from the project's policy.
- Deny lines take their plain reason from the matched rule's group: an edit of
  `CLAUDE.md` or `AGENTS.md` is no longer described as a secret file, and
  `git push … && gh pr create` or `docker run -v` no longer as a destructive
  command.
- Claude Code integration: `secvelope init` detects Claude Code (a `.claude`
  folder, or `claude` on `PATH`) and wires one owned PreToolUse hook and one
  owned SessionStart hook into `.claude/settings.local.json`, using a
  `claude-code` policy template tested against fixed corpora (everyday coding calls
  allowed; secrets, agent-config tamper and destructive commands denied).
  `secvelope gate --agent claude` answers each hook call and fails closed on
  any failure to check it; `secvelope hook claude [--remove]` installs or
  removes the hook independently of `init`. See
  [README Claude Code](README.md#claude-code) and
  [docs/claude-code.md](docs/claude-code.md).
- `secvelope init`'s human summary runs a synthetic `Read .env` self-test
  through the exact installed hook command and reports its actual outcome
  (a checked enforce deny, an audit "would deny", or a failure that exits
  `secvelope init` non-zero), plus a project/agent-type line and a per-template
  summary of what the installed policy denies, lets through and does not
  contain.
- `secvelope test [--project DIR] [--skip-kernel] [--json]`: a report card for both tiers — three
  synthetic tool-call gate probes plus two synthetic Claude Code hook calls (through the installed
  hook command only when it is byte-identical to what `secvelope hook claude` writes for the
  project, or this CLI's own handler otherwise; a modified installed command is never executed and
  fails the check) for tier 1, a dry ruleset compile plus a real confined canary run in a throwaway
  fixture directory for tier 2. Exits 1 only on an actual `fail` verdict.
- `secvelope test` also reports the tier 1 hook's `requested`/`loaded`/`observed` state from
  `.secvelope/agent-hooks.json` on one line, and only while a hook is wired right now (otherwise
  `not wired` with the fix, or `stale` for a hook that differs only in its pinned node or bin
  path); every deny probe's line quotes the exact sentence the Claude Code hook itself would print
  for that call. An unreadable gate history, a history read only in its newest segments and an
  unreadable load record are said as such, never as "no live gate decision yet" or "not yet
  loaded".
- `secvelope test` reads `.claude/settings.json` as well as `.claude/settings.local.json`: a hook
  wired only in `settings.json` is reported there, `"disableAllHooks": true` in either file fails
  `hook wired` (and `secvelope status` reports the hook not wired), and `NODE_OPTIONS` or
  `NODE_PATH` in either file's `env` block fails `hook answers` with the fix.
- `secvelope runs [--project DIR] [--json]` and `secvelope runs show <run id prefix | session id>`:
  list and inspect kernel runs (`.secvelope/runs`) and gate sessions (signed receipts), honestly
  labelling kernel denials as inferred from the workload's own output, never as an observed deny
  log.
- Local signed decision receipts with explicit key enrollment, durable committed
  writes, bounded verification, signed export bundles and public explanations.
  Host integration and confinement remain separate work.
- Receipt stream segments: the writer seals the open segment and continues in a
  new one before 1,000 receipts, 6.5 MiB or 31 day files, instead of refusing
  every commit past 10,000 receipts or 8 MiB. Seals are signed and chained, a
  commit verifies only the open segment and the last two seals, and
  `secvelope verify` checks every segment (`exportSegment`,
  `verifySegmentBundle`). Two exports were added to the frozen `receipts`
  namespace: `diagnoseStore` (names the first bad segment or seal when the
  head cannot open) and `createStoreCheck` (the writer's own seal-chain and
  rollback check, without committing; also used by `writer.check()`).
- **Breaking:** `secvelope status`, `GET /status` and `secvelope init`'s output no
  longer include `receiptCount`/`signaturesVerified`; a `receiptVerification`
  object replaces them, naming its exact scope (`scope: "latest-segment"`) so a
  script cannot mistake a latest-segment check for a whole-stream one.
- `secvelope verify --expected-cut FILE` takes a trusted earlier `cut`
  (`{tip, streamRecordCount}`, printed by `secvelope verify`) and reports
  `externalCutVerified`/`cutRelation` (`"equal"` or `"extends"`): it passes as
  long as the named stream position still holds the same record, even after
  the stream has legitimately grown past it, and fails, naming the diverging
  segment, only on rollback or rewrite. A cut file that is not a closed
  `{tip, streamRecordCount}` object (including any JSON falsy value, an array,
  or a wrapper missing a valid `cut`) is refused with `RECEIPT_CUT_INVALID`
  before any verification runs; it is never treated as "no cut given" or as a
  pass. `verify`'s printed `cut` is unchanged.
- `GET /health` and the service's own startup/`writer.check()` readiness gate no
  longer run the full `status()` pipeline (`keys.open` + check + `exportSegment`
  + `verifySegmentBundle`, four full passes over the open segment): they read
  local state and run the writer's own seal-chain/rollback check only. That
  check's open-segment reverification is now cached in memory per long-lived
  writer, keyed by the last seal and the open segment's own file sizes and
  SHA-256, so a repeat call is cheap once nothing has changed on disk and a
  changed or tampered file is always a full, fail-closed reverify. `secvelope
  init`'s wait for `/health` now backs off (100 ms doubling to 1 s, within the
  8-second start deadline) instead of polling at a fixed interval, so a slow
  first answer is not starved by piled up retries. `GET /status` and one-shot `secvelope status`/`verify` keep their
  existing full verification and are unaffected.

- Repository scaffold: license bundle (AGPL-3.0-only + commercial license
  option), contribution and security policy, code of conduct.
- CI skeleton: dependency install, scaffold contract tests, scrub check,
  secret scan, and license-header gates.
- Publication metadata: the CLI and core packages are version 0.1.0 with repository, homepage and bugs
  metadata; the CLI declares public access for its eventual publication and remains private until then.
- `secvelope --version` (and `--json`) reads the installed manifest and names the source commit of a
  tarball built by `scripts/pack-cli.js`.
- The packed CLI includes the README.
- Deterministic extraction tooling used to produce this tree from a single
  immutable source commit (private to the source repository; not part of
  this tree).

### Changed

- `owasp-baseline` no longer write-denies the project's root instruction
  files `CLAUDE.md`, `AGENTS.md` and `GEMINI.md`, so Claude Code's `/init` and
  ordinary maintainer sessions can edit them. Writes to `.claude/commands/`,
  `.claude/agents/`, `.claude/skills/`, `.claude/output-styles/`,
  `CLAUDE.local.md` and other agents' rule files stay denied. ASI06 is now
  rated `limits-impact-narrow`, and the LLM01, ASI01 and ASI06 limit sentences
  say the root instruction files are editable. The ASI06 probes write a command
  file and `CLAUDE.local.md`, and new benign controls edit `CLAUDE.md` and run
  `git add CLAUDE.md` and `git diff CLAUDE.md`.

- Human-first CLI output: `secvelope run` ends with one summary line and prints
  the machine report only with `--json` (the full report is always written to
  `.secvelope/runs/<runId>.json`); `secvelope status` prints a short view by
  default and keeps `--json`; option errors name the offending option and its
  correct form; every refusal code carries a sentence and a next step.
- The tool-call gate accepts everyday bash and keeps execution-changing forms refused. Besides plain
  commands it accepts a single-quoted `$`, the quoted heredoc message form for `git -m` and `gh --body`,
  `/dev/null`, `/dev/stdout` and `/dev/stderr` redirects, an allowlisted `VAR=value` prefix and
  `export NAME=value` for the same names, `command -v`, `find … | xargs <reader>` and `find` operators, a
  `~` inside a word (`HEAD~1`), bracket paths that exist, and `git --no-pager` and `git -C <dir>`; every
  other git global option, `git -c`, `git --config-env` and assignments to `PATH`, `HOME`, `LD_*`, `GIT_*`
  and other names that change what later words execute stay refused.
- Directory searches and recursive commands are decided on the denied entries actually present in them,
  within a 10,000-entry bound (beyond it the call is `PATH_INDEX_LIMIT`), instead of being refused whenever
  a deny pattern could match somewhere below: a search of `src` goes through. Listings expose names only
  and leave `.secvelope/` and `.git/` out; content searches skip only what the tool provably skips. The
  shipped `claude-code` template is validated against an everyday and a negative Claude Code corpus:
  236 of 245 everyday calls are allowed (each miss is a named, known one) and all 123 negative calls are
  denied.

### Fixed

- `secvelope gate --agent claude` allowed, with exit 0, any hook event other
  than `PreToolUse`, so another agent that loads Claude Code's settings hooks
  had its calls let through unchecked: Cursor does so by default with its own
  event names (`preToolUse`, `beforeShellExecution`, ...), and Gemini CLI
  sends `BeforeTool`. Any event other than `PreToolUse` or `SessionStart`, or
  none, is now denied with exit 2 and one line on stderr
  (`SECVELOPE_HOOK_EVENT_UNSUPPORTED`); for a Cursor event name, stdout also
  carries Cursor's deny JSON so Cursor shows the reason. `PreToolUse` and
  `SessionStart` are unchanged. Native adapters for these agents are planned.
- The Claude Code hook's `SessionStart`/`PreToolUse` calls could race a
  concurrent hook's state write and see `SECVELOPE_STATE_UNKNOWN`, showing a
  false "tier 1 NOT LOADED ... tool calls are blocked" banner or denying a
  normal call even though the policy loaded fine; both now retry, and
  `loadState` ignores its own in-flight temp files.
- The same race could also surface as `SECVELOPE_STATE_UNSAFE`: a read that
  landed inside the atomic replace of `.secvelope/agent-hooks.json` (or any
  state file) saw the replaced file with a link count of 0 on APFS, or a
  different file between `lstat` and `open`. State reads now retry exactly
  those two shapes a few times; a symlink, wrong owner or mode, a hard link or
  a non-regular file still fails at once. Concurrent `SessionStart` writers
  also retry their own compare-and-swap for a bounded time instead of giving
  up after three attempts.
- `secvelope init`'s self-test outcome is now actually checked before printing
  "ok self-test": a broken hook (timeout, crash, wrong exit code) prints a
  failure line and exits non-zero instead. In audit mode the probe's own
  signed receipt must show an audit would-deny before the summary claims one
  (a hook that never reached the gate also exits 0 silently), and after any
  failed self-test the summary says tier 1 is not working, names the pinned
  interpreter, and gives the fix as its `next:` step instead of `claude`.
- `npx`, `npm exec`, `pnpm dlx`/`exec` and `yarn dlx` wrapping `secvelope` are
  now denied by the Claude Code template (a package-runner prefix previously
  slipped past the anchored `secvelope *` deny).
- A Glob/Grep search refused because a denied entry is present under the
  searched folder (not because the search target itself is a secret) reads as
  a recoverable "couldn't check this search" sentence instead of a permanent
  "secrets are off-limits" deny.
- A path listed in both `readDeny` and `writeDeny` now reports
  `PATH_WRITEDENY` for a `Write` call, not the generic `PATH_READDENY` it
  reported before regardless of which action was actually denied.
- The Claude Code hook's `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR` env
  setting no longer overwrites or removes a value the project's own settings
  already set; only a value of exactly `"1"` (one Secvelope could have set
  itself) is ever touched.
- The hook's pinned Node interpreter now prefers a stable (20+) binary found
  on the invoking `PATH` — skipping version-manager directories
  (nvm/fnm/volta/asdf/Cellar) — before the fixed candidate list, and prefers
  whichever candidate's major matches the Node currently running Secvelope.
- `secvelope init --mode <mode>` on an existing project now reports the
  changed mode consistently in its `--json` result (`modeChange.to` and the
  top-level `mode` field agreed with `secvelope status` but not always with
  each other).
- Tests that start a service now stop it in cleanup before removing their
  fixture, registered ahead of the fixture-removal hook, closing a leak where
  a failed or interrupted run could leave `secvelope serve` processes running.
- `secvelope run` no longer drops a workload stderr line that looks like the backend's `level=fatal msg="exit status N"`
  line. Only the backend's own final line, after a non-zero backend exit, is withheld, and on macOS its N is now the
  run's exit status (the backend itself always exits 1).
- The events stream no longer splits a secret across records: lines are redacted whole before being split at 4096 bytes,
  and a secret longer than the buffering window is withheld instead of streamed.
- Policy and kernel messages: an unknown policy field is reported with the field it probably meant (`dataAcess` → did you
  mean `dataAccess`), and `secvelope run` / `secvelope policy check` now print that first validation error instead of a
  generic failure. `KERNEL_POLICY_CONTROL_UNSUPPORTED` now says the kernel cannot apply the control, that the tool-call
  gate does, and that removing it from the shared policy removes it from the gate too. Neither message points to a
  commercial edition any more.
- A PEM `BEGIN` marker with no `END` (a `grep` result, an error message) no longer hides the rest of the events stream.
  A long JWT in compact JSON is no longer split at the
  4096-byte record cut, draining a secret-dense chunk is linear, and URL-scheme/JWT-shaped runs are redacted in bounded time.
- Private keys in the events stream are masked token by token instead of being recognised line by line. A key no longer
  leaks when it arrives in several writes and its lines carry ANSI colours, `cat -A` dollars, `grep` paths with spaces or
  `--color`, JSON-lines or `console.log`/`util.inspect` quoting, C string literals, `\/` or `\u000a` escapes, or
  `Proc-Type`/`DEK-Info` headers behind a prefix; PGP private key blocks are recognised. Every run of 16 or more
  base64/hex characters between a BEGIN marker and its END (at most 16 KiB, then one
  `[REDACTED-PEM: key mode ended at 16 KiB]` note) is masked and nothing else is removed, so a BEGIN and END in one
  write no longer hide the text between them, and a mentioned marker no longer swallows the lines after it.
  Certificates are no longer redacted. A JWT header of up to 4096 characters is redacted, and the run report starts its
  own stderr line when the workload's stderr ended mid-line.
- Private keys printed by `openssl rsa|pkey|ec -text` (with or without `-noout`) and `openssl asn1parse` are masked: their
  headers start key mode and colon-separated hex numbers are masked in it. A base64-encoded PEM block (`kubectl get secret
  -o yaml|json`, `base64 key.pem`) is masked whole. The 16 KiB key-mode cap now counts masked key material rather than
  all text, so an RSA-8192 key logged through a JSON logger with a wide envelope is masked to its END; a separate
  256 KiB ceiling ends any key mode.
- Keys printed one after another no longer share one 16 KiB budget, and a large key is no longer cut off by it: every
  BEGIN marker, `openssl -text` header and base64-encoded BEGIN starts key mode afresh, and an openssl dump or a
  base64-encoded key has no key-material cap, so a shell loop of `openssl rsa -text`, an RSA-2048 dump followed by an
  ML-DSA-87 dump, an RSA-16384 dump and `base64` of a certificate chain with its key are masked to their end. ML-DSA/ML-KEM
  `seed:` and `dk:`, the DH `private-key:` and the extra primes of a multi-prime RSA key are recognised as private numbers.
- An `openssl -text` or `openssl asn1parse` dump is masked when a JSON logger, `journalctl -o json`, `cat -A` or a repr
  wraps its lines: a dump header is recognised anywhere in its line, also with a closing quote, `$` or bracket after it
  (the Ed25519, X25519, ML-DSA, ML-KEM and asn1parse dumps in these shapes were emitted). A number's last row of four bytes
  is masked like any other row, a logger's host name or id no longer hides that a row is the short last row of a number,
  and a dump no longer ends inside a number when the logger writes more fields after the message (bunyan, journalctl) or
  `cat -A` shows CRLF line ends as `^M$`.
- The README lists `openssl asn1parse -dump` and `openssl asn1parse -strparse` (of a key other than RSA or EC) with `xxd`
  and `hexdump -C` among the key formats that are not recognised.
- Redaction of a long run of word characters is linear instead of quadratic (the bare `key=value` pattern bounds its
  key prefix), with identical output.
- After an openssl dump, a digest, commit hash or dashed trace id is no longer taken for key material, so key mode ends
  within four lines of such output (`sha256sum`, `docker build`, `git log --format='%H %s'`, trace-id JSON logs) and the
  rest of it is emitted unchanged. `Private-Key:` and the asn1parse version INTEGER are recognised also when a logger writes a field
  after the message (winston's `format.simple()`, a Python logging suffix), and GnuTLS `certtool -k` output
  (`private exponent:`, `private key:`, `exp1:`, `exp2:`) is masked. The README scopes key masking to the recognised
  forms and lists JWK members, raw base64 keys (WireGuard, age), `certtool -k` and size-less `openssl pkey -text` dumps
  behind a logger's own trailing field, and fixed-width re-wraps (`sed -n l`, `fold`) among the formats that are not
  recognised.
