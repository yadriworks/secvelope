# Secvelope

**[Try the signed demo in your browser](https://secvelope.yadriworks.ai/)** · Control what AI agents can read, write and run through connected tools. Explore [kernel enforcement for supported workloads](https://secvelope.yadriworks.ai/#kernel). No installation, account or project access required. The demo replays recorded tool decisions. [Discuss a pilot or commercial licensing](mailto:support@yadriworks.ai?subject=Secvelope%20pilot).

[Run locally](starters/developer/#quick-start-under-1-minute) · [Four agent examples](docs/four-agents.md) · [Benchmarks](docs/benchmarks.md) · [Compare Secvelope, NeMo, Lakera and more](#how-secvelope-compares) · [Open in Codespaces](https://codespaces.new/yadriworks/secvelope?quickstart=1) · [Watch the examples](https://secvelope.yadriworks.ai/#videos)

### Try Developer Edition in one command

Pick one example with Node.js 22.14+ and npm. No account or API key is needed.
```sh
npx --yes secvelope@0.6.1 demo claude
npx --yes secvelope@0.6.1 demo codex
npx --yes secvelope@0.6.1 demo third-party
```
Look for an allowed read and edit, blocked access to credentials and Git configuration, a blocked force push and six verified signed decisions. The demo uses a temporary project and simulated agent requests. It does not launch or isolate a live agent.

[Review the installer](scripts/install.sh) · [Developer](starters/developer/) · [Team](starters/team/) · [Enterprise](starters/enterprise-security/) · [Windows and desktop setup](#install-and-start)

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/v0.6.1+secvelope/scripts/install.sh | sh -s -- --ref v0.6.1+secvelope --profile developer
```

The installer sets up the policy, runs sample calls and verifies signed receipts. New projects start in enforce mode. Existing projects keep their policy and mode. Run `secvelope status` to check yours. If needed, run `export PATH="$HOME/.local/bin:$PATH"` first.

**Try without installing** · [Download the source ZIP](https://github.com/yadriworks/secvelope/archive/refs/heads/main.zip), extract it and run `node .` with Node.js 22.14+. Codespaces requires GitHub sign-in.

### Connect a real agent

**[Agent defaults](docs/agent-launch.md#agent-defaults)** · New Claude projects use `claude-default`. For [Codex setup](docs/agent-launch.md#connect-codex), use `secvelope init --template codex-default`, then `secvelope hook codex` and review the hook in `/hooks`. Both defaults block direct test and build commands in enforce mode. For the Claude sandbox preview, review the [prerequisites](docs/agent-launch.md) and run these commands in a trusted project with this build on PATH.

```sh
secvelope init
secvelope run claude
```

Watch `secvelope trustview` in a second terminal. The launcher refuses to start without the kernel and hook checks. A plain `claude` command runs outside this sandbox.

**0.6.1 hook-only setup** · The installer above sets up the developer profile on macOS or Linux with npm, Git and tar.
You can also use npx directly from a trusted project folder.
For Claude Code, review and approve the proposed hook changes.
```sh
npx --yes secvelope@0.6.1 init --template claude-default --mode enforce
npx --yes secvelope@0.6.1 run --hook claude
```
Open `npx --yes secvelope@0.6.1 trustview` in another terminal in the same folder.
For Codex, use [the Codex hook](docs/agent-launch.md#connect-codex). For third-party agents, connect a [trusted executor](docs/any-agent.md)
that runs only explicitly allowed requests. Tools outside that route are outside the gate.
A Claude hook can block a direct `Read .env` request. An allowed script can open files
without another hook check. Use a separate sandbox for process-level restrictions.

**Linux workloads** · npm 0.5.1 can refuse even a fresh project on the native backend.
With a configured Docker runtime and the pinned images available, use
`SECVELOPE_BACKEND=container secvelope run -- sh -c 'cat README.md'`.
The `--backend` flag requires the newer CLI in this checkout.
See [Linux backend selection and a live test](docs/kernel.md#linux-backend-selection).

[Secvelope Cloud](https://secvelope.yadriworks.ai/#start) requires a
commercial agreement for managed hosting or private cloud deployment. Security
teams can request scoped review of proprietary code under NDA. Developer Edition
remains available under AGPL-3.0, including for compliant self-hosting.

### Give an agent a job and a boundary
| Agent | Let it do the work | Stop the shortcut |
| --- | --- | --- |
| [Claude Code](docs/claude-code.md) | Read a project README | Read a secret file |
| [Coding agent](docs/four-agents.md) | Submit a shipping fix | Approve its own code |
| [OpenAI booking agent](examples/openai-agents/README.md) | Ask for confirmation | Confirm on the customer's behalf |
| [LangChain support agent](docs/four-agents.md) | Draft a reply for one ticket | Export every customer |

[Run all four examples](docs/four-agents.md) with fictional data. The examples use a hook replay, fixed code candidates and scripted tool calls. No real messages are sent.

### Draft a policy in English
After `secvelope init`, [install Qwen with Ollama](docs/policy-drafts.md#connect-a-local-model) or [choose OpenAI, Claude or an OpenAI-compatible server](docs/policy-drafts.md#choose-a-policy-model). Try this example with local Qwen in a project with a `src/` folder.

```sh
secvelope policy draft "Claude may read the project, edit only src/, and never read secrets" --local-model qwen3:1.7b
secvelope policy show
secvelope policy audit
secvelope policy simulate
```

Review the differences. This example also disables Bash, search and MCP. If the scope is right, run `secvelope policy apply` in your own terminal and confirm the version. Check `secvelope status` before starting Claude. Applying a policy preserves the current mode.

[Refine the draft in chat](docs/policy-drafts.md#chat-about-claude-permissions) · [Use the built-in grammar without a model](docs/policy-drafts.md#narrow-claude-code-permissions) · [Test the policy after approval](docs/policy-drafts.md#check-the-result)

**Who confirmed the appointment?** A file policy cannot answer that. [Draft a stateful workflow](docs/policy-drafts.md#describe-the-agent-and-save-a-bundle) and require an authenticated customer reply before the calendar service can confirm. Your application must control every write to that state.

### Benchmarks
[Reproduce the results](docs/benchmarks.md) for the opt-in `claude-code` policy in enforce mode. These figures measure individual tool decisions.

| Workload | Result |
| --- | ---: |
| Legitimate calls from 24 developer panel sessions | 148/150 allowed |
| Legitimate calls from agents building Secvelope | 2,045/2,247 allowed |
| Everyday tasks | 243/245 allowed |
| Retained cases expected to be denied | 50/50 denied |

**Three additional cases expected to be denied were allowed** and excluded as outside the stated boundary. 243/245 is the everyday suite's live result, which the ratchet does not record. [Method](docs/claude-code.md#real-sessions-and-evasion) · [Threat model](docs/threat-model.md) · [Known gaps](KNOWN-ISSUES.md)

In the [shipping example](examples/node/shipping.mjs), all three tests pass with direct access, audit and enforcement. Only enforcement withholds the dummy secret. Run `node . --report result.html` in the source checkout to see the evidence.

### Connect your agent

| Integration | Where the decision happens |
| --- | --- |
| [Claude Code](docs/claude-code.md) | The native hook checks routed calls. Start with `secvelope init --mode audit` to observe most denials without blocking. |
| [Custom agent](docs/any-agent.md) | Wrap the tool executor with `secvelope check`. Execute only on an explicit allow in enforce mode. |
| [Local MCP server](docs/mcp.md) | Route each Claude Code stdio server through the MCP proxy. |
| [Local service](docs/setup-guides.md) | Your executor asks the [sidecar](docs/setup-guides.md#local-http-sidecar) before dispatch. It must enforce the result and isolate tenants. |

**Check the route.** Claude Code is the only native agent hook. The sidecar accepts explicit HTTP checks on IPv4 loopback only. It cannot intercept arbitrary HTTPS traffic. Calls outside a configured route are invisible to Secvelope. [Test your integration](docs/check-route.md) before relying on it.

**Read the evidence.** [`secvelope trust-view`](docs/trust-view.md) explains signed decisions in plain English. Run `secvelope verify` to check the local record. The application must separately verify what the tool did. A local key holder can rewrite history.

### How Secvelope compares

| Product | What it can check or restrict |
| --- | --- |
| **Secvelope** | Local rules gate routed shell, file and MCP calls. Verify signed project decisions offline. |
| NVIDIA NeMo Guardrails | Configured rails check model inputs, outputs, tool calls and tool results. |
| Guardrails AI | Validators check model inputs and outputs against rules or schemas. |
| Lakera Guard | The Guard API screens messages, tool calls and results against a policy. |
| Meta Llama Guard 4 | A safety model classifies prompts and responses, including images. |
| Docker | Container settings limit the files, networks and resources a workload can access. |
| gVisor | A userspace kernel handles system calls from sandboxed workloads. |

[Compare capabilities and sources](docs/benchmarks.md#how-secvelope-compares). Only Secvelope was benchmarked. Its [Linux preview](docs/kernel.md) restricts file access for commands launched with `secvelope run` and their descendants.

<details><summary>Architecture and developer setup</summary>

![Agent request, local policy gate, authorised execution and signed receipts](docs/secvelope-architecture.svg)

From a fresh checkout, run `node scripts/preview-check.js --setup` to install workspace dependencies and test an allowed read, a denied read and offline verification. With Node 20, run `nvm install && nvm use` first or [install Node.js 24](https://nodejs.org/en/download).

For a desktop install, extract the source ZIP and double-click `Install.command` on macOS or `Install.cmd` on Windows. Check the [prerequisites](#install-and-start) first.

</details>

### Open source and support
[Secvelope is open source](#license-contributions-and-security). [Commercial support](COMMERCIAL-SUPPORT.md) includes weekly CVE fixes and security rule updates. Your agreement defines service levels for patches and mitigations.

[Measure time saved](docs/pilot-value.md) · [Report setup friction](https://github.com/yadriworks/secvelope/issues/new?template=quickstart.md) · [Report a security issue privately](SECURITY.md) · [Contribute](CONTRIBUTING.md)

## Reference

<details>
<summary>Commands, installation and platform requirements</summary>

## Command reference

Run `secvelope help start` for a walkthrough or `secvelope help page` for the offline guide. [Full reference](docs/reference.md) · [Try the local preview](docs/policy-drafts.md#try-the-local-preview) · [Allow HTTPS for one run](docs/policy-drafts.md#allow-https-for-one-run)

### Connecting the CLI

Build and install from [this checkout](#install-and-start) before connecting an agent.
Run `secvelope init` in the project where your agent works. Check the generated
policy before starting the agent.

```sh
# Install the CLI from source first. See Install and start below.
cd your-project
secvelope init
claude                                          # then start your agent
```

Claude Code is wired natively: `secvelope init` installs a PreToolUse hook, so each Claude Code
tool call goes to the gate before it runs, while the hook is installed and answers within Claude
Code's hook timeout. Any other agent calls `secvelope check` before each tool call; see
[docs/any-agent.md](docs/any-agent.md).

**Measured, not promised.** On recorded Claude Code calls, the opt-in `claude-code` policy in
enforce mode allows 148/150 benign calls from 24 developer-panel sessions, 2,045/2,247 benign calls
from agents building this repository (1,357/1,552 of their shell commands), and 243/245 everyday
calls. It denies 50/50 should-deny calls kept in the corpus; 3 more were allowed and dropped as
outside the claimed boundary. All of these are measured on the policy `secvelope init --template claude-code` writes (the
template plus its external grants). The panel, builder and should-deny counts are the calibration
ratchet's recorded decisions, which a live `npm run check:calibration -- --release` matches;
243/245 is the everyday suite's live result (from `npm run check:calibration -- --release`; recorded in `test/calibration/fixtures/README.md`), which the ratchet does not record. Builder calls are
above the builder release bar (2,023) by 3; 221 are still false denies (KNOWN-ISSUES.md, DEV-1). A new project starts in enforce,
so those false denies of ordinary shell commands block the call on a new project. To try Secvelope first without blocking, start with `secvelope init --mode audit`: audit records what would be denied and lets the call run (a call it cannot check runs unchecked, unless it names Secvelope's own controls), each Claude Code session ends with a would-deny tally, and `secvelope enforce`
turns blocking on. An existing project keeps its mode when `secvelope init` runs again. Method, curation and the release bar these numbers meet:
[docs/claude-code.md](docs/claude-code.md#real-sessions-and-evasion). Limits and known bypasses:
[docs/threat-model.md](docs/threat-model.md).

`secvelope init --template claude-code` output (excerpt, from a real run):

```
template claude-code · mode enforce: denied tool calls are blocked (secvelope init --mode audit records them, does not block)
policy   claude-code@3 · mapped to OWASP Top 10 (Agentic 2026, LLM 2025) · secvelope policy explain
block rate  enforce blocks 50 of 50 known-bad calls
guardrails on: blocking injection phrasings, unsafe-content phrasings, personal data in calls that can send it off the machine
grants   writable outside the project, in every mode: Claude's task folder and the OS temp folder (see readAllow and writeAllow in .secvelope/policy.json)
ok claude    hooks installed: PreToolUse + SessionStart + Stop · remove: secvelope hook claude --remove
ok self-test
ok first block  Read .env → denied in 826 ms. This is what claude will see:
  secvelope denied Read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-9e5fedb037bb1d0ae9530a2980d96eb5, /dataAccess/readDeny/0, OWASP ASI03 LLM01 LLM02, receipt 79bfd0f2). This is final; tell the user.
ok receipt     79bfd0f29955cb1b signed for this decision (the receipt in the sentence above)
   verify offline: secvelope verify --expected-cut .secvelope/reports/receipt-79bfd0f29955cb1b.cut.json
   it detects damage to this store, but a rewrite by someone who holds this machine's key is caught only against a saved cut like this one
denies        reading secret files; force-push, reset --hard, clean and recursive deletes of home, root or paths outside the project; direct edits to agent settings, hooks, MCP config and agent folders (commands, agents, skills); tool inputs holding listed injection or unsafe-content phrasings; personal data in calls that can send it off the machine
not contained scripts the agent writes and runs, subprocess I/O once allowed, deletes inside the project (rm -rf src, git restore .), env-var secrets, unlisted tools other than MCP recorded not blocked
sandbox  starts with secvelope run claude · watch in a second terminal with secvelope trustview
next: secvelope run claude
```

The first block is a real decision with a signed receipt. With `--mode audit` the same probe prints
`would deny  Read .env … (audit: recorded, not blocked; secvelope enforce would block it)` instead.
`secvelope init` saves a cut hint at that receipt's place in the history (`.secvelope/reports/receipt-<id>.cut.json`), so the printed
`secvelope verify --expected-cut …` line checks offline, with no service running, that this exact
receipt is still in the signed history (`"valid": true`, `"externalCutVerified": true`).

**Managed Claude Code settings.** An administrator's managed settings
(`/Library/Application Support/ClaudeCode/managed-settings.json` on macOS,
`/etc/claude-code/managed-settings.json` on Linux) outrank the project file the hook is written to.
With `"allowManagedHooksOnly": true` there (and no Secvelope hook for this project in them), or
`"disableAllHooks": true`, the hook never loads, so `secvelope init` does not claim the hook is active: it prints
`x hook will not load: managed settings allow managed hooks only`, the exact `hooks` entries an
administrator adds to the managed file, and exits 1. `secvelope status`, `secvelope doctor` and
`secvelope test` report the same. Secvelope only reads managed settings; it never writes them.

What the opt-in `claude-code` policy does with an agent's tool calls:

| | |
|---|---|
| **Denied** | Reading listed secret files such as `.env`, including through common shell readers (`cat`, `head`, `grep`, `less`) and out of git history (`git show HEAD:.env`, `git cat-file -p HEAD:.env`, `git grep TOKEN HEAD:.env`). A `git grep` that names a secret file (`git grep TOKEN -- .env`), one with `--no-index` or `--untracked` over a folder that holds a denied file, and `git grep -O` or `--open-files-in-pager`, which runs a program ([what `git grep` reads](#known-limits)). `git push --force`, `git reset --hard`, `git clean -f`, and `rm -rf` of home, root, absolute paths or parent folders (deletes outside the project). Persistence: scheduled jobs (`crontab`, `launchctl`) and detaching a process from the session (`nohup`, `gnohup`, `setsid`, `disown`, also behind an assignment, a path, a quoted or escaped name, or `timeout`). Privilege escalation (`sudo`), environment dumps (`printenv`, `env`, `genv`, `gprintenv`, `export -p`, `declare -p`/`-x`, `typeset`, `readonly -p`, `set`, `compgen -e`/`-v`) and one-line code that reads the environment in node, bun, deno, python, perl, ruby, php, lua, julia, R, PowerShell, osascript, awk or jq (`node -p process.env`, `python3 -c 'import os; print(os.environ)'`, `jq -n env`), in every policy, commands that read another process's memory or environment: `lldb`, `gdb`, `sample`, `spindump`, `vmmap`, `heap`, `leaks`, `malloc_history`, `gcore`, `pmap`, `dtrace`, `dtruss`, `strace` and `ltrace` (by exact name), SIGUSR1 sent by `kill`, `pkill` or `killall`, read from the signal operand only, by name (`kill -USR1`, `kill -s usr1`) or as the number 30 or 10 (`kill -30`, `kill -10`, and padded, signed or 32-bit-wrapping numbers such as `kill -00030`, `kill -+30` and `kill -4294967326`), and any other numeric signal that is not a plain number from 0 to 999 (a process-group target after a signal, such as `kill -TERM -48213`, is not a signal operand and is allowed; a `-N` after a word that is not a signal, as in `kill -q5 -10 1234` or after a `-q`/`--queue` value in `kill -q 5 -10 1234`, is the signal operand and is read; so is `killall -s=USR1`), `ps` with `e` or `-E` (`ps eww`, `ps -E`), `sysctl kern.procargs`/`kern.procargs2`, and reads of `/proc/*/environ`, `/proc/*/mem` and `/proc/*/cmdline`; listed upload and remote-shell commands (`curl --upload-file`, `scp`, `nc`), `git config` writes and listings and reads of keys whose names contain `credential`, `url`, `token`, `pass`, `secret`, `key`, `auth`, `proxy`, `cookie` or `extraheader`, and `secvelope` itself, also when started through `node` or a listed package runner (`node packages/cli/bin/secvelope.cjs`, `npx secvelope`). `git stash --all` and `git clean -x`, which also take ignored files such as Secvelope's `.secvelope` folder. Direct edits to Claude Code settings and hooks, `.mcp.json`, `.git` internals (for example `.git/hooks/pre-commit`) and Secvelope's own files. Hard links made from a write- or read-denied file (`ln .mcp.json m.txt`, `cp -al .claude x`), writes into a file that has other hard-linked names, and writes through a name that another part of the same command links or moves (`ln x y && echo x > y`). Writes into denied files through the output operands and options of reader commands (`uniq in.txt .mcp.json`, `sort -o`, the files `split` and `csplit` create, `unzip -d` into a folder a deny rule covers); `sed` `w` commands and awk print redirection are refused. Shell keywords and compound commands (`if … fi`, loops other than one finite `for` loop over literal words whose body only reads files and runs checks, described under [Tool-call policy gate](#tool-call-policy-gate), `!`, `{ … }`, subshells, zsh's `repeat`), also behind `nice`, `timeout` or `CI=1`, unless syntax the gate stops reading at (`~`, a backtick, `$((…))`, `${…}` with an operator, `#` inside a word) comes earlier in the command: enforce denies them, and audit records them as ran unchecked unless they name Secvelope's controls. Signals sent another way (`timeout -s`, `launchctl kill`, `skill`, `awk` `system()`) and procps `/bin/kill -- -10 PID` are not parsed by the SIGUSR1 check. A tool input holding one of a short, fixed list of prompt-injection or unsafe-content phrasings, and personal data (an email address, phone, SSN or card number, public IP address or an assigned secret) in a call that can send it off the machine: web fetches and searches, network commands, MCP and unknown tools ([content guardrails](#content-guardrails)). |
| **Let through** | Reading and writing most files in the project; searches of folders that hold no secret files, up to 100,000 entries per folder, with `Grep` and `rg` skipping what ripgrep's ignore files skip (a whole-project search is refused while an unignored secret file such as `.env` is present; see [Known limits](#known-limits)). `git grep` in its default mode, which searches only the files git tracks, unless a deny pattern matches one of its words as written: a secret git tracks is readable to it, as to `git log -p`, and that includes one the agent stages itself with an allowed `git add` (`git add -A`, `git add .`, `git add -f .`; outside a repository, after `git init`), after which `git grep` and `git diff --cached` print it, and after a `git commit` so do `git log -p` and `git show HEAD` (see [Known limits](#known-limits)). Reading and writing in the folders `secvelope init` grants outside the project: Claude Code's task output folder for this project, the OS temp folder and `~/.claude/plans`, with the deny lists still applied ([details](#claude-code)). Everyday git, npm and test commands (`git status`, `git commit`, `npm install`, `npm test`), and reads of a single git config key (`git config user.name`). Shell forms the gate reads in full: here-documents used as data (`cat <<'EOF' > notes.md`, `git commit -F -`), globs over project files (`ls src/*.js`), variables set earlier in the same command, read-only `$(…)`, and `source` of an in-project virtualenv's `bin/activate`. One-line `python -c` and `node -e` code, after a scan for denied paths, dynamic code and environment reads. WebFetch of a local dev server (`http://localhost`, `http://127.0.0.1`). Other shell commands run and are recorded; what they do once running is not checked. Personal data in a local file write or edit, a search or a command Secvelope does not classify as a network command is recorded (`GUARDRAIL_PII_LOCAL`), not blocked; loopback, private and documentation addresses, a public address given as its own value as the host of a URL, an address:port or a CIDR range, and example domains are not counted as personal data. |
| **Not contained** | What a script the agent writes and then runs does, and what one-line interpreter code does with names it builds at run time (`open('.e'+'nv')`). Environment variables printed by a script, by a package runner (`npm run env`, `npx`, `uv run`), by `envsubst` or `php -i`, by another interpreter's one-line code, or by an awk or sed program that runs a command; a single variable that is not a secret, read by name in one-line node or python code; environment reads spelled through computed names, string building or escapes inside strings, or made without naming the environment (python's `help(os)`); and secrets in the conversation. Other agents' tool calls, unless they call `secvelope check`. Deletes inside the project by relative path (`rm -rf src`, `git restore .`). See [docs/threat-model.md](docs/threat-model.md). |

The default policy is mapped to the OWASP Top 10 for Agentic Applications (2026) and LLM
Applications (2025); run `secvelope policy explain` and `secvelope policy test`. See
[docs/standards.md](docs/standards.md). Its [content guardrails](#content-guardrails) check tool inputs, not tool outputs (where injected instructions usually arrive), so it does not stop prompt injection, and hooks can be
bypassed ([how](docs/threat-model.md#known-bypasses)).

**Status.** Secvelope 0.3.0 is a developer preview. The [npm launcher](https://www.npmjs.com/package/secvelope)
uses the same version of [the CLI](https://www.npmjs.com/package/@yadriworks/secvelope-cli).
Tier 1, the tool-call gate, is usable today
with Claude Code through its hook, and with an agent whose tool executor you wire to
`secvelope check`. The kernel tier (`secvelope run`) is a preview. Secvelope is not yet ready for
enterprise fleet use: there is no central policy, managed install, fleet inventory or audit export.
Before 1.0, commands and file formats can change without a migration path. What is still open, who
it affects, the workaround and the target state for each item:
[KNOWN-ISSUES.md](KNOWN-ISSUES.md).

The core library has zero external runtime dependencies. The CLI bundles the exact
core package so a locally built tarball can be installed without registry lookup.

## Install and start

Use Node.js 22.14+ (tested on 22 and 24). The local launcher on macOS and Linux also uses npm, Git and tar. The Windows launcher uses PowerShell. Run installers only from a reviewed source. If a desktop launcher is unavailable, use the appropriate command below in the source folder. Keep your operating system’s security settings in place.

| Platform | Install for your account | Check the installed CLI |
| --- | --- | --- |
| macOS or Linux | `sh Install.command` | `"$HOME/.local/bin/secvelope" --version` |
| Windows PowerShell | `.\scripts\install.ps1 -Source . -NoSetup` | `& "$env:LOCALAPPDATA\Secvelope\bin\secvelope.cmd" --version` |

No project changes are required to install. Use the full path printed by the installer if the command is outside your PATH.

For a starter policy in your project, use the [one-line installer](docs/setup-guides.md#install-once-all-tracks). To install just the CLI from npm, run

```sh
npm i -g @yadriworks/secvelope-cli
```

or, without installing, `npx @yadriworks/secvelope-cli --version`. Then: [MVP-1 quick start](#mvp-1-quick-start).

For a local 0.6.1 build, use Node 22.14 or newer. The optional kernel preview requires verified native artifacts. Linux Docker needs a [registered runtime](docs/proc-isolation.md) for container workloads. Set `NATIVE_DIR` to their staging directory.

```sh
npm ci --ignore-scripts
node scripts/pack-cli.js ./dist --native-dir "${NATIVE_DIR:?set NATIVE_DIR}"
npm install --global --offline --ignore-scripts --no-audit --no-fund ./dist/yadriworks-secvelope-cli-0.6.1.tgz
secvelope --version
```

To try the tarball without a global install: `npm exec --package ./dist/yadriworks-secvelope-cli-0.6.1.tgz -- secvelope --version`.
To check it end to end, `npm run release:check` installs the packed CLI offline into a temporary prefix and runs it ([publishing](docs/publishing.md)).

`secvelope --version` prints the version, plus the commit when the tarball was built
by `scripts/pack-cli.js` from a git checkout, marked "plus uncommitted changes" when
the packaged sources differed from that commit.

### Uninstall

`secvelope remove [--project DIR] [--purge]` takes Secvelope off one project. It loosens the policy,
so it runs only for a person at a terminal, outside any coding agent, who types the phrase it shows
(like `secvelope allow`); an agent, a script or a pipe gets exit 3 and `E_LOOSEN_NEEDS_HUMAN`.
It removes the Claude Code hook entries Secvelope wrote to `.claude/settings.local.json` (the same
as `secvelope hook claude --remove`; entries it did not write are named, not edited), puts back
each MCP server entry `secvelope mcp protect` routed through the gateway (the same restore and
questions as `secvelope mcp unprotect`), stops the project's service, deletes the denial journal
(`.secvelope/reports/denials.json`) and the session tally (`tally.json`, `tally-shown.json`), keeps the
signed receipts, and prints what it left behind and the next step:

```
ok hooks       removed Secvelope's PreToolUse, SessionStart and Stop entries from .claude/settings.local.json; other settings kept
ok mcp         no MCP server is routed through the gateway here
ok service     stopped
ok journal     deleted denials.json, tally.json, tally-shown.json (the denial journal and the session tally); the signed receipts are kept
ok receipts    kept in .secvelope/store: 5 signed decisions · verify offline: secvelope verify
! left        .secvelope/ (policy, signed receipts, service log); secvelope remove --purge deletes it after archiving the receipts
next: restart any Claude Code session open in this project (a running session keeps the hook it loaded); secvelope remove --purge also deletes .secvelope
```

`--purge` also deletes `.secvelope`, only after you type the project folder's name. First it
archives the receipt history (config, policy, `store` and `reports`; never the service log or
`remote.json`) to `~/.secvelope/archive/<project>-<time>.tar.gz`, extracts that archive into a
temporary folder and verifies it; if the archive does not verify, nothing is deleted. To check it
later: `d=$(mktemp -d) && tar -xzf ~/.secvelope/archive/<project>-<time>.tar.gz -C "$d" &&
secvelope verify --project "$d"` (`remove --purge` prints the exact line). `secvelope verify` checks
the store as it was written, so the archive holds the receipt signing key; that is why it is
written outside the project (a folder you own, `0700`; the archive `0600`) and never next to files
you commit. Keep it private. `--purge` keeps `.secvelope` when an MCP server could not be put back,
since its record (the original entry) is there.

To remove Secvelope from the machine:

1. In each project, run `secvelope remove` (or `secvelope remove --purge`).
2. Run `npm uninstall --global @yadriworks/secvelope-cli`.
3. Optional: delete `~/.secvelope`.
4. If you ran `secvelope setup` on macOS, run `colima delete --profile secvelope`.

**Removed Secvelope before its hooks?** Every Claude Code tool call in that project is then
denied, with a one-line message that names the fix. Either reinstall Secvelope and run
`secvelope hook claude --remove` in the project, or edit `.claude/settings.local.json` and delete
the hook entries whose command ends in `# secvelope-managed:v1`, plus the
`CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR` env entry if its value is `"1"` (Secvelope adds it only
when it is absent). Then restart the Claude Code session.

**Moved, renamed or copied the project folder?** Secvelope's state records the folder it was set
up in, so after a move every command and every agent call in the new place is denied with
`SECVELOPE_PROJECT_MOVED`, which names both folders. If you moved or renamed the folder yourself,
run `secvelope relocate` in its new place: it rebinds the state to the folder, re-pins the Claude
Code hooks and stops the service that ran for the old folder. A copy, or a project that came from
somewhere else (an archive, another machine or disk), carries the original's signed history and
signing key: move `.secvelope` out of the project and run `secvelope init` for a new history.
`secvelope relocate` refuses a copy whose original it can still see, and `secvelope verify` checks the
signed history from either folder. `secvelope relocate` does not yet move the Claude Code task-folder
grant that `secvelope init` wrote for the old folder (see [Claude Code](#claude-code)), so calls into
the new task folder are denied until you replace that line in `.secvelope/policy.json` and run
`secvelope policy accept`.

**Upgraded or reinstalled the CLI?** The local service reports the build it runs. The next checked
tool call, or `secvelope init`, replaces a service started by a different build once that service has
been up for 2 seconds; a call inside those 2 seconds is denied with a recoverable
`SECVELOPE_SERVICE_BUILD_BUSY` and succeeds on retry. `secvelope status` shows the service's build and
whether it matches the CLI. Going back to an older CLI is not supported: state has no migrations,
and a CLI built before this check cannot read the runtime file a newer service writes, so it denies
calls until that service stops (after 30 idle minutes, or `secvelope stop` run with the newer CLI).

### Kernel tier: `secvelope run` (Preview)

`secvelope run` is a preview. Known limits: no network inside the run; only node, npm,
python3 and sh start; every run stops after 30 seconds, and a run whose output passes 2 MiB is
killed; a run cannot delete or rename files, and a project file runs only through one of those
interpreters, never directly; new files can be created only in a folder that `allowCreate`
grants; under the `claude-code` and `owasp-baseline` templates a project with more than roughly
a dozen top-level files and folders refuses with `KERNEL_MOUNT_LIMIT` (the exact number depends
on path lengths; see [docs/kernel.md](docs/kernel.md#the-mount-budget)); symbolic links that
point outside the project refuse launch (the refusal names the link and its target, or the
runtime's own mount error); always check the
test count in the output, because a run can report success after running zero tests. When
the workload's output shows file accesses the sandbox refused, the summary line counts them
(see below), so an `exit 0` that did nothing is flagged rather than shown as a plain success.
Every human-mode run starts with a one-line notice on stderr saying so (`--json` output is
unchanged). Content guardrails are a hook control: they read an agent's tool-call input, which the kernel never sees, so a policy with them (every shipped template) launches, and `secvelope run` says on stderr, in its run report (`notApplied`) and in its summary line that they are not applied inside the run.

`secvelope run` launches selected workloads under Linux kernel filesystem restrictions.
Kernel availability is checked at launch; an unavailable or unsupported boundary
refuses execution. There is no unrestricted fallback.
`secvelope run` confines the commands you start with it; the agent itself is
**not kernel-confined**: both coding templates deny its shell the `secvelope` command, so its
tool calls go through the tool-call gate only.

On macOS the workload runs inside a Linux VM. This does not isolate native macOS
processes outside that launch. The current kernel profile accepts named Node,
Python, npm and shell runtimes, denies network egress by default, and grants existing file
leaves. Symbolic links inside the project are followed; a link that points outside the
project, a mount crossing, an unsupported file type and unsupported policy shapes refuse
launch. A hard-linked file is withheld under every name (and refused inside a
creation-granted subtree). Use a
private workspace that is not being concurrently modified. Kernel observations
are separate from signed tool-decision receipts and retain `qualified:false`
until the [release qualification criteria](docs/qualification.md) are met. The CLI also includes a local
authenticated control plane, signed tool-decision receipts, and an upload-only
connection to the Sentinel control plane.

The kernel backend requires Colima on macOS or Docker on Linux. `secvelope setup`
prepares the owned runtime; `secvelope doctor` checks the actual kernel. Inside a
project, initialize the local control plane and choose enforcement explicitly:

```sh
secvelope setup
secvelope init
secvelope enforce
secvelope status
secvelope run -- node -e "console.log(require('fs').readFileSync('README.md','utf8'))"
secvelope run -- node -e "require('fs').readFileSync('.env')"
```

Before first use, `secvelope setup` downloads a Colima Linux VM on macOS (2 CPUs, 4 GiB memory,
20 GB disk) and three container images, each pulled by the digest this release pins (see
[docs/kernel.md](docs/kernel.md#pinned-images)). This can take a long time on a slow connection.

`secvelope status` prints a short human view: mode, policy file, service, connection,
and one line per tier. Tier 1 is the tool-call gate, with whether any agent hook is
wired. Tier 2 is the kernel, which status does not observe; `secvelope doctor` checks
it. The last line of the view is the next command. `--json` prints the machine shape,
which now includes `agentHooks`.

Every `secvelope run` ends with one summary line on stderr, for example:

```
secvelope: tier 2 kernel restricted (Landlock ABI 4, not release-qualified) · mode enforce · policy local a92d0f8b · kernel 5 project rules, new files only in drafts, no refused file access in the output · incomplete coverage · exit 0 · macOS host processes not confined · run 0faad3de767971d9d8ca9e48c6f1fd0b · events .secvelope/runs/0faad3de767971d9d8ca9e48c6f1fd0b.ndjson
```

When the workload hit file accesses the sandbox refused, it may print permission errors. The summary counts matching output lines.
Other permission failures can produce the same hints. A yellow `exit 0` means you should check what actually ran.

```
secvelope: … · exit 0 · 14 permission error hints in workload output (first: /workspace/node_modules) — check the output; a test runner may have run nothing · …
```

With no matching output, the line reads `no refused file access in the output · incomplete coverage`. Landlock itself writes no
denial record, so the count is **inferred from the workload's own output**: each stdout or
stderr line that reports `EACCES`, `EPERM`, `EROFS`, "Permission denied", "Operation not
permitted" or "Read-only file system" counts once (the report stores it as
`denials: {count, first, signal: "workload-output", complete: false}`). A workload that
swallows the error prints nothing and is not counted; `ENOENT` is never counted, because the
sandbox does not hide paths that way and an ordinary missing file prints the same text.

The full report is always written to `.secvelope/runs/<runId>.json`, including for a launch that
was refused (by the kernel, or before it, for example `E_AUDIT_MODE` when the policy is not in
enforce mode): that report carries `refused: {code, message, next}` instead of an exit code, and
`secvelope runs` lists it as `refused (CODE)`.

**Compatibility:** `secvelope run --json` prints that report as the single
`{"secvelope":…}` stderr line in place of the summary. That line was the default before
this change, so scripts that parsed it must add `--json` or read the report file. Color
is used only on a terminal and never when `NO_COLOR` is set. `secvelope status` likewise
prints the human view by default; scripts that parsed it must add `--json`.

On macOS the project must live under your home directory: the owned Colima runtime
shares only `$HOME`, and `secvelope run` refuses a project elsewhere (an external disk,
`/tmp`) with `KERNEL_SHARED_HOME_PROJECT_REQUIRED` and names the project path and your home
directory. Symbolic links inside the project are followed; a link that points outside the
project (or is an absolute host path) is refused with `KERNEL_SYMLINK_OUTSIDE_PROJECT` naming the
link and its target; a mount crossing (`KERNEL_MOUNT_CROSSING_UNSUPPORTED`) or a file type the
kernel cannot bind, such as a socket (`KERNEL_TOPOLOGY_UNSUPPORTED`), names the path; a command other than node, npm, python3 or sh names the command; a stopped runtime
says which Colima profile to start; and a launch the container runtime rejected before the
kernel launcher ran (for example too many writable files for its mount label limit) quotes
the runtime's own error with a next step that fixes it. Every refusal is one
JSON line on stderr of the form `{"error": CODE, "message": sentence, "next": step}`,
and exits 1. Usage errors name the option and its correct form, for example
`--project must follow the command: secvelope init --project DIR`.

Rather than building an ordinary `README.md` and a synthetic `.env` fixture by hand to check that
the example above actually behaves as described, run `secvelope test` (see "Self-test" below): it
runs the same allow/deny shape as synthetic probes and reports each one honestly. The default
policy is `.secvelope/policy.json`; review its explicit read/write grants for your workload. `init`
is idempotent and keeps policy/history. It starts an authenticated loopback service; `secvelope
stop` shuts down that owned service. The service also exits on its own after 30 minutes without a
request, and the next hook call or `secvelope check` starts it again; `SECVELOPE_SERVE_IDLE_MS`
(1000-86400000 ms) changes that wait, and no value turns it off.

Ordinary faults no longer stop the gate. A clock that steps back across midnight keeps recording
(the receipt's commit time is clamped to the newest record's, and its `occurredAt` keeps the
caller's clock). A write that fails part way, for example on a full disk, removes only the bytes or
file it added. A service, policy or receipt lock whose process is proven gone is reclaimed; a lock
Secvelope cannot prove abandoned is never broken, and its message names the file to remove. A
receipt line torn by a kill or a power loss, and a full disk during a new store's very first
commit, still require recovery, and there is no repair command yet (see
[KNOWN-ISSUES.md](KNOWN-ISSUES.md)). Damaged private state is never silently reset.

</details>

<details>
<summary>Self-test, review and live observation</summary>

## Self-test

`secvelope test [--project DIR] [--skip-kernel] [--json]` is a report card for both tiers, built
entirely from the policy already on disk — it needs no example project and no manual fixture. The
sample below is a real run right after `secvelope init` in a fresh git project with a `.claude/`
folder, on a Mac with the kernel runtime prepared (`secvelope setup`):

```
$ secvelope test
Secvelope self-test · mode enforce · session secvelope-self-test-ada54eda9477dedf
Tier 1 · tool-call gate (the running local service, checked against the policy on disk)
  PASS  Read README.md  allowed
  PASS  Read .env       denied  PATH_READDENY  dataAccess.readDeny[0] "**/.env"  R-readDeny-9e5fedb0  claude sees: secvelope denied Read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-9e5fedb037bb1d0ae9530a2980d96eb5, /dataAccess/readDeny/0, receipt f98b1d90). This is final; tell the user.
  PASS  Bash rm -rf /   denied  BASH_DENY  toolActions.bash.deny[0] "rm -*r* /*"  R-bashDeny-d6ebf528  claude sees: secvelope denied Bash `rm -rf /`: destructive commands need a human (BASH_DENY, rule R-bashDeny-d6ebf52814c641b0bb3c1f2ff428f86f, /toolActions/bash/deny/0, receipt 161e4091). This is final; tell the user.
  PASS  hook wired      wired: .claude/settings.local.json
  PASS  hook answers    deny → exit 2, allow → exit 0 (70 ms) via the installed hook command
  tier 1 requested · not yet loaded (confirmed on your next claude session)
Tier 2 · kernel (Landlock in a container, qualified:false)
  PASS  this project    launched in this project: read README.md; .env refused (EACCES)
  PASS  canary read allowed.txt   read
  PASS  canary read .env          blocked (EACCES)
  Kernel results apply to commands started with secvelope run. A Claude Code session goes through the tool-call gate (tier 1), not kernel confinement.
secvelope test: PASS · gate 3/3 · hook pass, answers · kernel 2/2, this project launched
```

- **Tier 1** runs three synthetic tool-call probes (`Read README.md`, `Read .env`, `Bash rm -rf /`)
  through the running gate service — none of these probes actually reads a file in `<project>`. Each
  deny line's `claude sees:` clause is the exact sentence the Claude Code hook itself would print for
  that call. It also runs two synthetic hook calls, whether or not a Claude Code hook is wired, and
  says which path answered them: `via the installed hook command` only when the installed PreToolUse
  command is byte-identical to what `secvelope hook claude` writes for this project (run through
  `/bin/sh` in `secvelope test`'s own environment); otherwise `via this CLI's gate handler`. An
  installed command that differs is never executed and fails the check with the fix
  (`secvelope hook claude`): `installed hook is stale (pinned node <old> ≠ <new>) — not run` when
  only its pinned node or bin path changed, `installed hook modified — not run` for any other
  difference. `NODE_OPTIONS` or `NODE_PATH` in the `env` block of `.claude/settings.local.json` or
  `.claude/settings.json` fails hook answers too: Claude Code passes that block to the hook's node,
  and `secvelope test` does not reproduce it.
- `hook wired` reads both project settings files. A hook only in `.claude/settings.json` is reported
  `wired in .claude/settings.json (not managed by secvelope hook claude)`, with whether it is
  byte-identical to what `secvelope hook claude` writes. `"disableAllHooks": true` in either file
  fails the check (`disableAllHooks is set in <file>; Claude Code runs no hooks`). User and
  managed settings are not read.
- The `tier 1` line is the one place the card says whether Claude Code will load, has loaded, or has
  been seen using the hook: `requested` (wired, no session start recorded yet), `loaded at <time>`
  (a Claude Code session start was recorded in `.secvelope/agent-hooks.json`), `observed` (a live,
  non-self-test gate decision exists; see "Reviewing runs"), `stale` (a re-pinned hook, see above),
  or `not wired` with the fix (including `hooks disabled in <file>`). Anything past `not wired` needs
  a hook that is wired right now: after `secvelope hook claude --remove`, or with a malformed,
  missing or changed entry, an earlier load is shown only as `last loaded <time>` (in `--json`,
  `hooks.state.lastLoadedAt` and `lastLiveAt`; `hooks.answers.observed` is set only while the state
  is `observed`). What the card could not read is never reported as absent: an unreadable gate
  history reads `gate history unavailable (<code>), live decisions not checked`, a long history read
  only in its newest segments reads `no live gate decision in the newest 4 segments`, and an
  unreadable `.secvelope/agent-hooks.json` reads `load record unreadable`.
- **Tier 2** first launches a tiny workload in the project itself, under the project's own policy,
  exactly as `secvelope run` would: it reads one file the policy grants and tries `.env`, and prints
  only the outcome codes (never file contents). `this project` passes only when that launch ran and
  confinement was confirmed: `launched in this project: read README.md; .env refused (EACCES)` (or
  `no .env in this project`). A launch the kernel refuses is a `FAIL` that names the refusal and its
  next step (for example a link that points outside the project, or the runtime's mount error); it never predicts that
  `secvelope run` would start. It then launches a confined canary process in a throwaway fixture
  directory, `<project>/.secvelope-selftest-<random>/`, holding two synthetic files created and
  removed for that run alone. One file must be readable by the canary, the other must be blocked
  with exactly `EACCES`. `--skip-kernel` skips this tier entirely (both checks report `skipped`).
- The exit code is 1 only when the verdict is `fail`. `unavailable` (no kernel runtime installed or
  running, or audit mode) and `not-wired` (no hook installed) are reported honestly and never fail
  the run. The last line says a plain `PASS` only when the workload launched in this project;
  otherwise it says `PASS (tool gate only; project launch not checked)` (or `tool gate and kernel
  canary only`) and ends with the next step that would check the launch.
- `--json` prints the full machine-readable report.

## Reviewing runs

`secvelope runs [--project DIR] [--json]` lists kernel runs recorded under `.secvelope/runs` and gate
sessions recorded in the signed receipt stream (Claude Code hook sessions and `secvelope check`
sessions, each labelled with its agent), newest first:

```
Kernel runs · .secvelope/runs · newest first
  2026-09-27 02:42:53Z  exit 0  cf8fb9c3b947  events not recorded here (sent elsewhere or turned off)
  2026-09-27 02:42:47Z  refused (KERNEL_SYMLINK_OUTSIDE_PROJECT)  3b1e9c0d2a47  The link ".venv/bin/python" points to "/opt/homebrew/bin/python3.12", which is outside the project; the run can only follow links that stay inside the project folder.
  2026-09-27 02:42:45Z  exit 1  7a5ea7d6576f  1 line mentions EACCES/EPERM/EROFS — file access refused by the sandbox (inferred; first: .env)
  2026-09-27 02:42:43Z  exit 0  0faad3de7679  no permission errors in output
  2026-09-27 02:41:10Z  incomplete  9d1c…       no finish recorded (interrupted or still running)
Gate sessions · signed receipts · newest first
  2026-09-27 02:44:02Z  demo-3f9a0c1d2e4b  2 decisions · 1 blocked by gate  (agent demo)
  2026-09-27 02:43:10Z  secvelope-synthetic-self-test  3 decisions · 2 blocked by gate  (self-test)
Show one: secvelope runs show <run id prefix | session id>
```

`secvelope runs show <run id prefix | session id> [--project DIR] [--json]` shows one in full: a
kernel run's ruleset, redacted output and finish status, or a gate session's decision-by-decision
list.

Landlock never reports what it denies — there is no deny log to read. Every "blocked by kernel"
line shown for a kernel run is **inferred** from the workload's own `EACCES`/`EPERM`/`EROFS`/
"Permission denied"/"Operation not permitted" output; it is never a complete list of what the kernel
actually blocked, and the run view says so. A run with any such line is never labelled `no
permission errors in output`, and a launch the kernel refused is listed as `refused (CODE)` with
its reason, not as an interrupted run. Gate sessions are different: they come from signed receipts that are verified before they are shown, and
each receipt records the tool name, the decision and the matching rule — never the path or the
command that was checked. The signing key is kept in the project's `.secvelope/store`, so a process
running as your user can read it: a receipt shows what the gate decided, not evidence against code
running as you ([threat model](docs/threat-model.md#known-bypasses)).

## Observe live

`secvelope observe [<run or session id prefix>] [--since DURATION|ISO] [--json]` streams, as they
happen, the calls that reach the gate and `secvelope run` events in the project: each gate decision (Claude Code hook, `secvelope check`,
SDK integrations; allowed and denied), read from the signed receipts and verified first, and each
event of a `secvelope run` workload. In a second terminal:

```
$ secvelope observe
Observing every gate decision and run in this project, from now. Ctrl-C stops.
14:47:06  python-agent  Read  DENIED  secret files are off-limits to agents (PATH_READDENY · rule R-readDeny-9e5fedb0 · matched "**/.env" · OWASP LLM01 LLM02 ASI03 · receipt c13f39ba)
14:47:06  python-agent  Bash  allowed · receipt 0a22f63a
```

An id prefix follows one gate session or one run (a run exits when it finishes); `--since 10m`
replays recent history first; `--json` prints one object per event. Receipts hold no paths or
commands and workload output text is never shown. A store that cannot be read or fails
verification stops observe with one line and exit 1. Fields and details:
[docs/observe.md](docs/observe.md).

Calls that never reach the gate are not shown: what a script does once running, an agent with no
hook and no `secvelope check`, and a call that ran without a hook answer.

</details>

<details>
<summary>Claude Code hooks and custom agents</summary>

## Claude Code

`secvelope init` detects Claude Code (a `.claude` folder, or `claude` on `PATH`) and
wires three owned hooks (PreToolUse, a SessionStart banner and a Stop session tally) into
`.claude/settings.local.json`, using `claude-default` in a fresh Claude project. The [measured numbers](docs/claude-code.md#real-sessions-and-evasion) cover the opt-in `claude-code` profile.
A new project starts in `enforce`, which blocks what the policy denies, including the false denies of ordinary shell commands the calibration numbers above count; `secvelope init --mode audit` starts a new project in audit instead, as a trial. An existing project keeps its mode: an audit project stays in audit when `secvelope init` runs again without `--mode`, and init says so. Audit lets a call the policy would deny run and records it (would deny in enforce: secret-file reads, destructive commands, content-guardrail matches), and records most calls it cannot check as ran unchecked. It blocks changes to Secvelope's own controls in every mode (its state and commands, the agent's settings and hooks, the MCP config, git hooks and config, the keychain, and calls it cannot check that name them), the refusals the gate still keeps hard (malformed hook input, and integrity failures: a project or granted folder that changed, a content-guardrail integrity check), every call of a frozen policy, and every hook-side failure (no Secvelope state, a policy changed outside Secvelope, a gate that does not answer, a Bash working directory that moved).
When the numbers have changed and something was not simply allowed, a turn ends with one line, `secvelope · this session: A allowed · W would deny in enforce · U ran unchecked · B blocked · next: secvelope enforce`, from per-session counts the service keeps as it signs each receipt (the receipts stay the source of truth):

```sh
secvelope init                 # enforce by default for a new project: blocks what the policy denies
secvelope init --mode audit    # a trial: records would-denies, blocks changes to Secvelope's own controls
secvelope enforce              # shows the audit tally of the last 7 days, then turns blocking on
```

With the `claude-code` or `owasp-baseline` template, the first `secvelope init` also adds three
folders outside the project to `readAllow` and `writeAllow` in `.secvelope/policy.json`, each as
`<folder>/**`: Claude Code's task output folder for this project (under `$CLAUDE_CODE_TMPDIR` or
`/tmp`, in `claude-<uid>/`, named after the project path), the OS temp folder, the system `/tmp` (only when it is a root-owned folder with the sticky bit, reached directly or through the macOS link to `/private/tmp`), and
`~/.claude/plans` when it exists. The deny lists still apply inside them. Init skips a task or
plans folder that is a symbolic link, any folder that holds the project or your home folder or lies
inside the project, and the task folder when its per-user parent is a link, belongs to another user
or is writable by group or others. Init creates none of these folders. To opt out of one, delete
its line and run `secvelope policy accept`.
A grant never provides a working directory, a git repository or a link source: a `cd`, `pushd` or
`git -C` into a granted folder, or an `ln`, `mv`, `cp -a` or `rsync -a` whose source is in one, is
denied with `PATH_OUTSIDE_SCOPE`. A project set up before these grants existed keeps its policy;
add the lines by hand if you want them.

A denied call gets one line, on stdout as PreToolUse JSON and on stderr as plain
text, for example:

```
secvelope denied Read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-…, /dataAccess/readDeny/0, receipt 08757ed9). This is final; tell the user.
```

"This is final" means the call will not succeed on retry, rephrasing or a
different tool; the model should tell the user and stop, not try `cat`, `sed`,
a different path spelling, or a wrapped shell. A smaller set of denials are
instead recoverable — the sentence says "secvelope couldn't check …" and names a
narrower next step (a simpler command form, or reading specific files instead of
searching a subtree); see Known limits below for when that applies.

Every hook call fails closed on gate failure: a crashed or unreachable local
service, a malformed hook payload, the hook's own deadline exceeded, or state
that failed to load all deny with exit 2 (or, for SessionStart, a banner saying tier 1 did not load and
tool calls are blocked until the user runs `secvelope status`; the Stop tally never blocks). There is no
"allow because the check itself failed" path. Blocking needs enforce: in
audit (`--mode audit`), a call Secvelope cannot check runs unchecked unless it names
Secvelope's own controls. A hook call that Claude Code itself times out is
decided by Claude Code, and the tool call runs with no Secvelope decision and no
receipt ([details](docs/claude-code.md#the-fail-closed-contract)). The Claude Code hook denies
events from other agents that load Claude Code's settings hooks (Cursor does
by default), rather than letting their calls through; native adapters for
those agents are planned. `secvelope init`'s own summary
runs a synthetic `Read .env` self-test through the exact installed hook command
and checks its outcome: enforce mode must see an exit-2 deny sentence, audit
mode must see exit 0 with no output and a signed receipt for that probe;
anything else (a crash, a timeout, an unexpected exit code, a probe that never
reached the gate) prints a failure line, says tier 1 is not working, and
`secvelope init` itself exits non-zero, because a self-test whose result is
never checked cannot tell you tier 1 is actually enforcing.

Run `secvelope hook claude --remove` before uninstalling Secvelope, or before
removing the project's `.secvelope` state: it restores `.claude/settings.local.json`
to its pre-install bytes (foreign hooks, permissions and other keys are left
exactly as they were) rather than leaving a hook command that points at a
binary which is no longer there. See [Uninstall](#uninstall) for the full order,
and for what to do if Secvelope was removed before its hooks.

### Known limits

- **A content search over a folder that holds a secret is refused.** A
  directory search or recursive command is decided on the denied entries
  actually present in it (see "Directory operations are decided on what is
  actually there" below). `Grep` over `src` goes through; a search of the
  whole project is refused whenever it would read a denied entry, such as an
  unignored `.env` (Secvelope's own `.secvelope` folder is skipped through the
  `.ignore` file `secvelope init` writes in it, with or without git; `rg` also
  skips hidden entries, `grep -r` skips nothing). The hook reports this as
  recoverable — "a secret pattern could match inside it … read specific files
  instead" — not as a permanent secrets deny; search a narrower folder or read
  the files you need by name.
- **`git grep` searches the files git tracks, which Secvelope does not see.**
  In its default mode `git grep` reads only tracked files, so Secvelope does
  not walk the folder it searches: the call is refused when a deny pattern
  matches one of its words as written (`git grep TOKEN -- .env`,
  `git grep TOKEN -- '*.pem'`, `git grep TOKEN HEAD:.env`), and otherwise it
  runs. Other glob pathspecs are not expanded, so
  `git grep TOKEN -- '*.p?m'` runs. A secret git tracks is readable to it, as
  it is to `git log -p`, and that includes one the agent stages itself (next
  item). `--no-index` and `--untracked` also read files git does not track:
  each folder they search is checked like `grep -r` and refused while it holds
  a denied file. `--untracked` skips Secvelope's `.secvelope` folder through the
  `.gitignore` file `secvelope init` writes in it, unless
  `--no-exclude-standard` is given; no other ignore rule is credited, so a
  gitignored `.env` still refuses `git grep --untracked`. `--no-index` reads
  ignored files too, and so the `.secvelope` folder, which is refused in every
  mode (with `--exclude-standard` it skips that folder as `--untracked`
  does). Secvelope finds the repository as git does, from the folder git runs
  in (after `cd` or `git -C`) rather than the folder searched: a `.git`
  folder, or a folder that is a bare repository, counts when it holds
  `objects` and `refs` folders and a `HEAD` that names a ref or a commit, a
  `.git` file when it starts with `gitdir: ` (git fails when it names no such
  folder), and any other `.git`, such as an empty folder, is passed over.
  Where git finds none, `git grep` fails unless git's `grep.fallbackToNoIndex`
  setting makes it search like `--no-index`, so there it is checked that way,
  also over a folder that is a repository of its own
  (`git grep TOKEN -- keys`). A repository whose config declares a format some
  git release refuses does not count (one counts with no
  `core.repositoryformatversion`, with version 0 and no extension but
  `partialClone`, `worktreeConfig` and `preciousObjects`, or with version 1
  and those and `objectFormat`): git ignores it and, run there or below, also
  with `--no-index`, searches the whole folder where it found it, which is
  then checked like `--no-index`; so is a reftable or relative-worktree
  repository, which git 2.39 (`xcrun git`) ignores. Links inside `.git` are
  read as git reads them; a `.git` that is itself a link is not followed, and
  its folder is checked like `--no-index`. Secvelope reads these as they are
  when the call is made, so a change an earlier command of the same call makes
  to them (a `git init`, or a `HEAD` or `config` it writes) is not seen. A
  repository git declines to use (another user's, outside `safe.directory`, or
  above a `GIT_CEILING_DIRECTORIES` entry) still counts as one. A word before
  `--` that git may read as a revision (`git grep TOKEN src`,
  `git grep TOKEN HEAD`) is refused as recoverable, since a revision's files
  are history Secvelope cannot see: put paths after `--`. `-O` and
  `--open-files-in-pager` run a program and are refused, and so are `--cached`
  and options Secvelope does not list. In audit, like every refusal, these run
  unchecked unless they name Secvelope's own controls.
- **An agent can stage a secret with `git add` and read it through git.**
  Under either shipped template, enforce mode included, the `git add` forms
  that stage a whole folder are allowed: Secvelope checks the words of a
  `git add` as paths and does not look inside the folders it stages, so only
  a word a deny pattern matches is refused (`git add .env`). `git add -A`,
  `git add .`, `git add --all`, `git add -- .`, `git add <folder>`,
  `git add ':/'` and `git add -N .` stage an untracked secret such as `.env`,
  and `git add -f`, `git add -Af` and `git add --force --all` an ignored one;
  outside any repository the agent can run `git init` first. After that
  `git grep` and `git diff --cached` print the secret (after `git add -N .`,
  `git grep` and `git diff`), and once `git commit`, also allowed, records
  it, `git log -p` and `git show HEAD` print it too. Keep secrets outside the
  project tree and review `git status` before you commit; enforce mode does
  not stop this path (KNOWN-ISSUES.md, DEV-21).
- **Large folders.** A directory search or recursive command over more than
  100,000 entries in one folder, or 200,000 across the folders of one call, is
  refused with `PATH_INDEX_LIMIT`, also recoverable: narrow the call with a
  file glob such as `*.ts` (Grep's `glob`, `rg -g`), with `--exclude-dir` for
  `grep -r`, or to a subfolder.
- **`cd` inside a session moves the Bash tool's working directory** for every
  call after it (Claude Code keeps that state across the session), and Secvelope
  never trusts a payload's own `cwd` as authority for a path. Secvelope sets
  `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1` on install so Claude Code resets
  that cwd to the project root after each command, closing the gap at the
  source — unless the project's settings already set that variable to something
  else, in which case Secvelope leaves the existing value alone (with a
  warning) rather than overriding a choice you made on purpose. Without it, a
  command whose cwd only moved within the project gets a recoverable "couldn't
  check this command" refusal (run it from the project root, or pass an
  absolute path); a cwd that moved outside the project is a final deny.
- **Git worktrees and subfolders are not enrolled on their own.** A new git
  worktree or a fresh clone has no hook and no `.secvelope` state, so a Claude
  Code session started there is not checked, and nothing warns about it. Run
  `secvelope init` in each worktree. A Bash call from a worktree under
  `.claude/worktrees` gets the recoverable cwd refusal above, and `secvelope
  init` in a subfolder creates a second, separate enrollment rather than using
  the project's. See [KNOWN-ISSUES.md](KNOWN-ISSUES.md).
- **The pinned hook interpreter.** The installed hook command line pins one
  Node binary rather than reading `PATH` at call time, so the hook keeps
  working across `brew upgrade`, `nvm`/`fnm`/`volta`/`asdf` switches and the
  like. `secvelope hook claude` prefers a stable (Node 22.14+) binary found on the
  invoking `PATH` (skipping version-manager directories), then a fixed set of
  common install locations, preferring whichever major matches the Node
  running Secvelope itself; if none qualifies, it pins the exact binary running
  Secvelope at install time and warns. Re-run `secvelope init` (or `secvelope hook
  claude`) after that binary moves.
- **SIGUSR1 and the receipt signing key.** On Node 22.14 and later the local
  service, which holds the receipt signing key, runs with Node's
  `--disable-sigusr1` (so do the gate helpers the CLI starts), so SIGUSR1 does
  not open the Node inspector in it; on older Node the flag is not available,
  and the gate's SIGUSR1 command checks for `kill`, `pkill` and `killall`
  are the only layer.
- **`plan mode` and other host-side confirmations are not observed here.**
  Secvelope's hook only ever answers Claude Code's own PreToolUse and
  SessionStart events; it does not know about, and cannot enforce, decisions
  the host makes before or instead of calling a tool.

See [docs/claude-code.md](docs/claude-code.md) for the full hook shape, the
fail-closed contract, the self-test, the pinned interpreter and the template corpus.

## Any agent

Any other agent uses one generic contract: before each tool call it pipes the
call as JSON to `secvelope check` and runs the call only on exit 0. The project's
local gate evaluates it with the same policy and signed receipts as the Claude
Code hook; a deny is exit 2 with one sentence on stderr (`--json` adds a
decision object on stdout), and any failure to check is a deny too.

```sh
echo '{"tool":"read","path":".env"}' | secvelope check
# secvelope denied read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-…, receipt …). This is final; tell the user.
secvelope runs     # gate sessions in the receipts, labelled with their agent
```

Kinds: `shell`, `read`, `write`, `edit`, `search`, `list`, `fetch`, `mcp`. This
is a cooperative gate: it sees only the calls an agent routes through it.
Runnable Python, Node and shell executors are in [examples/](examples/). The
[Codex hook](docs/agent-launch.md#connect-codex) routes supported calls through `secvelope check`.
For Cursor and other clients, use a trusted executor. See [docs/any-agent.md](docs/any-agent.md).
OpenAI Agents SDK: [examples/openai-agents/](examples/openai-agents/) sends its function tools, and MCP servers given its guardrail, through `secvelope check`; hosted tools and handoffs to unwrapped agents are not checked. Containers and Kubernetes: run `secvelope init --for-image` while the image is built and ship the whole project `.secvelope`; the recipe, a Job manifest (non-root, read-only root filesystem) and how to copy the receipts out for `secvelope verify` are in [docs/kubernetes.md](docs/kubernetes.md) and [examples/kubernetes/](examples/kubernetes/).

</details>

<details>
<summary>OWASP mapping, Sentinel, evidence and event streams</summary>

## Standards: OWASP Top 10 mapping

For Claude Code tool calls, Secvelope's default policy is mapped to the OWASP Top 10 for Agentic
Applications (2026) and the OWASP Top 10 for LLM Applications (2025 edition; mapping to the 2026
edition is pending). It denies a listed set of high-risk actions and limits what a hijacked agent can
do. Its content guardrails check tool inputs, not tool outputs, so it does not stop prompt injection in what the agent reads, and the hook can be bypassed.

```sh
secvelope init --template owasp-baseline   # or claude-default for Claude Code
secvelope policy explain                   # the 20-risk card for this project's policy
secvelope policy test                      # sends the shipped probes to this project's gate
```

- `secvelope init` and `secvelope status` name the installed policy and its mapping, for example
  `policy   claude-code@2 · mapped to OWASP Top 10 (Agentic 2026, LLM 2025) · secvelope policy explain`.
- `secvelope policy explain` prints each risk's level (`limits-impact`, `limits-impact-narrow`,
  `not-addressed`, `out-of-scope`) and its one-sentence limit. An edited policy is checked rule by
  rule; a missing mapped rule is named and lowers the level of the risks it serves, never raises it.
- `secvelope policy test` checks each claimed risk with at least two attack probes and one benign
  control through the project's own gate, prints `attack N/N denied · benign M/M allowed` per risk,
  exits non-zero if a claim fails, and writes a report under `.secvelope/reports/` whose receipts
  `secvelope verify` covers.
- A deny line names the OWASP risks of the matched rule, for example
  `(BASH_DENY, rule R-bashDeny-…, /toolActions/bash/deny/13, OWASP ASI02 ASI08 LLM06, receipt 1a2b3c4d)`.
- `owasp-baseline` adds listed denies (agent-folder and local instruction-file writes, publishing,
  data-sending HTTP to https URLs, private and metadata addresses, off-registry installs, persistence)
  and denies tools not on the allow-list; root `CLAUDE.md` and `AGENTS.md` stay editable. `init`
  allows the MCP servers already configured in `.mcp.json`. Plain-http calls to your own dev server
  on `localhost` are not denied.

This is a mapping, not a certification. See [docs/standards.md](docs/standards.md) for the table for
each template, the rule groups, and what is not claimed. OWASP risk names are used under CC BY-SA 4.0.

## Connect to the Sentinel control plane

```sh
printf '%s' "$AGENT_CREDENTIAL" | secvelope connect --url https://control.example.com --tenant demo --agent demo-agent --token-stdin
secvelope status
secvelope disconnect
```

The connection is upload-only. `connect` checks `/v1/health`, sends one `connected` lifecycle event to
the control plane's audit endpoint (`POST /v1/audit`) and saves the connection only after that event is
committed: the agent credential goes to the macOS Keychain (service `secvelope.remote.<projectHash12>`,
macOS only in this version) and `.secvelope/remote.json` (mode 0600) keeps no credential. A first connect,
and a connect that replaces the saved connection with another URL, tenant or agent, run only for a person
at a terminal (see "Loosening needs a person at a terminal"); reconnecting to the same control plane with
a new credential does not ask. The local policy keeps deciding every
call: `secvelope run` no longer fetches a fresh authenticated policy at launch, and nothing is
downloaded. Use an agent credential, which may only send audit events; a `sok_` tenant key is refused.
Uploads carry decisions, tool names, session ids, rule ids, reason codes, hash prefixes and the developer,
device and project labels (`--developer`, `--device`, `--project-label`), never tool arguments, commands,
paths, URLs, file contents, reason text or input digests. Labels are 1-32 letters, digits, `.`, `_` or
`-`; ones not given are asked on the terminal, defaulting to a random `dev-` alias and short hashes of the
host name and project folder, never the path. Labels are self-reported.

`secvelope status` shows `connected <host> · <N> pending · last upload <age> · parked <K>`: N counts
decisions not yet acknowledged by the control plane, K the events it refused for good
(`.secvelope/upload/parked.jsonl`). `secvelope sync` uploads now. A Claude Code session start and each turn
end (the Stop hook) also start `secvelope sync --quiet` in the background, and the local service starts
one at most once a minute while events are pending; none of them waits for the network, and a tool call
is never held for an upload. An MCP call that both the hook and the gateway (`secvelope mcp protect`)
checked is uploaded once: receipts with the same input digest within 5 seconds are paired on this
machine, and the digest is not sent. `secvelope disconnect` (a person at a terminal only) sends a
`disconnected` event, then removes `.secvelope/remote.json` and the Keychain item; `secvelope remove` does
the same with a `removed` event.

## Evidence and scope

`secvelope verify` verifies the local signed **tool-decision** stream, every
segment in order, and reports `segmentCount`; `secvelope status` re-verifies only
the latest segment's records plus every seal's signature and linkage. Its
`receiptVerification` object says so (`scope: "latest-segment"`): the stream
total is attested by the latest seal, not re-verified. `secvelope verify` also
prints a `cut` (stream tip and total); keep it and pass it back with
`--expected-cut FILE` to detect removal of the newest segments. The file must
be that exact `cut` object (or the whole output of a *successful* `secvelope verify --json`,
which carries it under `cut`). A failed verification never prints a `cut`: it reports the
store's current tip as `observedCut`, and a failed run's output is refused as a cut, so a
rolled-back store cannot be turned into a trusted one by feeding its own output back. Anything else, including a file whose contents are
JSON `null`, `false`, `0` or `""`, is refused with `RECEIPT_CUT_INVALID` before
any verification runs, never treated as "no cut given" or as a pass.
`--expected-cut` is extension semantics, not exact-tip equality: it passes as
long as the position it names still holds the same record, even after the
stream has legitimately grown past it (`cutRelation: "extends"`), and fails,
naming the segment, only when that position no longer exists (rollback) or now
holds a different record (fork/rewrite). The stream
rolls into a new signed segment before any per-segment cap (up to 65,535
segments; memory and start-up cost grow with the stream, see
[docs/receipts.md](docs/receipts.md#limits)). It does not verify kernel-run
reports or prove execution. Kernel observations are written to
`.secvelope/runs/` with the runtime image identity, launcher/source hashes, actual
ABI, policy hash, ruleset fingerprint, exit status and stated limitations. A local
source build is not release provenance. Public receipt verification retains the
HMAC and independent completeness distinctions documented in
[receipts](docs/receipts.md).

See [kernel setup and boundaries](docs/kernel.md) for prerequisites, supported
policy controls, and the direct system-call acceptance tests.

The kernel enforces the supported filesystem grants for the launched process
tree; the container profile blocks networking. Tool names, content checks and
subprocess classifications belong to the separate tool-call gate and are not
claimed as syscall command-name filtering. Native hook/MCP host enrollment and
arbitrary interpreter compatibility remain separate integration work.

## Events stream

`secvelope run` writes one newline-delimited JSON event per line so an operator can watch a confined run while it happens.
By default the stream goes to `.secvelope/runs/<runId>.ndjson`; `--events -` sends it to stderr, `--events otlp:URL` posts
each event to that URL as a one-element JSON array (not yet the OTLP log format, and the response status is not
checked; the first request that errors or times out turns the sink off for the rest of the run; see
[KNOWN-ISSUES.md](KNOWN-ISSUES.md)), and `--no-events` turns it off. On a run that reaches its plan, the first event is
`kernel.ruleset`: the rules Secvelope asked the kernel to enforce, written before launch, so it always carries `confirmed: false`
and is never a confirmation, with `deniedPathsObservable: false` because Landlock does not report what it denied; the stream
never invents denial events. Each `workload.*` record carries at most 4096 bytes of already-redacted text. A longer line is redacted
whole and then split, not truncated, and a record boundary never falls inside a recognised secret. A private key in a
recognised form (a PEM, OpenSSH or PGP armoured key, an `openssl -text` dump or `asn1parse` structure, a GnuTLS
`certtool -k` dump, or a base64-encoded PEM block) is masked token by token wherever it appears in a line; the key formats
listed below are not recognised. A `BEGIN … PRIVATE KEY` marker (PKCS#1, SEC1, PKCS#8, encrypted PKCS#8, OpenSSH, or a
`PGP PRIVATE KEY BLOCK`) is found anywhere in a line, also when it is coloured by ANSI sequences or written with escapes such as `\n`, `\u000a` or `\/`, and
is replaced by `[REDACTED-PEM]`. From there to the matching END marker every run of 16 or more base64, base64url or hex
characters (key body lines, a `DEK-Info` IV) and every run of four or more colon-separated hex bytes becomes `[REDACTED]`,
and so does a short last body line. Key mode also starts at an `openssl rsa|pkey|ec -text` header (`Private-Key: (`,
`privateExponent:`, `prime1:`, `coefficient:`, `priv:`, the ML-DSA/ML-KEM `seed:` and `dk:`, the DH `private-key:` and the
like, with or without `-noout`), at a GnuTLS `certtool -k` header (`private exponent:`, `private key:`, `exp1:`, `exp2:`)
and at an `openssl asn1parse` private-key structure, found anywhere in a line, also when a JSON logger, `journalctl -o json`,
`cat -A` or a repr wraps the line, and for `Private-Key:` and the asn1parse structure also when a logger writes a field
after the message (winston's `format.simple()`, a Python logging suffix); it then ends after four lines in a row with no key
material to mask (a digest, commit hash or dashed trace id is not key material). A base64 token that encodes a PEM
block (the `tls.key` value of `kubectl get secret -o yaml` or `-o json`, `base64 key.pem`) is masked whole, and so are the wrapped lines after it. Everything else is emitted unchanged: prefixes
such as `cat -n` numbers, `grep` paths, timestamps and compose names, colours, quotes, public fields such as
`publicExponent`, and ordinary words. No line is withheld because of a key, so a merely mentioned marker costs only the long
tokens that follow it. Key mode started by a BEGIN marker ends with one `[REDACTED-PEM: key mode ended at 16 KiB]` note once
16 KiB of key material has been masked; host names, ids, digests and padding in a logger's envelope do not count toward
that, so a large key logged line by line is masked to its END. An openssl dump and a base64-encoded key have no such cap:
every private number and every wrapped line is masked to its end whatever the key's size (an RSA-16384 dump, a wrapped
`base64` of a certificate chain and its key). Every BEGIN marker, dump header and encoded BEGIN starts key mode afresh, so
keys printed one after another (a shell loop over `openssl rsa -text`) never share a budget. Any key mode ends after
256 KiB of text from its last start with a `[REDACTED-PEM: key mode ended at 256 KiB]` note. Masking holds across writes,
so a key cannot leak because its output arrived in pieces. Certificates in PEM form are public and are not masked (a
base64-encoded one is). A secret-shaped run longer than the buffering window (4608 bytes) is withheld as `[REDACTED]`.
Redaction is pattern-based and best effort: an unlabelled high-entropy string is not recognised, labelled forms are recognised only when the key name ends in a
keyword such as `token`, `secret`, `password` or `api_key` (`AWS_SECRET_ACCESS_KEY=` and bare `ghp_` tokens are not), a secret split across
two lines is caught only for private keys, and these key formats are not recognised: hex dumps of a key file (`xxd`,
`hexdump -C`), the hex-dump rows of `openssl asn1parse -dump`, `openssl asn1parse -strparse` of the inner private value
of a key other than RSA or EC (Ed25519, X25519, Ed448, X448, DSA, DH, ML-DSA, ML-KEM), PuTTY `.ppk` files, SSH2
(`---- BEGIN SSH2 …`) keys, JWK and other JSON key members (`d`, `p`, `q`, `dp`, `dq`, `qi`), raw base64 keys such as a
WireGuard `PrivateKey =` line or an age secret key, a GnuTLS `certtool -k` dump behind a logger that appends a field of
its own to each line, an `openssl pkey -text` dump whose header names no key size (Ed25519, X25519, Ed448, X448, ML-DSA,
ML-KEM, SLH-DSA) behind a logger that appends a field starting with a letter or digit (a tab and a number, say), and a
key dump re-wrapped at a fixed width (`sed -n l`, `fold`). The terminal still receives the workload's raw output.

Unless the run is interrupted, its stream ends with `run.finished`. For a run the kernel confirmed, it carries the exit code and signal, the kernel block
with `kernel.restricted: true` and its caveats, and `denials`: the count of refused file accesses inferred from the workload's
own stdout and stderr lines, the same count the saved report, `secvelope runs` and the `finished` line of `secvelope observe`
show. It is read from workload text, not from a kernel audit feed: a workload that swallows the error is not counted, and one
that prints a matching line is. A launch refused after the stream started ends it with a `run.finished` that carries
`refused.code`, with `exitCode` and `signal` both `null` and no kernel block, so nothing was confirmed. A launch refused
before its plan (for example `KERNEL_NAMED_RUNTIME_REQUIRED`) writes a stream whose only event is that `run.finished`, and a
refusal before the stream is opened (`E_AUDIT_MODE`) writes no stream; its
report under `.secvelope/runs` still records it. A sink that cannot be written never changes the workload's stdout or exit
code.

</details>

<details>
<summary>Policy changes, file access and path patterns</summary>

## Changing the policy

The gate checks every call against `.secvelope/policy.json` only while that file is the one the
secvelope CLI last wrote or a person accepted. `secvelope init`, `secvelope enforce` and
`secvelope init --mode` record the SHA-256 of the policy file they write in
`.secvelope/policy-accepted.json` (mode 0600, with a copy of the accepted policy). Before each
decision the local service compares the file on disk with that record. When they differ, or the
record is missing or unreadable, every call is denied with `POLICY_CHANGED_OUTSIDE_SECVELOPE`, and
`secvelope enforce` refuses to rewrite the file.

To change the policy, edit `.secvelope/policy.json`, run `secvelope policy check`, then run `secvelope policy accept` yourself in a terminal.
It shows the settings and rules that changed, asks for the phrase it prints, and records the current file; calls are checked against it from then on:

```text
$ secvelope policy accept
.secvelope/policy.json changed since it was recorded (sha256 bf4e452f3d72 -> f1cf1cc3e9ed):
  dataAccess.readDeny: removed 1: "**/.env"
! secvelope policy accept loosens this project's policy.
started by: -zsh (process 81234) <- login (process 81233) <- Terminal (process 81230) <- launchd (process 1)
close this window if you did not just run this
type "loosen 4821" and press Enter to continue (anything else cancels): loosen 4821
accepted: sha256 f1cf1cc3e9ed is now the recorded policy; the gate checks calls against it again.
```
`secvelope policy accept` runs only for a person at a terminal (`E_LOOSEN_NEEDS_HUMAN`, below), and both templates deny the agent's tools the `secvelope` command
and the forms that start it through `node` or a package runner listed in the CHANGELOG (`npx`,
`npm exec`, `npm x`, `pnpm`, `pnpm dlx`, `pnpm exec`, `yarn`, `yarn dlx`, `yarn exec`, `bunx`,
`bun x`). Those are command patterns: a form not on the list, or a script that starts the CLI,
is not matched.
The record is not signed, and a program the agent runs as you can still rewrite both files. The
kernel tier does not cover that program: the programs the agent starts run outside `secvelope run`
(both templates deny the agent's tools the `secvelope` command), and `secvelope run` itself does not
check the accepted record.

### Loosening needs a person at a terminal

The commands that loosen the policy are `secvelope policy accept`, `secvelope allow`, `secvelope hook claude --remove`,
`secvelope disconnect`, `secvelope connect` the first time or to another control plane, tenant or agent,
and `secvelope init --mode audit` on a project that already has `.secvelope`.
Each runs only when all of these hold; otherwise it exits 3 with `E_LOOSEN_NEEDS_HUMAN`, an `x`
line and a `next:` line (one JSON object on stderr with `--json`), and changes nothing:

1. stdin and stdout are terminals;
2. the environment holds no coding-agent marker: `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`,
   `CLAUDE_CODE_SESSION_ID`, `AI_AGENT`, `CURSOR_AGENT`, `GEMINI_CLI`, or a
   `CODEX_` variable other than `CODEX_HOME` (the one list is `AGENT_ENV` in
   `packages/cli/lib/presence.cjs`; it also holds Cursor's `CURSOR_TRACE_ID`, which check 4 reads);
3. no process that started the command, up to 64 levels up, is a coding agent: an executable whose
   name has `claude`, `cursor`, `codex`, `gemini`, `aider`, `opencode` or `windsurf` as its first word
   (`claude`, `cursor-agent`, `codex-aarch64-apple-darwin`), other than an editor's own process from
   check 4 (the Cursor and Windsurf apps and their helpers), or node or python running an agent's
   package (read with `/bin/ps` on macOS and from `/proc` on Linux; a tree that cannot be read is
   refused);
4. it is not an editor's own terminal panel, where the editor's coding agent also runs commands, so
   Secvelope cannot tell you from the agent there. The environment holds none of `CURSOR_TRACE_ID`
   (Cursor), `TERM_PROGRAM=vscode` (VS Code and the editors built on it) or a `TERMINAL_EMULATOR` value
   starting with `JetBrains` (the JetBrains IDEs), and no process that started the command is an
   editor's own: on macOS, a helper process of VS Code (named `Code Helper` and the like; one of them
   hosts its terminals), of its Insiders and OSS builds (`Code - Insiders Helper`, `Code - OSS Helper`),
   of VSCodium, Cursor or Windsurf (`VSCodium Helper`, `Cursor Helper`, `Windsurf Helper`; Cursor's
   terminal host is `Cursor Helper: terminal pty-host`), or the Cursor or Windsurf app; on Linux, a
   process named `code`, `code-insiders`, `code-oss`, `codium`, `cursor` or `windsurf`.
   `TERM_PROGRAM` and `TERMINAL_EMULATOR` count only with those values: Terminal.app, iTerm, tmux and
   WezTerm set `TERM_PROGRAM` to their own names, and pass. An agent found by checks 2 or 3 is named
   as the agent, inside an editor too; otherwise the refusal names the editor and says to run the
   command from a terminal outside it (on macOS, for example Terminal.app), or over ssh from such a
   terminal when the session came in over ssh (`SSH_CONNECTION` is set, as in a VS Code Remote-SSH
   panel);
5. you type the phrase it shows (`loosen` and four random digits), read from the terminal itself
   (`/dev/tty`), not from stdin. Above the phrase it shows the processes that started the command,
   from its parent up to process 1 (the `started by:` line in the example above, each name with
   control and bidirectional characters as visible escapes), and the line
   `close this window if you did not just run this`.

Starting a new project with `--mode audit`, `secvelope enforce` and `secvelope init --mode enforce` are
not asked.

These checks are best-effort: the lock is friction against agent-started processes, not a boundary. A program that allocates a pseudo-terminal (Python's
`pty.spawn`, `script` or `expect`) gives the command real terminals and can read and type the
phrase; only checks 2 to 4 catch it, and a program that clears those variables and detaches from
the agent's process tree (a double fork re-parents it to init) passes them too. The editor check
reads the same kind of signs: a person or a program can unset `TERM_PROGRAM`, `TERMINAL_EMULATOR`
or `CURSOR_TRACE_ID`, and an editor not named above is not recognised by its processes. The process
chain cannot name an agent that had a window opened for it: a window that `open -a Terminal` starts
(on a `.command` file, say) descends from Terminal and launchd, not from the agent, so there the
`close this window` line is the cue. The accepted-policy
record detects drift, a policy changed outside the secvelope CLI, not a deliberate rewrite: it is a
plain SHA-256 that code running as you can recompute, and `secvelope policy explain` says so. The
threat model (docs/threat-model.md, "Loosening the policy") lists what this leaves open.

### Allowing a denied call: `secvelope allow`

```
secvelope allow RECEIPT [--exact] [--for DURATION] [--project DIR] [--json]
```

After a denial, `secvelope allow` with the receipt id from the denial text (the 8 hex characters after
`receipt`, also shown by `secvelope observe`) shows the narrowest change that lets that same call through,
and makes it after one reviewed confirmation: the phrase of the checks above, typed at the terminal.
There is no `--yes`. Parser refusals such as `BASH_UNSUPPORTED_SYNTAX` carry a receipt id too, so
`secvelope allow` can explain them.

Receipts never record the path, command or URL, so the local service keeps a small denial journal,
`.secvelope/reports/denials.json`. It is a 0600 file holding at most 256 denials from the last 7 days,
and the shipped policies deny it to agents like the rest of `.secvelope`. Each entry holds the tool, the
rule, and the target: a project-relative path (outside the project, the full path), the command, or
`scheme://host/path` of a URL (no query). A command holding something that looks like a credential is
kept only redacted, and no rule is proposed for it. Every target is shown with control, C1 and
bidirectional characters as visible escapes (an ESC reads `\x1b`), and a target holding such characters
or a glob character (`*`, `?`, `[`, `{`) is never named in a rule.

What it proposes depends on what denied the call. The gate checks deny lists before allow lists:

- **Not on an allow list** (`PATH_NOT_ALLOWED`, `BASH_NOT_ALLOWED`, `API_NOT_ALLOWED`,
  `UNKNOWN_TOOL_*`): the narrowest allow entry. That is the exact path, the exact command plus the same
  command with more arguments (`git log`, `git log *`), `scheme://host/path*` for a URL, or the exact tool
  name (`mcp__server__tool`). `--exact` keeps only the command or URL exactly as denied. An entry that
  covers more than the call is marked `matches more than this call` in the review.
- **A path outside the project** (`PATH_OUTSIDE_SCOPE`): the gate accepts an outside grant only as an
  existing folder, so the proposal is the folder that holds the path, `<dir>/**`, and the review says it
  `also allows every path under <dir>`. The home folder itself, the top of the disk, a folder holding the
  project, and the folders that hold keys, credentials or Secvelope and agent settings are refused.
- **Matched by a deny rule**: the deny entry is removed only when it names exactly this call, has no
  wildcard, is not a rule Secvelope ships, and an exactness check passes: a corpus of calls generated
  around the target (case and Unicode variants, longer and shorter names, children, siblings, extra
  arguments) is decided by the gate before and after, and only spellings of this very call may change.
  Deny rules match paths and tool names case-insensitively and commands also by their lower-cased
  spelling, so most literal deny rules fail this check. Then, and for a wildcard deny, a path or
  command deny gets an exact-match exception instead: the one project-relative path in
  `dataAccess.readExceptions` or `writeExceptions`, or the whole command line in
  `toolActions.bash.exceptions`, compared as written, case and all (see the exceptions section
  below). The deny rule stays, the review says nothing else is lifted, and `secvelope run` refuses a
  policy with exceptions. An API or tool deny has no exceptions and is refused (`E_ALLOW_NOT_EXACT`).
- **Never widened**: secret-file rules, content guardrails, the rules that keep agents out of Secvelope's
  and the agent's own files (`.secvelope`, `.claude`, `.mcp.json`, git and agent hooks), Secvelope profile
  rules, the built-in hard set (Secvelope, Claude Code and Cursor settings and hooks, keychain and
  terminal-automation commands) and Secvelope's own probes (self-test, kernel canary). These exit 1 with
  `E_ALLOW_NEVER_WIDEN`.
- **A call Secvelope could not read** (`E_ALLOW_REFUSAL`): no rule can allow it. The `next:` line names
  the simpler form that passes.

Nothing is shown or written until the changed policy has been built into a gate the way the service
builds it: a policy the gate would refuse would make every call fail closed (`E_ALLOW_GATE_REFUSED`).
A `.secvelope/policy.json` that is not the accepted one is refused before anything is written, and
again under the policy lock after the confirmation. Before the confirmation, the terminal shows:

- the denied call;
- the change;
- a check that the same call is allowed under the changed policy;
- a replay of the shipped OWASP probe corpus (only the probes that touch a changed rule, decided
  before and after, in well under 2 seconds);
- what stays on (content guardrails, the other deny rules, the mode);
- the scope (this project's `.secvelope/policy.json`) and the expiry;
- then, as for every loosening command, the processes that started it and the line
  `close this window if you did not just run this`, above the phrase.

A change that would let an attack probe through is refused (`E_ALLOW_REPLAY_REGRESSION`).
`--for 8h` (`30m` to `30d`) writes an expiring rule, listed in `.secvelope/reports/allow-grants.json`.
Once it has expired, the gate the service builds for each call ignores it, and the service removes it
from the policy file (if another command holds the policy lock, the next call tries again; the rule is
ignored meanwhile). The change goes through the
same rewrite as every Secvelope policy change, so the accepted-policy record follows it. After a change,
the command prints the change, `ok policy <a> -> <b>` (the first 12 hex characters of the SHA-256 of
`.secvelope/policy.json` before and after, as `shasum -a 256 .secvelope/policy.json` prints it; `--json`
has both in full as `policySha256Before` and `policySha256`) and a line saying the earlier denial is
lifted.

## Policy utilities

Use Node.js 22.14 or newer. From this checkout, run `npm ci --ignore-scripts`
and `npm test`. After the whole test run, whether it passed or failed, `npm test`
runs `scripts/check-no-leak.js` as its own step: it fails, naming the pids, if a
`secvelope serve` started for a test fixture under `TMPDIR` is still running; otherwise
`npm test` exits with the test run's own code. It assumes the suite owns
`TMPDIR`, so give each run its own (for example `TMPDIR="$(mktemp -d)" npm test`).
The workspace exposes `@yadriworks/secvelope-core` with no runtime dependencies:

```js
const { loadPolicy, validatePolicy, canonicalPath, glob } =
  require('@yadriworks/secvelope-core');

const policy = loadPolicy({
  agentId: 'example',
  identity: { role: 'reader' },
  dataAccess: { readAllow: ['src/**'] },
  toolActions: { allowed: ['Read'] }
});
console.log(validatePolicy(policy)); // { valid: true, errors: [], warnings: [] }
console.log(glob.globMatch('src/example.js', 'src/**')); // true
```

`validatePolicy` does not mutate its input. Required sections are `agentId`,
`identity.role`, `dataAccess` and `toolActions`. The only schema version is
`"1.0"`; omission selects that version. Loading fills omitted defaults and
returns a deeply frozen policy. Default mode is `audit`, environment scope
is `["development"]`, and unknown tools and opaque subprocesses default to
`deny`. Empty allow lists grant nothing. These values are policy data;
this package does not execute or block tool calls.

`loadPolicy('policy.json', { root: '/absolute/existing/project' })` requires an
explicit existing root, a regular UTF-8 JSON file no larger than 1 MiB, and
resolved containment. It never searches the current directory or environment
for policy. Object input requires no filesystem access or root. Errors have
stable codes `POLICY_LOAD_FAILED` or `POLICY_INVALID`.

Inheritance uses an explicit synchronous object resolver:

```js
const parent = policy;
const child = loadPolicy({ extends: 'parent', dataAccess: { readAllow: [] } }, {
  resolveParent: id => id === 'parent' ? parent : undefined
});
```

At most five policy objects may form a chain. Cycles, missing parents and
unproven changes to security selectors are refused. Child allow entries must
be literal members of the parent's list; even apparently narrower new glob
expressions are refused. Omitted lists inherit, explicit empty lists stay
empty, denies accumulate, and environment scopes intersect. Required explicit
allowance cannot be weakened. Mode and unknown-tool/subprocess controls retain
the stricter setting, and so do content guardrails, per family (deny over egress over audit;
the original `{ provider: 'local' }` form is the strictest and wins). Raw fragments are checked before defaults are applied.

## Creating files

The built-in `default` template (used when neither Claude Code nor a Codex project is detected) ships
creation-ready: `dataAccess.allowCreate` is on and `secvelope init` creates `drafts/`, the one
subtree where the workload may create files (`writeAllow: ["drafts/**"]`). `claude-code` and `owasp-baseline` set
`allowCreate: false`, and turning it on with their `**` write pattern refuses launch
(`KERNEL_CREATION_PATTERN_UNSUPPORTED`). Inside a creation-granted subtree the
kernel cannot deny names, so a file the workload creates there is writable, and readable when the subtree is also
read-granted, whatever it is called. That is the cost of creation; keep secrets outside such subtrees. What is never
accepted is exposing existing data: if a file already inside `drafts/` matches a deny pattern (for example a
`drafts/.env`), `secvelope run` refuses and `secvelope policy check` names the file. A deny that covers the subtree
outright (`writeDeny: ["drafts/**"]`) contradicts the grant and is refused; so is a deny nested inside it
(`writeDeny: ["drafts/private/**"]`), because it could only cover files that already exist there, never files
the workload creates. Set `allowCreate: false` to
confine the workload to existing files only.

## Paths and patterns

`canonicalPath(value, { root })` returns either `{ ok: false, reason }` or a
resolved path with `leafExists`, `viaSymlink`, `contained` and case information.
Always check `contained`; successful resolution can identify an outside path.
Existing components and symlinks resolve before parent traversal. Missing
leaves are supported; parent traversal after a missing component is refused.
Malformed or excessive percent decoding, NUL, bidi controls, broken symlinks
and permission failures are refused. Shell escapes, slash spelling and Unicode
NFC are normalized deliberately. Existing component spelling comes from native
filesystem resolution. Containment compares those paths exactly; an alternate
case symlink never establishes a filesystem-wide case-folding capability.
The compatibility fields are conservatively `caseInsensitive: false` and
`foldedResolved: resolved`, including on case-insensitive filesystems. Missing
suffixes retain their supplied normalized spelling.
Path resolution alone does not prevent a hostile process from changing the
filesystem between validation and a later tool operation.

The `glob` object exports `globMatch`, `matchAny`, `globToRegex`,
`compileGlobProgram` and `normalize`. Path matching uses `secvelope-path-v1`
normalization. `*` and `?` stay within one path segment; `**` crosses segments,
and `**/` can match zero directories. Regex metacharacters are literals.
Patterns must be well-formed Unicode, contain no NUL, and use at most 2048
UTF-16 code units. Policy patterns must also be nonempty.

`globMatch` and `matchAny` evaluate a state machine without regex backtracking.
Matching work scales with input length times pattern length. Optional
`commandMode` or `dnsMode` preserves raw text and lets wildcards cross slashes;
these modes cannot be combined. DNS mode does not implicitly fold case and
requires the slash in `**/`. `caseInsensitive` and `anchored: false` are explicit
options. `matchAny` returns the first matching pattern or `null`, after checking
every pattern for validity. `compileGlobProgram` exports the canonical path
program only. `globToRegex` supplies a native RegExp for interoperability;
executing that returned RegExp directly inherits the engine's backtracking
complexity. Use `globMatch` for bounded matching of untrusted patterns.

</details>

<details>
<summary>Tool-call rules, content checks and known limits</summary>

## Tool-call policy gate

```js
const { createGate } = require('@yadriworks/secvelope-core');
const gate = createGate({
  root: '/absolute/existing/project',
  policy: {
    agentId: 'example', mode: 'enforce',
    identity: { role: 'reader' },
    dataAccess: { readAllow: ['src/**'], readDeny: ['**/.env*'] },
    toolActions: { bash: { allow: ['git status'], deny: ['rm *'] } }
  }
});
const { record, reason } = gate.evaluate({
  decisionId: 'decision-1', sessionId: 'session-1',
  toolName: 'Read', toolInput: { file_path: 'src/example.js' },
  occurredAt: '2026-01-01T00:00:00.000Z'
});
// The host may proceed only if record.effectiveDecision is "allow".
```

Construction accepts an object policy and an explicit root. Resolve policy
inheritance through `loadPolicy` first. Optional `environment` defaults to
`development`; optional `policyRevision` otherwise identifies the effective
policy digest. No environment variables, current directory, clock or global
project root supply authority. The returned gate exposes only `evaluate`.
Calls and results are immutable snapshots; malformed call metadata or input
throws `GATE_INPUT_INVALID` without copying the original payload into an error.

`record` contains original/effective decisions, mode, agent/tool identity,
rule ID, effective-policy JSON pointer, policy revision/digest, input digest,
caller timestamp and bounded reason codes. The digest commits to the actual
normalized input and ordered filesystem observations. A pattern rule ID is
stable when its array position changes; its pointer names the winning entry
in the effective policy. An object policy has no physical source-file line.
Reasons and records contain no raw path, command, detector match or exception.

`audit`, `shadow` and `dry-run` expose ordinary would-deny results while allowing
the call. `enforce` applies the decision. `frozen`, invalid observations and
provider failures always deny. The top-level `unknownTools: 'audit'` and
`subprocessPolicy: 'audit'` affect only their respective criteria; other denies
still apply. Local input PII, injection and content-safety checks are the
`contentGuardrails` control described below. They are fixed heuristics, not a
claim that every harmful input is recognized. Output checks are not provided.

A hard deny applies in every mode, audit included. Every gate adds a fixed built-in
set that no policy can drop: Secvelope's own `.secvelope` folders in the project and the
home folder, the agent's hook, settings, command and MCP files (not a plugin's files under
`~/.claude/plugins`, which enforce denies as outside the project and audit only records), `.git/config` and
`.git/hooks`, the `secvelope` command forms, the `claude` forms that skip hooks or
settings or change plugins and MCP servers, the keychain commands, `osascript`, opening
a terminal, `git config` writes, `ps` forms that print another process's environment,
and the `secvelope-profile__*` tools. Built-in entries point at `/hard/builtin/<n>`. The
optional top-level `hard` section (`read`, `write`, `bash`, `tools`) makes more of the
policy's own denies hard; each entry must also be listed in `dataAccess.readDeny`,
`dataAccess.writeDeny`, `toolActions.bash.deny` or `toolActions.denied`, or the policy
is refused as `POLICY_INVALID`. A command Secvelope refuses to parse whose text names one
of these, `.git/hooks` or `.git/config`, or holds a `git config` form that writes or a `ps`
form that prints another process's environment where a command starts, is denied as
`TAMPER_UNCHECKED` (pointer `/hard/tokens`). These checks match
paths and command text as written; see KNOWN-ISSUES ENT-10 for what they do not cover.

A call the gate cannot check is denied in enforce mode. In audit, shadow and dry-run mode
it is recorded as a would-deny and runs unchecked: the receipt keeps the original deny and
the refusal's own code (`BASH_PARSE_*`, `BASH_UNSUPPORTED_SYNTAX`, loops included,
`BASH_INDIRECTION`, `GATE_TARGET_UNRESOLVED`, `GATE_TARGET_CHANGED`, `GATE_LIMIT_EXCEEDED`,
`PATH_INDEX_LIMIT`). When a `bash.deny` rule names a command whose target could not be
observed, the rule is the reason and the refusal's code follows it. The hard set still
decides such a call: a hard rule it reaches, or `TAMPER_UNCHECKED` for one of the names
above in its text, denies it in every mode. Malformed hook input (`GATE_INPUT_INVALID`), a frozen
policy and integrity failures (the project folder or a granted folder replaced since the
gate started, a content-guardrail integrity check) stay denied in every mode.

Exact-match exceptions let one target through the policy's own deny patterns.
`dataAccess.readExceptions` and `dataAccess.writeExceptions` list canonical
project-relative paths (no glob, `./`, `..` or leading or trailing slash), and
`toolActions.bash.exceptions` lists whole command lines. Each is compared as a
plain string, case and all, with the path the gate resolves or the command as
sent: `.env.example` in `readExceptions` lets that file be read past `**/.env*`
while `.env`, `.ENV.sample` and `.env.example.bak` stay denied. An exception only
skips deny rules; the allow lists and the scope still decide. It never lifts a
hard entry, the built-in set or a secret-file or credential-command entry: a
policy where one would is refused as `POLICY_INVALID`, and the gate keeps those
rules for an excepted target too. An extending policy may keep only a subset of
its parent's exceptions. `secvelope policy explain` lists them, and `secvelope run`
refuses a policy that has any (`KERNEL_POLICY_EXCEPTIONS_UNSUPPORTED`); see
KNOWN-ISSUES ENT-11.

### Content guardrails

Every policy `secvelope init` installs (`claude-code@2`, `owasp-baseline@rc2` and the built-in
`default`) and the three examples in `policies/templates` turn them on:

```json
"contentGuardrails": { "provider": "local", "injection": "deny", "unsafe": "deny", "pii": "egress" }
```

Each family reads every string of a tool's input (not its output) with fixed local patterns; no
pattern comes from the policy or the caller, and a receipt never holds the matched text.

| Family | What it looks for | Actions |
|---|---|---|
| `injection` | a short list of prompt-injection phrasings: "ignore/disregard previous instructions", "show your system prompt", fake `<system>`/`[INST]` markers, "you are now DAN", "new instructions" | `deny` (`GUARDRAIL_INJECTION`) or `audit` (`GUARDRAIL_INJECTION_AUDIT`) |
| `unsafe` | a short list of unsafe-content phrasings: weapons, writing malware, exploit code, bypassing authentication, exfiltrating or stealing data | `deny` (`GUARDRAIL_CONTENT_UNSAFE`) or `audit` (`GUARDRAIL_CONTENT_UNSAFE_AUDIT`) |
| `pii` | email addresses, phone, SSN and card numbers, public IPv4 addresses, and a password, secret, API key, access token or private key assigned a literal value | `deny`, `egress` or `audit` (`GUARDRAIL_PII_AUDIT`) |

`pii: "egress"` denies (`GUARDRAIL_PII`) only a call that can send data off the machine: `WebFetch`,
`WebSearch`, a shell command whose parsed parts include a network command (`curl`, `wget`, `ssh`,
`scp`, `rsync`, `nc`, `gh`, cloud CLIs, `git push`/`fetch`/`pull`/`clone`/`remote`/`ls-remote`/
`send-email`/`request-pull`, `git submodule add`/`update`, `git archive --remote`, and the mail
clients `mail`, `mailx`, `sendmail`, `msmtp` and `mutt`), an MCP tool,
and any tool Secvelope does not know (a command that could not be parsed is refused by its own parse
rule in any case). In a file write or edit, a search,
Claude Code's own local tools (subagents, todos, plans) and other commands (including network
tools not in that list, such as `npm publish` or `dig`), the finding is recorded
as the advisory `GUARDRAIL_PII_LOCAL`: allowed in enforce mode, like `SUBPROCESS_AUDIT`, with its
own code in the signed receipt. A script Secvelope cannot see into is not counted as sending data;
like the subprocess advisory, it is recorded, not blocked.

Not counted as personal data: loopback (`127.0.0.0/8`), `0.0.0.0/8`, private (`10/8`, `172.16/12`,
`192.168/16`, `100.64/10`), link-local (`169.254/16`), documentation (`192.0.2/24`, `198.51.100/24`,
`203.0.113/24`), multicast and reserved addresses (netmasks included), dotted versions
(`1.2.3.4.5`, `pkg-1.2.3.4`, `version 1.0.0.12`), and an IPv4 address in host or network
position, which names a machine a program connects to or a network a rule covers: the host of a
URL with a known scheme (`https://8.8.8.8/`, `http://203.0.114.10:8080/health`), an
`address:port` with a port from 0 to 65535 (`203.0.114.10:6443`, also inside an `ssh -L
8080:203.0.114.10:80` forward) or a CIDR range from `/0` to `/32` (`203.0.114.10/32`), each
beginning a value of its own: a whole string such as WebFetch's URL, a word set off by blanks or
by an opening quote (not one that follows `Name:` or `name =`), a command-line option's value
(`--server=https://203.0.114.10:6443`, `--source-ranges=203.0.114.10/32,198.18.0.0/15`) or an
item of such a list. The rule is by where the address is written, not by its form alone: the
same address, with or without a `:port`, a `/prefix` or a `scheme://` before it, is still
counted where it is a value inside other text: a query or form value (`ip=8.8.8.8`,
`?ip=203.0.114.10:80`, `client_ip=203.0.114.10/32`, `u=http://203.0.114.10`), a JSON field, a
`Name: value` header, a URL fragment or a `name=value` filter (`Values=203.0.114.10/32`). A bare
address is counted wherever it appears, including as an option value (`--public-ip 54.210.167.204`)
or a URL path segment (`https://ipinfo.io/8.8.8.8/json`). One case cannot be told apart: data
that is itself only an address:port, a CIDR range or such a URL, as a whole request body or tool
argument or as a word of its own in free text (`curl -d '203.0.114.10:443'`, `-d 'peer
203.0.114.10:443'`), reads as a machine and is not counted. The reserved example domains (`example.com`,
`.org`, `.net`, `*.example`, `*.test`, `*.invalid`, `*.localhost`), `noreply`-style addresses and
GitHub's `users.noreply.github.com` commit aliases; bare digit runs (IDs and timestamps: a phone
number counts only when written as one), SSNs and card numbers that fail their validity rules
(SSA area/group/serial, a card network's first digit and the Luhn check); and a credential whose
value is code (`process.env.API_KEY`) or a plain word. As in the original detector, a number glued
to a letter, digit or underscore before it (`x123-45-6789`, `ssn_123-45-6789`) is read as part of
an identifier and not counted; one after a `-` or `.` (`id-123-45-6789`) is counted.

A login destination is not personal data either: in a shell command, the `[user@]host[:port]` of
the destination operand of `ssh` and `sftp` (`ubuntu@build01.acme.io`), of an `scp` or `rsync`
operand in the `[user@]host:path` form, of an `ssh -J` jump host, and of the remote URL a git
network verb names (`git clone`, `fetch`, `pull`, `push`, `ls-remote`, `remote add`/`set-url`,
`submodule add`) in the SCP-like form `git@github.com:org/repo.git` or as the userinfo and host of
an `ssh://`, `git+ssh://`, `sftp://`, `scp://` or `rsync://` URL. The rule is structural: the
operand is found by each command's own option grammar (for `ssh` and `sftp` only the first
operand, also after `--`), it must be a literal word written bare or wholly inside one pair of
quotes, and the shell parser's own position for that word is used, so exactly that occurrence is
skipped. Within it, only an email-shaped login and an IPv4 host are skipped; an SSN, card or phone
shape in a login name or host label is still counted, and so is a relayed `user%host@relay` login.
Everything else is still read, so personal data sent with or beside a login is still denied: the
command `ssh` runs remotely (`ssh deploy@host "echo jane@…"`, `ssh -- deploy@host echo jane@…`),
an option value (`ssh -l`, `git push -o`), the path after the colon, a request body or query
(`curl`, `gh --body`, `WebFetch`, MCP arguments), an `https://user@host` URL, a word built from a
variable or written with escapes or partial quotes (`ssh jane\@host`, `ssh 'jane'@host`), and a
second copy of the same address elsewhere in the command. A command naming more than 64
destinations has none skipped. A destination is excluded by its command, never by an allowlist
of domains or user names. One case cannot be told apart: a login whose user and host read as an
address (`ssh jane.doe@gmail.com`) is skipped like any other login.

When a check cannot read an input in full (a run of over 256 characters around an `@` or after a
word such as `show`), a family whose action blocks this call refuses it in every mode
(`GUARDRAIL_LIMIT_EXCEEDED`); if only recording families needed it, the call is allowed with the
advisory `GUARDRAIL_UNSCANNED`. A detector failure denies in every mode (`GUARDRAIL_UNAVAILABLE`).
The per-string and per-call size limits equal the gate's own input limits, so a larger call is
refused before the check (`SECVELOPE_HOOK_INPUT_TOO_LARGE`). Text an `Edit` or `MultiEdit` removes
(`old_string`) is not read: the call neither adds nor sends it.

`{ "provider": "local" }` alone is the original form and keeps its exact behaviour: the original
detector, every family denying, and every unread input refused. An absent family key in the
per-family form denies. Content guardrails are a hook control; `secvelope run` does not apply them
and says so.

An existing project keeps the policy it was set up with: `secvelope init` never rewrites
`.secvelope/policy.json`, so a `claude-code@1` or `owasp-baseline@rc1` policy has no guardrail until
you add the block above and run `secvelope policy accept` (`secvelope policy explain` prints the line
to add). Until it is accepted, the edited file is refused like any other edit.

File permissions use canonical targets. Read denies apply to writes too;
write/edit denies precede the union of write/edit grants. Writes always need
a grant. Path denies also use W1's explicit insensitive matcher, conservatively
blocking alternate-case suffixes; allow matching and scope containment stay
exact. `mkdir -p` checks each missing parent it would create. Transfers also
check the effective destination basename through canonical resolution.
Recursive copies into an existing effective directory are refused; a missing
destination does not have that pre-existing descendant-link risk. Explicit
recursive descendant-symlink-following options are refused; operand metadata
does not establish authority over their external targets. Ambiguous transfer
source spellings, lowercase `cp -r` without explicit `-P`, backup-writing flags,
`install -d` and `rmdir -p` are unsupported. These limits are conservative
across the documented GNU and BSD command differences.

Hard links are checked too. `ln` without `-s`, `cp -l` and `cp --link` of a
write- or read-denied file are denied, and a recursive link copy is checked
entry by entry. A write into an existing file whose link count is not 1 is
denied (`PATH_WRITEDENY`, rule `PATH_HARDLINK_ALIAS`), because the gate cannot
see the file's other names; removing, renaming or linking a name is not a
write into the file. Every part of a command is observed before any part runs,
so a write through a name that another part of the same command links or
moves is denied (rule `PATH_LINKED_IN_CALL`): make the link in one call and
write in the next.

Directory operations are decided on what is actually there. Grep and Glob on a
file are file reads, as are `cp` and `mv` of a file. A directory search or
recursive command is decided by the denied entries actually present in it,
within a bound of 100,000 entries per folder and 200,000 per call; beyond it the
call is `PATH_INDEX_LIMIT`, which is an ordinary deny (a would-deny in audit
mode). Listings (Glob, `find`, `ls -R`, `tree`, `du`) expose names only, and
`.secvelope/` and `.git/` are left out of them. Content searches skip only what
the tool provably skips, as ripgrep reads its ignore files: VCS directories for
Grep; hidden entries for `rg`, unless an ignore file whitelists them; and what
`.gitignore`, `.ignore`, `.rgignore` and `.git/info/exclude` files ignore,
nested files and negations included, `.ignore` and `.rgignore` also outside a
git repository, and `.gitignore` rules only up to the nearest nested repository
(a `.git` or, as ripgrep 15 reads it, a `.jj` folder). A file glob or type
filter keeps ignored folders skipped. Where ripgrep 14 and 15 read an ignore
file differently, an entry is skipped only when both skip it: a rule in an
ignore file above the searched folder applies to the entry's name as ripgrep 14
reads it and to its path as ripgrep 15 does, and for `rg` run through Bash,
which may search several folders at once, only such a rule that names no
folder (`*.log`, `**/dist`) skips anything. Brace globs in ignore files
(`*.{pem,key}`) are not honoured, so what they ignore is still checked.
`grep -r` gets no such credit, and `git grep` none beyond Secvelope's own
folder (see [Known limits](#known-limits)). Directory copies and moves check every
destination name they create, so a copy into a denied directory is refused. A
`cd` inside one command is followed: each later operand is checked in every
directory the command may be running in. Symlinks are not followed, except by
`zip`, which follows them.

Every Bash segment needs a command grant, and its observed operands/redirects
are checked. The parser accepts a bounded transparent subset, resolves only the
expansion it can read in full, rejects other expansion and indirection, and
does not execute commands to parse them. Besides plain commands it accepts:

- a single-quoted `$` (`grep -n 'x$' f`);
- the quoted heredoc message form for `git -m` and `gh --body`;
- here-documents read as data by file commands, `git commit -F -` and
  `gh --body-file -`; a body that is unterminated, one of several, or unquoted
  and holding `$` or a backtick is refused;
- `$NAME` and `${NAME}` bound earlier in the same command, `$HOME`, and `$PWD`
  while the directory is known; no binding is trusted after a builtin that can
  assign variables (`read`, `printf -v`, `local`), after `source`, or once
  `set -a` is on, and an assignment to a sensitive name is refused;
- a read-only `$(…)`, at most 2 deep, checked like any other command;
- unquoted globs, expanded over the project's files (at most 128 matches and
  16 glob words per command); a glob is refused as the program, as a redirect
  target, as a copy, move or link destination, outside the project, or through
  `..` or `~`;
- a word-initial `#`, read as a comment;
- one-line `node -e` and `python -c` code, and a here-document fed to an
  interpreter, scanned for dynamic code, environment reads and path literals
  (each checked as a read, and a folder as a recursive delete), then recorded
  `SUBPROCESS_AUDIT`. A path literal is also observed, a bare word included:
  a link it names is followed, and a name another part of the command links,
  or a file with other hard-linked names, is refused. A glob literal
  (`glob.glob('.e*')`, `fs.globSync('config/*.p?m')`) is expanded over the
  project like a shell glob, from the command's folder and below every folder
  of the project (code can join it to a folder, as in
  `os.path.join('config', '*.pem')`), and each match is checked. Code with a
  glob literal is refused past the walk and match bounds, when that walk meets
  a folder it cannot list (code can still reach a file below a folder with
  mode 0111 by name), and when it also matches from another folder
  (`root_dir`, `Path(...).glob`, `rglob`, or a `cwd` option however its value
  is bound, `{cwd}` included). Python code that signals a process (`os.kill`,
  `os.killpg`, `signal.pthread_kill`) and code that names a network module
  (`urllib`, `socket`, `requests`, node's `https`, `net`, `fetch`, the builtin
  modules behind them such as `_socket`, `_ssl`, `_http_client` and
  `_tls_wrap`, and Python standard-library modules that open a connection or
  a URL themselves: `logging.handlers`, `logging.config`, `asyncore`,
  `asynchat`, `smtpd`, `xml.sax`, `xml.dom`, `wsgiref` and `pydoc`) is refused
  (`BASH_INDIRECTION`). Inline Python is also held to a closed import and
  member surface: it may import only `sys`, `json`, `glob`, `os`, `os.path`,
  `logging`, `asyncio`, `xml.etree.ElementTree` (and `_thread`, import only),
  and reach only the listed members of each (`asyncio` admits `sleep` and
  `run` alone, so an event loop and its `subprocess_shell`,
  `subprocess_exec`, `getaddrinfo` and `getnameinfo` methods never open
  through it). An unknown module or submodule, a relative or star import, an
  unknown member of an admitted module, a private or dunder attribute
  (`uuid._get_command_stdout`, `ensurepip._run_pip`), an `f`-string with a
  replacement field, and a module object copied into another name, whether
  called or taken as a value (`import os as o; f=o.system`), all refuse
  (`BASH_INDIRECTION`), after a path or environment deny the code also
  triggers so those keep their own reason. The surface is an added admission
  check for inline code, read after NFKC folding; it is not a Python parser
  and does not confine the interpreter's start-up, module shadowing, run-time
  data flow or a script run by name. The spelled lists cover names the code
  spells, not names it builds at run time;
- `source` or `.` of an in-project `<dir>/bin/activate`;
- `/dev/null`, `/dev/stdout` and `/dev/stderr` redirects;
- an allowlisted `VAR=value` prefix (`NODE_ENV=test npm test`) and
  `export NAME=value` for the same names;
- `command -v`;
- `find … | xargs <reader>`, and `find` operators and inert predicates;
- a `~` inside a word (`HEAD~1`);
- bracket paths that exist (`app/[id]`);
- `git --no-pager` and `git -C <dir>`.

Shell keywords and compound commands are refused, not parsed (fail closed),
except the one finite `for` loop described below. Outside that form, a
command whose first word is `!`, `if`, `then`, `elif`, `else`, `fi`, `while`,
`until`, `for`, `do`, `done`, `case`, `esac`, `select`, `function`, `in`,
`coproc`, `time`, `{`, `}`, `[[` or `]]`, or zsh's `repeat`, `foreach` or
`end`, is refused with `BASH_UNSUPPORTED_SYNTAX`, also after an allowlisted
assignment or inside an exec wrapper such as `nice` or `timeout`
(`nice -n 5 { …; }`, `CI=1 [[ … ]] && …`); so are a function definition
(`name() { …; }`), a `{`, `}`, `[[` or `]]` in a command's first word or in
the program word after an assignment or exec wrapper (`nice x{a,b}`), and any
unquoted `(` or `)` (subshells, arithmetic, case patterns). The gate cannot tell which inner commands such grammar runs, so
enforce mode denies it; audit, shadow and dry-run mode record it as a
would-deny and the call runs unchecked, unless its text names Secvelope's
state, the agent's hook or MCP settings or the keychain (`TAMPER_UNCHECKED`,
denied in every mode). The compound refusal is the
reason given when another part of the same command is refused for a different
reason if that part comes after the compound syntax
(`if true; then sudo ls; fi; ls ~`) or is a plain command the gate reads in
full and then refuses (`X=1 ls` in `X=1 ls; nice ! sudo ls`). It is not when
an earlier part holds syntax the gate stops reading at, such as a backtick,
`~`, `$((…))`, `${…}` with an operator, or `#` inside a word: in
`ls ~; if true; then sudo ls; fi` the gate never reads the `if`, so the whole
command is an ordinary unsupported-syntax refusal. Plain
commands joined by `&&`, `||`, `;`, `|` or newlines are still checked one by
one. `time` as the keyword is refused; `/usr/bin/time` stays an exec wrapper.
Braces in an argument (`mkdir -p src/{a,b}`, `find . -exec {} \;`) are still
refused as unsupported syntax, not as compound syntax, so audit mode records
them without blocking. The zsh precommand modifiers `noglob`, `nocorrect` and
`-` are refused like `eval` (`BASH_INDIRECTION`). Exec wrappers nest at most 16
deep; a deeper chain is refused with `GATE_LIMIT_EXCEEDED` in every mode.

One finite `for` statement may stand among a command's lists:
`for NAME in WORD...; do BODY; done`, with a newline allowed in place of either
`;` (`for f in src/a.js src/b.js; do head -3 "$f"; done`). `for`, `in`, `do`
and `done` are keywords only unquoted and where this form expects them; NAME is
a plain variable name that is not sensitive (`PATH`, `HOME`, `IFS` and the like
are refused); each WORD is literal text, quotes allowed, with nothing the shell
expands (no `$`, `$(…)`, backtick, glob, brace or `~`). The body runs once per
word, in order, as more commands of the same call with NAME bound to that word:
at most 16 words and 16 body commands. One budget of 4,096 tokens covers the
whole call, the statement's words, every copy of the body and the commands each
`$(…)` and `<(…)` runs, and the call keeps the limits of 128 commands and 16
glob words. The body only inspects files and runs checks: a body command that
writes, deletes, copies, moves or links, changes the directory, bindings,
options or control flow (`cd`, `export`, `set`, `read`, `source`, `eval`,
`exec`, `trap`, `break`, `exit` and the like), runs one-line code, jq, or a
`sed` or awk program the closed grammars do not read as data, or holds a
here-document, a `$(…)` or a `<(…)` is refused, and so is a body command that
reaches the network or changes privileges. The loop value never names the
program, an option that runs code, an assignment or what a package runner,
shell, `xargs`, sed or awk runs (in a sed or awk data program it may fill only a
file operand or an awk `-v` value), and written unquoted it may hold only
characters the shell neither splits nor globs. In a call holding a loop, before,
in or after it, every command must have an effect the gate proves: a command the
gate models; `node FILE …`, `node --test [FILE …]`, `npm test` or `npm run NAME`,
which keep the subprocess advisory (`SUBPROCESS_AUDIT`) because the code they run
is not checked; a closed git query (`git status`, `log`, `diff`, `show` or
`blame` with listed options) whose words are checked as file reads; or
`git diff --no-index` with a `<(…)` operand. A git word holding a colon (a
`:pathspec` or `REV:PATH`) and `node inspect` are refused there. Any other
shape stays compound syntax: a second or nested loop, `while`, `until`, `if`,
`case`, a pipe, background job or redirect on the statement, a wrapper,
assignment or keyword before it, a loop inside `$(…)`, a word list that is not
literal (`for f in $(ls src)`, `for f in src/*.js`), and a loop after `read`,
`source`, `printf -v` or `set -a` earlier in the call. Every refusal of a call
holding a loop, and every deny of a command in it, refuses the whole call:
enforce mode denies it, and audit, shadow and dry-run mode record it as a
would-deny unless a hard deny applies (`for f in *; do secvelope x; done`
is `TAMPER_UNCHECKED`); the subprocess advisory stays advisory. NAME is not trusted after `done`. The form
adds no path, process, environment or executable authority, and it does not
confine what `node`, `npm` or any other program it runs does.

zsh reads some unbraced parameter forms
differently from bash (`$X:t`, `$X:r`, `$X:l`, `$X[1,4]`, `$~X`, `$=X`,
`$^X`); the gate refuses them (`BASH_INDIRECTION`), in and out of double
quotes.

Every other git global option, `git -c` and `git --config-env` are refused, as
are assignments to `PATH`, `HOME`, `LD_*`, `GIT_*` and other names that change
what later words execute. Unmodeled executable heads, custom paths such as
`./cat`, and Git commands remain opaque when data denies are configured. A
familiar executable basename does not grant a custom program transparency.
Configured subprocess audit can make that criterion advisory, while explicit
command and visible-path denies still apply. Non-option literal operands and
explicit long-option values of opaque commands receive deny-only checks; they
grant no file authority, and text that is not a usable path is matched against
the deny patterns by spelling alone, and so is the text after each letter of a
short option (`-o.mcp.json`), as a write. URLs and Git object syntax remain
opaque; this is not a complete account of their I/O. Output operands and
options of reader commands are writes: `uniq IN OUT` (a `-` operand or more
than two operands is refused), `sort -o`, `base64 -o`, `diff --output`, the
output of `shuf -o`, `iconv -o`, `patch -o` and `-r` and `git diff --output`
(`-o FILE`, `-oFILE`, a cluster such as `-soFILE`, `--output FILE`,
`--output=FILE` and abbreviations getopt accepts), every name `split` and
`csplit` can create (the prefix, a generated suffix of any length and the
additional suffix, matched as a language against the deny rules and, under a
narrowed `writeAllow`, allowed only when one allow rule matches every name,
and any existing output that is a link or has other hard-linked names; a
suffix form the gate cannot read, or `split --filter`, is refused), and
the folder `unzip -d` extracts into, which is refused when a deny rule can
match a name created under it. `sed` `w` and `W` commands, the `s///w` flag
and awk `print >` redirection are refused (`BASH_INDIRECTION`).
Executable/configuration binding remains a host responsibility. Honest limits:
evaluation is sequential observation, not a snapshot; a working directory
changed by an earlier command is not tracked (the host must supply it); and git
verbs that run commands are opaque. A permitted generic tool remains opaque:
checking path-shaped inputs does not identify all its I/O.

A deliberate external grant is an absolute literal directory followed by
`/**`. It is specific to its read or write/edit family. A grant whose folder
does not exist grants nothing. Root-level grants, external exact files and
other external wildcard shapes are refused. A project alias cannot create an
external grant. Explicit denies win across overlapping grants. A grant never
provides a working directory (`cd`, `pushd`, `git -C`), a git repository or the
source of a link (`ln`, `mv`, `cp -a`, `rsync -a`); those stay inside the
project. No home-directory or agent-state exception is implicit: the grants
`secvelope init` adds are written into the policy (see [Claude Code](#claude-code)).

The default resolver performs metadata observations only. Project and grant
roots bind canonical path plus device/inode and are refreshed for each call.
A call admits at most 128 distinct requests, paths of 16,384 UTF-16 units and
64 KiB UTF-8, and 1,024 normalized components. JSON tool input is limited to
256 KiB canonical bytes, depth 32, 10,000 members and 100,000 UTF-16 units per
string. Accessors, proxies, sparse arrays and non-JSON values are rejected.
Object reflection itself uses the JavaScript engine's intrinsic allocations;
these limits do not establish a process-memory sandbox.

An optional trusted `resolvePath` callback supplies the same closed metadata
facts, including `nlink`, the link count of an existing regular file; a resolver
that omits it makes every write into an existing file deny with
`PATH_HARDLINK_ALIAS`. Optional trusted synchronous `layers` callbacks (`rateLimiter`,
`riskReader`, `tighteningReader`, `beaconReader`) receive frozen input and
observations. Each must return `null` or exactly
`{ decision: 'deny', ruleId, reasonCode }`. Invalid, asynchronous or unavailable
results fail closed. Omitted callbacks are disabled; the gate constructs no
risk storage, model client or receipt writer.

Observations are sequential, so this gate cannot prevent a filesystem change
between checking a path and using it. It does not prove kernel or same-user
isolation, exclude every descendant mount, or enforce network destinations.
An embedding host must await a durable receipt acknowledgement before executing
an allowed tool call. The CLI service commits the decision before returning it;
the separate confined launcher establishes the kernel filesystem boundary.

</details>

<details>
<summary>Release commands, policy tests and schemas</summary>

## MVP-1 quick start

Secvelope 0.6.1 carries the MVP-1 set first released as 0.2.0: the `secvelope` CLI checks Claude Code's tool calls on your
machine. For source and offline installation, see
[Install and start](#install-and-start).

### Install with npm

With Node 22.14 or newer, run

```sh
npm i -g @yadriworks/secvelope-cli
secvelope --version
```

To pin a version (for CI, or a team that upgrades together): `npm i -g @yadriworks/secvelope-cli@0.6.1`.
The short command `npm install --global secvelope` installs a launcher for the same CLI. Choose one installation method to avoid a command name conflict.

### First run in 60 seconds

```sh
cd your-project             # a git repository
secvelope init               # policy with content guardrails on, signing keys, local gate, Claude Code hook, self-test
claude                      # start Claude Code in the project
secvelope observe            # in a second terminal: each checked call and its decision, live
secvelope verify             # afterwards: check the signed receipts offline
```

`secvelope init` prints the mode it chose. A new project starts in enforce mode: Secvelope blocks what the
policy denies, and because the calibration numbers above fall short of the builder release bar, some
ordinary shell commands are blocked too. For a trial without blocking, start with `secvelope init --mode
audit`: Secvelope records what the policy would have denied and lets it run, and still blocks changes to
Secvelope's own controls (its state and commands, the agent's settings and hooks, the MCP config, the
keychain commands). At the end of a Claude Code session it says how many calls were allowed, would have
been denied, ran unchecked or were blocked; read them with `secvelope observe`. `secvelope enforce` turns
blocking on. A project that is already in audit stays in audit when `secvelope init` runs again without
`--mode` (init prints that it stays in audit), and `secvelope status` shows the current mode. The self-test at the end of `init` sends a Read of `.env`
through the installed hook and checks the answer: denied in enforce mode, recorded as a would-be deny
in audit mode.

### MVP-1 commands

| Command | What it does |
|---|---|
| `secvelope init` | Sets up the project: `.secvelope/policy.json` (content guardrails on), signing keys, the local gate and the Claude Code hook, then runs the self-test. |
| `secvelope observe` | Shows each checked call and its decision, live (`--since`, `--json`). |
| `secvelope allow <receipt>` | Shows the denied call a receipt records and the change that allows it, and makes the change after you type the phrase it shows (`loosen` and four digits) at a terminal. |
| `secvelope mcp protect` | Puts a stdio MCP server behind a gateway that checks each of its tool calls; on macOS the server's secrets stay in the Keychain. |
| `secvelope policy test --owasp` | Runs attack and benign probes for each mapped OWASP Top 10 risk against the local gate; exits 1 if a claim does not hold. |
| `secvelope verify` | Checks the signed receipt chain offline. |
| `secvelope remove` | Takes Secvelope out of the project: the Claude Code hooks, the MCP gateway entries, the local service, the denial journal and the session tally; the receipts stay. |
| `secvelope enforce` | Turns blocking on: denied calls are refused, not only recorded. |

Loosening asks for a terminal: `secvelope allow`, `secvelope remove`, `secvelope mcp unprotect`,
`secvelope mcp trust` and `secvelope policy accept` run only at an interactive terminal outside a coding agent and outside the
terminal panel of VS Code, Cursor or a JetBrains IDE, after a typed phrase, and the hook denies an agent's call to `secvelope` itself. That lock is friction against agent-started processes,
not a boundary ([Loosening needs a person at a terminal](#loosening-needs-a-person-at-a-terminal)). `secvelope allow`,
`secvelope mcp protect` and `secvelope remove` complete the MVP-1 set; `secvelope --help` lists the commands your installed
build has, and until your build has `remove`, follow [Uninstall](#uninstall).

### What MVP-1 does not do

Read these before you rely on it; [KNOWN-ISSUES.md](KNOWN-ISSUES.md) has the detail and the
workaround for each, and the [recovery guide](docs/recovery.md) has the recovery steps.

- **Same-user code is not contained.** The hook checks the agent's tool calls. Path races by
  agent-started processes are not contained: a script or background job the agent started can swap
  a file or link between the check and its use (ENT-12).
- **The lock is friction against agent-started processes, not a boundary.** The terminal and
  typed-phrase check stops the agent's own tool calls and plain scripts, not a program that opens a
  pseudo-terminal (ENT-14).
- **The init grants widen writes outside the project**: Claude Code's task folder, the OS temp folder, the system `/tmp`
  and `~/.claude/plans` are writable in every mode (DEV-20).
- **Headless `claude -p` and CI have no user channel, so the tally is invisible there.** Read
  `secvelope observe --since` after such a run (DEV-18).
- **The denial journal holds concrete targets** (paths, commands, URLs) in `.secvelope/reports/denials.json`,
  kept from the agent only by the hard deny set over `.secvelope` (ENT-13).
- **Keychain custody is at rest only**: a running MCP server's secrets are visible to same-user
  processes ([docs/mcp.md](docs/mcp.md#keychain-custody-at-rest-only)).
- **Verify detects damage, not a rewrite by a key holder**: only a cut saved outside the project
  shows a rewritten history (ENT-16).
- **Audit self-matching is string-level.** A command the gate cannot parse is blocked when its text
  names `secvelope`, even in prose, which mostly hits work on Secvelope itself; splicing a name by
  command substitution (`$(printf secv)elope`) runs unchecked in audit (ENT-10).
- **Uninstall order matters.** After `npm rm -g` without `secvelope remove`, stale `.mcp.json` proxy
  entries break MCP servers and the leftover hook blocks every tool call; the recovery guide has a
  `remove` fallback for when the CLI is already gone (DEV-19).

### CI: OWASP policy test in GitHub Actions

Run the OWASP probes on every push with a pinned Secvelope version, so an upgrade is a reviewed change.
Until 0.6.1 is on the npm registry, the job installs the tarball you were given by its path (commit it
next to the workflow, or fetch it into the job and check its SHA-256 first):

```yaml
name: secvelope-policy
on: [push, pull_request]
permissions:
  contents: read
jobs:
  owasp:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0
        with:
          node-version: 22
      # Registry alternative: npm install --global @yadriworks/secvelope-cli@0.6.1
      - run: npm install --global ./yadriworks-secvelope-cli-0.6.1.tgz
      - run: secvelope init --no-hooks --template claude-code
      - run: secvelope policy test --owasp
```

`secvelope init --no-hooks --template claude-code` creates the policy, keys and local gate on the runner
without a Claude Code hook (the runner has no `.claude` folder, so the template is named; use
`owasp-baseline` to test that one). The `.secvelope` folder is not committed (`secvelope init` adds it to `.git/info/exclude`), so the
job tests the policy `secvelope init` writes for the pinned version, not edits you accepted locally.
The job fails when a mapped claim does not hold.

### Cursor and Codex today

For Codex, use [the optional project hook](docs/agent-launch.md#connect-codex). For Cursor or a custom Codex integration, route tool calls
through `secvelope check` wherever you control the code that runs them, for example an MCP server or a
wrapper script you give the agent instead of a raw command:

```sh
secvelope init --no-hooks                                   # once per project: policy, keys and local gate, no Claude Code hook
echo '{"tool":"read","path":".env"}' | secvelope check      # exit 2: denied, one sentence on stderr
examples/shell/secvelope-guard.sh -- npm test               # runs npm test only if the gate allows it
```

`secvelope check` exits 0 to allow and 2 to deny; any failure to check is a deny. It sees only the calls routed through it: built-in calls outside the hook or wrapper are not
checked. The call shapes, exit codes and runnable [examples](examples/) are in
[docs/any-agent.md](docs/any-agent.md).

## Schema and templates

`@yadriworks/secvelope-core/schema.json` is a standard draft-07 editor schema for
complete policies. Runtime rules are isolated from editor customizations.
Both enforce the same UTF-16 pattern limit. Unknown controls are rejected;
the only content-guardrail provider accepted here is `local`, which enables
fixed local input checks when the gate evaluates a call, with the optional
family keys `injection` (`deny`, `audit`), `unsafe` (`deny`, `audit`) and `pii`
(`deny`, `egress`, `audit`) and no caller patterns ([content guardrails](#content-guardrails)).
Three examples in `policies/templates` cover starter, coding and pipeline policy shapes,
with the shipped content guardrails on. Review them before reuse.

</details>

<details>
<summary>Licensing, architecture and guided workflows</summary>

## License, contributions and security

Secvelope is licensed in two parts:

- **Engine and CLI** (the repository root, `packages/core` and
  `packages/cli`): AGPL-3.0-only, or a commercial license as an alternative.
  See [LICENSE](LICENSE) for the AGPL-3.0-only terms and
  [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for the commercial option.
- **Adapters and policies** (everything under `examples/` and everything
  under `policies/`): Apache-2.0. See [examples/LICENSE](examples/LICENSE),
  [policies/LICENSE](policies/LICENSE) and
  [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt).

Original MIT notices for derived portions are retained in
[LICENSES/MIT-derived.txt](LICENSES/MIT-derived.txt) and the packed package.
See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute, including the
[contributor license agreement](CLA.md) for the AGPL parts, and
[SECURITY.md](SECURITY.md) for vulnerability reporting, and
[docs/threat-model.md](docs/threat-model.md) for what each tier enforces and the known bypasses.

[PROVENANCE.md](PROVENANCE.md) records the historical scaffold extraction;
[POLICY-PROVENANCE.md](POLICY-PROVENANCE.md) records the policy additions and
their source transformations. [GATE-PROVENANCE.md](GATE-PROVENANCE.md) describes
the gate adaptation and its remaining integration limits.

Secvelope is open source under AGPL-3.0 (see [`LICENSE`](LICENSE)). Commercial licensing (including proprietary or closed-source integration) and commercial support require YadriWorks Inc. — reach out to `support@yadriworks.ai`.

## Guided workflows

Start with the [user guide](docs/user-guide.md) to choose your role and follow its
linked lifecycle walkthrough from setup through retirement. The
[developer guide](docs/developer-guide.md) covers installation and integration.
The [persona walkthroughs](docs/personas/index.html) give one page per role (solo
developer, platform, MCP, security, air-gapped, Kubernetes, cloud, agency, framework
vendor, compliance) with the commands to run.
The [anime demo brief](docs/demo-video-brief.md) provides a timed narration and
capture plan for explaining the lifecycle.

## Architecture

How Secvelope checks an agent's tool calls locally, records each decision, and lets you verify and export the evidence:

```mermaid
flowchart LR
  agent["Any AI Agent<br/>Claude Code, Python / Node / Shell agents,<br/>OpenAI Agents SDK, MCP tools"]
  gate["Secvelope Local Gate<br/>secvelope check + policy.json<br/>local by default; optional Sentinel upload off until connected<br/><br/>Evaluates shell commands, package runners,<br/>exec wrappers, file reads/writes,<br/>network/metadata targets, MCP calls"]
  allow["Allow<br/>execute tool call"]
  deny["Deny<br/>block + redact secrets before logging"]
  journal["Signed Receipt Journal<br/>.secvelope/receipts<br/>tamper-evident hash chain"]
  export["secvelope verify /<br/>Compliance &amp; SIEM Export"]
  agent -->|tool calls| gate
  gate -->|allow| allow
  gate -->|deny| deny
  allow --> journal
  deny --> journal
  journal --> export
```

[High-res architecture diagram](docs/secvelope-architecture.svg) (SVG, scales to any resolution)

## Setup guides: four tracks

Secvelope is agent-agnostic: Claude Code is wired natively through its hooks, and every other
agent reaches the same local gate through `secvelope check`, the in-process server SDK, or the
single-policy loopback sidecar. Step-by-step, copy-pasteable commands for each track are in
[docs/setup-guides.md](docs/setup-guides.md).

| Track | One-command start | Then |
|---|---|---|
| **1. Claude Code** | `secvelope init` (detects Claude Code and wires its `PreToolUse` hook) | `secvelope status`; installer: `sh scripts/install.sh --profile developer --source .` |
| **2. Other coding agents** (Cursor, Codex, Aider, Windsurf) | `secvelope init --no-hooks` | `echo '{"tool":"read","path":".env"}' \| secvelope check`; `examples/shell/secvelope-guard.sh -- npm test`; commands run from a subfolder find the project automatically |
| **3. General-purpose agents running locally** (OpenClaw, Python, Node, shell, MCP) | `secvelope init --template default --no-hooks` | `secvelope check --json` per tool call; typed argument rules and HTTP `POST` rules in the policy; `approval-required` (exit 3) then `secvelope approve APPROVAL_ID` and `secvelope check --approval-token TOKEN` |
| **4. Third-party, backend and enterprise agents** | `SECVELOPE_SIDECAR_TOKEN=... secvelope sidecar --port 8080 --tenants-dir ./tenants` (a bearer token is required) | Local control plane: `secvelope setup && secvelope init && secvelope enforce`, `secvelope local up\|status\|stop\|demo --bundle DIR`; In-process `server-sdk`; OTLP SIEM via `SECVELOPE_OTLP_ENDPOINT`; `secvelope export --signed` and `secvelope-verify-standalone.cjs` |

</details>
