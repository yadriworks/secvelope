<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Developer guide to protecting an agent session

Secvelope checks tool calls against a policy in your project and records signed
decisions. Use enforce mode when a denied call must stop. Claude Code uses an
installed hook; another agent needs a tool executor that asks Secvelope before
acting and refuses to act without an allow answer.

This guide covers the 0.3.0 release candidate. Registry installation is available
only after publication. The separate self-serve login work is not part of this
candidate: the optional connection below uses an administrator-issued agent
credential. Local checks and receipts work without a control-plane account.

## Install the CLI

Use Node.js 22.14 or newer. Before publication, build from a reviewed checkout or
obtain its CLI tarball from your release owner. From that checkout:

```sh
npm ci --ignore-scripts
node scripts/pack-cli.js ./dist
npm install --global --offline --ignore-scripts --no-audit --no-fund ./dist/yadriworks-secvelope-cli-0.3.0.tgz
secvelope --version
```

The CLI tarball bundles its matching core package. Compare the printed version
and commit with the release owner's record. A build marked `plus uncommitted
changes` does not identify a clean source revision.

After the release owner has published the package, the registry install is:

```sh
npm install --global @yadriworks/secvelope-cli@0.3.0
secvelope --version
```

Publication and release checks are described in [Publishing](publishing.md).

## Initialize the project in enforce mode

Run setup commands yourself in a terminal. For a first exercise, create a demo
folder so the example files do not overwrite your application:

```sh
mkdir secvelope-demo
cd secvelope-demo
printf '# Demo\n' > README.md
printf 'EXAMPLE_ONLY=demo\n' > .env
secvelope init --template claude-code --mode enforce
secvelope status
secvelope test --skip-kernel
```

The `.env` file here contains a synthetic value. Initialization writes
`.secvelope/policy.json` and creates the local receipt store. When the Claude hook
is wired and can load, initialization also runs its first-block probe. The
separate `secvelope test` command exercises the local checks. Review the printed
mode, grants and limitations. The `claude-code` template
permits ordinary project work while denying listed secret paths and dangerous
operations. It also grants selected folders outside the project, including the
OS temporary folder; the printed grants and policy show their scope.

An existing project keeps its mode when you rerun `init` without `--mode`.
The explicit `--mode enforce` above selects enforce. If `status` says audit,
run `secvelope enforce` to enable blocking. Audit can return allow with
`wouldDeny: true`; it records an action that enforce would refuse.

`test --skip-kernel` checks the local tool-call path. It does not establish kernel
confinement. The kernel launcher remains a separate preview described in
[Kernel confinement](kernel.md).

## Start Claude Code or wire another agent

For Claude Code, initialization installs project hooks when Claude Code is found.
If needed, install them explicitly, then start a new session in the project:

```sh
secvelope hook claude
claude
```

Check `secvelope status` from another terminal. A hook being requested or installed
does not prove that a live session has used it: status distinguishes requested,
loaded and observed hook activity. Managed Claude Code settings can prevent the
project hook from loading. Follow the reported administrator action rather than
treating that session as protected. Details are in [Claude Code](claude-code.md).

For another agent, use `--no-hooks` when initializing a project that will not use
Claude Code. Put `secvelope check --json` inside the tool executor you control,
before it opens a file, starts a shell command or makes a request. Execute only
when the exit status is **0** and stdout is exactly one JSON object with
`"decision":"allow"`. Reject every other result, including a missing executable,
timeout, malformed answer or an allow body accompanied by a nonzero exit.

An instruction asking the agent to check itself does not enforce this contract.
Its built-in tools remain outside the gate unless their execution is routed
through the wrapper. Start with the repository's
[Node executor](../examples/node/guarded-tools.mjs) or
[Python executor](../examples/python/guarded_tools.py), and preserve the checked
path exactly when executing it. The complete input, path and redirect rules are
in [Any agent](any-agent.md). Native adapters for Codex, Gemini CLI and Cursor are
not included in this candidate; Cursor also has specific incompatibilities with
the Claude hook described there.

## Check an allowed read and a denied read

In the initialized demo project, these commands ask for decisions. They do not
read either file themselves:

```sh
printf '%s\n' '{"tool":"read","path":"README.md"}' | secvelope check --json --agent demo --session demo
printf 'exit=%s\n' "$?"
```

The expected exit code is **0**. Selected fields from the JSON response are:

```json
{"decision":"allow","code":null,"tool":"read","gateTool":"Read"}
```

Now check the synthetic secret-path fixture:

```sh
printf '%s\n' '{"tool":"read","path":".env"}' | secvelope check --json --agent demo --session demo
printf 'exit=%s\n' "$?"
```

The expected exit code is **2**. Selected response fields are:

```json
{"decision":"deny","code":"PATH_READDENY","tool":"read","gateTool":"Read"}
```

The full responses also contain receipt and session information. The deny prints
a sentence on stderr. An integrated executor must stop the read and relay that
sentence; it must not retry through an unchecked tool. A call Secvelope cannot
check also exits 2. If the problem is an unsupported shell form, simplify the
command and check the new form before executing it.

## Review a denial or a policy change

Use the reason code and receipt to decide whether a denied action belongs in the
project's policy. For an eligible false denial, inspect the proposal yourself:

```sh
secvelope allow RECEIPT --exact --for 30m
```

Replace `RECEIPT` with the denial's receipt identifier. Review the target, rule and
expiry before typing the confirmation phrase. The command can refuse a proposal
when it cannot derive a sufficiently narrow rule. It never widens secret-file,
guardrail, self-protection or Secvelope profile rules; the `.env` example above is
not a grant to approve. Folder grants can cover more than the original file, so
read the proposal even when the triggering call looked harmless.

For a deliberate manual policy edit, review `.secvelope/policy.json`, then run:

```sh
secvelope policy check
secvelope policy accept
secvelope policy test
secvelope status
```

`policy check` validates the file. `policy accept` shows the change and records
your acceptance; `policy test` exercises the mapped claims against the resulting
policy. Policy-loosening commands require a person in an interactive terminal
outside a coding agent and an editor terminal panel. Do not automate the
confirmation or ask an agent to change its own protection.

## Inspect decisions and retain verification evidence

```sh
secvelope runs
secvelope runs show demo
secvelope observe --since 10m
secvelope verify
```

`runs show demo` displays the session used in the examples. Use the actual session
ID from `runs` for Claude Code or another executor. `observe` follows new events;
stop it with Ctrl-C when finished.

A signed allow receipt proves that the decision was recorded, not that the tool
ran or succeeded. `verify` checks the tool-decision receipt chain, not kernel run
reports. Retain a successful verification's `cut` object, or its complete
successful `--json` output, outside the project under your control. Later, pass
that saved file to:

```sh
secvelope verify --expected-cut /path/to/saved-cut.json
```

This checks that the saved position still exists unchanged even if the history
has grown. A receipt store and its signing key on the same machine do not by
themselves prove that a same-user attacker has not rewritten the history. See
[Receipt scope](../README.md#evidence-and-scope) and the
[Threat model](threat-model.md).

## Connect and sync optional team activity

The candidate's credential storage supports macOS Keychain only. An administrator
must supply the control-plane URL, tenant, agent ID and an agent credential.
Provide the credential through the named environment variable using your
approved secret-handling process, rather than putting its value in a command:

```sh
secvelope connect --url "$CONTROL_PLANE_URL" --tenant "$TENANT_ID" --agent "$AGENT_ID" --token-env SECVELOPE_AGENT_CREDENTIAL
secvelope sync
secvelope status
```

Run first connection yourself in a terminal and review the destination and
labels. Connection succeeds only after the control plane commits the connected
event. The credential is stored in Keychain; `remote.json` contains connection
metadata. A tenant administrative key is not an agent credential.

Uploads carry decision metadata and self-reported labels, not tool arguments,
commands, paths or file contents. The local policy still decides each checked
call. A network outage does not turn a local deny into an allow: status shows
pending uploads and permanently refused events as parked. `sync` attempts an
upload now; a connected status alone does not prove that every event arrived.
See [Connection behavior](../README.md#connect-to-the-sentinel-control-plane).

## End a session or remove the integration

Review the session's decisions and any pending uploads before offboarding. To
stop team uploads while keeping local checks:

```sh
secvelope disconnect
```

To remove Secvelope from this project, run the following yourself in a terminal:

```sh
secvelope remove
```

Removal takes out Secvelope's managed hooks, restores supported MCP entries it
changed, stops the project service and offboards its connection. Signed receipts
are retained. Read the report for anything left in place and restart any open
Claude Code session, which can keep its previously loaded hook.

Use `secvelope remove --purge` only when you also intend to delete `.secvelope`.
It first creates and verifies an archive and asks for confirmation. That archive
contains receipt signing material: keep it private and retain the printed
verification command. Remove project integrations before uninstalling the CLI;
otherwise the remaining hooks cannot call it. Details are in
[Uninstall](../README.md#uninstall).

The gate's protection ends at its documented boundary. Allowed subprocesses can
perform file or network operations that the tool-call gate does not observe,
and tools that bypass the integration are unchecked. Keep ordinary access
controls, backups and code review alongside Secvelope; consult the
[known bypasses](threat-model.md#known-bypasses) before relying on it for a task.
