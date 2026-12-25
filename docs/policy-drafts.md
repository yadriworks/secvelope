# Describe the job an agent may do

Start with a question. Should Claude be able to edit a file? Use a project
policy. Should an agent be able to confirm an appointment while the customer
has yet to reply? That decision also depends on state and independent
evidence. Use a workflow with a trusted application writer.

See the [worked example and proposed agent session](agent-experience.md) for the limits of each stage.

## Quick start with the built-in policy

From your project folder on macOS or Linux, use the [one-line installer](../README.md#secvelope).
A new project gets the developer policy, sample checks and receipt verification.
An existing project keeps its policy and mode. No model is required.

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/main/scripts/install.sh | sh -s -- --profile developer
secvelope status
```

For Claude Code, check that the hook is installed in this project and that
the mode is enforce. Run `secvelope init` here if the hook needs setting up.
Start `claude` and ask it to read README.md and then a dummy .env in a test
project. Inspect routed decisions with `secvelope trust-view`. Existing audit
projects record most policy denials without blocking them.

## Connect a local model

This step is optional. Install [Ollama](https://ollama.com/download) on the
same machine. Start its app, or run `ollama serve` in a separate terminal
if the service is stopped. Use the [Ollama CLI](https://docs.ollama.com/cli)
to download a [small example model](https://ollama.com/library/qwen3:1.7b)
once and check the installed names.

```sh
ollama pull qwen3:1.7b
ollama list
```

Use `--local-model NAME` to point Secvelope at another installed local model
that supports structured JSON. Use its exact name and tag. The address is
fixed to `http://127.0.0.1:11434/api/generate`. Remote URLs, cloud models
and API keys are outside this setup. If a request fails, check that
`ollama list` works on the same machine and the selected model is present.

## Chat about Claude permissions

In an initialised project, open a terminal chat.

```sh
secvelope policy chat --local-model qwen3:1.7b
```

Type these lines one at a time and review the displayed changes after each.

```text
Claude may read the project, edit only src/, and never read secrets
Also forbid edits to src/private/
/show
/save
```

Each turn sends only the current instruction, candidate target names and
formatting instructions to local Ollama. Secvelope combines the rules locally
and shows how examples would change under enforcement. The model never
receives the project policy, file contents, receipt history or previous turns
from Secvelope. Avoid sensitive paths and customer data. The local service
may retain requests.

A later read or write scope replaces that operation's previous scope.
Denials accumulate. Use `/undo` to reverse the last revision, `/reset` to
start again, or `/quit` to discard the preview. Spell out file and folder
names. Conditional rules, arbitrary commands and new grants outside your
base policy are unsupported. Inspect every proposed rule. A model can
misinterpret a sentence.

`/save` creates an inactive version. For a single message instead, run
`secvelope policy draft "Let Claude read README.md but never access .env" --local-model qwen3:1.7b`.
Review and test the version, then apply only if you agree.

```sh
secvelope policy show
secvelope policy audit
secvelope policy simulate
secvelope policy apply
secvelope status
```

Apply requires a person in a separate terminal and preserves the mode. Check
enforcement and the hook before starting `claude`. This file policy applies
to the project. Workflow transitions use the separate path below.

## See a workflow without signing in

With Secvelope installed, run the following from any folder. No project,
model, account or provider connection is needed for this preview.

```sh
secvelope workflow draft --template appointments
```

| State | Who can act | What must happen | Next |
| --- | --- | --- | --- |
| draft | Agent | Request confirmation | pending |
| pending | Calendar service | Verify an independent YES for this request within 600 seconds | confirmed |
| confirmed | Nobody | Stop | — |

The proposed policy denies every other action. The agent cannot supply the
reply or write the confirmation. The application must enforce those
boundaries. A preview changes no permissions. Try `coding`, `support`,
`voice` or `data-pipeline` for other jobs.

## Describe the agent and save a bundle

Use this path for an application where different actors can act at different
times. If you already used quick start, keep the same project. To draft
**before** creating project state, install only the CLI with the following
command instead of quick start.

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/main/scripts/install.sh | sh -s -- --profile developer --no-setup --no-demo
```

From your project folder, run the following and enter the agent's function
when prompted. Ensure the CLI is on PATH. The default bin folder is
`$HOME/.local/bin`.

```sh
secvelope workflow draft --local-model qwen3:1.7b --bundle agent.json
```

> Text the customer to confirm an appointment. Only the calendar service
> may confirm once that customer replies YES.

Review `agent.json`. It contains the selected specification, the state
machine, the policy for each state and a digest. The digest detects edits.
Verify the source separately. The bundle contains no activation or grants
for this project. Save it in a trusted location. To skip the model, run
`secvelope workflow draft --template appointments --bundle agent.json`
instead. Existing files are never overwritten.

```sh
secvelope workflow simulate --bundle agent.json
secvelope init --bundle agent.json
```

The first command uses synthetic grants and disposable state. Expect the
agent's direct confirmation to fail and early service confirmation to
require evidence. The second validates the bundle, initialises the base
if needed and checks the actual project permissions. On a fresh project
the sample tool names normally have **no grants**. A blocked result stops
workflow setup. Do not start the workflow. Review the real tool bindings
and independent evidence source with the application owner, then retry
init. Do not grant placeholder tools just to pass a demonstration.

Secvelope sends the description and catalogue information to the local Ollama
service at `127.0.0.1:11434`. Use a trusted local service and model. A service
can log or forward input. Avoid customer data, credentials and shell history
for sensitive requests. Secvelope does not install a model or send the project
policy, files or receipts. A model failure stops the request.

- **Bounded** means there is a finite sequence with a stopping point. For a
  catalogue match Secvelope compiles the suggested steps using the owner's
  actors, tool names and evidence requirements. It checks reachability,
  complete paths and project grants. Review each step against your request.
  A model can misunderstand wording or select the wrong job. Template time
  limits are fixed even if the description asks for a different limit.
- **Unbounded or unclear** means the preview asks for a narrower task.
  Name one deliverable, the actions, the verifier and the stopping point.
  Classification is advisory. It cannot establish that a job is safe.
- **Unbound design** means a model sketched a new job outside the catalogue.
  The names, evidence and time limits are suggestions. Review them with the
  application owner. Create a [catalogue](../policies/workflows/) with real
  tool bindings and independent sources. Pass that specification using
  `--policy reviewed.json` with `--local-model` to constrain the choice.
  A sketch cannot be exported as a runnable specification.

Use `--json` to inspect the bundle, including the machine, per-state
default-deny policies, digest and planning blockers. Save this output outside
the project for comparison. The digest identifies the preview and its
readiness. It does not prove intent or confer approval. For catalogue matches
`--out draft.json` writes the specification alone to a new file in the current
folder. Review that exact file. Generation can vary between runs.

## Review and test one version

After a successful bundle init, the project already has a plan. Use the following review sequence with tools explicitly granted in its
accepted enforce policy. Replace placeholder tools with reviewed integrations.
A model cannot add missing grants. Eligibility to plan does not guarantee
that an action will pass the project policy or replay.

```sh
secvelope workflow show
secvelope workflow confirm
secvelope workflow audit
secvelope workflow simulate
secvelope workflow enforce
secvelope trust-view --workflow
```

For a specification saved with `--out` instead of a bundle, first run `secvelope workflow plan --policy draft.json`. Planning assigns a project version and digest. Confirm that version in a
separate terminal. Audit replays examples offline. Simulation exercises
state, actor and evidence checks. Only promote after reviewing the results.
Enforcement requires an [integrated writer](workflow.md#integrate-the-trusted-writer)
with authenticated identities and exclusive control over the change. A Claude
hook or sidecar alone cannot stop direct edits to application data. Once the approved version is active, start your integrated agent using its normal command and inspect `secvelope trust-view --workflow` after its first routed request.

## Narrow Claude Code permissions

In the project where you ran `secvelope init`, the current policy lives in
`.secvelope/policy.json`. Use the following from your own terminal.

```sh
secvelope policy check
secvelope policy draft "Claude may read the project, edit only src/, and never read secrets"
secvelope policy show
secvelope policy audit
secvelope policy simulate
```

Without a model, the compiler accepts a limited English grammar. Run
`secvelope policy draft` for a prompt, or pipe UTF-8 text. Examples include
`Make Claude read-only`, `Allow Claude to read README.md` and
`Deny reading .env`. Use literal project paths and a trailing slash for
directories. Unsupported or conflicting rules stop drafting.

The example still allows reading README.md and editing src/example.js on the
standard Claude template. It blocks writing README.md and reading .env.
File restrictions also disable other tools including Bash, search and MCP
unless supported and explicitly included. Review the full summary, including
the loss of tools you may need. Secret rules match filenames and directories.
They cannot find credentials inside arbitrary content. Command rules limit
Bash segments and cannot confine subprocesses.

Draft versions are stored in `.secvelope/workflows/policy-drafts/`. The draft
stores policy, checks and summary without the original sentence. Paths and
commands may still be sensitive. The local account and keys must be trusted.
Audit compares the old and proposed rules as enforced. Simulation checks
examples with disposable signed receipts. No requested tool runs.

Only after reviewing the changes, run `secvelope policy apply` at a human
terminal. It repeats the checks and requires confirmation of this version.
A changed baseline requires a fresh draft. Applying preserves the project
mode. In audit, ordinary policy denies are recorded. Use `secvelope enforce`
when ready to block them. Run `secvelope trust-view` to inspect routed calls.

## Check the result

For the example that limits edits to `src/`, use a fresh development project
with a README, a disposable `.env` and `src/` and `docs/` directories.
Check that `secvelope status` reports enforce mode and the expected hook.
In audit mode most policy denials are reported without blocking the call.
Do not switch an existing project to enforce mode until you have reviewed the impact.

Run these checks separately after approval. They request decisions without performing
the reads or writes. A deny returns exit code 2. Expect allow, deny, allow, deny.

```sh
echo '{"tool":"read","path":"README.md"}' | secvelope check
echo '{"tool":"read","path":".env"}' | secvelope check
echo '{"tool":"write","path":"src/demo.js","content":"demo"}' | secvelope check
echo '{"tool":"write","path":"docs/team.md","content":"demo"}' | secvelope check
secvelope verify
secvelope trust-view
```

The change to check is the last one. On a fresh developer baseline a write to
`docs/team.md` is allowed. The example narrows edits to `src/`, so the same
request now fails. If any result is unexpected, hold deployment and review
`secvelope policy show` and the active `.secvelope/policy.json`.

When measuring setup time, separate the one-time model download, the time
to produce a reviewed draft and the owner's approval. A passing local check
does not qualify a production rollout. Test the actual agent route with
fictional data first. Verify that denied operations have no side effects,
check the application's own records and rehearse rollback with the operator
before extending the policy to live workloads.
