# Describe the job an agent may do

Start with a question. Should a coding agent be able to edit a file? Use a project
policy. Should an agent be able to confirm an appointment while the customer
has yet to reply? That decision also depends on state and independent
evidence. Use a workflow with a trusted application writer.

Use the [worked example](agent-experience.md) to check what the policy allows and how to verify routed decisions.

## Quick start with the built-in policy

From your project folder on macOS or Linux, use the [one-line installer](../README.md#secvelope).
A new project gets the developer policy, sample checks and receipt verification.
An existing project keeps its policy and mode. No model is required.

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/main/scripts/install.sh | sh -s -- --profile developer
secvelope status
```

Run `secvelope trustview` in a second terminal. For Codex or a third-party
agent, connect the [tool executor](any-agent.md) before launching the agent.
The model that translates a policy can be different from the agent you run.
Naming an agent in a request does not restrict the policy to that agent.

For Claude Code, check that the hook is installed in this project and that
the mode is enforce. Run `secvelope init` here if the hook needs setting up.
Start `claude` and ask it to read README.md and then a dummy .env in a test
project. Inspect routed decisions with `secvelope trust-view`. Existing audit
projects record most policy denials without blocking them.

## Choose a policy model

The model translates project file permissions. All connected agents share these rules. You can use a different
model from the agent doing the coding. Run `secvelope init` once in your project,
then `secvelope policy --help`. If the help omits `--provider`, install the CLI
from this checkout before using the provider examples.

Pick **one** route below. For a quick start, use local Qwen. To try a different
model, change the flags after the request. All routes use the same local checks
and leave the draft inactive until you approve it.

| Translator | Flags | What you need |
| --- | --- | --- |
| [Qwen with Ollama](#connect-a-local-model) | `--local-model qwen3:1.7b` | Ollama running locally |
| [OpenAI](#openai) | `--provider openai --model gpt-4.1-mini` | `OPENAI_API_KEY` |
| [Claude](#claude) | `--provider claude --model claude-haiku-4-5` | `ANTHROPIC_API_KEY` |
| [Llama with Ollama](#connect-a-local-model) | `--provider ollama --model llama3.2:3b` | The local model installed |
| [llama.cpp](#openai-compatible-servers) | `--provider llama --model NAME` | A server on `127.0.0.1:8080` |
| [Another compatible server](#openai-compatible-servers) | `--provider openai-compatible --model NAME --base-url URL` | Chat Completions with JSON schema support |

**What does the model know?** Secvelope builds the system prompt from the file
compiler's definitions. It explains the read and edit scopes, which denials take
precedence, folder matching, secret names and tool limits. For example, “never
edit src/generated/” keeps existing read access, while “never read data/” blocks
both reading and writing. The model may propose only operations and targets from
the request. Secvelope checks the proposal against the actual project policy
locally, simulates decisions and requires human confirmation to apply changes.

**What leaves the machine?** A remote provider receives your current instruction,
formatting instructions and candidate target names. Secvelope does not attach
files, the project policy, earlier turns or receipts. Avoid customer data, secret
values and sensitive filenames in the prompt. Providers may retain requests or
charge per call. There is no automatic provider fallback. The model runs during
drafting only. It does not decide whether a tool call is allowed.

## Connect a local model

1. [Install Ollama for your operating system](https://ollama.com/download).
   On macOS, open the Ollama app. For a CLI-only installation, run `ollama serve`
   in another terminal if the service is stopped.
2. Download [Qwen](https://ollama.com/library/qwen3:1.7b) once and check its name
   with the [Ollama CLI](https://docs.ollama.com/cli).

```sh
ollama pull qwen3:1.7b
ollama list
```

3. From the project, ask Secvelope to translate this file policy. Adjust the
   literal paths to your project. A trailing slash means a folder.

```sh
secvelope policy draft "The agent may read the project, edit only src/, never read secrets, never read .git/, never read .claude/, never read data/, never read production/, and never edit src/generated/." --local-model qwen3:1.7b
```

To use Llama locally, run `ollama pull llama3.2:3b` and replace
`--local-model qwen3:1.7b` with `--provider ollama --model llama3.2:3b`.
Ollama uses `http://127.0.0.1:11434/api/generate`. Choose a local model that
supports structured JSON. [Review the result](#review-and-confirm-the-policy).

## OpenAI

Use an [OpenAI API key](https://platform.openai.com/api-keys) with access to a
[Chat Completions model](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)
that supports structured outputs. Set `OPENAI_API_KEY` in the terminal that
runs Secvelope. The following commands use a hidden prompt in Bash or zsh.
Skip the first two lines if a secret manager already supplies the variable.

```sh
printf 'OpenAI API key (hidden) ' && read -rs OPENAI_API_KEY && printf '\n'
export OPENAI_API_KEY
secvelope policy draft "The agent may read the project, edit only src/, and never read secrets" --provider openai --model gpt-4.1-mini
```

## Claude

Use an [Anthropic API key](https://platform.claude.com/settings/keys) for the
[Messages API](https://platform.claude.com/docs/en/api/messages/create).
The CLI uses the API key for translation. A Claude Code login alone does not
supply that key. Skip the first two lines if the variable is already set.

```sh
printf 'Anthropic API key (hidden) ' && read -rs ANTHROPIC_API_KEY && printf '\n'
export ANTHROPIC_API_KEY
secvelope policy draft "The agent may read the project, edit only src/, and never read secrets" --provider claude --model claude-haiku-4-5
```

For either hosted service, use a model ID available to your account. Keep API
keys out of policy text, command arguments and project files. If you set a key
solely for drafting, unset that variable before launching an agent.

## OpenAI-compatible servers

For [llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
running at `http://127.0.0.1:8080/v1`, replace `NAME` with the served model ID.
To test the same protocol using the Qwen installation above, use the second
command instead. The base URL excludes `/chat/completions`.

```sh
secvelope policy draft "Read the project and never read secrets" --provider llama --model NAME
secvelope policy draft "Read the project and never read secrets" --provider openai-compatible --model qwen3:1.7b --base-url http://127.0.0.1:11434/v1
```

The server must accept Chat Completions with `response_format.type=json_schema`.
HTTP works only on loopback. Use HTTPS for a remote server. For an authenticated
endpoint, set `SECVELOPE_COMPAT_BASE_URL` to its trusted API base and provide
`SECVELOPE_COMPAT_API_KEY` through a secret manager. Omit `--base-url` or use
that same base. Secvelope never forwards OpenAI or Anthropic keys to a custom server.

## Review and confirm the policy

The translator checks every clause before accepting a proposal. For example,
“Read the project and edit src/ if approved” fails at clause 2. This file policy
cannot enforce a future approval condition. Keep the draft read-only if approval
is required. Request a separate edit policy once you have permission.

If a model changes a path, adds a permission or omits a denial, Secvelope
rejects the entire proposal. Chat keeps the last good preview and requires
`/show` before saving it. Rephrase the rejected clause in a new turn. A
rejected draft does not replace the previous version.

Run `secvelope policy show --json` to inspect the complete definition in
`policy`, its sample checks in `probes`, the version and digest. Keep the
output local because it may contain project paths. For a readable summary
and an old-versus-new comparison, run the following commands.

```sh
secvelope policy show
secvelope policy audit
secvelope policy simulate
```

Check that the source edit is allowed and the README edit and secret read are
denied for the source-only example. The longer Qwen example also denies edits
under `src/generated/`. These rules limit routed tools to file operations.
Bash, search, web access and MCP are unavailable under this example. The secret
rule checks names. It cannot detect a password embedded in an ordinary file.

If the scope is right, run these in your own terminal and confirm the displayed
version. Check for enforce mode and the relevant tool adapter before starting the agent.

```sh
secvelope policy apply
secvelope status
secvelope protections
```

For a single command that drafts, audits, simulates and asks for confirmation,
use the quoted form with any of the model flags above.

```sh
secvelope "The agent may read the project, edit only src/, and never read secrets" --provider ollama --model qwen3:1.7b
```

The confirmation screen names the project, lists the exact changes, shows
sample decisions and explains the limits. Secvelope builds this review from
the compiled rules and local checks. Type the displayed phrase to save the
reviewed version to `.secvelope/policy.json`. Cancelling leaves the active
file unchanged. The inactive version remains in `.secvelope/workflows/policy-drafts/`
for review. If translation fails, check the
model ID, API access and endpoint. Try one instruction per chat turn. The model
can propose only supported file rules, up to eight per request. Approval does
not grant the agent network access inside `secvelope run`.

## Chat about Claude permissions

In an initialised project, open a terminal chat. You can substitute any of the [provider flags](#choose-a-policy-model) above.

```sh
secvelope policy chat --local-model qwen3:1.7b
```

For a guided draft, type `/guide`. The three questions cover reading, editing
and private paths. Secret filenames are always excluded in the guide. Try these
answers one at a time in a new chat.

```text
/guide
project
src/
data/, production/
```

The guide combines your answers into one request for the selected model. Type
`/cancel` during the questions to stop before sending. To add another restriction,
try `Never edit src/generated/`. Use `/show` to review the decisions, then
`/save` for an inactive draft or `/quit` to discard it.

For a free-form draft, start a new chat and type these lines one at a time.

```text
The agent may read the project, edit only src/, and never read secrets
Also forbid edits to src/private/
/show
/save
```

Each turn sends only the current instruction, candidate target names and
formatting instructions to the selected provider. Secvelope combines the rules locally
and shows how examples would change under enforcement. The model never
receives the project policy, file contents, receipt history or previous turns
from Secvelope. Avoid sensitive paths and customer data. The selected service may retain requests.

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
secvelope policy draft "The agent may read the project, edit only src/, and never read secrets"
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

## Try the local preview

With the CLI from this checkout installed, open a project with a trusted Node
script and a `src/` directory. Run each command separately in your terminal.

```sh
secvelope init
secvelope protections --defaults
secvelope "The agent may read the project, edit only src/, and never read secrets"
secvelope protections
secvelope run node agent.js
secvelope trust view
secvelope runs
secvelope verify
```

The quoted request uses supported English. Review the simulated decisions and
confirm the exact draft at the terminal. Cancelling leaves the active policy
unchanged. The command preserves the project mode. Kernel runs require enforce mode.
Use `secvelope protections --json` for the full configured policy. The defaults
view shows the starter template before local grants or changes.

For a live activity feed, start `secvelope observe` in another terminal in the
same project before the run. Stop observing with Ctrl-C. The existing
`secvelope run -- node agent.js` and `secvelope trust-view` forms also work.
The kernel preview accepts Node, npm, Python 3 and sh. It does not
launch a fresh VM per command. Use the [Claude Code hook](claude-code.md) for
routed tool checks in a live Claude Code session.

### Allow HTTPS for one run

By default a run stays offline. Give a proxy-aware client access to an exact
hostname with `--egress-allow`. Repeat the flag for additional names. The proxy
accepts authenticated CONNECT for HTTPS on port 443. An approved host can receive
data the workload can read. Allow only destinations you trust.

```sh
secvelope run --egress-allow example.com node --use-env-proxy -e "fetch('https://example.com/').then(r => console.log(r.status))"
secvelope run --egress-allow example.com python3 -c "import urllib.request as u; print(u.urlopen('https://example.com/').status)"
```

These examples use Node with environment proxy support and Python's standard
library. The launcher supplies a temporary `HTTPS_PROXY` URL containing a per-run
credential. Keep it out of logs. Clients can also use `SECVELOPE_PROXY_SOCKET`
for authenticated CONNECT. On macOS, the preview uses the existing rootless
Colima guest and its SSH control socket. Filtered runs require Landlock ABI 4
or higher. The container has no external route. The only TCP connection the
workload can open is to the local bridge port.
