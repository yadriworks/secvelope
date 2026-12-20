# Describe the job an agent may do

Start with a question. Should Claude be able to edit a file? Use a project
policy. Should an agent be able to confirm an appointment while the customer
has yet to reply? That decision also depends on state and independent
evidence. Use a workflow with a trusted application writer.

## See a workflow without signing in

With Ringwall installed, run the following from any folder. No project,
model, account or provider connection is needed for this preview.

```sh
ringwall workflow draft --template appointments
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

## Write your own description

If you run Ollama locally with an installed model, replace the model name
below with one from `ollama list`. Run without the sentence to use a prompt.
You can also use `ringwall policy draft` with `--local-model` for this workflow.

```sh
ringwall workflow draft "Text the customer to confirm an appointment. Only the calendar service may confirm once that customer replies YES." --local-model qwen3:1.7b --out draft.json
```

Ringwall sends the description and catalogue information to the local Ollama
service at `127.0.0.1:11434`. Use a trusted local service and model. A service
can log or forward input. Avoid customer data, credentials and shell history
for sensitive requests. Ringwall does not install a model or send the project
policy, files or receipts. A model failure stops the request.

- **Bounded** means there is a finite sequence with a stopping point. For a
  catalogue match Ringwall compiles the suggested steps using the owner's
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

Use an initialised project with the required tools explicitly granted in its
accepted enforce policy. Replace placeholder tools with reviewed integrations.
A model cannot add missing grants. Eligibility to plan does not guarantee
that an action will pass the project policy or replay.

```sh
ringwall workflow plan --policy draft.json
ringwall workflow show
ringwall workflow confirm
ringwall workflow audit
ringwall workflow simulate
ringwall workflow enforce
ringwall trust-view --workflow
```

Planning assigns a project version and digest. Confirm that version in a
separate terminal. Audit replays examples offline. Simulation exercises
state, actor and evidence checks. Only promote after reviewing the results.
Enforcement requires an [integrated writer](workflow.md#integrate-the-trusted-writer)
with authenticated identities and exclusive control over the change. A Claude
hook or sidecar alone cannot stop direct edits to application data.

## Narrow Claude Code permissions

In the project where you ran `ringwall init`, the current policy lives in
`.ringwall/policy.json`. Use the following from your own terminal.

```sh
ringwall policy check
ringwall policy draft "Claude may read the project, edit only src/, and never read secrets"
ringwall policy show
ringwall policy audit
ringwall policy simulate
```

Without a model, the compiler accepts a limited English grammar. Run
`ringwall policy draft` for a prompt, or pipe UTF-8 text. Examples include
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

Draft versions are stored in `.ringwall/workflows/policy-drafts/`. The draft
stores policy, checks and summary without the original sentence. Paths and
commands may still be sensitive. The local account and keys must be trusted.
Audit compares the old and proposed rules as enforced. Simulation checks
examples with disposable signed receipts. No requested tool runs.

Only after reviewing the changes, run `ringwall policy apply` at a human
terminal. It repeats the checks and requires confirmation of this version.
A changed baseline requires a fresh draft. Applying preserves the project
mode. In audit, ordinary policy denies are recorded. Use `ringwall enforce`
when ready to block them. Run `ringwall trust-view` to inspect routed calls.
