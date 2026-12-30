<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# What did Secvelope let through?

`secvelope trust-view` checks a project's signed history and explains its permission
decisions in plain English. It works offline by default, without a model or account.

## Try two requests

From the repository root, run `node scripts/preview-check.js --setup` once
with Node.js 22.14 or later. Then try the following in a POSIX shell. It creates
a temporary project with a default policy and leaves the evidence there for review.

```sh
cli="$PWD/packages/cli/bin/secvelope.cjs"
demo="$(mktemp -d)" &&
printf 'Sample project\n' > "$demo/README.md" &&
node "$cli" init --project "$demo" --no-hooks
printf '%s\n' '{"tool":"read","path":"README.md"}' | node "$cli" check --project "$demo" --agent inventory
printf '%s\n' '{"tool":"read","path":".env"}' | node "$cli" check --project "$demo" --agent inventory || test "$?" -eq 2
node "$cli" trust-view --project "$demo" --agent inventory
node "$cli" stop --project "$demo"
```

The second check exits 2 by design. These requests check permission without
running either read tool. The summary includes the following lines.

```text
Secvelope allowed one file read and refused one file read.
One refusal was for a protected file.
```

An agent must [honour the gate's answer](any-agent.md) before running a tool.
Compare the report with the tool log to check what actually ran.

## Read the evidence

Use `node "$cli"` in place of `secvelope` from a source checkout.

- `secvelope trust-view` covers the local project. Use `--project DIR` for another
  project. Separate [sidecar activity](agent-trust.md) stays outside this report.
- `--agent inventory` selects the default session naming pattern. Use
  `secvelope runs` and `--session ID` for a custom session. Labels are
  caller-supplied. Anyone can reuse a label, including a self-test label.
- Each signed decision counts once. A hook and an MCP gateway can each sign a
  decision for the same call. The summary excludes sessions labelled as internal
  probes or relocation, while verification covers the entire project.
- The report distinguishes allowed, refused and approval-required decisions.
  Look for advisory warnings, incomplete checks and restrictions that recording
  modes let through. It also flags policy changes. Repeat the test under the
  current rules before relying on an earlier result.
- Local verification alone cannot detect every rollback or replacement of local
  state. Save a successful `secvelope verify --json` result outside the project
  under independent control. Later run `secvelope trust-view --expected-cut FILE`.
  The history must match or extend that checkpoint. A failed check withholds
  all activity counts, even for a filtered view.

`--json` returns `secvelope.trust-view.v1` with verification status, scope and a
review recommendation. A verified report includes counts and broad action
categories. Neither view prints tool arguments, paths, commands or session IDs
in the summary. Exit 0 means the history verified, even if nothing matched or
every request was refused. No result proves identity, execution, correctness
or visibility into calls outside Secvelope. Never use this report to authorise
a tool call.

## Optional local wording

`secvelope trust-view --local-model NAME` lets an installed model choose among
fixed headings and explanations. Secvelope sends a generic menu and the model
name to the Ollama endpoint on `127.0.0.1:11434`. Project data stays out of the
prompt. Use a local service and model you trust to run offline. Secvelope cannot
verify how that service handles requests.

Secvelope computes every count and recommendation. If the service is unavailable,
takes over eight seconds or returns unapproved wording, the report falls back
to standard text. `--json` and `--local-model` are mutually exclusive.
