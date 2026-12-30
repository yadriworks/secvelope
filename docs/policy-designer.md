<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Design a policy before an agent starts

## The checkout incident

A developer asked a coding agent to fix a checkout display problem. The active policy allowed edits under `src/`. A simulated draft would have protected authentication, generated code and billing. The agent used the active grants and wrote three harmless test files inside those directories. The shell was blocked. That result told the developer nothing about file access.

The customer should be able to answer three questions before starting work. Which rules are live? What will change? What will still require a trusted service?

## First session · implementation preview

In an initialized project, open a personal terminal and run `secvelope policy`. Inspect the active mode and digest first. A pending draft is labeled separately. Review it before starting a replacement. Closing the menu makes no policy changes.

Choose built-in drafting to stay offline, or select Ollama to discover local models on the loopback interface. If needed, install Ollama and pull a local model such as `qwen3:1.7b` separately. Hosted translation requires a provider, a model and explicit consent before a request. Keys belong in the provider environment. A model selection applies to this conversation only.

Try the following requests as separate turns. Supply them at the conversation prompt. The optional `/guide` asks for paths one at a time.

```text
Read the project, edit only src/, and never read secrets.
Never read customer-data/ and never read production/.
Never edit src/generated/, never edit src/auth/, and never edit src/billing/.
/show
/save
```

Check the proposed behavior. Read a public README and edit a checkout file under src. Deny direct reads of the private folders and writes in all three protected subfolders. A file-only policy also limits shell and MCP calls. Test these separately. File names alone cannot identify secrets inside ordinary files.

After saving, run `secvelope policy audit`, then `secvelope policy simulate`. To activate the reviewed version, run `secvelope policy apply` in a personal terminal and confirm the exact change. Check `secvelope status` and use `secvelope trustview` to observe routed tool decisions. Review the [drafting guide](policy-drafts.md) for explicit provider flags and the [agent guide](agent-experience.md) for enforcement boundaries.

## Target journey and release tests

The following describes the target for subsequent work. The current project file policy applies across all connected agents. Workflow actions still require a trusted application that implements the transitions.

| Customer | Job | Required observation |
|---|---|---|
| Developer reading or refactoring code (DEV-01/02) | Start with bundled defaults, choose local or offline drafting and refine the checkout restrictions. | The current digest stays fixed through edits, simulation, cancel and model failures. Only explicit approval changes it. |
| Test owner (DEV-03) | Decide whether an agent may run tests or a service must verify results. | An unsupported shell grant is explained. A shell denial cannot pass a file-denial assertion. |
| Release maintainer (DEV-09/10) | Submit a specific build, wait for independent tests and require human approval before acceptance. | The agent cannot approve its own build. Wrong build, missing proof and expired evidence keep the state unchanged. |
| Support operator (ENT-01) | Prepare a refund while a separate service verifies approval. | The draft names the allowed actor, action, evidence and expiry at every state. A missing integration prevents activation. |
| Application owner (ENT-10) | Confirm an appointment only on evidence of a reply tied to the same request. | No live customer contact is needed for rehearsal. A service rejects duplicates and evidence for a different appointment. |
| Returning reviewer | Open another project, inspect or change the saved provider, and start with a newer draft pending. | No implicit hosted requests. Pause before launching under old grants. Verify the selected policy and report hook, executor and kernel coverage separately. |

### Crawl

Start from one command. Inspect or change rules. Ask for further changes after each valid proposal, preserve prior restrictions and show conflicts. Simulate real tool types. Pause before launching when a pending draft differs from active permissions. Cancel by default.

### Walk

Remember an opted-in provider outside project control. Protect credentials with OS facilities or explicit references. For stateful jobs, capture the problem, completion criteria, trusted actors and stopping point. Show an inspectable [workflow](workflow.md) and the missing grants. Bind review to an exact base and candidate. Rehearse rollback and recovery after interruption.

### Run

A connected executor must validate every transition against trusted state and independent evidence. Report the policy digest, actor and decision without exposing protected data. Measure fresh and repeat setup time on Mac and Linux, report model download separately, and distinguish simulation from live enforcement. Verify zero unapproved transmissions, silent launches under an outdated policy and approvals after drift in the acceptance fixtures.

## What happens when a request fails?

A later edit cannot clear an unresolved instruction. Saving stays paused even
after you view the draft. When offered, use `/offline` to preview a rejected
restriction with the built-in translator. Check the new decisions. To abandon
a rejected instruction deliberately, use `/discard`. Use `/reset` to clear the
conversation or `/quit` to exit without saving.

## Which version will run?

In a configured Claude Code project, `secvelope run --hook claude` pauses
when a saved policy draft is inactive. Type `review` to audit, simulate and
review the exact revision for approval. Type `edit` to return to the designer
without launching. A replacement starts from the active policy. Type `active`
and confirm separately to run once without the pending restrictions.
An empty reply cancels. An unattended launch cannot choose for you.

A kernel workload using the project policy also stops for a pending draft.
Review it before retrying. An explicit policy file supplied to wrap selects a
different policy source. These checks do not intercept direct starts outside
the CLI. Claude hook mode checks routed tools only. It does not sandbox Claude.
