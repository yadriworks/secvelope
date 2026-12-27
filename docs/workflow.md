# Who is allowed to confirm an appointment?

The agent can request a reply. Only the calendar service can confirm the
appointment, and it needs independent evidence of the customer's YES. A
calendar that already says Confirmed cannot serve as that evidence.

## Try it offline

Use a development checkout on Node.js 22.14 or later. Run the setup once.

```sh
npm ci --ignore-scripts
node examples/node/workflow.mjs appointments
```

Try `voice`, `coding`, `support` or `data-pipeline` in place of `appointments`.
The example uses a temporary in-memory database and named sample tools.
A simulated commit changes only the model. No calls, messages, deployments
or live project changes occur. Node may print an experimental SQLite notice.

## Describe a job in your own words

[Draft a workflow](policy-drafts.md) with an optional local language model, or
run `secvelope workflow draft --template appointments` without one. The model
can suggest catalogue steps or sketch an unbound design. Only an owner
catalogue supplies the executable actions. Review the actor, proof and time
window for every state before loading a specification below.

## From a template to an active version

An ordinary Secvelope project keeps its existing policy. The workflow feature
is optional. Pick an [example](../policies/workflows/) from a reviewed source
revision or use a company-approved catalogue. Keep the catalogue under owner
control. A remote file is never automatically loaded or trusted.

Each approved function specifies its description, actor, tool, source state,
next state and any required event and lifetime. The features list is controlled
English. Matching ignores case and a final full stop. Unknown wording,
duplicate actions in one state and unreachable states fail. No model or
network call participates in the decision.

| While pending | Result |
| --- | --- |
| Agent tries to confirm | Wrong actor |
| Calendar service tries before a reply | Evidence required |
| Customer reply verified by the host | The event is recorded for this request only |
| Calendar service retries with valid evidence | One local commit |
| Same request version is retried | Stale version |

Use an initialised project with an accepted enforce policy. The tool names
in the specification must already have explicit grants in that project.
The example tool names are placeholders. Bind them to a protected application
before authorising real tools. Review any necessary base-policy change with
`secvelope policy check` and `secvelope policy accept`. A company denial still
wins. The reference-only adapter rejects matched argument-dependent rules
because it cannot inspect an external payload. Tool approvals remain blocked.

Run the following from the source root with the installed CLI. Use
`node packages/cli/bin/secvelope.cjs` instead of `secvelope` in a checkout.
Set `--project DIR` on each command when the project is elsewhere.

```sh
secvelope workflow plan --policy policies/workflows/appointments.json
secvelope workflow show --json
secvelope workflow confirm
secvelope workflow audit
secvelope workflow simulate
secvelope workflow enforce
secvelope trust-view --workflow
```

Read the version, digest and state table before confirming. Confirmation
and promotion use the human terminal check. If the platform cannot establish
human presence, promotion is unavailable. Drafting leaves the current version
alone. A change to the accepted project policy requires revalidation.
This preview has one active workflow per project.

Audit replays a fixture in isolation. For your own sanitised test use
`secvelope workflow audit --policy trace.json`. Each step declares its expected
decision. These labels have authority only in the disposable test database.

```json
[
  {"actor":"agent","action":"mcp__booking__request","expect":"allow"},
  {"actor":"agent","action":"mcp__booking__confirm","expect":"deny"},
  {"actor":"service","action":"mcp__booking__confirm","expect":"deny"},
  {"actor":"source","action":"mcp__booking__confirm","event":"inbound-yes","expect":"allow"},
  {"actor":"service","action":"mcp__booking__confirm","expect":"allow"}
]
```

The simulation walks reachable actions, testing wrong actors and required
evidence. A mismatch prevents promotion. Audit is an offline replay in this
preview. It does not monitor live traffic. Ordinary `secvelope check`, hooks
and the sidecar do not acquire state enforcement by running these commands.

## Integrate the trusted writer

The [independent compiler and runtime](../packages/cli/lib/envelope/index.js)
accept JSON and a host-owned synchronous SQLite connection. The
[Secvelope adapter](../packages/cli/lib/server-sdk.cjs) checks role policies.
For versioned project enforcement the trusted service calls
[`workflow.apply(project, operation, principal, input)`](../packages/cli/lib/workflow.cjs).
See [the project test](../test/workflow-project.test.js) for a complete example.

1. The owner calls `start` with subject, request, agent, service, source and
   expires. These are opaque identifiers and an absolute expiry in host
   milliseconds. Each subject and request ID is single-use per project.
2. The host maps an authenticated principal to `execute` with subject, request,
   version and action. Never forward an agent-supplied principal. The host
   must bind the immutable payload, recipients and parameters to this request.
3. Only a trusted provider adapter calls `observe`. It verifies sender,
   intent, exact operation and timing first. Add event ID, kind and occurrence
   time to the same reference for the current version. No raw reply is needed.
4. The authorised service calls `execute`. Only an explicit allow response
   permits dispatch. On any exception, denial, missing receipt or unknown
   result, stop and reconcile. Use the commit ID for idempotent delivery.

The local transaction records the change and consumes proof. The signed
decision is written afterwards. A signing failure withholds authorisation
and leaves a local intent requiring manual reconciliation. Keep the database,
policy, identities, receipt store and credentials outside the agent's control.
Run one installation per tenant. An agent with direct database credentials
can bypass the dispatcher.

Trust View verifies a separate local stream of replay and execute decisions.
Save `secvelope trust-view --workflow --json` outside the project and supply it
later with `--expected-cut FILE` to check continuity. This does not attest to
the sender, provider delivery, completeness of observations or a live outcome.
Compare dispatch and provider logs before claiming success.

## Review a problem and its dependencies

Use a local Ollama model and a synthetic description. Run this example from
the checkout root. The optional `--brief` flag writes your description and the
compiled state policies to a new private JSON file. Keep it out of source control.
Without this flag the CLI does not add the problem statement to a saved bundle.

```sh
node packages/cli/bin/secvelope.cjs workflow draft \
  "Fix a checkout display bug. The agent must inspect the issue, propose a patch and submit that exact build for testing. Only the test service may record independent passing tests for that build. Only the review service may accept the tested build after a human approves it. Stop at acceptance without deploying." \
  --local-model qwen3:1.7b --policy examples/workflows/reviewed-patch.json \
  --brief review.json
```

The agent can inspect the issue, propose a patch and submit a build. A service
can record passing tests only after receiving independent evidence. Acceptance
requires a separate service action with approval evidence. The example uses
a ten-minute lifetime for each event and stops at acceptance.

Each state denies unlisted actions. Each entry in `enterViaAny` describes one
incoming transition, its actor and any evidence. Multiple entries represent
alternative paths. The initial state has no predecessor. A terminal state has
no outgoing action. The preview digest covers the compiled proposal and excludes
the problem text. Check that every requested constraint is actually represented
before considering an independent plan.

A brief has no authority to change a project. To simulate, produce a separate
`--bundle` from a reviewed catalogue and compare its transitions and policies
with the brief. A model may produce a different proposal on a later run.
The application must bind evidence to the correct request and build, enforce
the service role, and authenticate event sources. The role alone cannot prove
that two different services supplied the evidence. A standard coding hook
cannot infer a workflow state from free text or give itself MCP access.

For a guided example with a local ledger and confined workers, see [the disputed delivery fee](guided-refund.md).
