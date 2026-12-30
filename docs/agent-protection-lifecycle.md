<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# The agent protection lifecycle

This walkthrough follows a coding agent working on a small project: a developer
installs Secvelope, the agent requests tools, a person reviews policy changes, and
a reviewer closes the session with retained evidence. Optional Sentinel steps
add a configured control plane. The same lifecycle applies to another agent only
when its real tool executor routes calls through the gate.

The exercise establishes the local tool-call boundary. It does not qualify an
enterprise fleet, the kernel preview or a production control-plane deployment.
Use synthetic data throughout and the reviewed 0.3.0 CLI described in the
[developer guide](developer-guide.md).

```mermaid
flowchart TD
    A[Define workload and owner] --> B[Install reviewed CLI]
    B --> C[Review and accept policy]
    C --> D[Verify actual tool integration]
    D --> E[Proposed tool call]
    E --> F{Gate result and receipt}
    F -->|Allow, exit 0| G[Executor runs the checked call]
    F -->|Deny, error or timeout| H[Executor stops]
    H --> I[Human review of reason and scope]
    I -->|Eligible approved change| C
    I -->|Keep denial| J[Review session evidence]
    G --> J
    J --> K[Retain verification cut]
    K --> L{Continue workload?}
    L -->|Yes| E
    L -->|Upgrade| B
    L -->|Retire| M[Stop work, offboard, revoke, retain]
```

For Claude Code, the host's hook timeout is a limitation: a call may proceed if
the host stops waiting. A custom executor must implement the stop-on-error
contract itself. The diagram's stopped path is therefore something to verify in
the integration, not a guarantee for tools that never reach it.

## 1. Define the workload and its owner

Write down the project, agent, permitted tools and data, prohibited actions,
operating mode, retention owner and recovery contact. Separate the human who
accepts policy from the agent being constrained. Review the
[known bypasses](threat-model.md#known-bypasses): allowed scripts and subprocesses
can perform I/O the tool-call gate does not see.

For this exercise, the agent may read `README.md`; it must not read `.env`.
There is no need for a cloud credential, production secret or model API call.

**Checkpoint:** the reviewer understands the boundary and has approved a
disposable project for the exercise.

## 2. Install and initialize

Install from the reviewed tarball or checkout using the developer guide. Record
the version and source commit printed by `secvelope --version`. Create a new
directory; do not run these file-creation commands over an existing application:

```sh
mkdir agent-lifecycle-demo
cd agent-lifecycle-demo
printf '# Lifecycle demo\n' > README.md
printf 'EXAMPLE_ONLY=demo\n' > .env
secvelope init --template claude-code --mode enforce --no-hooks
secvelope status
secvelope test --skip-kernel
```

This command demonstration starts without installing a host hook.
Initialization creates the project policy and receipt store. With `--no-hooks`,
it does not run the hook's first-block probe; the separate `secvelope test` command
exercises local checks. Read the policy and printed external grants. The explicit
`--mode enforce` selects enforce; a reused project keeps its mode only when
`init` omits `--mode`. If status reports audit, a person runs `secvelope enforce`
before testing blocking.

**Checkpoint:** initialization and the local self-test succeed, status reports
enforce, and the policy grants only what the reviewer accepts. Kernel checks are
explicitly skipped, so kernel acceptance remains unrun.

## 3. Connect the real executor

For Claude Code, run `secvelope hook claude` yourself, start a new session in the
project and check status from a second terminal. Requested, installed, loaded and
observed hook activity are different states. Managed settings can prevent project
hooks from loading.

For another agent, start with the [Node](../examples/node/guarded-tools.mjs) or
[Python](../examples/python/guarded_tools.py) executor example. Pass the proposed
call to `secvelope check --json`; execute the same checked operation only after
exit 0 and one valid JSON response with `decision: "allow"`. Stop on every other
result, including a timeout or missing gate. Preserve the path, working directory
and request semantics between checking and executing. Follow the input and
redirect restrictions in [Any agent](any-agent.md).

**Checkpoint:** the reviewer observes a real mediated call and a refused call
whose executor did not perform the operation. Asking an agent to remember to
check itself is insufficient.

## 4. Observe an allow and a denial

These two probes request decisions and record receipts; `secvelope check` does
not read the files itself. Use the integrated executor from stage 3 to demonstrate
actual permitted execution and actual refusal.

```sh
printf '%s\n' '{"tool":"read","path":"README.md"}' | secvelope check --json --agent demo --session lifecycle-demo
printf 'exit=%s\n' "$?"

printf '%s\n' '{"tool":"read","path":".env"}' | secvelope check --json --agent demo --session lifecycle-demo
printf 'exit=%s\n' "$?"
```

Expected: `README.md` returns `decision: "allow"`, exit 0. The synthetic `.env`
request returns `decision: "deny"`, `code: "PATH_READDENY"`, exit 2. Capture
the actual receipt identifier; do not substitute an illustrative identifier.

The deny is final for that call. The agent reports the reason and continues with
permitted work. It must not open the file through an unmediated tool or disguise
the path. Content guardrails inspect supported inputs; this exercise is not
evidence that all prompt injection or all secret extraction is prevented.

**Checkpoint:** the real executor honors both results. A deny JSON body without
executor refusal demonstrates a decision only.

## 5. Review an eligible policy exception

A legitimate task can be denied because its scope was not yet granted. For a
separate, non-sensitive denied request, a person reviews the exact target and
the policy reason, then may run:

```sh
secvelope allow RECEIPT --exact --for 30m
```

Replace `RECEIPT` with that request's actual receipt. The command previews the
change and can refuse to derive a safe grant. Inspect its scope and expiry before
confirming in a real terminal. Secret-file, guardrail and self-protection rules
are not widened by this flow: **do not approve the `.env` example**.

For a deliberate policy edit, a person reviews the file, runs
`secvelope policy check`, accepts with `secvelope policy accept`, then runs
`secvelope policy test`. An agent must not supply the confirmation on the person's
behalf. Recheck the original eligible request and an adjacent request that
should remain denied. Verify the temporary grant no longer permits the request
after its expiry, without changing the clock used for production evidence.

**Checkpoint:** the accepted policy digest, reviewer decision and observed scope
are recorded. If this stage was not exercised, label it unrun.

## 6. Verify and retain the session record

```sh
secvelope runs
secvelope runs show lifecycle-demo
secvelope observe --since 10m
```

Stop the observer with Ctrl-C. It displays decisions and reasons; the receipt
store does not include the raw tool arguments, commands or file contents. An allow
receipt records permission, not execution, success or exactly-once completion.

Choose an existing, private evidence directory controlled by the reviewer,
outside the project. Set `REVIEW_EVIDENCE_DIR` to that directory, then save and
check the verification result:

```sh
umask 077
secvelope verify --json > "$REVIEW_EVIDENCE_DIR/lifecycle-cut.json"
secvelope verify --expected-cut "$REVIEW_EVIDENCE_DIR/lifecycle-cut.json"
```

Check the first command succeeded and its JSON reports a valid store before
relying on the saved file. The second command must verify the saved cut. Later
verification may include additional receipts; the saved position must remain
unchanged. Preserve failed verification results too. Local signatures alone do
not rule out a rewrite by someone who controls the local signing key.

**Checkpoint:** the reviewer retains the successful cut outside the project's
control and records what it verifies. Kernel reports have a different verification
scope; `secvelope verify` covers tool-decision receipts.

## 7. Add the control plane when it is ready

Local enforcement works without a cloud account. If the operator has supplied an
approved Sentinel origin, tenant, agent identity and agent credential, follow the
[connection steps](developer-guide.md#connect-and-sync-optional-team-activity).
This release's credential storage requires macOS Keychain. A tenant admin key
must not be substituted for an agent credential.

`secvelope sync` uploads decision metadata; inspect pending and parked events and
verify reception through authorized viewer access. A connected indicator does
not prove every event arrived. Loss of connectivity does not convert a local
deny into an allow.

Policy distribution is a separate operation. Export the accepted local policy:

```sh
secvelope policy export --sentinel --agent-id demo --environment development --json --out export.json
```

The operator reviews `mapped`, `added`, `dropped` and `sourceDigest`, uses the
matching server environment, and deploys `deployBody` through the authenticated
policy API. The operator then reads it back and verifies the intended consumer
loaded it. Keep exported files private. See [Sentinel export](sentinel-export.md)
for semantic differences and the replay corpus; when using both gates, run the
tool only if both allow.

**Checkpoint:** actual policy loading and committed activity are verified for the
intended tenant and agent. An API health response alone does not complete this
stage. Unconfigured OAuth, missing policy or a provider error remains an open
condition rather than a simulated success.

## 8. Handle a failure and recover

Stop the affected path if the gate, receipt store or enforcement integration is
unavailable. Retain the exact error, release identity, accepted policy digest and
last successful external cut. Preserve the store before any repair. Do not
delete evidence, switch to audit or bypass a check merely to clear the error.

A local integration outage and a cloud upload outage have different effects:
the former leaves that path unverified; the latter can leave local checking
working while uploads wait. Verify each separately. On the control plane, an
authorized operator can freeze subsequent mediated requests and stop workloads
through the platform's approved procedure. Freeze does not kill an unmanaged
process.

After repair, repeat the affected allowed/denied examples through the real
executor, verify receipt continuity against the retained cut, and reconcile
pending uploads. Keep the failure and recovery records together.

**Checkpoint:** the reviewer accepts the demonstrated recovery for the affected
scope. A passing component test does not accept an entire protection phase.

## 9. Upgrade with a recovery plan

Retain the old CLI or deployment artifact, source identity, policy, verification
cut and private receipt material under the agreed access controls. Review format
compatibility before installing a new release: before 1.0, commands and state
formats can change without a migration path.

Exercise the new release in a disposable project before updating the real one.
Then check mode, effective grants, integration activity, a harmless allow, a
known deny and receipt continuity. Restart host sessions that loaded hooks before
the upgrade. A rollback is safe only if the older release can read the current
state; a binary downgrade alone is not a recovery plan.

**Checkpoint:** the new revision has its own acceptance record. Keep the earlier
record as historical evidence, not as proof for the new revision.

## 10. Retire the agent and retain evidence

Stop new work and review the final session and upload state. Use
`secvelope disconnect` to end team uploads while retaining local checking, or
run `secvelope remove` yourself to remove the project's integration. Restart or
close host sessions that may retain loaded hooks. Inspect the report for partial
offboarding and have the operator confirm any server-side credential revocation;
local disconnection alone does not prove every copied credential was revoked.

Removal retains receipts. If policy allows purging local state, `secvelope remove
--purge` first creates and verifies an archive and asks for confirmation. The
archive contains signing material: preserve it privately, with the printed
verification instructions and a named retention owner. Remove project hooks
before uninstalling the CLI so they do not point at a missing executable.

Record the final access state, unresolved uploads, retained evidence, key owners
and approved retention or deletion date. Revoking access is separate from
deleting evidence.

**Checkpoint:** the workload has stopped, integrations are removed as intended,
access retirement is verified and the evidence has an accountable owner.

## Acceptance record

Use one record per reviewed revision and target. Mark every row **pass**, **fail**
or **not run** and attach the observation that supports it.

| Record | Required detail |
| --- | --- |
| Workload and authority | Project, agent, target, mode, developer, operator and reviewer roles. |
| Release and policy | CLI/source revision or immutable image digests; accepted policy digest and effective grants. |
| Integration | Executor or hook configuration, loaded/observed state and known bypasses. |
| Allow and deny | Actual decision, exit code, receipt ID and whether the executor ran or refused the operation. |
| Human exception | Eligible target, accepted scope, expiry and adjacent deny; otherwise not run. |
| Evidence | Verification outcome, external cut location and retention owner. |
| Optional cloud | Tenant/agent binding, effective policy, consumer loading, committed activity and pending events; otherwise not run. |
| Recovery and upgrade | Exercised fault and recovery outcome, compatible prior artifact, remaining limitations; otherwise not run. |
| Retirement | Workload stopped, integration removed, access revoked or unresolved, archive and retention decision. |

Crawl, Walk and Run acceptance requires the complete corresponding qualification
gates. This walkthrough supplies evidence for specific behaviors; it does not
change an unrun phase to passed.
