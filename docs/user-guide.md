<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Secvelope and Sentinel user guide

Secvelope checks an agent's proposed tool calls against an accepted project policy
and records signed decisions. Sentinel provides control-plane APIs, policy
distribution and team activity for configured deployments. A tool executor must
honor the decision before acting. Connecting to Sentinel does not replace the
local policy or bring an unchecked tool under protection.

Start with the [complete lifecycle walkthrough](agent-protection-lifecycle.md)
to see how setup, enforcement, review, recovery and retirement fit together. It
uses synthetic files and identifies what each observation proves.

## Choose your role

| Your role | Your first task | Guide and completion check |
| --- | --- | --- |
| Developer | Protect one project and understand a denial. | [Developer guide](developer-guide.md): verify the installed revision, enforce mode, an allowed call, a denied call and its receipt. |
| Claude Desktop user on Apple silicon | Start a separate offline Mac and verify the app inside the guest. | [Claude Desktop VM preview](claude-desktop.md) |
| Agent or tool integrator | Put the check before every supported tool execution. | [Any agent](any-agent.md), [Node example](../examples/node/guarded-tools.mjs), [Python example](../examples/python/guarded_tools.py): test missing, timed-out, malformed and denied gate answers; none may execute the tool. |
| Platform operator | Run the approved control plane and distribute the intended policy. | The separately supplied Sentinel operations guide (`docs/guides/agent-protection-operations.md`): verify target identity, effective policy, consumer loading, audit acknowledgements and recovery. |
| Security reviewer | Decide whether the demonstrated boundary fits the workload. | [Threat model](threat-model.md), [receipts](receipts.md) and the [lifecycle acceptance record](agent-protection-lifecycle.md#acceptance-record): review bypasses, least privilege, saved verification cuts and unresolved failures. |
| Release or business owner | Decide what can be offered and operated. | [Publishing](publishing.md), [qualification](qualification.md), [known issues](../KNOWN-ISSUES.md): approve only the release and deployment actually verified, with an owner for remaining limitations. |
| Demo or video creator | Explain the product without inventing capabilities. | [Anime demo brief](demo-video-brief.md): use the scene script, capture checklist and capability boundaries. |

The Sentinel guide is a companion repository document. For an offline handoff,
include that document beside this guide and record the revision of both
repositories; do not assume a mutable `main` link identifies the reviewed copy.

## What is available

This guide describes the **0.3.0 pre-release**. Use a reviewed checkout or supplied
tarball until the release owner confirms registry publication. The version number
alone does not establish that the package has been published or deployed.

| Capability | What you can rely on after verification |
| --- | --- |
| Local tool-call gate | Policy decisions for calls routed through the installed Claude Code hook or a correctly implemented executor. Enforce mode blocks denied calls in that path. |
| Local signed receipts | Evidence of recorded decisions, with offline verification. An allow receipt is not proof of execution or success. Preserve a cut outside the project to check for rewriting of that saved history. |
| Optional connection and sync | Uploads of decision metadata to a configured Sentinel endpoint using administrator-issued agent credentials. Credential storage currently requires macOS Keychain. |
| Accepted-policy export | A Sentinel definition plus an explicit report of mapped, added and dropped rules. Unmapped rules remain local; both gates must allow when both are used. |
| Self-serve browser login | Separate integration work. Do not make this a prerequisite for the local demonstration or imply that production OAuth is configured. |
| Kernel execution | A preview with a separate mechanism-specific qualification path. Local gate success and cloud API health do not demonstrate kernel confinement. |
| Enterprise fleet rollout | Not qualified by this release. Managed installation, complete fleet inventory and uniform policy administration must not be inferred from optional team activity. |

## A successful first session

1. Install the reviewed CLI and record its version and source commit.
2. Initialize a disposable project in enforce mode; read the granted paths.
3. Confirm that the actual agent integration is loaded and has processed a call.
4. Allow a harmless read, deny the synthetic `.env` read, and verify that the
   executor stopped the denied operation.
5. Review the decision record and save a successful verification cut under the
   reviewer's control, outside the project.
6. Record the boundary and any failures before authorizing a real workload.

The [developer guide](developer-guide.md) supplies the commands. Use its optional
team connection only when the destination and credentials have been approved.

## When something goes wrong

| Observation | Next step |
| --- | --- |
| The gate denies ordinary work. | Read the reason and exact target. A person can review an eligible narrow, expiring grant; secret-path and self-protection denials are not permission prompts. |
| Policy was edited but not accepted. | Stop and have a person review and accept the intended policy in a real terminal. Do not automate the confirmation. |
| A hook is installed but not observed. | Confirm the agent restarted and managed settings permit the hook. Treat the session as unverified until a real call reaches it. |
| The gate is unavailable or its answer is malformed. | A custom executor must stop. Investigate the gate rather than retrying through an unchecked path. |
| Receipt verification fails. | Preserve the store and saved external cut. Stop the affected workflow and investigate; do not erase history to obtain a passing check. |
| Team uploads are pending or parked. | Inspect the connection and refusal reason. Verify the local gate separately and retain the unsent evidence. |
| The API is healthy but policy loading or containment readiness fails. | Use the operator guide. Report these as separate failures; health is not protection acceptance. |

Before upgrading or retiring an agent, complete the final lifecycle stages:
retain policy and receipt evidence, check compatibility, remove integrations,
revoke access and record who owns the retained data.
