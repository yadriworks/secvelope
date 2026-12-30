<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Secvelope and Sentinel: anime demo production brief

Create a three-minute anime product demonstration about an AI coding agent that
can move quickly while a developer keeps authority over its tools. The story
follows one project from onboarding to retirement. Show the product through
short, readable terminal captures inside an original animated setting.

Working title: **Every action needs permission.**

Audience: developers evaluating agent protection, platform operators responsible
for rollout, and security reviewers who need evidence. The viewer should leave
understanding where the check happens, who can change policy and what a receipt
does and does not prove.

## Product information for the creator

| Product fact | How to show it |
| --- | --- |
| Secvelope is a local tool-call policy gate with signed decision receipts. | Place the gate between the agent's proposed action and the tool executor. A tool request must reach the gate before the depicted tool runs. |
| Claude Code has a supported hook. Another agent requires a correctly wired executor. | Label the integration actually captured. Use a generic agent character; do not imply automatic coverage of every installed assistant. |
| Enforce mode blocks denied calls on the integrated path. Audit can record a would-deny while allowing the call. | Keep an explicit `ENFORCE` badge in the main demonstration. Never animate an audit result as a stopped action. |
| A person accepts policy and eligible narrow exceptions. | Put the confirmation in the developer's terminal. The agent must not press the approval control. |
| Receipts record decisions; a retained external cut helps verify saved history. | Show a signed decision card and a separate reviewer-held checkpoint. Do not label it proof that the tool executed or that history can never be rewritten. |
| Sentinel is the optional configured control plane. Connection uploads decision metadata; policy export/deployment is a separate path. | Draw distinct activity and policy paths. Keep local checking visible when a cloud link is unavailable. |
| The 0.3.0 product is a pre-release; kernel execution is a separate preview. | Use a `Pre-release demonstration` opening caption. Do not advertise registry availability, production OAuth, kernel containment or enterprise fleet readiness without the release owner's verified update. |

The Node CLI package is `@yadriworks/secvelope-cli`; the command is `secvelope`.
Its core package is `@yadriworks/secvelope-core`. Use **Secvelope**, **Sentinel**
and **YadriWorks** consistently. The local demonstration does not need a live
cloud account or a model provider call.

## Art and sound direction

Use original 2D anime characters, expressive line work, warm workshop lighting
and a restrained teal, amber and red interface palette. Avoid resemblance to
existing franchise characters. Keep the terminal typography composited from real
captures so commands and output remain legible.

- **Developer:** owns the project and makes policy decisions.
- **Agent:** a small, energetic helper carrying proposed tool requests.
- **Guardian:** a visual representation of the local gate, not a second autonomous
  model or a security claim beyond the implementation.
- **Operator:** maintains the optional control plane and investigates failed
  policy loading or connectivity.
- **Reviewer:** keeps the external verification checkpoint and accepts evidence.

Green means an observed allow, red an observed deny or failure, amber pending,
and gray not run. Add text and icons so color is never the sole signal. Use a
quiet relay click for a recorded decision and a short muted tone for a refusal;
avoid explosions or a battle that implies the whole machine is sandboxed.

## Three-minute storyboard and narration

The quoted narration below is the complete voiceover. Read at a measured pace;
leave room for command output and visual beats. Screen captures may be enlarged
or cropped for readability, but preserve their actual meaning.

| Time | Picture and action | Voiceover | On-screen text |
| --- | --- | --- | --- |
| 0:00–0:15 | A bright coding workshop. The Agent reaches toward a file drawer. The Developer places a marked gate in the tool path before work begins. | “An AI agent can turn an idea into working code. Every file read, command and network request is also a decision about access. Who decides what the agent may do?” | `Every action needs permission.` Then `Pre-release demonstration · synthetic data`. |
| 0:15–0:30 | Cut to the Developer's terminal: initialize a disposable project. The Guardian unfolds a policy map showing permitted paths and protected areas. | “Secvelope puts an accepted policy before the tools you connect to it. The developer reviews the boundaries, starts in enforce mode, and checks that the integration is actually active.” | `secvelope init --template claude-code --mode enforce` and verified integration status from the capture. |
| 0:30–0:45 | The Agent presents a `README.md` read request. A real executor demonstration shows the allow and then the harmless file result. | “The agent asks to read the project README. The gate allows the request and records the decision. Only then does the connected executor perform that same operation.” | `README.md → ALLOW` / `exit 0`. If showing only a CLI probe, label it `Decision probe; no file read`. |
| 0:45–1:00 | An unfamiliar instruction card points toward the synthetic `.env` drawer. The Agent proposes the read; the red gate stops this request. The file stays closed. | “A request for a protected secret path reaches the same gate. This time the answer is deny. The executor stops, and the developer sees the rule and receipt behind the decision.” | `.env → DENY` / `PATH_READDENY` / `exit 2`. Small caption: `This checked request was blocked`. |
| 1:00–1:20 | A separate non-sensitive task needs an additional file. The Developer studies a narrow, expiring proposal. The Agent waits outside the confirmation area. | “Some denials are legitimate work that needs review. A person can approve an eligible, narrow exception with an expiry. The agent cannot approve itself. Protected secret and self-protection rules stay closed in this flow.” | `Human review` / `Exact scope · temporary grant`. Caption this scene `Workflow illustration` unless a real eligible approval is captured. |
| 1:20–1:40 | Decision cards assemble into a session history. The Reviewer saves a checkpoint in a separate cabinet, then verifies the actual receipt chain. | “Each checked decision leaves signed evidence. The reviewer verifies the history and keeps a checkpoint outside the project. An allow receipt proves permission was recorded. It does not prove the tool ran or succeeded.” | `secvelope runs` / `secvelope verify` / `External checkpoint retained`. Show actual verification result. |
| 1:40–2:00 | Pull back to show the Operator and an optional Sentinel console. One labeled path carries decision metadata; a separate reviewed path deploys policy. | “For a configured team deployment, Sentinel adds control-plane APIs and activity. Decision metadata can sync to the approved destination. Policy deployment is a separate reviewed step, and the local gate still makes its own decision.” | `Optional control plane` / `Activity: decision metadata` / `Policy: reviewed export + deploy`. Label unrecorded UI `Workflow illustration`. |
| 2:00–2:20 | The cloud connection turns amber. Local checks continue where verified. The Operator inspects a failed policy load; the Reviewer keeps that row red until recovery is demonstrated. | “When something fails, show the failure. A healthy API does not prove policy loaded or containment worked. Preserve the evidence, restore the affected path, and repeat the checks before calling it recovered.” | `Health ≠ protection acceptance` / `Pass · Fail · Not run`. Do not invent a recovered cloud result. |
| 2:20–2:40 | The Developer completes the task, reviews pending events and removes the integration. The Operator checks access retirement. The Reviewer seals the retained evidence cabinet. | “Protection has an end of life too. Stop the work, reconcile outstanding events, remove the integration, and verify access retirement. Keep the policy, receipts and recovery record with a named retention owner.” | `Stop → Offboard → Verify access → Retain evidence`. Capture `secvelope remove` only in the disposable project. |
| 2:40–3:00 | Return to the workshop. The Agent waits at the gate, the Developer holds the policy, and the Reviewer holds the checkpoint. Product names appear on a clean end card. | “Secvelope makes checked actions accountable to an explicit policy. Sentinel supports the configured team workflow. Start with one agent, one project and one verified boundary. Then expand only as far as the evidence supports.” | `Secvelope + Sentinel` / `Review the developer guide and protection lifecycle` / `YadriWorks`. |

## Capture plan

Use the [developer guide](developer-guide.md) and
[lifecycle walkthrough](agent-protection-lifecycle.md) as the capture procedure.
Retain the release commit, policy digest, real output and receipt IDs with the
editor's source materials. Do not embed private paths, credentials, account IDs,
real `.env` contents or production logs in the video.

1. Capture `secvelope --version`, initialization, enforce status and integration
   activity in a new demo project. Start without hooks for standalone probes;
   install and observe the actual hook or executor before claiming execution.
2. Capture the README allow and synthetic `.env` denial. Keep the original exit
   statuses. A CLI check alone is a decision probe; capture the executor separately
   if the scene says the file was read or the read was prevented.
3. Capture an eligible human exception only with an actual person at the terminal.
   Otherwise use an explicitly labeled workflow illustration. Never simulate a
   terminal approval or change a denial into a successful result in editing.
4. Capture session inspection and successful verification against an external
   saved cut. Crop sensitive local paths; retain the unedited originals privately.
5. Capture team sync, policy load and offboarding only on an approved demo
   deployment. If that environment is unavailable, keep the optional cloud
   scenes as labeled illustrations and retain the real local demo.
6. Record removal from the disposable project. Retain the evidence according to
   the walkthrough. Do not purge a real project for a closing shot.

## Claims and editorial boundaries

Use “this checked request was blocked,” “signed decision receipt” and “human
reviewed policy.” Do not say “all attacks stopped,” “prompt injection solved,”
“unalterable history,” “every agent automatically protected,” “zero false
positives,” “production certified” or “kernel sandbox” for this demonstration.

The threatening instruction card is a story device. Secvelope's supported-input
checks do not establish that all instructions arriving in tool output are
detected. Allowed scripts and subprocesses can perform unchecked I/O; host hooks
have timeout and bypass limits. Keep a readable closing disclosure:

> Tool-call protection requires a verified integration. Allowed subprocess I/O
> and bypassed tools are outside this demonstrated boundary. Kernel execution is
> a separate preview. See the threat model and release status.

Use synthetic UI only when marked `Workflow illustration`. Do not show a working
browser sign-in, public npm install, complete fleet dashboard or green production
containment unless the release owner supplies verified footage of that capability.

## Deliverables

- A 180-second 16:9 master with clean terminal overlays and synchronized captions.
- A captioned 60-second cut using setup, allow, deny, evidence and the end card;
  retain the pre-release and integration-boundary disclosures.
- A 9:16 adaptation with terminal close-ups rather than unreadable full screens.
- Separate voiceover, music, captions, storyboard and editable project files.
- A source list mapping each product shot to real capture or labeled illustration,
  plus the release and policy identity used for the demonstration.

## Paste into a video creation tool

> Create an original three-minute 2D anime product demo from this brief. Follow the
> timed storyboard and quoted narration. Use the Developer, Agent, Guardian,
> Operator and Reviewer roles without copying existing characters. Composite real
> terminal captures supplied with the brief; never invent successful command
> output. Label conceptual UI “Workflow illustration.” Show the local gate before
> the connected tool executor, a harmless README allow, a synthetic .env denial,
> separate human review, signed decision evidence with an external checkpoint,
> optional Sentinel activity and policy paths, visible failure handling, and
> retirement with retained evidence. Preserve the pre-release and protection
> boundary captions. Finish with Secvelope, Sentinel and YadriWorks. Deliver
> the master, short cut, portrait adaptation, captions and editable source.
