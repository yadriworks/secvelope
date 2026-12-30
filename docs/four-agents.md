<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Four agents. What can each one actually do?

**Free for personal use only.** Run all four checks locally without a login, model or API key.
The examples use fictional data and exercise real Secvelope decisions.

| Agent | Allowed | Denied | What to check |
| --- | --- | --- | --- |
| [Claude Code hook](../examples/node/claude-hook.mjs) | Read README.md | Read .env | Two new signed decisions verify offline |
| [In-house coding agent](../examples/node/coding-agent.mjs) | Submit a shipping fix | Approve its own change | The service accepts the exact build that passed five checks once |
| [Custom OpenAI agent](../examples/openai-agents/booking_agent.py) | Request confirmation | Mark the appointment confirmed | Only a simulated customer reply lets the service confirm once |
| [Support agent](../examples/node/support-desk.mjs) | Read a case and save a draft | Export the customer directory | The sidecar denies the export. The app counts zero exports and zero messages sent |

## Try it from source

Use Node.js 22.14+ and Python 3.10+ in a fresh checkout.

```sh
git clone https://github.com/yadriworks/secvelope.git
cd secvelope
npm ci --ignore-scripts
python3 -I -B examples/four_agents.py
```

Add `--details` to see the individual decisions. On Windows use `py -3` in place of `python3`.
The default run replays synthetic Claude Code hook requests, tries two fixed code candidates
and exercises the booking and support tools directly. It leaves your agent settings alone.

## Run the OpenAI and LangChain agent loops offline

Use a Python 3.12 virtual environment. On Windows replace `.venv/bin/python` with `.venv\Scripts\python.exe`.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install openai-agents==0.28.0 langchain==1.7.0
.venv/bin/python -I -B examples/four_agents.py --frameworks --details
```

The OpenAI Agents SDK runner and LangChain's prebuilt agent use scripted model turns.
LangChain's tools call the support host, which asks the authenticated Secvelope sidecar on loopback.
The host owns the case assignment. Tenant isolation belongs to your deployment.
Only routed calls are checked. The examples share local processes and use disposable state.
They test policy decisions and app behaviour. Production integrations need separate trusted
identities, authenticated event sources and control over every route to the underlying tools.

## Optional live OpenAI model

```sh
.venv/bin/python -I -B examples/openai-agents/booking_agent.py --live
```

Enter your key at the hidden terminal prompt. The example sends a fictional task and tool
results to OpenAI. API charges may apply. It sends no SMS and touches no real calendar.
The model may stop early. Success requires the host to verify all six signed decisions.

## What costs money?

Secvelope is free for [personal, noncommercial use](../LICENSE) only. Commercial or organizational use,
including internal deployment, requires a [commercial license](../COMMERCIAL-LICENSE.md).
[Commercial support](../COMMERCIAL-SUPPORT.md) includes weekly fixes for applicable CVEs
and security rule updates. Your agreement defines response and patch commitments for known threats.

## Draft a project file policy without a model

The [interactive examples](https://secvelope.yadriworks.ai/) use four different projects. Choose one prompt per initialized project. Pass the quoted sentence as one argument to `secvelope policy draft`. Each example uses eight rules. The project policy applies to every connected agent in that project.

### Claude Code · patch checkout

> Claude Code may read the project, edit only src/, never read secrets, never read .git/, never read .claude/, never read production/, never read customer-data/, and never edit src/generated/.

Use the reviewed project hook. Check that an edit under src/ succeeds and an edit under src/generated/ is denied. Let the owner run tests separately.

### Codex · maintain a regression suite

> Codex may read the project, edit only tests/, never read secrets, never read .git/, never read .codex/, never read production/, never read customer-data/, and never edit tests/snapshots/.

Have a trusted executor check a write to tests/example.js and one to tests/snapshots/example.js. Only the first should pass. Installing the CLI alone cannot intercept Codex tools.

### Third-party reporting agent · prepare a weekly summary

> The agent may read the project, edit only reports/, never read secrets, never read .git/, never read raw-records/, never read production/, never read payroll/, and never edit reports/approved/.

Route the agent through a trusted executor. Allow a report draft. Confirm that payroll reads and approved-report changes fail. Keep raw records outside the project when possible.

### Third-party publishing agent · prepare documentation

> The third-party agent may read the project, edit only docs/, never read secrets, never read .git/, never read internal/, never read contracts/, never read customer-data/, and never edit docs/published/.

Use an executor that stops on errors and dispatches only the exact request explicitly allowed in enforce mode. Check that draft edits pass and publication fails. An external publishing API needs its own controls.

### Confirm the boundary

Run `secvelope policy show`, `secvelope policy audit` and `secvelope policy simulate`. Inspect all changes before `secvelope policy apply`. Confirm the active rules and enforce mode with `secvelope status`. Watch `secvelope trustview` in a second terminal in the same project. Use synthetic data to reproduce one allow and one denial. The secret rules match names, and file policies restrict routed actions. Process isolation requires a separate supported kernel run.

If the assistant asks for npm test, keep shell access denied. Review scripts and dependencies yourself. Check `secvelope doctor` and run `secvelope run -- npm test` only in a correctly configured project. Stop if confinement is unavailable. Check the number of tests executed. Workflow acceptance still requires evidence from the designated independent service.

Local drafting, validation, enforcement, the single-policy loopback listener and receipt verification ship with Developer Edition. Managed multi-agent operations and tenant administration belong to the separate commercial service.
