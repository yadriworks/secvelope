<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Four agents. What can each one actually do?

**Free for personal use.** Run all four checks locally without a login, model or API key.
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

Secvelope is [open source](../LICENSE) and free for personal use. You can also run the unmodified
software internally under the [open-source terms](../COMMERCIAL-LICENSE.md).
[Commercial support](../COMMERCIAL-SUPPORT.md) includes weekly fixes for applicable CVEs
and security rule updates. Your agreement defines response and patch commitments for known threats.
