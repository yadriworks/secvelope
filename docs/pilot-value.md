# Is Secvelope worth keeping in this workflow?

Pick one repeatable task, such as reviewing a change in a disposable repository.
Compare the same task with your existing controls and with a routed policy check.
Keep existing safeguards active throughout. Use dummy files and no real credentials.

## 1. Prove the decision reaches the tool

In a fresh [source checkout](../README.md), use Node.js 22.14+ with npm.

```sh
node scripts/preview-check.js --setup
node scripts/preview-check.js --sidecar
```

The first command reinstalls workspace dependencies, then reads a sample README,
refuses a dummy secret and verifies two new signed decisions offline. The second
runs a separate HTTP example. Compare its [dispatcher](../scripts/lib/preview-sidecar.js)
with your own. It executes only one read across four attempts.

| Attempt | What to verify in the executor |
| --- | --- |
| No bearer token | No file access |
| Authorized README read | One read, correct content |
| Authorized request for a denied file | No file access |
| Service stopped | No file access |

For a real pilot, choose [a hook](claude-code.md), [a wrapper](any-agent.md),
[an MCP route](mcp.md) or [an HTTP integration](setup-guides.md). Count calls
at the tool boundary as well as the gate. A policy log alone cannot tell you
what bypassed the gate or whether a client ignored a denial. Use audit mode only
for observation. Test refusals in enforce mode in the disposable workspace.

## 2. Measure one period

Run matched tasks, alternating which configuration goes first. Count only
completed work of comparable quality. Record both failures and retries. Keep
the numbers local, with no tool payloads, identities or real paths.

| Measure | Before | With Secvelope |
| --- | ---: | ---: |
| Tasks attempted / completed | | |
| Total attempts at the tool boundary / attempts checked | | |
| Required denials / unintended executions | | |
| Benign interruptions / minutes spent resolving them | | |
| Routine review minutes excluding interruptions | | |
| Setup, training and maintenance minutes | | |
| Other costs in the period | | |

Check whether any tool can run without a policy decision. Stop the rollout if a
required denial executes, coverage is incomplete or a service error lets a call
through. Review the [threat model](threat-model.md) before expanding scope.
The local receipt key must be trusted. An external audit is a separate step.

## 3. Compute a break-even point

Subtract extra interruption, setup and maintenance minutes from routine review
minutes saved. Multiply by the loaded hourly rate divided by 60. Subtract any
additional costs, including compute and licensing where applicable. Do not assign
a dollar value to a blocked request or count the same saved minute twice.

For example, 30 tasks saving four review minutes each yield 120 minutes.
Six extra benign interruptions at five minutes each consume 30 minutes.
One hour of setup leaves 30 minutes. At $100/hour, less $10 in other costs,
that is **$40 net for the period**. At three net minutes saved per task before
fixed costs, 22 tasks cover the $110 fixed cost. These are illustrative inputs.
If each task costs more time than it saves, volume alone cannot make it pay.

Expand only if the controls work, task quality holds and measured benefits
justify the overhead. Otherwise narrow the policy or remove the integration
from the disposable project and retest.
