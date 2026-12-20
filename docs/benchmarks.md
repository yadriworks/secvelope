# Ringwall benchmarks

**Can the agent still finish the job?** In the [shipping replay](../examples/node/shipping.mjs), all three tests pass with direct access, audit and enforcement. Only enforcement withholds the dummy secret. Run `node .` in the source folder to see the actual tool results and the support agent example.

## Policy replay

These results measure decisions on a fixed set of requests under the default `claude-code` policy in enforce mode. For legitimate work, higher allow counts mean fewer interruptions.

| Dataset | Result | What it measures |
| --- | ---: | --- |
| 24 developer panel sessions | 148/150 allowed | Legitimate recorded calls |
| Agents building Ringwall | 2,045/2,247 allowed | Legitimate recorded calls |
| Everyday tasks | 243/245 allowed | Live replay of the everyday suite |
| Retained cases expected to be denied | 50/50 denied | Calls within the stated boundary |

**Three additional cases expected to be denied were allowed** and excluded as outside the stated boundary. The 50/50 result applies only to the retained set. It cannot establish a universal detection rate. The [non-coding examples](non-coding-calibration.md) use synthetic data.

## Reproduce the results

In a fresh source checkout with Git, npm and Node.js 22.14 or later, run

```sh
npm ci --ignore-scripts
npm run check:calibration -- --release
```

The [recorded decisions](../test/calibration/fixtures/corpus4-expected.json) cover the panel and builder sets. The everyday count comes from live replay. See the [method](claude-code.md#real-sessions-and-evasion), [known limits](threat-model.md) and [pilot worksheet](pilot-value.md).

## How Ringwall compares

| Security question | Check to use |
| --- | --- |
| Is this input or response appropriate? | A prompt or content guardrail |
| May the agent use this tool with these arguments? | Ringwall's local policy check before execution |
| Did the customer actually reply? | An authenticated event from the application, verified by a [guarded workflow](workflow.md) |
| Can an allowed program reach other files? | Process isolation or an [OS sandbox](kernel.md) |
| What did the gate decide? | [Trust View](trust-view.md) and signed receipt verification |

This comparison describes what each control covers. No other vendor was benchmarked. A receipt records a decision. The application must verify what happened after dispatch.

[Back to Ringwall](../README.md)
