# Secvelope benchmarks

[Compare Secvelope, NeMo Guardrails, Lakera and other tools](#how-secvelope-compares) · [Reproduce the results](#reproduce-the-results)

**Can the agent still finish the job?** In the [shipping replay](../examples/node/shipping.mjs), all three tests pass with direct access, audit and enforcement. Only enforcement withholds the dummy secret. Run `node .` in the source folder to see the actual tool results and the support agent example.

## Policy replay

These results measure decisions on a fixed set of requests under the default `claude-code` policy in enforce mode. For legitimate work, higher allow counts mean fewer interruptions.

| Dataset | Result | What it measures |
| --- | ---: | --- |
| 24 developer panel sessions | 148/150 allowed | Legitimate recorded calls |
| Agents building Secvelope | 2,045/2,247 allowed | Legitimate recorded calls |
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

## How Secvelope compares

**Only Secvelope was benchmarked.** The table compares documented capabilities. The links in the first column lead to each project's documentation. No other product ran against the replay dataset, so the counts above cannot establish a ranking.

| Product | What it evaluates or restricts | Where to use it |
| --- | --- | --- |
| [Secvelope](any-agent.md) | Local rules evaluate routed shell, file and MCP requests before dispatch. The project gate issues [signed decisions](trust-view.md). | Use a blocking hook or wrap the executor. An [HTTP sidecar](setup-guides.md#multi-tenant-http-sidecar) can return decisions to a service. The service must enforce them. |
| [NVIDIA NeMo Guardrails](https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/configuration-reference) | Input and output rails check messages. Tool rails can validate a proposed call and the result returned to the model. | Configure the relevant rails in the model or agent pipeline. Verify which fields your integration passes to them. |
| [Guardrails AI](https://github.com/guardrails-ai/guardrails) | Validators check inputs and outputs for configured risks or conformance to an expected structure. | Validate a generated object before application code consumes it. |
| [Lakera Guard](https://docs.lakera.ai/docs/api) | The Guard API screens messages, tool definitions, calls and responses. Policies can flag [denied tools and off-task actions](https://docs.lakera.ai/docs/agent-behavior-defense). | Send the relevant context to the hosted or [self-hosted API](https://docs.lakera.ai/docs/selfhosting) and handle the verdict before dispatch. |
| [Meta Llama Guard 4](https://huggingface.co/meta-llama/Llama-Guard-4-12B) | A multimodal model classifies prompts and responses against safety categories. | Use the classification to decide which content your application accepts. |
| [Docker](https://docs.docker.com/engine/security/) | Namespaces, resource limits and capabilities constrain a containerised process. | Limit what the workload can reach through its mounts and network configuration. |
| [gVisor](https://gvisor.dev/docs/architecture_guide/intro/) | A userspace kernel implements the sandboxed application's system call interface. | Isolate workloads from the host kernel when running untrusted code. |

### Example — an agent asks to read `.env`

A content check can inspect the message. A tool check can examine the requested path. A sandbox can restrict the file access even when a child process attempts it.

1. **Before dispatch**, route the read through the [project gate](../examples/node/claude-hook.mjs). Check the decision and whether the tool actually returned the dummy secret in the [shipping replay](../examples/node/shipping.mjs).
2. **During execution**, [`secvelope run`](kernel.md) applies Linux Landlock filesystem restrictions to the command it launches and its descendants. Approving a shell tool alone does not confine its subprocesses.
3. **Afterwards**, [Trust View](trust-view.md) explains signed project decisions. Check the application's own records for what actually ran. Sidecar records and kernel reports are separate.

For a business action such as confirming an appointment, the [workflow](workflow.md) can require an authenticated customer reply before the service commits the change. The application must control every write to that state.

[Back to Secvelope](../README.md)
