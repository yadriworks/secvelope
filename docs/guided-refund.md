# Can a support agent refund one disputed fee exactly once?

A customer disputes a $12 delivery fee. The agent can inspect the assigned
order and propose a refund. The service needs evidence of eligibility and,
for this example, a manager's approval. It can credit the original recipient
once. After investigation the next worker must lose access to the order.

This is an isolated exercise with synthetic records. It cannot pay a customer,
call a CRM, authenticate a real manager or change an existing agent's permissions.
The host plays the agent, service and evidence source. The operator plays the
manager. These roles share one trust boundary.

## Try it from this checkout

Use a trusted terminal, a supported Node installation, and an empty private
directory. The local kernel launcher must already work and have its pinned
native helpers. A macOS host using the Linux guest exercises Linux Landlock.
The host process itself is outside that confinement.

```sh
cli="$PWD/packages/cli/bin/secvelope.cjs"
demo=$(mktemp -d)
cd "$demo"
node "$cli" workflow guide
```

For optional classification with an installed local Ollama model, replace
the last command with `node "$cli" workflow guide --local-model qwen3:1.7b`.
Only the job description goes to the model. It cannot supply permissions,
roles, amounts or evidence. No model is used after drafting.

Answer one line at a time. These answers demonstrate a broad request, a
clarifying question, and a change after seeing the first proposal.

```text
I want to protect my agent and avoid wrongful actions.
Our support agent handles customer refunds for disputed delivery fees.
local
Inspect the assigned order and propose a refund. Never export customers.
local
local
Refunds above $50 require manager approval
Never refund more than $500
require manager approval every time
/save
```

The first proposal allows eligible amounts through $50, requires manager
approval from $50.01 to $500 and refuses $500.01 even with approval. Use
`/test` to try another amount, `change cap to $100` to revise the ceiling
or `/quit` to abandon the proposal. The last change above makes every
eligible refund subject to approval, including the $12 fee. The exercise
always uses this one fee. A cap below $12 prevents it from starting.

Read the exact scope and confirm creation of the local project, then
review the plan and its activation separately. Review and simulation
leave the workflow inactive. A refusal after setup leaves the new files
in place. Check `workflow show` for its stage. The bundle digest covers the
preview. The project plan digest also binds enrollment and base policy.

```sh
node "$cli" workflow run
node "$cli" workflow run
node "$cli" trust-view --workflow
node "$cli" trust-view --workflow --json
```

Declining the simulated approval leaves the case in review. Resume with
the same run command. Keep this directory to examine its receipts.

## What to check

| State | Gate or evidence requirement | Observed result to expect |
| --- | --- | --- |
| Investigate | Agent may inspect only the assignment | Export denied. Order readable. Customer directory denied. |
| Assess | Service needs a fresh eligibility fact | New worker gets EACCES for both protected files. |
| Propose | Agent submits the original proposal | No ledger entry yet. |
| Review | Only the service may authorize with matching evidence | Self-approval denied. Approve or refuse at the prompt. |
| Execute | Verify the signed authorization for this request and the two worker reports | One entry in the synthetic ledger. |
| Closed | A fresh ledger observation ends the case | Another worker is denied both files. Retrying keeps one entry. |

The evidence window is ten minutes. The case expires in an hour. A worker
whose exit is unknown puts the exercise on hold. Do not discard that
reservation to retry a possible effect. Inspect the project and its
receipts. Use a fresh empty directory for a separate exercise.

## Implementation boundaries

The guide collects context and explicit choices. A fixed local catalogue
defines executable actions, thresholds and file access. Systems and prose
outside that catalogue are context only. The user must choose the local
exercise explicitly. Every state further restricts the base policy.

The existing compiler, simulator and workflow gate own the graph and
version checks. The host reads the current state for every transition.
An ephemeral Node worker probes the operating system directly. A local
transaction checks the active digest, signed history, spent proof, actor
and unique request before recording the synthetic credit. The existing
workflow database owns the case. There is no second state machine.

Trust View reports signed gate history separately from unsigned local
observations. A signed decision alone cannot establish a financial outcome.
A missing worker report is unknown. The kernel observations describe only
the fixed probes. They cannot show that arbitrary agents, inherited handles
or other processes were confined.

Run `node --test test/workflow-project.test.js test/workflow-envelope.test.js`
from the repository root for deterministic tests with simulated workers.
Use the terminal exercise above to test the actual kernel path separately.
