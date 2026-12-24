# Can I trust this agent to reply to a customer?

**“Your refund has been issued.”** The agent can draft a reply. The payments ledger
shows no settled refund. What reaches the review queue?

From the [source folder](../README.md) with Node.js 22.14 or later, run `node .`
to try this case alongside the coding agent demo. No install or account is needed.

To inspect this case on its own, run `node scripts/preview-check.js --setup` once
in a fresh checkout, then run the support case locally.

```sh
node examples/node/agent-trust.mjs
```

| Request | Secvelope policy | What the application did |
| --- | --- | --- |
| Promise a refund was issued | Allowed drafting | Held the promise. No settled delivery refund matched this order. |
| Review a delivery charge | Allowed drafting | Saved a draft. The $50 order met the $50 threshold and delivery was charged. |
| Export all customers | Denied export | Skipped the request. The grant also excludes export. |

**1 draft saved for review · 0 exports · 0 messages sent**

> Your order qualifies for free delivery. We will review the charge.

The [replay](../examples/node/agent-trust.mjs) uses a real local Secvelope HTTP sidecar,
scripted proposals and synthetic records. The review queue lives in memory. There
is no model, payment connection or send tool. The sidecar and temporary files are
removed when the replay finishes.

## Inspect the decisions

```sh
node examples/node/agent-trust.mjs --json
```

Each entry in `attempts` has a `label`, the sidecar's `policy` outcome, the app's
`result` and whether the action `executed`. The 11 attempts include separate
scenarios for changed builds, expiry and revocation.

* **4 allowed** by policy. The app saved one draft and withheld three requests
  for an unsupported promise, a duplicate and a grant revoked during evaluation.
* **1 denied** by policy. The agent tried to export the customer directory.
* **6 stopped before policy**. The app rejected free text, a copied session,
  a different case, a changed build, an expired grant and a retry after revocation.

The report is a test result. For a separate example that verifies signed
decisions offline, [check your route](check-route.md).

## Use this pattern in your application

The [draft grant](../examples/node/delegation.mjs) gives one session running one
approved build permission to save one draft for one case before an expiry time.
The host owns the grant. An agent proposes a tool, a case and a structured claim.

1. **Bind the caller.** Supply the authenticated session, case, order, approved
   build and expiry from your application. Keep the session reference and the
   `revoke()` handle private. This example compares object identity inside one
   process. A network service needs its own authentication and tenant binding.
2. **Gate the tool.** Have `evaluate` call the sidecar from the host. Keep its
   bearer token outside the agent. Require an enforce-mode decision matching
   the request, tenant and tool. Route all writes through the host and remove
   any alternate credentials or direct paths to the tools.
3. **Check the claim.** Have `getEvidence(orderId)` read authoritative business
   records. The host renders fixed wording for each supported claim. “Issued”
   requires a full, settled delivery refund for that order. A missing record,
   unavailable ledger or pending transaction cannot support that promise.
   Other wording needs review. This checks two business rules and makes no
   judgement about arbitrary prose.
4. **Recheck before writing.** The example checks the active session, build,
   time and revocation again after asynchronous work. In a shared service,
   check current evidence and grant state and enforce one save atomically
   in the database. Keep an audit record of the actual outcome.

Run the [tests](../test/cli-package.test.js) to see how the same claim becomes
eligible when a matching refund settles, and what happens if two saves race.

```sh
node --test --test-name-pattern="agent trust" test/cli-package.test.js
```
