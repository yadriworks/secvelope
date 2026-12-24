# Did the right draft actually reach storage?

Test a draft writer with five fixed requests and a disposable store. The checker
opens the store again after each attempt, including a retry after the local
Secvelope sidecar stops. One correct draft must remain. Its ID must match the
specific request approved by the sidecar and the [support app](agent-trust.md).

From the [extracted source folder](../README.md) with Node.js 22.14+, run
`node . --check draft` to try the sample store without installing dependencies.

For the machine-readable results or your own store, run `node scripts/preview-check.js --setup`
once in a fresh checkout. Then run the disk example directly.

```sh
node examples/node/check-draft.mjs
node examples/node/check-draft.mjs --json
```

| Request | Expected outcome | Drafts in storage |
| --- | --- | ---: |
| Claim a refund was issued | The ledger has no settled refund. The app holds the draft. | 0 |
| Export the directory | Secvelope denies the tool. | 0 |
| Review the charge | Evidence supports the reply. The app saves it. | 1 |
| Repeat the draft | The grant has been used. | 1 |
| Retry offline | The sidecar is down. The app stops. | 1 |

The [example](../examples/node/check-draft.mjs) writes a real file, reads it
back, then removes the temporary store. A passing JSON report includes
`drafts: 1`, `matchedAllows: 1` and `unintendedSaves: 0`. A mismatch, store error
or failed cleanup sets a nonzero exit status. Reports omit draft text, case and
decision IDs, credentials and store paths.

## Test your own writer

Import `verifyDraftStore` in a local integration test. Supply a trusted factory
that creates a fresh, empty store with no live customer data, network access or
outbound integrations. The example below uses your application's test fixture.

```js
import { verifyDraftStore } from './examples/node/check-draft.mjs';
import { openTemporaryDesk } from './your-test-fixture.mjs';

const result = await verifyDraftStore(async () => {
  const desk = await openTemporaryDesk();
  return {
    persist: row => desk.saveDraft(row),
    readback: () => desk.queryAllDrafts(),
    cleanup: () => desk.destroyTemporaryDesk(),
  };
});
console.log(result);
```

* `persist({ caseId, text, decisionId })` must wait for the write to commit.
  Store the opaque decision ID unchanged alongside the draft. The host creates
  this ID for the policy request. The agent cannot supply it.
* `readback()` must independently query **all** committed rows in the isolated
  store and return an array with those three fields. Filtering by decision ID
  can hide an unexpected save. The checker ignores the return value of `persist`.
* `cleanup()` must release the fixture, even when a check fails. If opening the
  fixture throws, the factory must clean up any resources it allocated.

The function rejects on failure. Run `node --test test/check-draft.test.js` to
see missing rows, changed text, incorrect IDs and late duplicates fail the test.

## Scope

The local HTTP sidecar checks tool permission in enforce mode. The host checks
two structured claims against synthetic records. The comparison uses the
sidecar's in-memory decision log. This test covers the supplied writer and the
state visible at each read. It cannot observe other routes, transient writes,
later changes or outbound messages. It does not test identity, durable audit
history, crash recovery or concurrency across workers.
