# Local decision receipts

`@yadriworks/secvelope-core` exposes the frozen `receipts` namespace:
`createChain`, `createWriter`, `keys`, `verifyReceipts`, `verifyBundle`,
`exportBundle`, `exportSegment`, `verifySegmentBundle`, `diagnoseStore`,
`createStoreCheck`, `explain`, `readSegment`, and `processIdentity`. Runtime
dependencies remain empty. This is a library; the embedding host must connect
policy decisions to tool execution.

Create an existing, canonical, owned directory with mode0700, then explicitly
enroll a stream. An example host can compose the policy gate and receipt writer:

```js
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');

const root = path.resolve('private-receipt-store');
fs.mkdirSync(root, { mode: 0o700 }); // Explicit first-time host bootstrap.
const authority = await receipts.keys.enroll({ root, streamId: 'project-1' });
const writer = receipts.createWriter(authority);
const { record } = gate.evaluate(call); // gate and call are host-owned inputs.
const ack = await writer.writeDecision(record);
if (record.effectiveDecision === 'allow') await executeTool(call);
await writer.close();
```

A storage failure must prevent allowed execution. A deny is recorded before
returning the deny response when storage is available. A committed allow says
that the decision was recorded; it does not prove execution or exactly-once
execution. No PostToolUse event is needed to retain a denied decision.

The writer accepts the closed version1 decision record from the policy gate.
It retains the decision/session/agent/tool identities, original and effective
decisions, mode, rule/layer/policy pointer, policy revision/digest, input digest,
decision time and optional reason codes. Unknown fields reject. No raw tool
payload, output, prompt or host filename is added to a receipt. Hosts are
responsible for the identifiers and policy data they supply.

Each successful write returns a frozen object with exactly
`{eventId, committed:true, duplicate, hash, fileKey, ordinal}`. Same-stream,
same-ID replay requires the same complete decision semantics. It resyncs and
returns the retained original receipt position/hash with `duplicate:true`,
including after restart or rotation through fresh authority, and including a
receipt that now lives in a sealed segment. Conflicting semantics reject with
`RECEIPT_ID_CONFLICT`. Omitted optional reason codes and
an explicitly present empty list retain distinct encoded semantics.

The writer admits at most64 outstanding calls including the owner, and at
most262144 aggregate canonical decision bytes. Admission failure never drops
another request. Close rejects new and unowned pending work and waits for the
active operation to release its lock.

Alongside `writeDecision` and `close`, a writer exposes `check()`: the same
seal-chain and rollback check a commit performs, without committing anything.
`createStoreCheck(authority)` returns the same check as a standalone,
non-committing function for a caller that only opened, not wrote. Both are
suited to a service's own readiness probe: `GET /health` runs only a
long-lived writer's own `check()` (not the fuller `GET /status`, which still
exports and verifies the latest segment) so readiness cannot outrun a commit
without paying an export/verify pass on every poll. A long-lived `check()`'s
own open-segment reverification is cached in memory, keyed by the last seal
and the open segment's file sizes and SHA-256: a repeat call is cheap once
nothing has changed on disk, and any change — legitimate growth or tamper —
is always a full, fail-closed reverify. A one-shot caller (a fresh
`createStoreCheck(authority)`, or `secvelope status`/`verify`) gets no
cross-call benefit from this, exactly as before.

# Keys and durable state

`keys.enroll({root,streamId})`, `keys.open({root,streamId})`, and
`keys.rotate(authority)` return fresh frozen authority objects. Their six
fields are `store`, `generationBinding`, `chain`, `signer`, `publicKeys`, and
`streamId`. The first four are private capabilities; lookalike objects cannot
grant authority. Public keys contain a detached public JWKS document. No
private key or HMAC secret is returned.

Enrollment never guesses or creates a root or overwrites incomplete state.
Open never generates missing keys. Rotation retains old material, uses a
durable transition intent and invalidates old writer/export authority. Open
fresh authority before retrying after rotation. At most16 complete generations
are retained; further rotation rejects before mutation. There is no automatic
key eviction, retention deletion, reset or recovery command.

Each generation has a canonical `keys/generation-N/manifest.json`. Every
generation written now uses manifest version 2, whose hash-chain key id is `k`
plus the first 16 hex digits of HMAC-SHA256(secret,
`ringwall-hash-chain-key-id`). The label is chosen by the manifest version, not
by the record: a store created with version-1 manifests keeps the key id its
generations were created with, so its records keep opening and verifying, and
only a new generation (fresh enrollment or rotation) uses the new label.
Versions never decrease: a version-1 generation after a version-2 one, or any
other version, fails the open with `RECEIPT_RECOVERY_REQUIRED`. A version-2
manifest also has `retires`: `null` for generation 1, and after a rotation
`{keyId, at, tip}`, the outgoing signer key, the rotation time and the stream
tip read under the rotation lock (the last record's `{fileKey, ordinal,
eventId, hash}`, or `null` when the stream was empty). The public keys document
publishes that `{at, tip}` as `retired` on the outgoing generation's entry.

The owned root has `receipts`, `keys`, `stream-state.json`, a temporary
`.receipt-writer.lock` and, once the stream has rolled, `segments`. Private directories are0700 and files0600. Receipt
files are `events-YYYY-MM-DD.jsonl`. A first append durably marks the stream
started before writing receipt bytes. Started state without receipts, partial
lines, interrupted transitions, missing material, aliases and unexpected
entries require explicit recovery. Evidence is preserved: a receipt append,
seal, state temporary or lock publication that fails removes only the
incomplete bytes or the file it created itself in the same locked transaction
(never a complete line, key material or a transition intent), and otherwise
normal APIs never trim, skip, rewrite or silently repair the store.

An interprocess lock covers head verification, dedupe, chain and signature
construction, sealing, append and fsync. Acquisition waits asynchronously;
the owned transaction is synchronous. Contention is bounded at5seconds;
unknown/live/foreign owners are never reclaimed. Only a validated same-host
owner that is proven gone can be reclaimed: no process has its PID, or that
process is a zombie, or (on Linux, when the owner file records the owner's
boot, PID namespace and start time) the owner is from an earlier boot or the
PID now names another process in the same PID namespace. An owner recorded in
another PID namespace is never reclaimed. This deadline does not interrupt every
kernel filesystem stall. The open segment's files and required directory
entries are resynced before an acknowledgement depends on them; a segment's
files are resynced before its seal is written. An error after bytes were
written returns no success; a same-ID retry can verify and resync complete
retained bytes. Torn bytes require recovery.

# Segments

A stream is one continuous chain stored in segments. Segment 1 is `receipts/`.
Segment n (n of 2 or more) is `segments/NNNNNN/`, and `segments/NNNNNN.seal`
closes segment n. Before a commit would take the open segment past 1,000
receipts, 6.5 MiB or 31 day files, the writer seals it and appends to the next
segment in the same locked transaction. The receipt wire format does not
change: ordinals continue within a UTC day across a segment boundary, and a
new day still carries the chain.

A seal is canonical JSON plus one LF, signed with the active Ed25519 key. It
binds the segment's start anchor and tip, its record count and the stream's
running total, each file's key, first ordinal, length and SHA-256, the sorted
decision identifiers, and the SHA-256 of the previous seal. A writer's first
commit verifies the signature and linkage of every seal once and keeps the
identifier lists in memory, so replay lookup covers the whole stream; later
commits verify only new seals, the last two seals and the complete open segment.
Sealed segments' receipts are checked in full by `exportSegment` and by
`secvelope verify`. `writer.check()` and `createStoreCheck(authority)()` run that
seal check without committing; the service uses it at start and on `/health`
and `/status`, so readiness cannot outrun a commit. A seal changed after the
service started is caught when the service restarts or by `secvelope verify`.
A live writer also refuses a head whose stream total is lower than what it has
acknowledged.

The ceiling is 65,535 seals (about 65 million receipts). A crash after a seal
is durable resumes in the next segment. A torn seal file requires explicit
recovery, like a torn receipt line. There is no recovery command. Manual step:
a last seal that fails to parse (zero-length or torn by a crash inside its
write) with no following segment directory is crash residue, never referenced
by a receipt; move it aside (do not delete evidence) and restart. Any other
seal fault is tamper or damage: keep the store and run `secvelope verify`, which
names the failing segment or seal. Rolling is forward-only: a release without
segment support refuses a store that has a `segments` entry.

# Public verification and export

Outer receipt lines are canonical JSON plus one LF, signed with Ed25519. They
bind the exact base64-encoded inner decision line, including its HMAC-SHA256
chain fields and LF. The inner HMAC preimage deliberately preserves field
insertion order. The chain spans populated UTC days; a day boundary never
resets it. Ingestion time is captured inside the owned write transaction.
If the clock reads an earlier UTC day than the newest record, the commit
timestamp is clamped: it takes the newest open-segment record's timestamp, or
the last millisecond of the newest seal's day when the open segment is empty.
The record's occurredAt keeps the caller's clock, so a clock corrected
backwards does not stop recording.

`verifyReceipts(files, {publicKeys, expectedStreamId, expectedAnchor?, expectedCut?})`
accepts dense `{key, raw, firstOrdinal?}` file entries. Raw data must be Buffer
instances. `explain(rawReceipt, {publicKeys, expectedStreamId})` accepts one
complete line. `verifyBundle(rawBundle, {publicKeys, expectedContext:{streamId,
expectedCut?}})` accepts a complete signed bundle. These operations are pure:
they require neither private files nor network key lookup.

Trusted keys are supplied separately: a single public SPKI PEM, public
Ed25519 JWK, published JWK with fingerprint/use, or a JWKS of1–16 published
keys. Private key inputs, raw KeyObjects, duplicate IDs, unknown fields and
noncanonical encodings reject. Receipt/bundle contents never grant trust.

A published entry may also carry `retired: {at, tip}`. A retired key verifies
only material at or before `tip` in stream order (`fileKey`, then `ordinal`, or
the exact tip): a receipt line, seal, bundle or segment bundle it signed at a
later position fails with reason `retired-key`, and with `tip: null` it
verifies nothing. `explain` has no stream position, so it accepts a retired
key's receipt only when its UTC day is not after the tip's day. `retired` is a
closed object; any other shape rejects the whole trust input (reason `trust`).
A key without `retired` (PEM, bare JWK or an unmarked entry) is unrestricted.
A generation whose successor manifest is version 1, written before
retirements were recorded, stays unmarked.

Reports distinguish signature verification, structural links, chain status,
HMAC verification and external-cut verification.
Public verification always reports `hmacVerified:false`. A suffix may have
valid signatures while its chain is incomplete. Chain success requires
observed genesis or an exact caller-trusted start anchor. Without an
independently trusted start/count/tip cut, completeness remains `unanchored`.
An intended-cut match proves that named cut, not that no later receipt exists.
Explain verifies one signature and stream; it reports chain `not-checked`.
Invalid or empty material never receives verified rendering.

`exportBundle(authority)` takes the whole present stream under the common
lock, checks owner HMAC and signatures, resyncs retained dependencies and
returns a fresh canonical signed Buffer. Empty export rejects. Its manifest
binds retained raw bytes, digests, ordinals, counts, stream and tip. The
exporter's signed manifest states that it checked HMAC and continuity
(`sourceChainAuthenticated`, `sourceChainContinuous`). The public verifier
checks only that signature (`signaturesVerified`); it recomputes no HMAC, and
its report carries no flag restating those statements. Export is deterministic for unchanged
history and active generation. `exportBundle` keeps this single-bundle format
for a stream that has never rolled and refuses a segmented stream with
`RECEIPT_LIMIT_EXCEEDED`.

`exportSegment(authority, index?)` returns one signed segment bundle: the
segment's raw receipts, its seal (none while it is open) and the previous
segment's seal. Without `index` it exports the latest non-empty segment.
`verifySegmentBundle(rawBundle, {publicKeys, expectedContext:{streamId,
previous?, expectedCut?}})` verifies one bundle and returns its `segment` summary.
`expectedCut` is `{tip, streamRecordCount}` from a trusted earlier `segment`
summary; it applies to the latest segment only, requires an exact match to
that segment's own tip and total, and sets `externalCutVerified` and
`completeness: "trusted-cut"`, or fails as `cut`. This single-bundle equality
is intentional: one bundle cannot know whether the stream later grew.
`secvelope verify --expected-cut FILE` is the CLI's own, richer walk over every
segment: it locates the stream position the cut names and passes as long as
that position still holds the same record, whether or not the stream has
since grown past it (see [the CLI section](#trust-boundary) and the top-level
README). `diagnoseStore({root,
streamId})` names the first bad segment or seal (`segment`, `reason`) for a
store whose head cannot open. Segment 1
reports `genesis-verified`. A later segment reports `anchored-verified` when
`previous` is the preceding segment's verified `segment` summary, and
`seal-anchored` without it: its start is attested by a trusted-key seal, not
by observed genesis. Verifying a whole stream means verifying segments 1..n in
order, each with the previous summary, until `segment.latest`.

Hard limits are32KiB per inner event,64KiB per outer line,8MiB per segment
read,4096 files,10000 records per verification and16MiB per encoded bundle.
A new segment starts at 1,000 receipts, 6.5 MiB or 31 day files. Commit cost
grows with the open segment, not with the stream; a whole-stream verification
grows with the stream. No constant-time or sub5ms claim is made.

# Limits

At most 65,535 segments can be sealed, after which a roll fails with
`RECEIPT_LIMIT_EXCEEDED`. A writer keeps every sealed decision identifier
(about 100 bytes per receipt) in memory, `secvelope verify` keeps a set of all
identifiers, and a fresh writer's first commit reads every seal, so memory and
start-up time grow with the stream well before the ceiling.

# Trust boundary

Someone with the signing key can forge signatures. An owner of both storage
and key material can replace history. Removing the newest segment or segments,
with or without their seals, or the whole `segments/` directory, is a tail
truncation that only an external trusted cut can reveal: record the `cut` that
`secvelope verify` prints and pass it back with `--expected-cut`, or give
`expectedCut` to `verifySegmentBundle` for one bundle's own tip. The CLI's
`--expected-cut` tolerates the stream legitimately growing past the recorded
cut (`cutRelation: "extends"`); it still fails, naming the diverging segment,
if the position the cut named was removed or now holds a different record. A
whole-store snapshot restore is the same case. A live writer additionally
refuses a head that moved backwards from
its own acknowledgements. File permissions do not isolate an
agent running under the same operating-system account. The embedding host
must keep signing/HMAC material outside the agent's readable scope and enforce
that boundary. This library supplies neither arbitrary-agent confinement nor
hardware attestation. Host hooks, daemon recovery, kernel isolation and full
installed-product equivalence require separate qualification.

A retired key still verifies positions at or before its retirement tip. A copy
of it can therefore sign an alternate history that stops at or before that
tip, and such a history is indistinguishable from an old honest export,
exactly as for the active key; only an external trusted cut detects it.
Generations retired under version-1 manifests stay unmarked and keep verifying
any position.
