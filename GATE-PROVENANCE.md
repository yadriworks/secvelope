<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Gate provenance

The synchronous gate adapts MIT-derived command, file-permission, identity and
local detector behavior into the policy package. The original MIT notice is
retained in `LICENSES/MIT-derived.txt` and in the packed core package. New
composition, descriptor-safe admission, record construction and observation
validation are YadriWorks additions covered by the root LICENSE.

The package uses the existing canonical path implementation and NFA matcher.
It removes ambient project discovery, environment bypasses, storage/backends,
network providers, cached or model-based allow rescues, and automatic receipt
emission. Trusted injected layers can subtract authority only.

Deliberate changes include explicit existing-directory external grants,
conservative case-insensitive path denies, strict observation identities,
command-pattern tool matching, explicit empty API allowance denial, bounded
local detector scanning, and immutable original/effective decisions. Shell
analysis supports tested transparent syntax only. Assignment prefixes and
unquoted expansion are refused. Directory transfers include effective destination
observations; unproved recursive destination merges, follow-link and implicit
backup/ancestor effects are refused. Unmodeled and custom executable heads,
including Git, remain opaque under data denies; this deliberately strengthens
the original known-command lists. Oversized detector candidates fail closed
rather than producing a truncated clean result.

Source-language and transport compatibility remain integration work. A local
policy gate does not prove installed host hook coverage, receipt durability,
commercial authorization, network enforcement, kernel containment or complete
redteam equivalence. Pattern pointers identify effective JSON values; physical
policy-line reporting belongs to a later file-backed host integration.

Private extraction evidence binds source blobs, transformations, resulting
bytes and test/mutation results. That evidence is not required at package
runtime. Qualification must be bound to an immutable candidate; a development
test pass alone is not a release or publication claim.
