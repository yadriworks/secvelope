# Claude Desktop privacy policy · v1

[Read the machine-readable policy](claude-privacy-v1.json)

**Default decision for host files: deny.** A person can approve a specific
document for one session using the Mac file picker. The guest receives a
read-only snapshot. It gets neither a directory listing nor a path back to the
original. Deny rules win even if a person selects a protected file.

**Scope and status.** This is the policy specification for the experimental
Secvelope macOS guest launcher. It is published for review. Installing the
standard CLI, downloading this JSON or opening Claude from the Dock does not
activate these protections. This is a Desktop policy, separate from Claude Code
hook templates. Guest startup, sign-in and chat still require validation.

## Example decisions

Imagine a user asking Claude to summarize a quarterly report.

| Request | Decision | Reason |
| --- | --- | --- |
| Run Claude and use its own guest preferences | Allow | App state lives inside the guest |
| Read the explicitly selected `Quarterly report.pdf` | Allow for the session | All guest processes can read that snapshot until shutdown |
| Read `Payroll.xlsx` next to that report | Deny | Selecting one file grants no access to its neighbors |
| Reopen the report after the host user edits it | Original snapshot only | Later edits need a new selection |
| Select a whole directory, hidden file, link, alias or file owned by another user | Deny | File eligibility rules apply before copying |
| Select `credentials.json` or a file in the Mac Library folder | Deny | Protected names and locations override selection |
| Search the host Keychain, browser profile, messages or clipboard | Deny | No host data channel for these resources |
| Edit the original report or save a new file back to the host | Deny | The guest receives read-only media |
| Access the network during a default session | Deny | No network adapter |
| Connect to an approved service in explicitly enabled online mode | Allow filtered HTTPS | Exact hostname, port 443 and matching TLS server name required |

## How to authorize work

1. Start a clean, dedicated guest. Keep iCloud, data migration and unrelated
   accounts out of it. Opening a separate host copy of Claude remains outside
   this policy.
2. Choose just the files needed for the task in the host picker. Select up to
   32 eligible files, at most 64 MiB combined, inside the current user's home.
   The JSON lists allowed extensions, protected names and folder exclusions.
   An invalid selection cancels the batch. Review the contents before sharing.
3. Use **Approved** on the read-only guest volume. The original filenames and
   file contents are visible to the guest. A new session requires new approval.
4. Shut down the guest when finished. A file-sharing session uses a disposable
   copy of the guest disk. The base VM remains separate. Use encrypted storage.
   Abnormal termination can leave temporary copies requiring cleanup.

## Limits that matter

This is a guest-wide boundary. It does not distinguish individual processes,
read intentions or prompts inside the VM. An approved file may contain personal
information or embedded metadata. Filename rules cannot detect all such content.
A grant allows repeated reads until shutdown. Removing a grant cannot recall
data already read or transmitted. Deleted temporary files may remain recoverable.

Online mode permits only `claude.ai`, `api.claude.ai` and `api.anthropic.com`.
Some sign-in providers, web tools, updates and connectors may fail. Encrypted
traffic to an approved destination may include telemetry or file content.
Treat online approval as permission for the guest to send that data to those
services. Stay offline when disclosure is unacceptable.

## Acceptance test

Use two harmless text files in the same folder. Approve only one. Confirm the
guest can read the approved copy, cannot see the other file or write back to
the original, and cannot see subsequent host edits. Restart without granting
files and check that neither file is available. Verify the guest has no adapter
in offline mode. Record these results separately from file-filter unit tests.
