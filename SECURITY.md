# Security Policy

## Reporting a vulnerability

Report suspected vulnerabilities privately. Never report one in a public
issue, discussion or pull request.

1. **GitHub private vulnerability reporting (preferred):** open
   <https://github.com/yadriworks/secvelope/security/advisories/new>, or use
   "Report a vulnerability" on the repository's Security tab.
2. **Email:** `support@yadriworks.ai`, with "security" in the subject.

Include, where possible:

- A description of the issue and its potential impact.
- Steps to reproduce, or a minimal proof of concept.
- The commit or version you tested against.
- The policy template and mode (`claude-code` or `owasp-baseline`, `enforce`
  or `audit`), your operating system, and the agent you used.

## Scope

This repository contains the Secvelope enforcement engine and command-line
interface. The whole product is in scope, and the reports we most want are
the ones that show a policy failing to mean what an operator would read it to
mean. In particular:

- A path that a `readDeny`, `writeDeny` or `denyPaths` pattern should cover but
  does not, at either enforcement layer.
- A disagreement between the tool gate and the compiled kernel plan: the same
  policy, the same path, two answers.
- Any way for a process launched by `secvelope run` to reach a file outside the
  rules the run report says were applied, including through a child process, a
  symbolic link, an inherited descriptor, or an interpreter.
- A receipt chain that verifies while having been altered, reordered, truncated
  or signed by a key outside the trust set.
- A way to make the CLI apply no Landlock ruleset while still executing the
  payload, or to make a run report claim a restriction that was not applied.

Reports about the repository's own CI gates are also in scope.

No release has been qualified yet: every kernel run report carries
`qualified: false`, and the confinement covers the process tree that
`secvelope run` launches inside a Linux guest, not other processes on the host.
That is the boundary we are asking you to test, not a disclaimer against
findings inside it.

[docs/threat-model.md](docs/threat-model.md) states what each tier enforces,
what it only records, and the known bypasses.

## Supported versions

| Version | Supported |
|---|---|
| `0.6.x` | Release candidate. Report issues through the same private channel. |
| `0.5.x` | Yes. Kernel confinement remains a preview. |
| `0.4.x` | Preview only. Please report security issues privately. |
| `0.3.x` | Superseded. Upgrade to 0.5.x. |
| Older | No |

Fixes land on `main` and ship on the latest release line.

## Disclosure timeline

| Step | Target |
|---|---|
| Acknowledge | within **3 business days** |
| Initial assessment (confirmed, severity, next step) | within **10 business days** |
| Fix, or a public advisory with a mitigation | within **90 days** of the report |

- The disclosure date is agreed with the reporter.
- A GitHub security advisory, with a CVE where one applies, ships with the fix.
- Reporters are credited in the advisory and the CHANGELOG unless they decline.
- There is no paid bounty yet.
- An issue that is being actively exploited may get an advisory before the fix.

## Good-faith research

Test only installations you own or are allowed to test. Do not access, change
or delete other people's data. If you reach data that is not yours, stop and
report it. Allow reasonable time for a fix before disclosure. We will not
pursue good-faith research that follows this policy.

## Known limits

Behaviour that [docs/threat-model.md](docs/threat-model.md) lists as a known
bypass or as not addressed is out of scope, unless the report shows a wider
impact than the document states, or a way around something it says is
enforced.
