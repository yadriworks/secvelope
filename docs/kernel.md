# Kernel workload profile

**Preview.** `secvelope run` is a preview. Known limits: no network inside the run; only
node, npm, python3 and sh start; every run stops after 30 seconds, and a run whose output
passes 2 MiB is killed; a run cannot delete or rename files, and a project file runs only
through one of those interpreters, never directly; under the `claude-code` and
`owasp-baseline` templates a project with more than roughly a dozen top-level files and
folders refuses with `KERNEL_MOUNT_LIMIT` (the exact number depends on path lengths; see
[The mount budget](#the-mount-budget)); symbolic links that point outside the project
refuse launch; always check the test count in the output, because a run can report
success after running zero tests. Every human-mode `secvelope run` starts with the line
`secvelope run is a preview: no network; node, npm, python3 and sh only. See secvelope help run.`
on stderr; `--json` output is unchanged.

`secvelope run -- COMMAND ...` starts a Linux process tree under actual Landlock
filesystem restrictions. It refuses launch if the boundary cannot be established.
There is no unrestricted retry. This is a bounded development profile; kernel
reports retain `qualified:false` until [release qualification](qualification.md) is complete.

The agent itself is not kernel-confined: `secvelope run` confines only the
commands started with it, and both coding templates (`claude-code` and
`owasp-baseline`) deny the agent's shell the `secvelope` command.

## Linux backend selection

Run the CLI as an ordinary user in an initialized test project. In this checkout,
`run`, `wrap`, `doctor` and `setup` accept `--backend auto|native|container` before
the command separator. An explicit flag overrides `SECVELOPE_BACKEND`.
The native path requires Landlock ABI 3+, user, mount and network namespaces,
util-linux and a system-owned runtime. It loads a verified launcher, masks private
project state and denied paths, and permits creation only in approved subdirectories.
It has no private scratch space, interactive terminal or network egress. The host
runtime directories are readable. Use a private, quiescent project outside them.

`doctor` checks prerequisites. Only a successful workload checks a specific project.
For a real check of both allowed and denied operations, run the following from a
checkout with the matching release launchers installed in `packages/cli/native/bin`.
The test creates a disposable project, exercises `run` and `wrap`, checks permission
errors on synthetic files and verifies signed launch and exit pairs. Missing
prerequisites fail the test.

```sh
node --test test/kernel-native-live.test.js
```

**npm 0.5.1** can refuse a newly initialized project on Linux. Its suggestion to use
`--backend container` requires the newer CLI. For 0.5.1 use the environment variable
on every invocation. The following requires a Docker daemon and access to the pinned
images. The [offline guide](kernel-offline.md) covers preloading images.
Use a test project with a readable `README.md`.

```sh
SECVELOPE_BACKEND=container secvelope setup
SECVELOPE_BACKEND=container secvelope doctor
SECVELOPE_BACKEND=container secvelope run -- sh -c 'cat README.md'
SECVELOPE_BACKEND=container secvelope wrap -- sh -c 'cat README.md'
```

Stop if any step fails. A refused launch provides no evidence of workload confinement.
These workload options do not activate a sandbox for a separate Claude hook session.

## Prerequisites and setup

- Node.js 22.14 or newer runs the CLI.
- On macOS, install Colima and its supported virtualization prerequisites. The
  project must be an owned, real directory beneath the user's home directory,
  which the owned Linux VM shares. External-volume projects are refused by this
  profile. Native macOS processes outside the launched guest are not confined.
  `secvelope setup` starts the VM with your whole home folder shared read-write,
  and containers start through `sudo nerdctl` inside the VM, so an escape from a
  container into the VM reaches every file in your home folder. The
  repository's continuous integration exercises the macOS backend only against
  a fake runtime.
- For the Linux container backend, run as an ordinary nonroot user with access to a local Docker daemon.
  Secvelope drives the `docker` command only and has been tested with rootful
  Docker only; rootless Docker and Podman are untested. The Docker daemon runs
  as root, so a kernel or container-runtime escape is not contained.
- The Linux kernel must expose Landlock ABI 3 or newer. Unsupported or blocked
  Landlock system calls stop execution; no green skip or degraded write claim is
  produced. See [Mediation by Landlock ABI](#mediation-by-landlock-abi).

Run `secvelope setup`, then `secvelope doctor`. Setup may download the Linux VM
and three public images, each pulled only by the digest this release pins (see
[Pinned images](#pinned-images)): `rust:1-alpine`, `node:22-alpine` and
`python:3.12-alpine`.
It does not publish an image. macOS setup creates the owned `secvelope` Colima
profile and records ownership in `~/.secvelope/kernel-vm-owner.json`. It refuses
to adopt an existing profile without its ownership record. It also refuses to
set up a different profile selected through `SECVELOPE_VM_PROFILE`.

The launch path never provisions a missing environment or pulls an image.
It requires setup to have completed. Before each use the cached image must
carry its pinned digest; an image with any other digest is refused
(`KERNEL_IMAGE_ID_INVALID`), and a tag is never pulled or run. The helper is
compiled from the installed package's C
source in a fresh private directory using the cached compiler image; its bytes
are hashed and checked before execution. There is no caller-supplied binary
override. This process is a local source build, not a signed release artifact.
The launcher is compiled again on every run, in a new launch folder under
`~/.secvelope/native`. Each launch folder (the launcher, a plan listing every
granted path, and the report) is kept; nothing removes it.

`SECVELOPE_VM_PROFILE` and `SECVELOPE_CONTAINER_NAMESPACE` select an explicitly
prepared macOS test environment. Defaults are `secvelope` and `default`. They
do not authorize setup or modification of an unrelated profile.

## Pinned images

Each image is pinned by the digest of its multi-platform index, so one
reference serves x64 and arm64 hosts. The tag only records where the digest
came from; it is never pulled or run.

`secvelope setup` pulls each pinned reference, and the container runtime picks
the manifest for the VM's or host's architecture from the index. Each index
lists `linux/amd64` and `linux/arm64/v8`. Docker looks the cached image up by
the full `name@sha256:` reference. nerdctl (the Colima backend on macOS)
cannot look an image up by `name@sha256:` and reports "no such image" even
right after pulling it, so on macOS the lookup uses the bare index digest. In
both cases the cached image must report the pinned digest under the pinned
repository before anything runs from it. When the image is missing, a run
stops with `KERNEL_CACHED_IMAGE_REQUIRED` and `secvelope setup` pulls it (offline: [kernel-offline.md](kernel-offline.md)).

| Used for | Tag the pin was taken from | Pinned reference |
| --- | --- | --- |
| Compiling the Landlock helper | `rust:1-alpine` | `docker.io/library/rust@sha256:7cc1c22d77d9432f7fe012a70e6d3e555af54c2a6832700ed7d553f1769ae89f` |
| `node`, `npm` and `sh` workloads, and the probe | `node:22-alpine` | `docker.io/library/node@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402` |
| `python3` workloads | `python:3.12-alpine` | `docker.io/library/python@sha256:4c47124a8391cb7a9f571164147d154777cf012a4ece5f86097130d7a4478111` |

### Updating the pinned images

1. Resolve the index digest the tag points to now, for example with
   `docker buildx imagetools inspect node:22-alpine` (the top-level `Digest:`)
   or `crane digest node:22-alpine`. Check that the index lists `linux/amd64`
   and `linux/arm64`.
2. Put the digest in `IMAGES` in `packages/cli/lib/kernel-backend.cjs` (which
   `packages/cli/lib/kernel.cjs` re-exports), in `test/supply-chain.test.js`, in
   the table above and in [kernel-offline.md](kernel-offline.md); `npm test` fails until all four agree.
3. Run `npm test`, `secvelope setup`, then the three live test files the CI kernel job runs,
   `SECVELOPE_KERNEL_TEST=1 node --test --test-concurrency=1 test/kernel.test.js test/cli/events.test.js test/cli/selftest.test.js`,
   on Linux x64, Linux arm64 and macOS with Colima, each with the prerequisites above.
4. Name the old and new digests in the change description.

A different tag (for example `node:24-alpine`) changes what workloads run
with; it is a behaviour change with its own review, not a pin update.

## What the launched process can do

The current runtime selectors are `node`, `python3`, `npm`, and `sh`. They
select the named interpreter inside its cached image, not the host executable
or a project-supplied executable with the same basename. Node and Python
workloads have been exercised locally; selecting npm or shell is not a claim
that every application or dependency layout is compatible.

The container uses a read-only runtime filesystem, no external network,
dropped capabilities, `no_new_privs`, 128 PIDs, 512 MiB memory, and one CPU.
The `strict-allowlist-v1` runtime seccomp profile applies to the probe and run
containers. As a second filter for workloads only, the native launcher installs
the matching `strict-allowlist-v1` workload filter. The run report records the
profile SHA-256 (`seccompProfileSha256`). Qualification is pending, so this is an unqualified preview. The compiler keeps the runtime default filter.
The native launcher requires consistent nonroot IDs, clears inherited data
descriptors, uses null stdin and output pipes, and replaces the target
environment. Operator credentials and loader variables are not forwarded.
The container lifecycle covers the process tree. `secvelope run` stops every
run after 30 seconds and has no option to change that. A run whose stdout or
stderr passes 2 MiB is killed, and the output is held in memory until then.
The summary line then shows `stopped deadline` or `stopped output-limit`.

What a run can never do: the launcher grants only reading, writing and
truncating files, listing folders, reading and executing under `/usr`, `/lib`
and `/bin`, and, inside creation folders only, making files and folders. It
never grants removing, renaming or moving across folders, or making symbolic
links, FIFOs, sockets or devices. So a run cannot delete, rename or move a
file, cannot create a symbolic link, FIFO or socket, and cannot `execve` a file
under `/workspace`. A project script still runs through the selected
interpreter, which reads it (`node test.js`, `sh build.sh`). The container
root is read-only and there is no writable `/tmp`; `HOME` and `TMPDIR` are both
`/workspace`.

The policy compiler uses the core glob matcher. It enumerates permitted
existing regular files and grants their exact inodes. Read denies also prevent
writes. Read-only identity and edit-path denials are honored. The environment
must include `development`; configured classification or persona controls that this profile cannot implement refuse launch. Content guardrails (`contentGuardrails`, on in every shipped template) read an agent's tool-call input in the hook, which the kernel never sees: a policy with them launches, and `secvelope run` says on stderr, in its run report (`notApplied`) and in its summary line that they are not applied inside the run; `secvelope policy` and `secvelope test` report the same (`guardrails.run: not-applied`).
That leaves no control in this list that a shipped template sets. Tool names,
Bash command patterns and subprocess classifications remain separate tool-gate
controls, not syscall executable-name filters. The compiler walks every folder
except `.secvelope`, including `.git` and `node_modules` when nothing in them is
granted, and refuses with `KERNEL_TREE_LIMIT` past a depth of 48 folders or
16,384 entries examined. It emits one rule per granted existing file and
refuses past 4,096 data rules (`KERNEL_GRANT_LIMIT`). The launcher accepts a
plan of at most 8,192 lines and 1 MiB.

Write folders are mounted read-write: the folder a `writeAllow` pattern names
(the project root for `**`) is mounted read-write when it holds no denied or
withheld file and no `.secvelope` state, and Landlock limits writes to the
granted files inside it. A write folder that holds a guarded file is split:
its clean subfolders are mounted read-write, each writable file directly
inside it gets its own read-write mount, and the guarded files stay under a
read-only parent mount. Landlock does not mediate `chmod`, `utimes` or
extended attributes, so the read-only mount is what refuses those on a guarded
file; on a case-insensitive host it also covers a second spelling of the name.
Landlock does not mediate `stat` either, and a read-only mount hides nothing,
so a guarded file's metadata stays readable and its name shows wherever its
folder is listable. `.secvelope` is excluded from every grant, and an empty,
unreadable folder masks it where a listable or writable folder would show it.
Symbolic links inside the project are followed: Landlock checks
the file a link resolves to, never the link, so a link to a denied file stays
denied. A link that points outside the project, or is an absolute host path, is
refused (`KERNEL_SYMLINK_OUTSIDE_PROJECT`, naming the link and its target). A
hard-linked file is withheld under every name, and refused inside a
creation-granted subtree. Mount crossings, file types other than regular
files, directories and links, malformed paths and excessive trees or grants
refuse launch, naming the path where there is one.

### The mount budget

The container runtime records every mount of a run in one label, so Secvelope
estimates that label's size before launch and refuses a plan over 3,600 bytes
with `KERNEL_MOUNT_LIMIT` ("This run needs N separate mounts ..."). Each mount
costs twice the length of the project path plus the mounted name, plus 150
bytes, on top of a base that grows with the project and home paths. The same
budget applies on Linux and on macOS. Under `claude-code` and `owasp-baseline`,
which write-allow `**`, the project root holds `.secvelope`, so the root is
split: every top-level writable file and folder becomes its own mount, plus
more where a folder holds a denied file, plus a mask over `.secvelope`. A
project with more than roughly a dozen top-level files and folders therefore
refuses; the exact number depends on the length of the project path, the home
path and each mounted name. Narrowing `writeAllow` to a few folder patterns
that hold no denied file lowers the count; no setting raises the budget.

## P1 and P2 boundaries

**P1: private, quiescent workspace.** The workspace must not be concurrently
modified by another host process during compilation and launch. This profile
does not isolate the operator's macOS account or stop another process under
that account from changing host files. It is not a boundary against a
hostile controller or a hostile container runtime.

**P2: existing file leaves, unless creation is on.** With creation off, a run
grants existing files only: pre-create allowed output files before launch,
because no new file can be created even when a glob would allow that new
pathname. This avoids granting a parent directory that would bypass
descendant denials.

The CLI passes the policy's `dataAccess.allowCreate` to the launch. It is true
only in the built-in `default` template, which grants creation under
`drafts/**`. `claude-code` and `owasp-baseline` set it to false, and turning it
on with their `**` write pattern refuses launch
(`KERNEL_CREATION_PATTERN_UNSUPPORTED`): creation needs a literal folder
pattern such as `drafts/**`. A write deny whose literal folder covers a
creation folder or sits inside it refuses launch
(`KERNEL_CREATION_DENY_CONFLICT`), and so does an existing file inside a
creation folder that any read or write deny names, whether or not the
folder is also read-granted.
Inside a creation folder the kernel cannot deny names: a file the workload
creates there is writable, and readable when the folder is also read-granted,
whatever it is called (see [Creating files](../README.md#creating-files)).
Creation does not establish arbitrary future-name denial or unrestricted
developer-workspace compatibility.

## Reports and failure handling

The launcher writes its bounded report through a private descriptor only after
`landlock_restrict_self` succeeds, then closes that descriptor before executing
the workload. Child output is never parsed as enforcement evidence. The report
records the actual ABI, UID/GID, rule count and handled filesystem mask. The
supervisor adds policy/ruleset/source/binary/image identities, exit status and
limitations. An entered ruleset alone does not establish successful execution
or a measured denial; those require the workload outcome and positive controls.

The supervisor report is written to `.secvelope/runs/<runId>.json` for every run
that starts and printed on stderr only with `secvelope run --json`; without it, the run ends
with one human summary line. A launch the kernel refused also gets a report: it
carries `refused: {code, message, next}` in place of an exit status, and
`secvelope runs` lists it as `refused (CODE)`.

### Refused file accesses (the denial count)

For Linux workload summaries, the launcher does not ask
Landlock to log the workload's denials, and it sees nothing after `execve`, so
there is no audit stream to count from. The signal used is the **workload's own output**: while the run streams,
each stdout or stderr line that reports `EACCES` (several possible causes), `EROFS`
(the read-only project mount), `EPERM`, "Permission denied", "Operation not
permitted" or "Read-only file system" is counted once, and the first path named
is kept. The report stores `denials: {count, first, signal: "workload-output",
complete: false}`, and the summary line reads, for example,
`exit 0 · 14 permission error hints in workload output (first: /workspace/node_modules) — check the output; a test runner may have run nothing`.
A workload that swallows the error is not counted, and `ENOENT` is never counted
(the sandbox does not hide paths that way; an ordinary missing file prints the
same text). Landlock audit records (Linux 6.15 and newer) are not used.

Kernel-run reports are separate from signed tool-decision receipts.
`secvelope verify` does not cryptographically verify kernel-run reports. Run
reports are plain JSON files and are not signed; any process running as you
can rewrite them. Neither
a launcher hash nor a local successful probe supplies release build provenance,
cross-platform qualification, or complete isolation of arbitrary agents.

On macOS the backend (`colima ssh`) exits 1 whatever the workload returned.
Secvelope takes the workload's exit status from the backend's own final
`level=fatal msg="exit status N"` line, which is written after the session has
closed and is never workload output; that line is not relayed. A workload line
with the same text is relayed like any other line, and on a zero exit nothing
is dropped. Docker on Linux prints no such line.

Common explicit refusals:

| Error | Action |
|---|---|
| `KERNEL_VM_UNAVAILABLE` / `KERNEL_CACHED_IMAGE_REQUIRED` | Complete `secvelope setup`; check the selected local profile and image cache. |
| `KERNEL_VM_ALREADY_EXISTS_NOT_OWNED` | Inspect the existing `secvelope` profile. Do not delete or adopt someone else's environment to satisfy setup. |
| `KERNEL_VM_OWNERSHIP_INVALID` / `KERNEL_CACHE_OWNER_REQUIRED` | Inspect the named private directory or ownership record. Existing insecure state is refused, not silently repaired. |
| `KERNEL_SHARED_HOME_PROJECT_REQUIRED` | On macOS, use an owned project under the home directory shared with the VM. The message names the project path and the reason (outside home, home itself, root, a comma). |
| `KERNEL_SYMLINK_OUTSIDE_PROJECT` | The message names the link and its target. Links inside the project are followed; make this one relative with its target inside the project, or replace it with a copy. A `.venv` created on macOS cannot run inside the Linux sandbox: create it inside `secvelope run`. |
| `KERNEL_MOUNT_LIMIT` | The plan needs more mounts than the 3,600-byte budget allows ([The mount budget](#the-mount-budget)). Under `claude-code` and `owasp-baseline` every top-level writable file and folder is its own mount. Narrowing `writeAllow` to a few folder patterns that hold no denied file lowers the count; no setting raises the budget. |
| `KERNEL_MOUNT_CROSSING_UNSUPPORTED` / `KERNEL_TOPOLOGY_UNSUPPORTED` | The message names the path: a mount, a socket, pipe or device, or a hard-linked file inside a creation-granted subtree. Move it out of the project, or replace it with a regular file (for a hard link, a copy). |
| `KERNEL_NAMED_RUNTIME_REQUIRED` | The message names the command given; start it through `sh -c` if the runtime image has it. |
| `KERNEL_ENFORCE_MODE_REQUIRED` | Select enforcement explicitly with `secvelope enforce`. |
| `KERNEL_POLICY_CONTROL_UNSUPPORTED` / `KERNEL_ENVIRONMENT_SCOPE` | Review unsupported controls or the selected environment; do not drop restrictions silently. |
| `KERNEL_ENFORCEMENT_NOT_ESTABLISHED` / `KERNEL_LANDLOCK_UNAVAILABLE` | Inspect runtime prerequisites and the underlying refusal; the workload is not retried without confinement. When the container runtime failed before the launcher ran, the message quotes its last error line and exit status; a mount-label limit (too many writable files) points at `allowCreate` with a directory subtree. |
| `KERNEL_CLEANUP_UNPROVEN` | Inspect the specific owned run/container before proceeding. |

`secvelope test`'s `this project` check is a project run: it launches `node` in the project under
the project's own policy (read one granted file, try `.env`, print only the outcome codes) and
passes only when that launch ran with confinement confirmed. A refusal is a `FAIL` naming the
refusal; a missing or stopped runtime is `unavailable`. Its kernel canary is not a project run: it launches a throwaway confined process
against `<project>/.secvelope-selftest-<random>/`, a sibling directory it creates next to the
project's own files and removes when the check ends, holding two synthetic files created for that
one run alone (one the check requires to be readable, one it requires to be blocked). The fixture
cannot live under `~/.secvelope`, or under any path with a `.secvelope` component: compiling rules
adds `**/.secvelope/**` to the deny set and matches `**/` patterns against the absolute path, so
every fixture under a `.secvelope` component — including the one file the canary requires to be
readable — would be denied outright, before the check could tell a real denial from a placement
mistake. (`assertSharedRoot`'s own requirement, that the shared root sit under `$HOME` on macOS,
applies the same way it does to any other project.)

The filesystem boundary is inherited by descendants. The optional descriptor
import seccomp filter from the wider launcher design is not implemented here;
reports explicitly set `fdImportFilter:false`. Container namespace, private
mount and descriptor sanitation controls are not a claim of complete IPC
isolation.

## Mediation by Landlock ABI

Mediation depends on the negotiated ABI. ABI 3 handles filesystem access only.
ABI 4 adds TCP bind/connect handling, which is denied by default for isolated
runs. ABI 5 adds device ioctl handling. ABI 6 adds abstract UNIX socket and
signal scoping. Below ABI 6 the report carries the caveat
`LANDLOCK_ABI_DEGRADED_BELOW_6`, and `netMediated`, `ioctlDevMediated` and
`scopeMediated` state exactly what the kernel enforces. The report also records
the network and scoped masks, the mediation flags and the enforcement tier. The
boundary stays unqualified (`qualified: false`).

## Platform tiers and backends

This table states what the code in this tree does, not what a platform could
do. Every row stays `qualified: false`.

| Host | Backend | Enforcement tier | Status in this tree |
| --- | --- | --- | --- |
| Linux, Docker | `linux-container-landlock` | per negotiated ABI | Existing backend, described above. |
| Linux, no Docker | `linux-native-landlock` | per negotiated ABI | Draft backend, unverified on any platform; see the requirements below. |
| macOS | `colima-container-landlock` | `delegated-vm-macos` | Colima VM only; native macOS processes are not confined. |
| Windows | `wsl2-landlock` | `delegated-vm-wsl2` | Provisional delegation module only, unverified; cannot complete a run without a safe report channel. |

Native Windows host processes, and native macOS host processes outside the VM,
are never Landlock-confined and are never reported as such.

### WSL2 delegation

`packages/cli/lib/kernel-backend-wsl2.cjs` delegates to a prebuilt Linux
launcher inside a WSL2 guest through `wsl.exe --exec`, always with fixed
argument arrays and no shell. Before a launch it requires, in order:

1. `wsl.exe --exec uname -r` reports a WSL2 kernel; otherwise `KERNEL_WSL2_UNAVAILABLE`.
2. `<launcher> --probe` reports Landlock ABI 3 or newer; otherwise
   `KERNEL_ABI3_REQUIRED` (or `KERNEL_WSL2_UNAVAILABLE` when there is no answer).
3. The launcher's SHA-256 inside the guest equals the expected value.
4. `wslpath -a -u` translates the Windows project path.

The receipt fields are `backend: 'wsl2-landlock'` and
`enforcementTier: 'delegated-vm-wsl2'`.

Unmet prerequisites, stated plainly:

- `wsl.exe` cannot pass an extra inherited descriptor into the guest, so a
  `--report-fd` launcher argument is refused with
  `KERNEL_WSL2_REPORT_CHANNEL_UNAVAILABLE`. A guest-side report channel does not
  exist yet, so no complete WSL2 run is possible.
- The `--probe` output format (one JSON object with an integer `abi`) is an
  assumption about the launcher; it is not verified here.
- The new refusal codes have no entry in the message tables yet.
- Nothing has been exercised on a real Windows host.

### Native Linux and Kubernetes pod requirements

The native backend is a draft and no platform is verified for it. The
requirements it is designed against are listed so that deployments do not
widen them:

- The pod must not set `privileged: true`, must not add `CAP_SYS_ADMIN`, and
  must set `allowPrivilegeEscalation: false`.
- Also expected: `runAsNonRoot: true`, `capabilities.drop: ["ALL"]` and
  `seccompProfile.type: RuntimeDefault`.
- Where unprivileged user namespaces are restricted (for example an AppArmor
  restriction on Ubuntu 24.04, or a pod runtime that disables them), automatic
  Linux selection may fall back only for that reason, and only to the container
  backend with Docker verified present. The fallback is reported explicitly
  (the reason `KERNEL_USERNS_RESTRICTED`, the backend used instead and the
  image digest). With no verified Docker, or for any other failure, the
  launch refuses with an actionable diagnostic and never retries silently.
- If a writable directory holds an unmasked secret and masks cannot be applied,
  the launch refuses.

### Optional guest observation experiment

A dedicated Linux test guest can run the one-shot observer in
`scripts/guest-open-counter.py`. Review it with the guest administrator before
use. It requires guest root, available syscall tracepoints and perf counters.
It is a source-only diagnostic for an isolated test machine. The CLI does
not install the helper or request privileges to start it. Avoid shared hosts.

From a trusted guest console, an administrator can run
`/usr/bin/python3 -ISB /trusted/path/guest-open-counter.py UID` as guest root,
using the numeric non-root UID of the guest runtime operator. Use a reviewed,
administrator-owned script. Wait for the readiness message. Submit one
controlled run and let the helper exit. Check that the observer socket is gone.

The run summary reports `observedOpenFailures` separately from the output
estimate `inferredKernelBlocks`. The counter observes permission errors from
openat calls in the measured workload, including startup. It records no
paths. It cannot identify the responsible policy or observe all other calls.
A zero or missing counter never establishes that every operation succeeded.
Run reports and Trust View observations are local diagnostics. Receipt chain
verification covers signed events and does not authenticate an entire report.
