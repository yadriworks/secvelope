# Private procfs for container workloads

Secvelope requires an isolated PID and mount namespace, a procfs mounted with
`hidepid=2`, two OCI masks and a read-only empty mount over `/proc/sys`.
It refuses to start a workload when it cannot verify these protections. The
container runtime needs Python 3 at `/usr/bin/python3` and the real runc at
`/usr/local/bin/runc` or `/usr/bin/runc`. The adapter must never replace runc.

## macOS with rootless containerd

The CLI stages the bundled adapter for one launch inside the Linux guest.
The guest invokes it through nerdctl's runtime selection. The CLI removes
the adapter with the private report channel. It does not reconfigure the daemon.
The tested guest uses nerdctl 2.3.1 and runc 1.4.2.

## Linux with Docker

This path requires a separately configured runtime. Docker must support OCI
annotations (API 1.43 or later). A Docker administrator must review the adapter
and install a copy of [secvelope-runc.py](../packages/cli/lib/secvelope-runc.py)
as a trusted executable, outside project and package directories. Only the
administrator should have write access to that file and its parent directories.
Do not give a privileged daemon a path under a user-controlled project.

Use the [Docker runtime registration guide](https://docs.docker.com/engine/daemon/alternative-runtimes/)
to merge this entry into the daemon configuration. Preserve existing runtimes
and the default runtime. Validate the configuration and follow the site's
maintenance procedure before reloading the daemon.

```json
{
  "runtimes": {
    "secvelope-runc": { "path": "/usr/local/libexec/secvelope-runc" }
  }
}
```

Check the runtime list with `docker info --format '{{json .Runtimes}}'`. From
a checkout with the pinned images available, run
`SECVELOPE_KERNEL_TEST=1 node --test test/kernel-live.test.js` as the
unprivileged operator. The guest tests on macOS do not qualify Docker on Linux.

## Enforcement order

The adapter applies the procfs option and OCI masks for `/proc/kcore` and
`/proc/self/mem` at create time. The latter resolves to init's memory entry.
Landlock separately denies the workload's own memory and environment paths,
including those of its children. The mount alone cannot cover every process.

The runtime reads its capability limit during create. Once init is waiting for
start, the adapter checks the namespaces and mounts, then seals `/proc/sys` in
the isolated mount namespace. The trusted image checks the effective mounts
again before starting the launcher. A successful capability probe alone cannot
establish workload confinement.
