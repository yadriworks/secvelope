<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Secvelope in containers and Kubernetes

Secvelope's tool-call gate works in a container the same way it works on a laptop: the agent
calls `secvelope check` before each tool call, a local service decides with the project's policy
and signs a receipt for every decision. It is a guardrail with signed evidence, not a sandbox:
what the agent runs is not kernel-confined, and the limits in the
[threat model](threat-model.md) apply unchanged.

This page covers setting Secvelope up while the image is built, running it as a Kubernetes Job,
and getting the receipts out for offline verification. The files it describes are in
[`examples/kubernetes/`](../examples/kubernetes/).

## What gets baked into the image

Run `secvelope init` at image **build** time, with `--for-image`:

```sh
secvelope init --project /work/app --mode enforce --no-hooks --for-image --json
```

`--for-image` does what `init` always does (creates or keeps `.secvelope`, starts the gate once,
records its self-test history), then stops the service the way `secvelope stop` does and checks
that `.secvelope` holds no runtime state: no `runtime.json` (with its token), no `service.lock`,
no `policy.lock`, no receipt writer lock. The JSON result says `"service": "stopped"` and
`"forImage": true`. If anything is left it fails with `E_STATE` instead of producing an image
that cannot start.

What the image then carries is the whole project folder with its `.secvelope`:

| In `.secvelope` | What it is |
| --- | --- |
| `config.json` | the project's absolute path, enrollment and stream ids |
| `policy.json`, `policy-accepted.json` | the policy and the record of who accepted it (by digest) |
| `store/keys/` | the receipt signing key and its public key |
| `store/receipts/`, `store/stream-state.json` | the signed receipt history so far |

Two consequences to know before you ship such an image:

- **The signing key is in the image.** Anyone who can read the image can sign receipts for that
  stream. `secvelope verify` detects damage, not a rewrite by a key holder
  ([receipts](receipts.md)). Keep the image in a private registry, as you would any image that
  holds a credential.
- **Every container continues the image's history on its own copy.** Two replicas started from
  one image produce two different continuations of the same stream from the same point. Collect
  and verify each pod's copy on its own; they are not one history. A Job (one pod per run) keeps
  this simple.

### Starting from a baked `.secvelope`

When the container starts, `.secvelope` is in the state the build left. If the build did not stop
the service (no `--for-image`, no `secvelope stop`), the image still names the build's service in
`runtime.json`. Secvelope treats that record as stale and starts a fresh service: the record was
written on another host in another PID namespace (or its process no longer exists), so its token
is never sent anywhere and its PID is not taken as proof of a live service. On a container whose
filesystem is an overlay (Docker, containerd), the first decision appends to a receipt file from
an image layer; that append records normally. A store that is really damaged (a torn or edited
receipt file) still stops every call with `RECEIPT_RECOVERY_REQUIRED`, and nothing repairs it on
its own.

## A custom policy accepted on a desktop

Loosening a policy and accepting a changed policy are for a person at a terminal
(`secvelope policy accept`); that does not change inside a build, and a build step cannot accept a
policy. To ship a custom policy, a person reviews and accepts it on a desktop, and the **whole**
project `.secvelope` (with `policy.json` and `policy-accepted.json`) goes into the image. Copying
only `policy.json` into a freshly initialized project does not work: the gate denies every call
with `POLICY_CHANGED_OUTSIDE_SECVELOPE`, because nobody accepted that file in that project.

What we checked about copying a desktop `.secvelope` into an image:

- **Same absolute path:** if the project sits in the image at the same absolute path it had on
  the desktop, the copy works as it is.
- **Another path, as it is:** it does not work. `.secvelope/config.json` binds the state to the
  folder it was set up in, and every call is denied with `SECVELOPE_PROJECT_MOVED`.
- **Another path, with `secvelope relocate --project /work/app` in the build:** this works. Inside
  the build the desktop path does not exist, so relocate treats it as a move: it records a signed
  relocate event, rewrites the policy rules that named the old path, keeps the acceptance and
  prints a notice that the state came from elsewhere. On the desktop itself, where the original
  folder still exists, relocate refuses with `SECVELOPE_PROJECT_COPIED` instead.

Relocating a copy has the same consequence as any copy: the image and the desktop continue one
signed history from the same point, each on its own, and the image holds the desktop project's
signing key. The cleaner way is a folder used only to build images: set it up on the desktop,
accept the policy there, and do not run desktop agent sessions in it.

Also make sure that:

- the build context includes `app/.secvelope` (it is not in git: `.secvelope/.gitignore` ignores
  it, so a CI checkout will not have it; build from the folder the person accepted in, or pass it
  in as a build artifact);
- the files belong to the user that runs the agent (`COPY --chown=node:node` in the example).
  Secvelope refuses a `.secvelope` it does not own, and keeps the modes it wrote (0700 folders,
  0600 files), which `COPY` preserves.

## The container recipe

[`examples/kubernetes/Dockerfile`](../examples/kubernetes/Dockerfile) builds from a context with
two folders: `secvelope/` holds the CLI tarball, made in a Secvelope checkout with
`node scripts/pack-cli.js <context>/secvelope` (the tarball carries the core package; once the
packages are published, `npm install -g @yadriworks/secvelope-cli` replaces this step), and `app/`
is the project. The image:

1. installs the CLI offline from the tarball;
2. copies `app/` to `/work/app` as the `node` user (uid 1000);
3. runs `secvelope relocate` when a desktop `.secvelope` names another path;
4. runs `secvelope init --mode enforce --no-hooks --for-image`;
5. by default runs two smoke calls and `secvelope verify`. Replace that with your agent, which
   calls `secvelope check --project /work/app` before each tool call ([any agent](any-agent.md)).

```sh
docker build -t agent-secvelope -f examples/kubernetes/Dockerfile <context>
docker run --rm agent-secvelope
```

The first smoke call (a read of `README.md`) is allowed with a receipt; the second (a read of
`.env`) is denied by the policy, also with a receipt.

## Kubernetes

[`examples/kubernetes/job.yaml`](../examples/kubernetes/job.yaml) runs the image as a Job:

- `runAsNonRoot`, uid and gid 1000, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`,
  the `RuntimeDefault` seccomp profile, no service account token;
- `readOnlyRootFilesystem: true`. The gate writes under the project's `.secvelope` (the receipt
  store, `runtime.json`, `service.log`), so a store-only volume is not enough: `/work` is an
  `emptyDir`, and an init container copies the baked `/work/app` onto it with `cp -a` (owners and
  modes kept). The project path stays `/work/app`, so nothing is relocated. `/tmp` (HOME) is an
  `emptyDir` too;
- an `evidence` PersistentVolumeClaim: when the agent ends, the job stops the service, runs
  `secvelope verify` and copies the whole `.secvelope` to `/evidence/<pod name>/`.

For a Deployment, use the same pod template (init container, volumes, security context) with
`replicas: 1`, and remember that the `emptyDir` copy, and its receipts, are gone with the pod
unless you copy them out first.

A container restart inside the same pod keeps the `emptyDir`: the next `secvelope check` finds the
previous service's `runtime.json`, sees that it was written in another PID namespace, and starts a
fresh service.

## Getting the evidence out

From a running pod (a Deployment, or a Job that is still running):

```sh
kubectl cp <pod>:/work/app/.secvelope ./evidence/<pod>/.secvelope -c agent
```

`kubectl cp` needs `tar` in the image (`node:22-slim` has it). A finished Job's pod cannot be
exec'd into, which is why the example copies `.secvelope` to the evidence claim. Mount the claim in
a short-lived pod and copy from there:

```sh
kubectl run evidence --image=agent-secvelope:latest --restart=Never \
  --overrides='{"spec":{"securityContext":{"runAsUser":1000,"runAsGroup":1000},"containers":[{"name":"evidence","image":"agent-secvelope:latest","command":["sleep","600"],"volumeMounts":[{"name":"e","mountPath":"/evidence"}]}],"volumes":[{"name":"e","persistentVolumeClaim":{"claimName":"secvelope-evidence"}}]}}'
kubectl cp evidence:/evidence ./evidence
kubectl delete pod evidence
```

Then verify offline, on any machine with the CLI, from a folder that holds the copied `.secvelope`:

```sh
secvelope verify --project ./evidence/<pod> --json
```

`verify` checks the signatures and the hash chain of the copied history with the public keys in
`.secvelope/store/keys`; it needs neither the cluster nor the original path. The copy contains the
private signing key as well: store it like the image.

## What this does not cover

- **Upload to the Sentinel control plane** (`secvelope connect`, `secvelope sync`) keeps its
  credential in the macOS Keychain only. In a Linux container there is no upload: the evidence is
  the receipts you copy out.
- **The kernel tier** (`secvelope run`) needs Docker and is a separate setup
  ([kernel](kernel.md)); it is not part of this recipe, and running it inside a pod would need
  Docker in the pod.
- **Claude Code hooks** are not installed (`--no-hooks`); an agent in the image calls
  `secvelope check` itself.
- **Two replicas sharing one `.secvelope`** on a shared volume: not supported. Each pod gets its
  own copy, as above.
- The stale-state and overlay behaviour above is covered by `test/cli/container-init.test.js`.
  The Dockerfile and the Job manifest are examples to adapt; check them on your own cluster.
