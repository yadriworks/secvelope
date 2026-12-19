<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Ringwall in containers and Kubernetes

Ringwall's tool-call gate works in a container the same way it works on a laptop: the agent
calls `ringwall check` before each tool call, a local service decides with the project's policy
and signs a receipt for every decision. It is a guardrail with signed evidence, not a sandbox:
what the agent runs is not kernel-confined, and the limits in the
[threat model](threat-model.md) apply unchanged.

This page covers setting Ringwall up while the image is built, running it as a Kubernetes Job,
and getting the receipts out for offline verification. The files it describes are in
[`examples/kubernetes/`](../examples/kubernetes/).

## What gets baked into the image

Run `ringwall init` at image **build** time, with `--for-image`:

```sh
ringwall init --project /work/app --mode enforce --no-hooks --for-image --json
```

`--for-image` does what `init` always does (creates or keeps `.ringwall`, starts the gate once,
records its self-test history), then stops the service the way `ringwall stop` does and checks
that `.ringwall` holds no runtime state: no `runtime.json` (with its token), no `service.lock`,
no `policy.lock`, no receipt writer lock. The JSON result says `"service": "stopped"` and
`"forImage": true`. If anything is left it fails with `E_STATE` instead of producing an image
that cannot start.

What the image then carries is the whole project folder with its `.ringwall`:

| In `.ringwall` | What it is |
| --- | --- |
| `config.json` | the project's absolute path, enrollment and stream ids |
| `policy.json`, `policy-accepted.json` | the policy and the record of who accepted it (by digest) |
| `store/keys/` | the receipt signing key and its public key |
| `store/receipts/`, `store/stream-state.json` | the signed receipt history so far |

Two consequences to know before you ship such an image:

- **The signing key is in the image.** Anyone who can read the image can sign receipts for that
  stream. `ringwall verify` detects damage, not a rewrite by a key holder
  ([receipts](receipts.md)). Keep the image in a private registry, as you would any image that
  holds a credential.
- **Every container continues the image's history on its own copy.** Two replicas started from
  one image produce two different continuations of the same stream from the same point. Collect
  and verify each pod's copy on its own; they are not one history. A Job (one pod per run) keeps
  this simple.

### Starting from a baked `.ringwall`

When the container starts, `.ringwall` is in the state the build left. If the build did not stop
the service (no `--for-image`, no `ringwall stop`), the image still names the build's service in
`runtime.json`. Ringwall treats that record as stale and starts a fresh service: the record was
written on another host in another PID namespace (or its process no longer exists), so its token
is never sent anywhere and its PID is not taken as proof of a live service. On a container whose
filesystem is an overlay (Docker, containerd), the first decision appends to a receipt file from
an image layer; that append records normally. A store that is really damaged (a torn or edited
receipt file) still stops every call with `RECEIPT_RECOVERY_REQUIRED`, and nothing repairs it on
its own.

## A custom policy accepted on a desktop

Loosening a policy and accepting a changed policy are for a person at a terminal
(`ringwall policy accept`); that does not change inside a build, and a build step cannot accept a
policy. To ship a custom policy, a person reviews and accepts it on a desktop, and the **whole**
project `.ringwall` (with `policy.json` and `policy-accepted.json`) goes into the image. Copying
only `policy.json` into a freshly initialized project does not work: the gate denies every call
with `POLICY_CHANGED_OUTSIDE_RINGWALL`, because nobody accepted that file in that project.

What we checked about copying a desktop `.ringwall` into an image:

- **Same absolute path:** if the project sits in the image at the same absolute path it had on
  the desktop, the copy works as it is.
- **Another path, as it is:** it does not work. `.ringwall/config.json` binds the state to the
  folder it was set up in, and every call is denied with `RINGWALL_PROJECT_MOVED`.
- **Another path, with `ringwall relocate --project /work/app` in the build:** this works. Inside
  the build the desktop path does not exist, so relocate treats it as a move: it records a signed
  relocate event, rewrites the policy rules that named the old path, keeps the acceptance and
  prints a notice that the state came from elsewhere. On the desktop itself, where the original
  folder still exists, relocate refuses with `RINGWALL_PROJECT_COPIED` instead.

Relocating a copy has the same consequence as any copy: the image and the desktop continue one
signed history from the same point, each on its own, and the image holds the desktop project's
signing key. The cleaner way is a folder used only to build images: set it up on the desktop,
accept the policy there, and do not run desktop agent sessions in it.

Also make sure that:

- the build context includes `app/.ringwall` (it is not in git: `.ringwall/.gitignore` ignores
  it, so a CI checkout will not have it; build from the folder the person accepted in, or pass it
  in as a build artifact);
- the files belong to the user that runs the agent (`COPY --chown=node:node` in the example).
  Ringwall refuses a `.ringwall` it does not own, and keeps the modes it wrote (0700 folders,
  0600 files), which `COPY` preserves.

## The container recipe

[`examples/kubernetes/Dockerfile`](../examples/kubernetes/Dockerfile) builds from a context with
two folders: `ringwall/` holds the CLI tarball, made in a Ringwall checkout with
`node scripts/pack-cli.js <context>/ringwall` (the tarball carries the core package; once the
packages are published, `npm install -g @yadriworks/ringwall-cli` replaces this step), and `app/`
is the project. The image:

1. installs the CLI offline from the tarball;
2. copies `app/` to `/work/app` as the `node` user (uid 1000);
3. runs `ringwall relocate` when a desktop `.ringwall` names another path;
4. runs `ringwall init --mode enforce --no-hooks --for-image`;
5. by default runs two smoke calls and `ringwall verify`. Replace that with your agent, which
   calls `ringwall check --project /work/app` before each tool call ([any agent](any-agent.md)).

```sh
docker build -t agent-ringwall -f examples/kubernetes/Dockerfile <context>
docker run --rm agent-ringwall
```

The first smoke call (a read of `README.md`) is allowed with a receipt; the second (a read of
`.env`) is denied by the policy, also with a receipt.

## Kubernetes

[`examples/kubernetes/job.yaml`](../examples/kubernetes/job.yaml) runs the image as a Job:

- `runAsNonRoot`, uid and gid 1000, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`,
  the `RuntimeDefault` seccomp profile, no service account token;
- `readOnlyRootFilesystem: true`. The gate writes under the project's `.ringwall` (the receipt
  store, `runtime.json`, `service.log`), so a store-only volume is not enough: `/work` is an
  `emptyDir`, and an init container copies the baked `/work/app` onto it with `cp -a` (owners and
  modes kept). The project path stays `/work/app`, so nothing is relocated. `/tmp` (HOME) is an
  `emptyDir` too;
- an `evidence` PersistentVolumeClaim: when the agent ends, the job stops the service, runs
  `ringwall verify` and copies the whole `.ringwall` to `/evidence/<pod name>/`.

For a Deployment, use the same pod template (init container, volumes, security context) with
`replicas: 1`, and remember that the `emptyDir` copy, and its receipts, are gone with the pod
unless you copy them out first.

A container restart inside the same pod keeps the `emptyDir`: the next `ringwall check` finds the
previous service's `runtime.json`, sees that it was written in another PID namespace, and starts a
fresh service.

## Getting the evidence out

From a running pod (a Deployment, or a Job that is still running):

```sh
kubectl cp <pod>:/work/app/.ringwall ./evidence/<pod>/.ringwall -c agent
```

`kubectl cp` needs `tar` in the image (`node:20-slim` has it). A finished Job's pod cannot be
exec'd into, which is why the example copies `.ringwall` to the evidence claim. Mount the claim in
a short-lived pod and copy from there:

```sh
kubectl run evidence --image=agent-ringwall:latest --restart=Never \
  --overrides='{"spec":{"securityContext":{"runAsUser":1000,"runAsGroup":1000},"containers":[{"name":"evidence","image":"agent-ringwall:latest","command":["sleep","600"],"volumeMounts":[{"name":"e","mountPath":"/evidence"}]}],"volumes":[{"name":"e","persistentVolumeClaim":{"claimName":"ringwall-evidence"}}]}}'
kubectl cp evidence:/evidence ./evidence
kubectl delete pod evidence
```

Then verify offline, on any machine with the CLI, from a folder that holds the copied `.ringwall`:

```sh
ringwall verify --project ./evidence/<pod> --json
```

`verify` checks the signatures and the hash chain of the copied history with the public keys in
`.ringwall/store/keys`; it needs neither the cluster nor the original path. The copy contains the
private signing key as well: store it like the image.

## What this does not cover

- **Upload to the Sentinel control plane** (`ringwall connect`, `ringwall sync`) keeps its
  credential in the macOS Keychain only. In a Linux container there is no upload: the evidence is
  the receipts you copy out.
- **The kernel tier** (`ringwall run`) needs Docker and is a separate setup
  ([kernel](kernel.md)); it is not part of this recipe, and running it inside a pod would need
  Docker in the pod.
- **Claude Code hooks** are not installed (`--no-hooks`); an agent in the image calls
  `ringwall check` itself.
- **Two replicas sharing one `.ringwall`** on a shared volume: not supported. Each pod gets its
  own copy, as above.
- The stale-state and overlay behaviour above is covered by `test/cli/container-init.test.js`.
  The Dockerfile and the Job manifest are examples to adapt; check them on your own cluster.
