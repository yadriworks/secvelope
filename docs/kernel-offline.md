<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Setting up the kernel tier without registry access

`secvelope setup` pulls three public images from Docker Hub (`docker.io`), each
only by the digest this release pins (see [Pinned images](kernel.md#pinned-images)).
`secvelope run` never pulls; it needs those images in the local container
runtime already, and it checks each one against its pinned digest before
anything runs.

On a host that cannot reach `docker.io`:

- `secvelope setup` stops with `KERNEL_IMAGE_SETUP_FAILED`, naming the image
  that could not be pulled (its tag and its pinned `name@sha256:` reference).
- `secvelope run` stops with `KERNEL_CACHED_IMAGE_REQUIRED`, naming the missing
  image and listing all three pinned references.

This page is the supported way to set up such a host. The digest check is not
relaxed for it: an image that does not carry the pinned digest under the
pinned repository is still refused with `KERNEL_IMAGE_ID_INVALID`.

**Not available yet:** `secvelope setup --from DIR` (loading the images from a
folder) does not exist. Use the registry mirror below.

## The pinned references

| Tag the pin was taken from | Pinned reference |
| --- | --- |
| `rust:1-alpine` | `docker.io/library/rust@sha256:7cc1c22d77d9432f7fe012a70e6d3e555af54c2a6832700ed7d553f1769ae89f` |
| `node:22-alpine` | `docker.io/library/node@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402` |
| `python:3.12-alpine` | `docker.io/library/python@sha256:4c47124a8391cb7a9f571164147d154777cf012a4ece5f86097130d7a4478111` |

[Pinned images](kernel.md#pinned-images) is the source of truth for a release;
use the references printed by the error, or listed there, for the release you
installed. Each digest is the digest of a multi-platform image index, not of a
single-platform image.

## Why `docker save` and `docker load` are not enough

Secvelope accepts a cached image only when the runtime reports the pinned
digest for it under the pinned repository (`RepoDigests` in
`docker image inspect`). That digest belongs to the registry's index; it is
not part of the image itself. An image brought in with `docker load` (Docker's
classic image store) has no `RepoDigests`, so Secvelope refuses it with
`KERNEL_IMAGE_ID_INVALID`, and tagging it does not change that. Secvelope has
not qualified any `docker load` or `nerdctl load` path that keeps the pinned
digest, so loading archives is **not** a supported route.

The supported route is a **registry mirror for `docker.io` that the
air-gapped host can reach**. `secvelope setup` then pulls the same pinned
references, the runtime fetches them from the mirror, and the digest check
passes because the bytes, and so the digests, are identical.

## Procedure

### 1. On a connected machine: copy each pinned index, unchanged

Copy every pinned reference with all of its platforms and without
re-encoding, so its digest stays the same. With
[skopeo](https://github.com/containers/skopeo), for each of the three
references:

```sh
skopeo copy --all --preserve-digests \
  docker://docker.io/library/node@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402 \
  oci-archive:node.tar
```

`--preserve-digests` makes skopeo stop rather than write a copy with a
different digest. Do not use `docker pull` then `docker push`: that pushes one
platform's image, not the pinned index, so the digest no longer matches.

Carry the archives to the air-gapped side by whatever transfer your site
allows.

### 2. On the air-gapped side: fill the mirror

Use a registry your site already runs (any OCI distribution registry, for
example Harbor, Artifactory, Nexus or the open-source distribution registry),
reachable from the host that will run Secvelope. Push each archive to the
`library/` repository of the same name, again keeping the digest:

```sh
skopeo copy --all --preserve-digests \
  oci-archive:node.tar \
  docker://mirror.example.internal/library/node@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402
```

Repeat for `rust` and `python` with their own references.

### 3. Point the host's container runtime at the mirror

The runtime keeps asking for `docker.io/library/...@sha256:...`; the mirror
answers for `docker.io`.

- **Linux (Docker):** add the mirror to `/etc/docker/daemon.json`, then
  restart Docker:

  ```json
  { "registry-mirrors": ["https://mirror.example.internal"] }
  ```

  The mirror must serve HTTPS with a certificate the host trusts (or be listed
  in `insecure-registries`, which your site's policy may forbid).

- **macOS (Colima, containerd and nerdctl):** inside the `secvelope` VM
  (`colima ssh --profile secvelope`), create
  `/etc/containerd/certs.d/docker.io/hosts.toml`:

  ```toml
  server = "https://registry-1.docker.io"

  [host."https://mirror.example.internal"]
    capabilities = ["pull", "resolve"]
  ```

  On macOS, `secvelope setup` also creates the Colima VM, and Colima downloads
  its own VM disk image the first time. That download is Colima's, not
  Secvelope's, and this page does not cover it; create the `secvelope` profile
  where Colima can download, or follow Colima's own offline instructions.

### 4. Run `secvelope setup`, then `secvelope doctor`

```sh
secvelope setup
secvelope doctor
```

Setup pulls each pinned reference through the mirror and checks that the
runtime reports the pinned digest. If a mirror holds a different digest under
that name, the pull by digest fails (`KERNEL_IMAGE_SETUP_FAILED`) or the check
refuses the image (`KERNEL_IMAGE_ID_INVALID`); nothing runs from it.

## Status

This procedure has not been exercised by the repository's continuous
integration; it relies on the container runtime's standard mirror support and
on the same digest check every setup uses. When Secvelope moves a pin (see
[Updating the pinned images](kernel.md#updating-the-pinned-images)), copy the
new references to the mirror before upgrading an air-gapped host.
