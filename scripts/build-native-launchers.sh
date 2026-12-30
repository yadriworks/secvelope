#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Deterministic static musl build of the native launcher and the opt-in egress loopback bridge for linux-x64 and
# linux-arm64, then an update of packages/cli/native/manifest.json with the digests of exactly what was built.
#
# Requirements (nothing is downloaded by this script):
#   COMPILER_IMAGE   a locally available, digest-pinned musl toolchain image (name@sha256:<64 hex>); required.
#   CONTAINER_CLI    docker or nerdctl (default: docker). The image must already be present locally.
#   node             used only to write the manifest.
#   DIST_OUT_DIR     optional absolute path outside the repository (missing or empty) to stage bin/ and manifest.json
#                    instead of writing into packages/cli/native.
# The build runs with no network. Signing the result is a separate release step: this script does not sign
# anything and never invents a digest; a failed build leaves the manifest untouched.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
native="$root/packages/cli/native"
profile_file="$root/packages/cli/lib/seccomp-profile.json"
cli=${CONTAINER_CLI:-docker}

case "${COMPILER_IMAGE:-}" in
  *@sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "COMPILER_IMAGE must be a digest-pinned image reference (name@sha256:<64 hex>)" >&2; exit 2 ;;
esac

# Optional DIST_OUT_DIR: stage the binaries and manifest outside the source tree instead of in packages/cli/native.
# It must be an absolute path without ".." parts, outside the repository, and either missing or an empty directory.
# Unset (default) keeps the in-tree layout unchanged.
out_dir=$native
if [ -n "${DIST_OUT_DIR:-}" ]; then
  case "$DIST_OUT_DIR" in
    /*) ;;
    *) echo "DIST_OUT_DIR must be an absolute path" >&2; exit 2 ;;
  esac
  case "/$DIST_OUT_DIR/" in
    */../*|*/./*) echo "DIST_OUT_DIR must not contain . or .. components" >&2; exit 2 ;;
  esac
  [ ! -L "$DIST_OUT_DIR" ] || { echo "DIST_OUT_DIR must not be a symlink" >&2; exit 2; }
  if [ -e "$DIST_OUT_DIR" ]; then
    [ -d "$DIST_OUT_DIR" ] || { echo "DIST_OUT_DIR exists and is not a directory" >&2; exit 2; }
    [ -z "$(ls -A "$DIST_OUT_DIR")" ] || { echo "DIST_OUT_DIR must be empty; refusing to overwrite or delete anything" >&2; exit 2; }
  fi
  mkdir -p "$DIST_OUT_DIR"
  out_dir=$(CDPATH= cd -- "$DIST_OUT_DIR" && pwd -P)
  root_real=$(CDPATH= cd -- "$root" && pwd -P)
  case "$out_dir/" in
    "$root_real"/*) echo "DIST_OUT_DIR must be outside the repository" >&2; exit 2 ;;
  esac
fi

hash_file() { # prints the SHA-256 hex of one file
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
hash_text() { # prints the SHA-256 hex of stdin
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi
}

# Same identity as sourceIdentity() in lib/kernel-native.cjs: a sha256sum-style listing of the sources.
source_sha=$( { printf '%s  landlock.c\n' "$(hash_file "$native/landlock.c")"
                printf '%s  seccomp_filter.h\n' "$(hash_file "$native/seccomp_filter.h")"; } | hash_text )
profile_sha=$(hash_file "$profile_file")
# Same identity as bridgeSourceIdentity() in lib/kernel-native.cjs, for the opt-in egress loopback bridge.
bridge_sha=$(printf '%s  uds-loopback-bridge.c\n' "$(hash_file "$native/uds-loopback-bridge.c")" | hash_text)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
mkdir "$work/src" "$work/out"
cp "$native/landlock.c" "$native/seccomp_filter.h" "$native/uds-loopback-bridge.c" "$work/src/"
chmod 0444 "$work/src/landlock.c" "$work/src/seccomp_filter.h" "$work/src/uds-loopback-bridge.c"
chmod 0777 "$work/out"
mkdir -p "$out_dir/bin"

build_one() { # $1 container platform, $2 release key
  "$cli" run --rm --pull=never --network none --platform "$1" --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,src=$work/src,dst=/src,readonly" --mount "type=bind,src=$work/out,dst=/out" \
    -e SOURCE_DATE_EPOCH=0 "$COMPILER_IMAGE" \
    cc -static -Os -Wall -Wextra -Werror -s -fno-ident -ffile-prefix-map=/src=. -Wl,--build-id=none \
       "-DSECVELOPE_SECCOMP_PROFILE_SHA256=\"$profile_sha\"" -o "/out/landlock-$2" /src/landlock.c
}

build_bridge() { # $1 container platform, $2 release key; same flags, no profile digest compiled in
  "$cli" run --rm --pull=never --network none --platform "$1" --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,src=$work/src,dst=/src,readonly" --mount "type=bind,src=$work/out,dst=/out" \
    -e SOURCE_DATE_EPOCH=0 "$COMPILER_IMAGE" \
    cc -static -Os -Wall -Wextra -Werror -s -fno-ident -ffile-prefix-map=/src=. -Wl,--build-id=none \
       -o "/out/uds-loopback-bridge-$2" /src/uds-loopback-bridge.c
}

build_one linux/amd64 linux-x64
build_one linux/arm64 linux-arm64
build_bridge linux/amd64 linux-x64
build_bridge linux/arm64 linux-arm64

for key in linux-x64 linux-arm64; do
  [ -s "$work/out/landlock-$key" ] || { echo "build produced no binary for $key; manifest left unchanged" >&2; exit 1; }
  [ -s "$work/out/uds-loopback-bridge-$key" ] || { echo "build produced no bridge for $key; manifest left unchanged" >&2; exit 1; }
done
for key in linux-x64 linux-arm64; do
  cp "$work/out/landlock-$key" "$out_dir/bin/landlock-$key"
  chmod 0755 "$out_dir/bin/landlock-$key"
  cp "$work/out/uds-loopback-bridge-$key" "$out_dir/bin/uds-loopback-bridge-$key"
  chmod 0755 "$out_dir/bin/uds-loopback-bridge-$key"
done

SOURCE_SHA=$source_sha PROFILE_SHA=$profile_sha BRIDGE_SHA=$bridge_sha NATIVE_DIR=$out_dir node -e '
const fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto");
const dir = process.env.NATIVE_DIR;
const entryFor = name => key => {
  const bytes = fs.readFileSync(path.join(dir, "bin", name + "-" + key));
  return { path: "bin/" + name + "-" + key, sha256: crypto.createHash("sha256").update(bytes).digest("hex"), size: bytes.length };
};
const entry = entryFor("landlock"), bridge = entryFor("uds-loopback-bridge");
const manifest = { version: 1, sourceSha256: process.env.SOURCE_SHA, seccompProfileSha256: process.env.PROFILE_SHA,
  binaries: { "linux-x64": entry("linux-x64"), "linux-arm64": entry("linux-arm64") },
  bridge: { sourceSha256: process.env.BRIDGE_SHA, binaries: { "linux-x64": bridge("linux-x64"), "linux-arm64": bridge("linux-arm64") } } };
fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
'
echo "wrote $out_dir/manifest.json (unsigned; release signing is a separate step)"
