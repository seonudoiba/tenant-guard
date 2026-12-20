#!/usr/bin/env bash
# Builds the release artifacts for Linux x86_64 in Docker, into target/dist/:
#   tenant-guard-<version>-linux-x86_64   a static binary (musl; runs on any Linux)
#   tenant-guard_<version>-1_amd64.deb    with the systemd unit (deploy/systemd)
#   tenant-guard-<version>-1.x86_64.rpm
#   SHA256SUMS
# The build cache stays in Docker volumes (tg-musl-cargo, tg-musl-target).
# Usage: deploy/packaging/build.sh   (VERSION defaults to the workspace version;
#   CARGO_BUILD_JOBS, default 2, limits parallel compiles, and so memory)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/Cargo.toml" | head -1)}"
RUST_IMAGE="rust:1.100-alpine"
NFPM_IMAGE="goreleaser/nfpm:v2.49.2"
BIN="tenant-guard-$VERSION-linux-x86_64"
src() { if command -v cygpath >/dev/null; then cygpath -w "$ROOT"; else echo "$ROOT"; fi; }
export MSYS_NO_PATHCONV=1
mkdir -p "$ROOT/target/dist"

echo "Static binary ($RUST_IMAGE), version $VERSION:"
docker run --rm -v "$(src):/src" -v tg-musl-cargo:/usr/local/cargo/registry -v tg-musl-target:/target \
  -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" -e BIN="$BIN" -w /src "$RUST_IMAGE" sh -euc '
    apk add -q --no-cache musl-dev gcc g++ make perl file >/dev/null
    cargo build -q --locked --release -p tenant-guard
    cp /target/release/tenant-guard "target/dist/$BIN"
    strip "target/dist/$BIN"
    file "target/dist/$BIN" | sed "s|^target/dist/||"'

mkdir -p "$ROOT/target/dist/package"
cp "$ROOT/target/dist/$BIN" "$ROOT/target/dist/package/tenant-guard"
for p in deb rpm; do
  docker run --rm -v "$(src):/src" -w /src -e VERSION="$VERSION" -e ARCH=amd64 \
    "$NFPM_IMAGE" package --config deploy/packaging/nfpm.yaml --packager $p --target target/dist/ >/dev/null
done
(cd "$ROOT/target/dist" && rm -f SHA256SUMS && sha256sum "$BIN" tenant-guard?"$VERSION"*.deb tenant-guard-"$VERSION"*.rpm > SHA256SUMS && cat SHA256SUMS)
