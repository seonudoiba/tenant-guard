#!/usr/bin/env bash
# Builds the release artifacts for Linux in Docker, into target/dist/, for the
# machine's architecture (x86_64 or aarch64; .github/workflows/release.yml runs
# it on a runner of each):
#   tenant-guard-<version>-linux-<arch>   a static binary (musl; runs on any Linux)
#   tenant-guard_<version>-1_<amd64|arm64>.deb  with the systemd unit (deploy/systemd)
#   tenant-guard-<version>-1.<x86_64|aarch64>.rpm
#   SHA256SUMS-linux-<arch>
# The build cache stays in Docker volumes (tg-musl-cargo, tg-musl-target).
# Usage: deploy/packaging/build.sh   (VERSION defaults to the workspace version;
#   CARGO_BUILD_JOBS, default 2, limits parallel compiles, and so memory)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/Cargo.toml" | head -1)}"
RUST_IMAGE="rust:1.100-alpine"
NFPM_IMAGE="goreleaser/nfpm:v2.49.2"
case "$(uname -m)" in
  x86_64|amd64) MACH=x86_64; PKG_ARCH=amd64 ;;
  aarch64|arm64) MACH=aarch64; PKG_ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
BIN="tenant-guard-$VERSION-linux-$MACH"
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
  docker run --rm -v "$(src):/src" -w /src -e VERSION="$VERSION" -e ARCH="$PKG_ARCH" \
    "$NFPM_IMAGE" package --config deploy/packaging/nfpm.yaml --packager $p --target target/dist/ >/dev/null
done
(cd "$ROOT/target/dist" && S="SHA256SUMS-linux-$MACH" && rm -f "$S" && sha256sum "$BIN" tenant-guard?"$VERSION"*"$PKG_ARCH".deb tenant-guard-"$VERSION"*."$MACH".rpm > "$S" && cat "$S")
