#!/usr/bin/env bash
# Builds and tests tenant-guard on Linux in Docker (ubuntu:24.04), for the
# Unix-only code (the Unix socket listener, SIGTERM) when developing on another
# system. The Rust toolchain and the build stay in Docker volumes
# (tg-linux-rust, tg-linux-target), so later runs are incremental.
# Leaves the release binary in target/linux/tenant-guard.
# Usage: tests/e2e/linux.sh [cargo test arguments]   (default: the whole workspace)
# CARGO_BUILD_JOBS (default 2) limits parallel compiles, and so memory.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
. "$HERE/backend.sh"   # winpath
mkdir -p "$ROOT/target/linux"
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$(winpath "$ROOT"):/src" -v tg-linux-rust:/opt/rust -v tg-linux-target:/target \
  -e RUSTUP_HOME=/opt/rust/rustup -e CARGO_HOME=/opt/rust/cargo -e CARGO_TARGET_DIR=/target \
  -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" -e TEST_ARGS="${*:---workspace}" -w /src ubuntu:24.04 bash -euc '
    export PATH=/opt/rust/cargo/bin:$PATH
    if ! command -v cc >/dev/null || ! command -v curl >/dev/null; then
      apt-get update -qq && apt-get install -y -qq build-essential curl ca-certificates >/dev/null
    fi
    if ! command -v cargo >/dev/null; then
      curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal --no-modify-path
    fi
    cargo --version
    cargo test -q --locked $TEST_ARGS
    cargo build -q --locked --release -p tenant-guard
    cp /target/release/tenant-guard /src/target/linux/tenant-guard
    echo "built target/linux/tenant-guard"'
