#!/usr/bin/env bash
# Test-only TLS material in <dir>/secrets: a throwaway CA, a proxy certificate for
# localhost, 127.0.0.1 and host.docker.internal, signed by it, and the CA of the
# test database (TG_BACKEND, see backend.sh) as mysql-ca.pem.
# Usage: tests/e2e/certs.sh <dir>
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/backend.sh"
mkdir -p "$1/secrets"
cd "$1/secrets"
# Relative paths only, and no path conversion: on Windows, Git Bash would turn
# "/CN=..." and the container path into Windows paths.
export MSYS_NO_PATHCONV=1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=tenant-guard test CA" \
  -keyout test-ca-key.pem -out test-ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout proxy-key.pem -out proxy.csr 2>/dev/null
# host.docker.internal: clients run in the test containers reach the proxy by that name.
printf 'subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1\n' > proxy.ext
openssl x509 -req -in proxy.csr -CA test-ca.pem -CAkey test-ca-key.pem -CAcreateserial \
  -days 2 -extfile proxy.ext -out proxy-cert.pem 2>/dev/null
backend_ca > mysql-ca.pem
