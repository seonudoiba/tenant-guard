#!/usr/bin/env bash
# Test-only TLS material in <dir>/secrets: a throwaway CA, a proxy certificate for
# localhost / 127.0.0.1 signed by it, and the test MySQL's own CA certificate.
# Usage: tests/e2e/certs.sh <dir>
set -euo pipefail
mkdir -p "$1/secrets"
cd "$1/secrets"
# Relative paths only, and no path conversion: on Windows, Git Bash would turn
# "/CN=..." and the container path into Windows paths.
export MSYS_NO_PATHCONV=1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=tenant-guard test CA" \
  -keyout test-ca-key.pem -out test-ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout proxy-key.pem -out proxy.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > proxy.ext
openssl x509 -req -in proxy.csr -CA test-ca.pem -CAkey test-ca-key.pem -CAcreateserial \
  -days 2 -extfile proxy.ext -out proxy-cert.pem 2>/dev/null
docker exec tg-test-mysql cat /var/lib/mysql/ca.pem > mysql-ca.pem
