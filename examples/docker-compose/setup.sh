#!/usr/bin/env bash
# Writes the secrets and the proxy config for compose.yaml, into ./demo.
# Demo-only credentials. Usage: examples/docker-compose/setup.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
docker compose build tenant-guard
mkdir -p demo/secrets
head -c 32 /dev/urandom | base64 > demo/secrets/token.key
head -c 32 /dev/urandom | base64 > demo/secrets/platform.key
printf 'tg-sample-pw' > demo/secrets/backend.pass
HASH=$(echo app-sample-pw | docker compose run --rm -T --no-deps tenant-guard hash-password |
  sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
cat > demo/tenant-guard.toml <<TOML
[listen]
addr = "0.0.0.0:3307"
admin_addr = "0.0.0.0:9307"

[backend]
addr = "mysql:3306"
user = "tenant_guard"
password_file = "secrets/backend.pass"
database = "saas"

[[frontend.users]]
name = "app"
caching_sha2_hash = "$HASH"

[token]
secret_file = "secrets/token.key"
platform_secret_file = "secrets/platform.key"

[policy]
mode = "enforce"
# The sample app's platform jobs; any other actor binding * is an alert.
platform_actors = ["job:*"]

[audit]
path = "-"

$(cat ../sample-saas/registry.toml | grep -v '^#')
TOML
chmod -R a+rX demo
echo "wrote demo/; now: docker compose up -d"
