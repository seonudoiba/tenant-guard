#!/usr/bin/env bash
# End-to-end test: real MySQL in Docker, the proxy, and PHP mysqli as the client.
# Test-only credentials; nothing here is used outside this test.
# Usage: tests/e2e/run.sh            (needs docker, php with mysqli, a release build)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
WORK="$(mktemp -d)"
TG="$ROOT/target/release/tenant-guard"
[ -x "$TG" ] || TG="$TG.exe"
PHP_EXT="$(dirname "$(command -v php)")/ext"

if ! docker ps --format '{{.Names}}' | grep -qx tg-test-mysql; then
  docker run -d --name tg-test-mysql -p 127.0.0.1:33306:3306 -e MYSQL_ALLOW_EMPTY_PASSWORD=1 mysql:8.4 >/dev/null
  until docker exec tg-test-mysql mysqladmin ping --silent >/dev/null 2>&1; do sleep 2; done
  sleep 5
fi
docker exec -i tg-test-mysql mysql < "$HERE/schema.sql" 2>/dev/null || true
docker exec -i tg-test-mysql mysql < "$HERE/seed.sql"

mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("app-test-pw", true)));')
sed "s/@HASH@/$HASH/" "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"

"$TG" -c "$WORK/tenant-guard.toml" run > "$WORK/proxy.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 2
C="$WORK/tenant-guard.toml"
php -d extension_dir="$PHP_EXT" -d extension=mysqli "$HERE/test.php" \
  "$("$TG" -c "$C" token sign --tenant 1 --actor user:7)" \
  "$("$TG" -c "$C" token sign --tenant 2)" \
  "$("$TG" -c "$C" token sign --tenant '*:ro' --actor job:report)" \
  "$("$TG" -c "$C" token sign --tenant '*' --actor test)"
