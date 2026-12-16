#!/usr/bin/env bash
# End-to-end test: real MySQL in Docker, the proxy, and PHP mysqli as the client.
# Test-only credentials; nothing here is used outside this test.
# Then runs cli.sh, the same kind of checks with the mysql command-line client.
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
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
salted() { echo "$1" | "$TG" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p'; }
SHA2=$(salted app-test-pw)
SHA2_RSA=$(salted rsa-test-pw)
"$HERE/certs.sh" "$WORK"
sed -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2_RSA|" "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
# A second proxy that requires TLS from clients.
sed -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2_RSA|" -e 's/^required = false/required = true/' -e 's/33307/33327/' -e 's/39307/39327/' \
  -e 's/audit.jsonl/audit-required.jsonl/' "$HERE/tenant-guard.toml.in" > "$WORK/required.toml"

"$TG" -c "$WORK/tenant-guard.toml" run > "$WORK/proxy.log" 2>&1 &
PID=$!
"$TG" -c "$WORK/required.toml" run > "$WORK/proxy-required.log" 2>&1 &
PID2=$!
trap 'kill $PID $PID2 2>/dev/null || true' EXIT
sleep 2
C="$WORK/tenant-guard.toml"
echo "TLS from a standard client (openssl s_client -starttls mysql):"
openssl s_client -starttls mysql -connect 127.0.0.1:33307 -CAfile "$WORK/secrets/test-ca.pem" \
  -verify_return_error </dev/null 2>/dev/null | grep -E "^(Protocol|Negotiated TLS|Verify return code|    Cipher)" | sed 's/^ */  /' || true
php -d extension_dir="$PHP_EXT" -d extension=mysqli -d extension=openssl "$HERE/test.php" \
  "$("$TG" -c "$C" token sign --tenant 1 --actor user:7)" \
  "$("$TG" -c "$C" token sign --tenant 2)" \
  "$("$TG" -c "$C" token sign --tenant '*:ro' --actor job:report)" \
  "$("$TG" -c "$C" token sign --tenant '*' --actor test)" \
  "$WORK/secrets/test-ca.pem" "$WORK/secrets/mysql-ca.pem"

echo
echo "With the mysql command-line client:"
"$HERE/cli.sh"
