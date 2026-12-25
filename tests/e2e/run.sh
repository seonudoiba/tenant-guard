#!/usr/bin/env bash
# End-to-end test: a real database in Docker, the proxy, and PHP mysqli as the
# client. TG_BACKEND=mysql84 tests against MySQL 8.4 and TG_BACKEND=mariadb against
# MariaDB, instead of MySQL 8.0 (backend.sh).
# Test-only credentials; nothing here is used outside this test.
# Then runs cli.sh, the same kind of checks with the mysql command-line client.
# Usage: tests/e2e/run.sh            (needs docker, php with mysqli, a release build)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
WORK="$(mktemp -d)"
TG="$ROOT/target/release/tenant-guard"
[ -x "$TG" ] || TG="$TG.exe"
# mysqli: built in on Linux packages, a DLL next to php.exe on Windows.
PHP=(php)
php -m | grep -qix mysqli || PHP+=(-d extension_dir="$(dirname "$(command -v php)")/ext" -d extension=mysqli -d extension=openssl)
. "$HERE/backend.sh"

echo "backend: $TG_BACKEND ($DB_CONTAINER)"
start_db
db < "$HERE/schema.sql"
if [ "$DB_KIND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"

mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
salted() { echo "$1" | "$TG" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p'; }
SHA2=$(salted app-test-pw)
SHA2_RSA=$(salted rsa-test-pw)
"$HERE/certs.sh" "$WORK"
sed -e "s/127.0.0.1:33306/127.0.0.1:$DB_PORT/" -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2_RSA|" "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
# A second proxy that requires TLS from clients.
sed -e "s/127.0.0.1:33306/127.0.0.1:$DB_PORT/" -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2_RSA|" -e 's/^required = false/required = true/' -e 's/33307/33327/' -e 's/39307/39327/' \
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
TG_BACKEND="$TG_BACKEND" "${PHP[@]}" "$HERE/test.php" \
  "$("$TG" -c "$C" token sign --tenant 1 --actor user:7)" \
  "$("$TG" -c "$C" token sign --tenant 2)" \
  "$("$TG" -c "$C" token sign --tenant '*:ro' --actor job:report)" \
  "$("$TG" -c "$C" token sign --tenant '*' --actor test)" \
  "$WORK/secrets/test-ca.pem" "$WORK/secrets/mysql-ca.pem" \
  "$("$TG" -c "$C" token sign --tenant 3)"

echo
echo "Isolation with generated statements (isolation.php):"
db < "$HERE/seed.sql"
iso=0
"${PHP[@]}" "$HERE/isolation.php" \
  "$("$TG" -c "$C" token sign --tenant 1 --actor fuzz)" "$WORK/secrets/test-ca.pem" "$DB_PORT" || iso=$?

echo
echo "Binding at login, with Node mysql2 (binding.mjs):"
db < "$HERE/seed.sql"   # isolation.php changed tenant 1's rows
bind=0
if command -v node >/dev/null && command -v npm >/dev/null; then
  NODE_DIR="$ROOT/target/e2e/node"
  if [ ! -d "$NODE_DIR/node_modules/mysql2" ]; then
    mkdir -p "$NODE_DIR"
    (cd "$NODE_DIR" && { [ -f package.json ] || echo '{"private":true}' > package.json; } \
      && npm install --silent --no-audit --no-fund mysql2@3 >/dev/null)
  fi
  node "$HERE/binding.mjs" "$(winpath "$NODE_DIR")" 33307 "$(winpath "$WORK/secrets/test-ca.pem")" "$(winpath "$WORK/audit.jsonl")" \
    "$("$TG" -c "$C" token sign --tenant 1 --actor user:7)" "$("$TG" -c "$C" token sign --tenant 2)" \
    "$("$TG" -c "$C" token sign --tenant '*:ro' --actor job:report)" "$("$TG" -c "$C" token sign --tenant 1 --ttl 0)" || bind=$?
  echo
  echo "Writes to a derived table (derived.mjs):"
  node "$HERE/derived.mjs" "$(winpath "$NODE_DIR")" 33307 "$(winpath "$WORK/secrets/test-ca.pem")" \
    "$("$TG" -c "$C" token sign --tenant 1)" "$("$TG" -c "$C" token sign --tenant 2)" || bind=$?
  echo
  echo "Config reload (reload.mjs):"
  node "$HERE/reload.mjs" "$(winpath "$NODE_DIR")" 33307 39307 "$(winpath "$WORK/secrets/test-ca.pem")" \
    "$(winpath "$C")" "$(winpath "$TG")" || bind=$?
  echo
  echo "Per-database modes (modes.mjs):"
  node "$HERE/modes.mjs" "$(winpath "$NODE_DIR")" 33307 39307 "$(winpath "$WORK/secrets/test-ca.pem")" \
    "$(winpath "$C")" "$(winpath "$TG")" "$(winpath "$WORK/audit.jsonl")" || bind=$?
else
  echo "  skipped: needs node and npm"
fi

echo
echo "With command-line clients:"
cli=0
"$HERE/cli.sh" || cli=$?
exit $(( iso || bind || cli ))
