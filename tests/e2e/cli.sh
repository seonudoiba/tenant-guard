#!/usr/bin/env bash
# End-to-end test with the mysql command-line client (libmysqlclient): logins
# (full authentication over TLS and with RSA, the fast path, native fallback)
# and tenant isolation. The client runs inside the MySQL test container and
# reaches the proxy on the host as host.docker.internal (Docker Desktop; on
# Linux set TG_CLI_HOST to an address of the host the container can reach).
# Test-only credentials; nothing here is used outside this test.
# Usage: tests/e2e/cli.sh    (after run.sh has started tg-test-mysql)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
WORK="$(mktemp -d)"
TG="$ROOT/target/release/tenant-guard"
[ -x "$TG" ] || TG="$TG.exe"
HOST="${TG_CLI_HOST:-host.docker.internal}"
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

docker exec -i tg-test-mysql mysql < "$HERE/seed.sql"
mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
salted() { echo "$1" | "$TG" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p'; }
"$HERE/certs.sh" "$WORK" >/dev/null 2>&1
# A fixed RSA key, so a client can pin the public key.
(cd "$WORK/secrets" && MSYS_NO_PATHCONV=1 openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem 2>/dev/null \
  && MSYS_NO_PATHCONV=1 openssl pkey -in rsa.pem -pubout -out rsa-pub.pem)
sed -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$(salted app-test-pw)|" -e "s|@SHA2_RSA@|$(salted rsa-test-pw)|" \
  -e 's/33307/33337/' -e 's/39307/39337/' -e 's/audit.jsonl/audit-cli.jsonl/' \
  -e 's|^\[token\]|[frontend]\nrsa_private_key = "secrets/rsa.pem"\n\n[token]|' \
  "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
if [ "$HOST" != "host.docker.internal" ]; then sed -i "s/127.0.0.1:33337/0.0.0.0:33337/" "$WORK/tenant-guard.toml"; fi
"$TG" -c "$WORK/tenant-guard.toml" run > "$WORK/proxy.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null; docker exec tg-test-mysql rm -f /tmp/tg-ca.pem /tmp/tg-rsa-pub.pem' EXIT
sleep 2
T1=$("$TG" -c "$WORK/tenant-guard.toml" token sign --tenant 1 --actor cli:test)
T2=$("$TG" -c "$WORK/tenant-guard.toml" token sign --tenant 2 --actor cli:test)
# From here on, container paths must reach docker unconverted (Git Bash).
export MSYS_NO_PATHCONV=1
docker cp "$(winpath "$WORK/secrets/test-ca.pem")" tg-test-mysql:/tmp/tg-ca.pem >/dev/null
docker cp "$(winpath "$WORK/secrets/rsa-pub.pem")" tg-test-mysql:/tmp/tg-rsa-pub.pem >/dev/null

pass=0; fail=0
cli() { docker exec -i tg-test-mysql mysql -h "$HOST" -P 33337 -N "$@" 2>&1 | grep -v "Using a password"; }
app() { cli -uapp -papp-test-pw --ssl-mode=REQUIRED "$@"; }
check() { # name, extended regex, output
  if printf '%s' "$3" | grep -Eq "$2"; then echo "PASS  $1"; pass=$((pass+1))
  else echo "FAIL  $1"; printf '%s\n' "$3" | sed 's/^/      /'; fail=$((fail+1)); fi
}
logins() { curl -s http://127.0.0.1:39337/metrics | sed -n 's/^tg_logins_total{method="\(.*\)"} /\1=/p' | tr '\n' ' '; }

echo "mysql client: $(docker exec tg-test-mysql mysql --version)"
o=$(cli -uapp -papp-test-pw --ssl-mode=VERIFY_CA --ssl-ca=/tmp/tg-ca.pem -e "status")
check "verified TLS, salted user: full authentication" 'Cipher in use is TLS_' "$o"
check "  ...counted as full over TLS" 'sha2_full_tls=1' "$(logins)"
cli -uapp -papp-test-pw --ssl-mode=VERIFY_CA --ssl-ca=/tmp/tg-ca.pem -e "SELECT 1" >/dev/null
check "second login: fast path" 'sha2_fast=1' "$(logins)"
check "wrong password: refused" 'ERROR 1045' "$(cli -uapp -pwrong --ssl-mode=REQUIRED -e "SELECT 1")"
check "no TLS, no public key: the client will not send the password" 'ERROR 2061' \
  "$(cli -ursauser -prsa-test-pw --ssl-mode=DISABLED -e "SELECT 1")"
check "no TLS, --get-server-public-key: full authentication with RSA" '^ok$' \
  "$(cli -ursauser -prsa-test-pw --ssl-mode=DISABLED --get-server-public-key -e "SELECT 'ok'")"
check "  ...counted as full with RSA" 'sha2_full_rsa=1' "$(logins)"
check "pinned public key, wrong password: refused" 'ERROR 1045' \
  "$(cli -ursauser -pwrong --ssl-mode=DISABLED --server-public-key-path=/tmp/tg-rsa-pub.pem -e "SELECT 1")"
check "cached user, no TLS, no key: fast path" '^ok$' \
  "$(cli -ursauser -prsa-test-pw --ssl-mode=DISABLED -e "SELECT 'ok'")"
check "native-only user: switched to mysql_native_password" '^ok$' \
  "$(cli -ulegacy -plegacy-test-pw --ssl-mode=DISABLED -e "SELECT 'ok'")"
check "unknown user: refused" 'ERROR 1045' \
  "$(cli -unobody -pxyz --ssl-mode=DISABLED --get-server-public-key -e "SELECT 1")"

d1=$(docker exec tg-test-mysql mysql -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=1")
d2=$(docker exec tg-test-mysql mysql -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=2")
check "no tenant bound: query refused" 'ERROR' "$(app -e "SELECT COUNT(*) FROM orders")"
check "tenant 1 counts only its orders" "^$d1\$" "$(app -e "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders")"
check "tenant 2 counts only its orders" "^$d2\$" "$(app -e "SET @__tenant='$T2'; SELECT COUNT(*) FROM orders")"
check "tenant 1 asking for tenant 2's rows gets none" '^0$' \
  "$(app -e "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders WHERE tenant_id=2")"
check "denied table refused" 'ERROR' "$(app -e "SET @__tenant='$T1'; SELECT * FROM platform_users")"
check "moving rows to another tenant refused" 'ERROR' \
  "$(app -e "SET @__tenant='$T1'; UPDATE orders SET tenant_id=2 WHERE id>0")"
o=$(app -e "SET @__tenant='$T1'; SHOW TABLES")
check "SHOW TABLES lists the tables" '^orders$' "$o"
check "SHOW TABLES LIKE" '^order_lines$' "$(app -e "SET @__tenant='$T1'; SHOW TABLES FROM app LIKE 'order\\_%'")"
check "SHOW TABLES of an unguarded schema refused" 'ERROR' "$(app -e "SET @__tenant='$T1'; SHOW TABLES FROM mysql")"
check "SHOW TABLES WHERE refused" 'ERROR' \
  "$(app -e "SET @__tenant='$T1'; SHOW TABLES WHERE Tables_in_app IN (SELECT name FROM customers)")"
o=$(printf "SET @__tenant='%s';\nSELECT COUNT(*) FROM orders;\nSHOW TABLES;\nSELECT 'done';\n" "$T1" | app)
check "piped script (batch mode) runs to the end" "^$d1\$" "$o"
check "  ...including its last line" '^done$' "$o"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
