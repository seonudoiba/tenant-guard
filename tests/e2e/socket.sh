#!/usr/bin/env bash
# End-to-end test of the Unix socket listener: the Linux build (tests/e2e/linux.sh
# makes target/linux/tenant-guard) runs inside the database container, listening
# only on a socket, and the container's own command-line client connects through
# it. Covers full caching_sha2 authentication over the socket (the password
# comes in clear, as MySQL allows on a socket, with no RSA key and TLS
# "required"), tenant isolation, the socket file's mode, a stale socket left by a
# killed proxy, a socket still in use, and removal on SIGTERM.
# Test-only credentials; nothing here is used outside this test.
# Usage: [TG_BACKEND=mariadb] tests/e2e/socket.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
. "$HERE/backend.sh"
BIN="$ROOT/target/linux/tenant-guard"
[ -x "$BIN" ] || [ -f "$BIN" ] || { echo "no $BIN: run tests/e2e/linux.sh first" >&2; exit 2; }
WORK="$(mktemp -d)"
D=/tmp/tg-socket-test           # inside the container
SOCK="$D/tg.sock"

echo "backend: $TG_BACKEND ($DB_CONTAINER)"
start_db
db < "$HERE/schema.sql"
if [ "$TG_BACKEND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"

mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
"$HERE/certs.sh" "$WORK" >/dev/null 2>&1
cp "$BIN" "$WORK/tenant-guard"
in_db() { MSYS_NO_PATHCONV=1 docker exec -i "$DB_CONTAINER" "$@"; }
in_db rm -rf "$D"
MSYS_NO_PATHCONV=1 docker cp "$(winpath "$WORK")" "$DB_CONTAINER:$D" >/dev/null
in_db chmod 755 "$D" "$D/tenant-guard"
TG="$D/tenant-guard"
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
SHA2=$(in_db sh -c "echo app-test-pw | $TG hash-password" | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
# Socket only, TLS "required" (a socket counts as secure), no RSA key, and the
# backend over TCP inside the container.
sed -e "s|^addr = \"127.0.0.1:33307\"|socket = \"$SOCK\"|" -e 's/^required = false/required = true/' \
  -e 's/127.0.0.1:33306/127.0.0.1:3306/' -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2|" \
  "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
MSYS_NO_PATHCONV=1 docker cp "$(winpath "$WORK/tenant-guard.toml")" "$DB_CONTAINER:$D/tenant-guard.toml" >/dev/null
C="$D/tenant-guard.toml"

pass=0; fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
check() { # name, expected, actual
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi
}
# start <log name> [config]: starts a proxy in the container, prints its pid.
start() { in_db sh -c "cd $D && nohup $TG -c ${2:-$C} run > $D/$1 2>&1 & echo \$!"; }
wait_socket() { for _ in $(seq 50); do in_db test -S "$SOCK" && return 0; sleep 0.1; done; return 1; }
q() { # user password sql...
  local user=$1 pw=$2; shift 2
  in_db "$DB_CLIENT" $NO_TLS --socket="$SOCK" -u "$user" -p"$pw" app -N -e "$*" 2>&1 | grep -v 'password on the command line'
}
# Without TLS, so the socket itself is what makes the connection secure. (The
# mariadb client asks for TLS even on a socket unless told not to; the proxy
# offers it there too.)
case "$TG_BACKEND" in
  mysql) NO_TLS=--ssl-mode=DISABLED ;;
  mariadb) NO_TLS=--skip-ssl ;;
esac
token() { in_db "$TG" -c "$C" token sign --tenant "$1"; }

PID=$(start proxy.log)
trap 'in_db kill $PID 2>/dev/null; in_db rm -rf "$D"; rm -rf "$WORK"' EXIT
if ! wait_socket; then
  bad "proxy listens on the socket" "$(in_db cat $D/proxy.log)"
  exit 1
fi
ok "proxy listens on the socket only"
T1=$(token 1); T2=$(token 2)

echo "Logins over the socket:"
check "first login: full caching_sha2 auth, password in clear (no RSA key, TLS required)" \
  "1" "$(q app app-test-pw "SELECT 1")"
check "second login: fast path" "1" "$(q app app-test-pw "SELECT 1")"
check "wrong password is refused" "1" "$(q app wrong "SELECT 1" | grep -c 'Access denied')"
check "native password user" "1" "$(q legacy legacy-test-pw "SELECT 1")"
METRICS=$(in_db bash -c 'exec 3<>/dev/tcp/127.0.0.1/39307; printf "GET /metrics HTTP/1.0\r\n\r\n" >&3; cat <&3')
check "metrics count the socket login" "1" "$(echo "$METRICS" | grep -c 'tg_logins_total{method="sha2_full_socket"} 1')"
check "and no TLS connection" "1" "$(echo "$METRICS" | grep -c '^tg_connections_tls_total 0')"
[ "$(echo "$METRICS" | grep -c 'sha2_full_socket"} 1')" = 1 ] || echo "$METRICS" | grep -E 'tg_logins|tls_total|HTTP' | sed 's/^/        /'
WITH_TLS=$([ "$TG_BACKEND" = mysql ] && echo --ssl-mode=REQUIRED || echo --ssl)
check "a client may still ask for TLS on the socket" "1" "$(NO_TLS=$WITH_TLS q app app-test-pw "SELECT 1")"
METRICS=$(in_db bash -c 'exec 3<>/dev/tcp/127.0.0.1/39307; printf "GET /metrics HTTP/1.0\r\n\r\n" >&3; cat <&3')
check "and the proxy counts it as TLS" "1" "$(echo "$METRICS" | grep -c '^tg_connections_tls_total 1')"

echo "Reload on SIGHUP:"
in_db kill -HUP "$PID"; sleep 0.5
check "SIGHUP reloads the config" "1" "$(in_db grep -c 'config reloaded (generation 2)' $D/proxy.log)"
check "and the proxy still answers" "1" "$(q app app-test-pw "SELECT 1")"

echo "Isolation over the socket:"
check "tenant 1 sees only its orders" "1" "$(q app app-test-pw "SET @__tenant = '$T1'; SELECT DISTINCT tenant_id FROM orders")"
check "tenant 2 sees only its orders" "2" "$(q app app-test-pw "SET @__tenant = '$T2'; SELECT DISTINCT tenant_id FROM orders")"
check "an unbound session is refused" "1" "$(q app app-test-pw "SELECT * FROM orders" | grep -c 'tenant-guard')"

echo "The socket file:"
check "mode 660 (listen.socket_mode default)" "660" "$(in_db stat -c %a "$SOCK")"
check "a user outside the owner and group cannot connect" "1" \
  "$(in_db su -s /bin/sh nobody -c "$DB_CLIENT --socket=$SOCK -u app -papp-test-pw -e 'SELECT 1'" 2>&1 | grep -ciE 'permission denied|errno 13|\(13\)')"

echo "Restarts:"
SECOND=$(sed -e 's/39307/39317/' "$WORK/tenant-guard.toml")
printf '%s\n' "$SECOND" | in_db sh -c "cat > $D/second.toml"
P2=$(start second.log "$D/second.toml"); sleep 1
check "a second proxy does not take over a live socket" "1" "$(in_db grep -c 'in use by a running process' $D/second.log)"
check "and the first still answers" "1" "$(q app app-test-pw "SELECT 1")"
in_db kill -9 "$PID"; sleep 0.3
check "a killed proxy leaves its socket file" "yes" "$(in_db test -S "$SOCK" && echo yes)"
PID=$(start proxy2.log); wait_socket; sleep 0.5
check "a new proxy replaces the stale socket" "1" "$(q app app-test-pw "SELECT 1")"
in_db kill -TERM "$PID"; sleep 1
check "SIGTERM removes the socket file" "gone" "$(in_db test -e "$SOCK" || echo gone)"
check "and logs the shutdown" "1" "$(in_db grep -c 'shutting down' $D/proxy2.log)"
in_db kill "$P2" 2>/dev/null

echo
echo "backend: $TG_BACKEND; $pass passed, $fail failed"
[ "$fail" -eq 0 ]
