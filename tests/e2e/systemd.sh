#!/usr/bin/env bash
# End-to-end test of the systemd unit (deploy/systemd/): runs systemd in a
# Debian container (privileged, test only), installs the unit, the sysusers
# entry and the binary from the container image (tests/e2e/docker.sh builds it),
# and checks `systemd-analyze verify`, start, the service user, a login and
# tenant isolation over TCP (from the database container's client) and over the
# Unix socket (as a user in the tenant-guard group, and refused for one who is
# not), the audit log in the journal, `systemctl reload` (and a reload refused
# for a broken config), restart after a crash, a start refused by check-config,
# and stop. The proxy reaches the database on the host as host.docker.internal
# (Docker Desktop; on Linux set TG_DOCKER_HOST).
# Test-only credentials; nothing here is used outside this test.
# Usage: [TG_BACKEND=mariadb] tests/e2e/systemd.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
. "$HERE/backend.sh"
IMAGE="${TG_IMAGE:-tenant-guard:test}"
NAME=tg-test-systemd
HOST="${TG_DOCKER_HOST:-host.docker.internal}"
PORT=33357
WORK="$(mktemp -d)"
export MSYS_NO_PATHCONV=1
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "no image $IMAGE: run tests/e2e/docker.sh first" >&2; exit 2; }

# systemd, the mariadb client (for the socket checks) and nothing else.
docker build -q -t tg-test-systemd - >/dev/null <<'DOCKERFILE' || exit 1
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv mariadb-client ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE

echo "backend: $TG_BACKEND ($DB_CONTAINER)"
start_db
db < "$HERE/schema.sql"
if [ "$TG_BACKEND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"

mkdir -p "$WORK/etc/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/etc/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/etc/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/etc/secrets/backend.pass"
"$HERE/certs.sh" "$WORK/etc" >/dev/null 2>&1
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
SHA2=$(echo app-test-pw | docker run --rm -i "$IMAGE" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
# TCP on 0.0.0.0 (published) and the socket in the unit's RuntimeDirectory; the
# audit log to standard output, so to the journal.
sed -e 's/^addr = "127.0.0.1:33307"/addr = "0.0.0.0:3307"\nsocket = "\/run\/tenant-guard\/mysqld.sock"/' \
  -e 's/^admin_addr = "127.0.0.1:39307"/admin_addr = "127.0.0.1:9307"/' \
  -e "s/127.0.0.1:33306/$HOST:$DB_PORT/" -e 's/^path = "audit.jsonl"/path = "-"/' \
  -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2|" \
  "$HERE/tenant-guard.toml.in" > "$WORK/etc/tenant-guard.toml"
docker create --name tg-test-extract "$IMAGE" >/dev/null && docker cp tg-test-extract:/usr/local/bin/tenant-guard "$(winpath "$WORK/tenant-guard")" >/dev/null
docker rm tg-test-extract >/dev/null

docker rm -f "$NAME" >/dev/null 2>&1
docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:$PORT:3307 tg-test-systemd >/dev/null
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1
  docker exec "$DB_CONTAINER" rm -f /tmp/tg-ca.pem
  rm -rf "$WORK"
}
trap cleanup EXIT
inc() { docker exec -i "$NAME" "$@"; }
for _ in $(seq 30); do
  s=$(inc systemctl is-system-running 2>/dev/null)
  case "$s" in running|degraded) break ;; esac
  sleep 1
done
echo "systemd: $(inc systemctl --version | head -1) ($s)"

pass=0; fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /'; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi; }
has() { if printf '%s' "$3" | grep -Eq "$2"; then ok "$1"; else bad "$1" "expected /$2/ in: $3"; fi; }

# Install as the unit's header says.
docker cp "$(winpath "$WORK/tenant-guard")" "$NAME:/usr/bin/tenant-guard" >/dev/null
docker cp "$(winpath "$ROOT/deploy/systemd/tenant-guard.service")" "$NAME:/etc/systemd/system/tenant-guard.service" >/dev/null
docker cp "$(winpath "$ROOT/deploy/systemd/tenant-guard.sysusers")" "$NAME:/usr/lib/sysusers.d/tenant-guard.conf" >/dev/null
docker cp "$(winpath "$WORK/etc")" "$NAME:/etc/tenant-guard" >/dev/null
inc sh -c 'chmod 755 /usr/bin/tenant-guard \
  && chmod 644 /etc/systemd/system/tenant-guard.service /usr/lib/sysusers.d/tenant-guard.conf && systemd-sysusers \
  && chown -R root:tenant-guard /etc/tenant-guard && chmod -R u=rwX,g=rX,o= /etc/tenant-guard \
  && useradd -m -G tenant-guard appuser && useradd -m other && systemctl daemon-reload'

echo "The unit:"
check "systemd-analyze verify finds nothing" "" "$(inc systemd-analyze verify /etc/systemd/system/tenant-guard.service 2>&1)"
score=$(inc systemd-analyze security tenant-guard 2>/dev/null | tail -1)
has "systemd-analyze security rates it OK or better" 'OK|SAFE' "$score"
echo "        ($score)"

echo "Start:"
inc systemctl start tenant-guard
check "systemctl start: active" active "$(inc systemctl is-active tenant-guard)"
PID=$(inc systemctl show -p MainPID --value tenant-guard)
check "runs as the tenant-guard user" tenant-guard "$(inc stat -c %U /proc/$PID)"
check "the socket is in /run/tenant-guard, group tenant-guard, mode 660" "srw-rw---- tenant-guard" \
  "$(inc stat -c '%A %G' /run/tenant-guard/mysqld.sock)"

docker cp "$(winpath "$WORK/etc/secrets/test-ca.pem")" "$DB_CONTAINER:/tmp/tg-ca.pem" >/dev/null
case "$TG_BACKEND" in
  mysql) VERIFIED="--ssl-mode=VERIFY_IDENTITY --ssl-ca=/tmp/tg-ca.pem" ;;
  mariadb) VERIFIED="--ssl --ssl-ca=/tmp/tg-ca.pem --ssl-verify-server-cert" ;;
esac
tcp() { docker exec -i "$DB_CONTAINER" "$DB_CLIENT" -h host.docker.internal -P $PORT -N -uapp -papp-test-pw $VERIFIED app 2>&1 | grep -v 'Using a password'; }
sock() { inc runuser -u "$1" -- mariadb --socket=/run/tenant-guard/mysqld.sock --skip-ssl -N -uapp -papp-test-pw app 2>&1; }
T1=$(inc tenant-guard -c /etc/tenant-guard/tenant-guard.toml token sign --tenant 1)
d1=$(db -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=1")
echo "Connections:"
check "over TCP, verified TLS: tenant 1 counts only its orders" "$d1" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | tcp)"
check "over the socket, as a user in the tenant-guard group" "$d1" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | sock appuser)"
has "over the socket, as a user who is not: refused" "Permission denied|Can't connect" "$(echo "SELECT 1;" | sock other)"
journal=$(inc journalctl -u tenant-guard --no-pager -o cat)
has "the audit log is in the journal" '"decision":"rewrite"' "$journal"
check "  ...with no terminal colour codes in the log lines" 0 "$(printf '%s' "$journal" | grep -c $'\x1b\[')"

echo "Reload:"
o=$(inc systemctl reload tenant-guard 2>&1); code=$?
check "systemctl reload succeeds" 0 "$code"
has "  ...and the journal shows the new generation" 'config reloaded \(generation 2\)' "$(inc journalctl -u tenant-guard --no-pager -o cat)"
inc cp /etc/tenant-guard/tenant-guard.toml /tmp/good.toml
inc sed -i 's/^tenant = \["orders",/tenant = ["countries", "orders",/' /etc/tenant-guard/tenant-guard.toml
o=$(inc systemctl reload tenant-guard 2>&1); code=$?
check "a broken config: systemctl reload fails" 1 "$([ $code -ne 0 ] && echo 1 || echo 0)"
check "  ...and the proxy keeps running on the old config" "$d1" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | tcp)"

echo "Restart and refusal:"
inc cp /tmp/good.toml /etc/tenant-guard/tenant-guard.toml
inc sh -c "kill -9 $PID"
sleep 4
PID2=$(inc systemctl show -p MainPID --value tenant-guard)
check "after a crash (kill -9) it is started again" active "$(inc systemctl is-active tenant-guard)"
check "  ...with a new process" 1 "$([ "$PID2" != "$PID" ] && [ "$PID2" != 0 ] && echo 1 || echo 0)"
inc systemctl stop tenant-guard
inc sed -i 's/^tenant = \["orders",/tenant = ["countries", "orders",/' /etc/tenant-guard/tenant-guard.toml
inc systemctl reset-failed tenant-guard 2>/dev/null
inc systemctl start tenant-guard 2>/dev/null; code=$?
check "with the broken config, systemctl start fails (check-config)" 1 "$([ $code -ne 0 ] && echo 1 || echo 0)"
has "  ...and the journal says why" 'countries' "$(inc journalctl -u tenant-guard --no-pager -o cat | tail -20)"
inc systemctl stop tenant-guard 2>/dev/null
inc cp /tmp/good.toml /etc/tenant-guard/tenant-guard.toml
inc systemctl reset-failed tenant-guard 2>/dev/null
inc systemctl start tenant-guard
check "the good config again: active" active "$(inc systemctl is-active tenant-guard)"

echo "Stop:"
inc systemctl stop tenant-guard
check "systemctl stop: inactive, not failed" inactive "$(inc systemctl is-active tenant-guard)"
check "the socket file is gone" gone "$(inc test -e /run/tenant-guard/mysqld.sock && echo present || echo gone)"

echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
