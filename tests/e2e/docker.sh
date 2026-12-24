#!/usr/bin/env bash
# End-to-end test of the container image (deploy/docker/Dockerfile): builds it,
# runs it with a test config mounted read-only, against the test database
# (TG_BACKEND, see backend.sh), and checks that it runs as a non-root user, its
# health check, logins and tenant isolation through it (with the database
# container's own client, over verified TLS), the audit log on standard output,
# reload by SIGHUP and by `docker exec ... tenant-guard reload`, a config that
# does not load, and a clean stop on SIGTERM. The container reaches the database
# on the host as host.docker.internal (Docker Desktop; on Linux set
# TG_DOCKER_HOST to an address of the host the containers can reach).
# Test-only credentials; nothing here is used outside this test.
# Usage: [TG_BACKEND=mysql84|mariadb] [TG_SKIP_BUILD=1] [CARGO_BUILD_JOBS=n] tests/e2e/docker.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
. "$HERE/backend.sh"
IMAGE="${TG_IMAGE:-tenant-guard:test}"
NAME=tg-test-image
HOST="${TG_DOCKER_HOST:-host.docker.internal}"
PORT=33347; ADMIN=39347
WORK="$(mktemp -d)"

if [ -z "${TG_SKIP_BUILD:-}" ]; then
  echo "Building $IMAGE (CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}):"
  docker build -q -f "$(winpath "$ROOT/deploy/docker/Dockerfile")" --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
    -t "$IMAGE" "$(winpath "$ROOT")" || exit 1
fi
echo "backend: $TG_BACKEND ($DB_CONTAINER); image: $IMAGE ($(docker image inspect -f '{{.Size}}' "$IMAGE" | awk '{printf "%.1f MB", $1/1e6}'))"
start_db
db < "$HERE/schema.sql"
if [ "$DB_KIND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"

mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
"$HERE/certs.sh" "$WORK" >/dev/null 2>&1
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
# The image's own binary makes the hash (it reads the password from stdin).
SHA2=$(echo app-test-pw | docker run --rm -i "$IMAGE" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
# Listening on 0.0.0.0 inside the container; audit to standard output, as the
# config directory is mounted read-only.
sed -e 's/^addr = "127.0.0.1:33307"/addr = "0.0.0.0:3307"/' -e 's/^admin_addr = "127.0.0.1:39307"/admin_addr = "0.0.0.0:9307"/' \
  -e "s/127.0.0.1:33306/$HOST:$DB_PORT/" -e 's/^path = "audit.jsonl"/path = "-"/' \
  -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2|" \
  "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
# A config that does not load: one table in two lists.
sed 's/^tenant = \["orders",/tenant = ["countries", "orders",/' "$WORK/tenant-guard.toml" > "$WORK/broken.toml"

export MSYS_NO_PATHCONV=1
MOUNT="$(winpath "$WORK"):/etc/tenant-guard:ro"
docker rm -f "$NAME" >/dev/null 2>&1
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1
  docker exec "$DB_CONTAINER" rm -f /tmp/tg-ca.pem
  rm -rf "$WORK"
}
trap cleanup EXIT

pass=0; fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /'; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi; }
has() { if printf '%s' "$3" | grep -Eq "$2"; then ok "$1"; else bad "$1" "expected /$2/ in: $3"; fi; }

echo "Configuration:"
has "check-config in the image, with the default config path" '^configuration OK' \
  "$(docker run --rm -v "$MOUNT" "$IMAGE" check-config 2>&1)"
o=$(docker run --rm -v "$MOUNT" -e TENANT_GUARD_CONFIG=/etc/tenant-guard/broken.toml "$IMAGE" run 2>&1); code=$?
has "a config that does not load stops the container" 'countries' "$o"
check "  ...with a non-zero exit status" 1 "$([ $code -ne 0 ] && echo 1 || echo 0)"

echo "Running:"
docker run -d --name "$NAME" -p 127.0.0.1:$PORT:3307 -p 127.0.0.1:$ADMIN:9307 -v "$MOUNT" "$IMAGE" >/dev/null
health=""
for _ in $(seq 40); do
  health=$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null)
  [ "$health" = healthy ] && break
  sleep 1
done
check "the health check reports healthy" healthy "$health"
check "the image runs as the nonroot user" nonroot "$(docker inspect -f '{{.Config.User}}' "$NAME")"
check "  ...and the proxy process has uid 65532" 65532 "$(docker top "$NAME" -eo pid,uid | awk 'NR==2 {print $2}')"
check "tenant-guard health from docker exec" ok "$(docker exec "$NAME" tenant-guard health 2>&1)"
check "the admin endpoint is published" ok "$(curl -s http://127.0.0.1:$ADMIN/healthz)"

docker cp "$(winpath "$WORK/secrets/test-ca.pem")" "$DB_CONTAINER:/tmp/tg-ca.pem" >/dev/null
case "$DB_KIND" in
  mysql) VERIFIED="--ssl-mode=VERIFY_IDENTITY --ssl-ca=/tmp/tg-ca.pem" ;;
  mariadb) VERIFIED="--ssl --ssl-ca=/tmp/tg-ca.pem --ssl-verify-server-cert" ;;
esac
app() { docker exec -i "$DB_CONTAINER" "$DB_CLIENT" -h "$HOST" -P $PORT -N -uapp -papp-test-pw $VERIFIED app 2>&1 | grep -v 'Using a password'; }
token() { docker exec "$NAME" tenant-guard token sign --tenant "$1"; }
T1=$(token 1)
d1=$(db -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=1")
echo "Through the container:"
check "verified TLS login; tenant 1 counts only its orders" "$d1" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | app)"
check "tenant 1 asking for tenant 2's rows gets none" 0 \
  "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders WHERE tenant_id=2;" | app)"
has "a denied table is refused" 'tenant-guard: deny_table' "$(echo "SET @__tenant='$T1'; SELECT * FROM platform_users;" | app)"
has "the audit log goes to docker logs" '"decision":"rewrite"' "$(docker logs "$NAME" 2>/dev/null)"
check "  ...and the log has no terminal colour codes" 0 "$(docker logs "$NAME" 2>&1 | grep -c $'\x1b\[')"

echo "Reload:"
docker kill -s HUP "$NAME" >/dev/null
sleep 1
has "docker kill -s HUP reloads" 'config reloaded \(generation 2\)' "$(docker logs "$NAME" 2>&1)"
has "docker exec ... tenant-guard reload (config path from TENANT_GUARD_CONFIG)" '^config reloaded \(generation 3\)' \
  "$(docker exec "$NAME" tenant-guard reload 2>&1)"
check "the proxy still answers" "$d1" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | app)"

echo "Stop:"
start=$(date +%s)
docker stop -t 20 "$NAME" >/dev/null
took=$(( $(date +%s) - start ))
check "docker stop: the proxy exits on SIGTERM, with status 0" 0 "$(docker inspect -f '{{.State.ExitCode}}' "$NAME")"
check "  ...without waiting for the kill timeout" 1 "$([ $took -lt 15 ] && echo 1 || echo 0)"

echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
