#!/usr/bin/env bash
# Driver conformance (README.md): the database and the proxy, then each driver's
# checks in its own container.
# Usage: [TG_BACKEND=mysql84|mariadb] conformance/run.sh [driver ...]   (default: all)
# Test-only credentials; nothing here is used outside this test.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/.."
E2E="$ROOT/tests/e2e"
WORK="$(mktemp -d)"
TG="$ROOT/target/release/tenant-guard"
[ -x "$TG" ] || TG="$TG.exe"
. "$E2E/backend.sh"
export MSYS_NO_PATHCONV=1

DRIVERS=("$@")
[ ${#DRIVERS[@]} -gt 0 ] || DRIVERS=(php-mysqli php-pdo python-pymysql python-mysqlclient node-mysql2 go-sql-driver java-connector-j java-mariadb ruby-mysql2)

echo "backend: $TG_BACKEND ($DB_CONTAINER)"
start_db
db < "$E2E/schema.sql"
if [ "$DB_KIND" = mariadb ]; then db < "$E2E/schema-mariadb.sql"; fi
db < "$E2E/seed.sql"

mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
salted() { echo "$1" | "$TG" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p'; }
SHA2=$(salted app-test-pw)
"$E2E/certs.sh" "$WORK"
sed -e "s/127.0.0.1:33306/127.0.0.1:$DB_PORT/" -e "s|@SHA2@|$SHA2|g" -e "s|@SHA2_RSA@|$SHA2|g" -e "s/@HASH@/*0000000000000000000000000000000000000000/" \
  -e 's/33307/33347/' -e 's/39307/39347/' "$E2E/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
C="$WORK/tenant-guard.toml"
(cd "$WORK" && exec "$TG" -c "$C" run > "$WORK/proxy.log" 2>&1) &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -sf http://127.0.0.1:39347/healthz >/dev/null && break; sleep 0.2; done

# On Linux the containers share the host's network; Docker Desktop reaches the
# host as host.docker.internal (in the proxy certificate's names).
if [ "$(uname -s)" = Linux ]; then NET=(--network host); HOST=127.0.0.1
else NET=(--add-host host.docker.internal:host-gateway); HOST=host.docker.internal; fi

T1=$("$TG" -c "$C" token sign --tenant 1 --actor conformance)
T2=$("$TG" -c "$C" token sign --tenant 2 --actor conformance)
failed=()
for d in "${DRIVERS[@]}"; do
  echo
  echo "== $d"
  if ! docker build -q -t "tg-conformance-$d" -f "$HERE/$d/Dockerfile" "$(winpath "$HERE")" >/dev/null; then
    echo "not ok - build"; failed+=("$d"); continue
  fi
  db < "$E2E/seed.sql"
  docker run --rm "${NET[@]}" -v "$(winpath "$WORK/secrets"):/secrets:ro" \
    -e TG_HOST="$HOST" -e TG_PORT=33347 -e TG_USER=app -e TG_PASSWORD=app-test-pw \
    -e TG_CA=/secrets/test-ca.pem -e TG_T1="$T1" -e TG_T2="$T2" "tg-conformance-$d" || failed+=("$d")
done

echo
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  echo "proxy log: $WORK/proxy.log"
  tail -20 "$WORK/proxy.log"
  exit 1
fi
echo "all ${#DRIVERS[@]} drivers pass"
