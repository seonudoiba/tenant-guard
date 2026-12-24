#!/usr/bin/env bash
# End-to-end test of the release artifacts (deploy/packaging/build.sh puts them in
# target/dist): the static binary on an image with no libc at all, the .deb on
# Debian 13 and the .rpm on Rocky Linux 9, each under systemd in a privileged
# test container. For each package: install (user, permissions, the unit
# installed but not enabled), configure and start, a login with tenant isolation
# over TCP (from the database container's client), an upgrade to a newer version
# (the service restarted, the edited config kept), and removal (the service
# stopped, the edited config kept; `apt purge` removes it). The proxy reaches the
# database on the host as host.docker.internal (Docker Desktop; on Linux set
# TG_DOCKER_HOST).
# Test-only credentials; nothing here is used outside this test.
# Usage: [TG_BACKEND=mysql84|mariadb] [TG_SKIP_BUILD=1] tests/e2e/packages.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
. "$HERE/backend.sh"
HOST="${TG_DOCKER_HOST:-host.docker.internal}"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/Cargo.toml" | head -1)"
NEXT="$VERSION.1"     # the upgrade test's version (a later one in both schemes)
DIST="$ROOT/target/dist"
WORK="$(mktemp -d)"
export MSYS_NO_PATHCONV=1

if [ -z "${TG_SKIP_BUILD:-}" ]; then "$ROOT/deploy/packaging/build.sh" || exit 1; fi
BIN="$DIST/tenant-guard-$VERSION-linux-x86_64"
DEB="$DIST/tenant-guard_${VERSION}-1_amd64.deb"
RPM="$DIST/tenant-guard-${VERSION}-1.x86_64.rpm"
for f in "$BIN" "$DEB" "$RPM"; do [ -f "$f" ] || { echo "missing $f: run deploy/packaging/build.sh" >&2; exit 2; }; done
# The same packages at a later version, for the upgrade.
mkdir -p "$WORK/next"
for p in deb rpm; do
  docker run --rm -v "$(winpath "$ROOT"):/src" -v "$(winpath "$WORK/next"):/out" -w /src -e VERSION="$NEXT" -e ARCH=amd64 \
    goreleaser/nfpm:v2.49.2 package \
    --config deploy/packaging/nfpm.yaml --packager $p --target /out/ >/dev/null || exit 1
done

echo "backend: $TG_BACKEND ($DB_CONTAINER)"
start_db
db < "$HERE/schema.sql"
if [ "$DB_KIND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"
d1=$(db -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=1")

mkdir -p "$WORK/etc/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/etc/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/etc/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/etc/secrets/backend.pass"
"$HERE/certs.sh" "$WORK/etc" >/dev/null 2>&1
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
docker cp "$(winpath "$WORK/etc/secrets/test-ca.pem")" "$DB_CONTAINER:/tmp/tg-ca.pem" >/dev/null
case "$DB_KIND" in
  mysql) VERIFIED="--ssl-mode=VERIFY_IDENTITY --ssl-ca=/tmp/tg-ca.pem" ;;
  mariadb) VERIFIED="--ssl --ssl-ca=/tmp/tg-ca.pem --ssl-verify-server-cert" ;;
esac

CONTAINERS=()
cleanup() {
  for c in "${CONTAINERS[@]}"; do docker rm -f "$c" >/dev/null 2>&1; done
  docker exec "$DB_CONTAINER" rm -f /tmp/tg-ca.pem
  rm -rf "$WORK"
}
trap cleanup EXIT

pass=0; fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /'; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi; }
has() { if printf '%s' "$3" | grep -Eq "$2"; then ok "$1"; else bad "$1" "expected /$2/ in: $3"; fi; }
yes_if() { if eval "$1"; then echo 1; else echo 0; fi; }

echo "The static binary:"
has "runs on an image with no C library (busybox)" "^tenant-guard $VERSION\$" \
  "$(docker run --rm -v "$(winpath "$DIST"):/dist:ro" busybox:musl "/dist/$(basename "$BIN")" --version 2>&1)"

# test_package <label> <image> <dockerfile> <package> <next package> <port> <deb|rpm>
test_package() {
  local label=$1 image=$2 dockerfile=$3 pkg=$4 next=$5 port=$6 kind=$7 name="tg-test-pkg-$7"
  echo "$label ($(basename "$pkg")):"
  docker build -q -t "$image" -f "$(winpath "$HERE/$dockerfile")" "$(winpath "$HERE")" >/dev/null || { bad "build $image"; return; }
  docker rm -f "$name" >/dev/null 2>&1
  docker run -d --name "$name" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock --add-host=host.docker.internal:host-gateway -p 127.0.0.1:$port:3307 "$image" >/dev/null
  CONTAINERS+=("$name")
  inc() { docker exec -i "$name" "$@"; }
  local s
  for _ in $(seq 30); do
    s=$(inc systemctl is-system-running 2>/dev/null)
    case "$s" in running|degraded) break ;; esac
    sleep 1
  done
  docker cp "$(winpath "$pkg")" "$name:/root/" >/dev/null
  docker cp "$(winpath "$next")" "$name:/root/next.$kind" >/dev/null
  local f="/root/$(basename "$pkg")" o code
  case $kind in
    deb) o=$(inc env DEBIAN_FRONTEND=noninteractive apt-get install -y "$f" 2>&1); code=$? ;;
    rpm) o=$(inc dnf install -y --disablerepo='*' "$f" 2>&1); code=$? ;;
  esac
  check "installs" 0 "$code"
  [ $code -eq 0 ] || { printf '%s\n' "$o" | tail -20; return; }
  has "  ...and says what to do next" 'systemctl enable --now tenant-guard' "$o"
  check "tenant-guard --version" "tenant-guard $VERSION" "$(inc tenant-guard --version)"
  check "the tenant-guard system user, with no login shell" "1" \
    "$(yes_if "inc getent passwd tenant-guard | grep -Eq ':/(usr/)?sbin/nologin\$'")"
  check "/etc/tenant-guard: 750 root:tenant-guard" "750 root:tenant-guard" "$(inc stat -c '%a %U:%G' /etc/tenant-guard)"
  check "the config: 640 root:tenant-guard" "640 root:tenant-guard" "$(inc stat -c '%a %U:%G' /etc/tenant-guard/tenant-guard.toml)"
  check "/etc/tenant-guard/secrets: 750 root:tenant-guard" "750 root:tenant-guard" "$(inc stat -c '%a %U:%G' /etc/tenant-guard/secrets)"
  check "the unit is installed, not enabled" disabled "$(inc systemctl is-enabled tenant-guard 2>&1)"
  check "  ...and not started" inactive "$(inc systemctl is-active tenant-guard 2>&1)"
  # (Only its own lines: RHEL 9 also warns about the distribution's unit symlinks.)
  check "systemd-analyze verify finds nothing in the unit" "" "$(inc systemd-analyze verify tenant-guard.service 2>&1 | grep tenant-guard)"

  # Configure as an administrator would: the config and its secrets.
  local sha2
  sha2=$(echo app-test-pw | inc tenant-guard hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
  sed -e 's/^addr = "127.0.0.1:33307"/addr = "0.0.0.0:3307"/' -e 's/^admin_addr = "127.0.0.1:39307"/admin_addr = "127.0.0.1:9307"/' \
    -e "s/127.0.0.1:33306/$HOST:$DB_PORT/" -e 's/^path = "audit.jsonl"/path = "-"/' \
    -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$sha2|" -e "s|@SHA2_RSA@|$sha2|" \
    "$HERE/tenant-guard.toml.in" > "$WORK/etc/tenant-guard.toml"
  echo "# edited by the test" >> "$WORK/etc/tenant-guard.toml"
  docker cp "$(winpath "$WORK/etc/tenant-guard.toml")" "$name:/etc/tenant-guard/tenant-guard.toml" >/dev/null
  for k in token.key platform.key backend.pass proxy-cert.pem proxy-key.pem mysql-ca.pem; do
    docker cp "$(winpath "$WORK/etc/secrets/$k")" "$name:/etc/tenant-guard/secrets/$k" >/dev/null
  done
  inc sh -c 'chown -R root:tenant-guard /etc/tenant-guard && chmod 640 /etc/tenant-guard/tenant-guard.toml /etc/tenant-guard/secrets/*'
  inc systemctl enable --now tenant-guard >/dev/null 2>&1
  check "systemctl enable --now: active" active "$(inc systemctl is-active tenant-guard)"
  local t1 pid
  t1=$(inc tenant-guard -c /etc/tenant-guard/tenant-guard.toml token sign --tenant 1)
  tcp() { docker exec -i "$DB_CONTAINER" "$DB_CLIENT" -h host.docker.internal -P "$port" -N -uapp -papp-test-pw $VERIFIED app 2>&1 | grep -v 'Using a password'; }
  check "a login through it: tenant 1 counts only its orders" "$d1" "$(echo "SET @__tenant='$t1'; SELECT COUNT(*) FROM orders;" | tcp)"
  pid=$(inc systemctl show -p MainPID --value tenant-guard)

  case $kind in
    deb) o=$(inc env DEBIAN_FRONTEND=noninteractive apt-get install -y /root/next.deb 2>&1); code=$? ;;
    rpm) o=$(inc dnf install -y --disablerepo='*' /root/next.rpm 2>&1); code=$? ;;
  esac
  check "upgrades to $NEXT" 0 "$code"
  check "  ...the service restarted on the new binary" "active 1" \
    "$(inc systemctl is-active tenant-guard) $(yes_if "[ \"\$(inc systemctl show -p MainPID --value tenant-guard)\" != $pid ]")"
  check "  ...the edited config kept" "# edited by the test" "$(inc tail -1 /etc/tenant-guard/tenant-guard.toml)"
  check "  ...and it still answers" "$d1" "$(echo "SET @__tenant='$t1'; SELECT COUNT(*) FROM orders;" | tcp)"

  case $kind in
    deb) o=$(inc env DEBIAN_FRONTEND=noninteractive apt-get remove -y tenant-guard 2>&1); code=$? ;;
    rpm) o=$(inc dnf remove -y tenant-guard 2>&1); code=$? ;;
  esac
  check "removes" 0 "$code"
  check "  ...the service stopped" 1 "$(yes_if "! inc systemctl is-active -q tenant-guard")"
  check "  ...the binary and unit gone" "0 0" \
    "$(yes_if "inc test -e /usr/bin/tenant-guard") $(yes_if "inc test -e /usr/lib/systemd/system/tenant-guard.service")"
  case $kind in
    deb)
      check "  ...the edited config kept" "# edited by the test" "$(inc tail -1 /etc/tenant-guard/tenant-guard.toml)"
      inc env DEBIAN_FRONTEND=noninteractive apt-get purge -y tenant-guard >/dev/null 2>&1
      check "apt purge removes the config file" 0 "$(yes_if "inc test -e /etc/tenant-guard/tenant-guard.toml")"
      ;;
    rpm)
      check "  ...the edited config kept as tenant-guard.toml.rpmsave" "# edited by the test" \
        "$(inc tail -1 /etc/tenant-guard/tenant-guard.toml.rpmsave 2>&1)"
      ;;
  esac
  check "  ...the secrets and the user stay" "1 1" \
    "$(yes_if "inc test -f /etc/tenant-guard/secrets/token.key") $(yes_if "inc getent passwd tenant-guard >/dev/null")"
}

test_package "Debian 13, .deb" tg-test-systemd systemd-debian.Dockerfile "$DEB" "$WORK/next/tenant-guard_${NEXT}-1_amd64.deb" 33367 deb
test_package "Rocky Linux 9, .rpm" tg-test-rocky systemd-rocky.Dockerfile "$RPM" "$WORK/next/tenant-guard-${NEXT}-1.x86_64.rpm" 33377 rpm

echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
