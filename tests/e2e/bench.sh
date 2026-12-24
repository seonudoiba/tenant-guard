#!/usr/bin/env bash
# Added latency: the same statements directly against the database and through
# tenant-guard, with and without the plan cache. TG_BACKEND=mariadb measures
# MariaDB instead of MySQL (backend.sh). Test-only credentials.
# Usage: [TG_BACKEND=mysql84|mariadb] tests/e2e/bench.sh [iterations]      (default 3000)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
N="${1:-3000}"
WORK="$(mktemp -d)"
TG="$ROOT/target/release/tenant-guard"
[ -x "$TG" ] || TG="$TG.exe"
# mysqli: built in on Linux packages, a DLL next to php.exe on Windows.
PHP=(php)
php -m | grep -qix mysqli || PHP+=(-d extension_dir="$(dirname "$(command -v php)")/ext" -d extension=mysqli -d extension=openssl)
. "$HERE/backend.sh"
export TG_BACKEND

echo "backend: $TG_BACKEND ($DB_CONTAINER)" >&2
start_db
db < "$HERE/schema.sql"
if [ "$DB_KIND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"
# 500 orders for tenant 1, two lines each. (The CTE sits in a derived table,
# which MySQL and MariaDB both accept after INSERT.)
db app <<'SQL'
INSERT INTO orders (id, tenant_id, customer_id, total, country)
  SELECT n, 1, IF(n % 2, 10, 11), n % 97, IF(n % 3, 'NG', 'GH')
  FROM (WITH RECURSIVE s(n) AS (SELECT 1000 UNION ALL SELECT n + 1 FROM s WHERE n < 1499) SELECT n FROM s) AS s;
INSERT INTO order_lines (order_id, qty) SELECT id, 1 FROM orders WHERE id >= 1000;
INSERT INTO order_lines (order_id, qty) SELECT id, 2 FROM orders WHERE id >= 1000;
SQL

mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
HASH=$("${PHP[@]}" -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
SHA2=$("${PHP[@]}" -r 'echo hash("sha256", hash("sha256", "app-test-pw", true));')
"$HERE/certs.sh" "$WORK"

PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
start_proxy() { # $1 = name, $2 = port, $3 = admin port, $4 = plan cache MiB
  sed -e "s/127.0.0.1:33306/127.0.0.1:$DB_PORT/" -e "s/@HASH@/$HASH/" -e "s/@SHA2@/$SHA2/" -e "s/@SHA2_RSA@/$SHA2/" -e "s/127.0.0.1:33307/127.0.0.1:$2/" -e "s/127.0.0.1:39307/127.0.0.1:$3/" \
    -e "s/audit.jsonl/audit.$1.jsonl/" "$HERE/tenant-guard.toml.in" > "$WORK/$1.toml"
  printf '\n[limits]\nplan_cache_mb = %s\n' "$4" >> "$WORK/$1.toml"
  "$TG" -c "$WORK/$1.toml" run > "$WORK/$1.log" 2>&1 &
  PIDS+=($!)
}
start_proxy cached 33307 39307 64
start_proxy uncached 33308 39308 0
sleep 2
TOKEN=$("$TG" -c "$WORK/cached.toml" token sign --tenant 1)

RESULT=$("${PHP[@]}" "$HERE/bench.php" "$N" \
  "direct=$DB_PORT:tenant_guard:tg-backend-test:-" \
  "cache=33307:app:app-test-pw:$TOKEN" \
  "no cache=33308:app:app-test-pw:$TOKEN")
for port in 39307 39308; do
  curl -s "http://127.0.0.1:$port/metrics" | grep -E '^tg_decision_seconds_(sum|count)' > "$WORK/metrics.$port" || true
done
db < "$HERE/seed.sql"

"${PHP[@]}" -r '
[$_, $n, $r, $mc, $mu, $backend] = $argv;
$r = json_decode($r, true);
printf("%s, %d iterations, interleaved. Round trip from PHP, microseconds.\n\n", $backend, $n);
printf("%-20s | %-17s | %-17s %-15s | %-17s %-15s\n", "", "direct", "through proxy", "added", "proxy, no cache", "added");
printf("%-20s | %8s %8s | %8s %8s %7s %7s | %8s %8s %7s %7s\n", "statement", "p50", "p99", "p50", "p99", "p50", "p90", "p50", "p99", "p50", "p90");
foreach ($r as $q => $v) {
  $d = $v["direct"]; $c = $v["cache"]; $u = $v["no cache"];
  printf("%-20s | %8.0f %8.0f | %8.0f %8.0f %7.0f %7.0f | %8.0f %8.0f %7.0f %7.0f\n", $q,
    $d["p50"], $d["p99"], $c["p50"], $c["p99"], $c["added_p50"], $c["added_p90"],
    $u["p50"], $u["p99"], $u["added_p50"], $u["added_p90"]);
}
$mean = function ($f) {
  preg_match_all("/^tg_decision_seconds_(sum|count)\\{cache=\"(\\w+)\"\\} (\\S+)/m", file_get_contents($f), $m, PREG_SET_ORDER);
  $s = []; foreach ($m as $x) { $s[$x[2]][$x[1]] = (float) $x[3]; }
  $o = []; foreach ($s as $k => $v) { if ($v["count"] > 0) $o[] = sprintf("%s %.0f µs over %d", $k, 1e6 * $v["sum"] / $v["count"], $v["count"]); }
  return implode(", ", $o);
};
echo "\nMean decision time inside the proxy (tg_decision_seconds):\n";
echo "  with cache:    ", $mean($mc), "\n  without cache: ", $mean($mu), "\n";
' "$N" "$RESULT" "$WORK/metrics.39307" "$WORK/metrics.39308" "$TG_BACKEND"
