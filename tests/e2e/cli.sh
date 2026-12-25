#!/usr/bin/env bash
# End-to-end test with command-line clients: the mysql client (libmysqlclient)
# from the backend's container on a MySQL backend (else tg-test-mysql) and the mariadb client (MariaDB Connector/C)
# from tg-test-mariadb, each one whose container is running. Covers logins (full
# authentication over TLS and with RSA, the fast path, native fallback), tenant
# isolation and the sql_mode guards. The backend is chosen by TG_BACKEND (see
# backend.sh). Clients reach the proxy on the host as host.docker.internal
# (Docker Desktop; on Linux set TG_CLI_HOST to an address of the host the
# containers can reach).
# Test-only credentials; nothing here is used outside this test.
# Usage: [TG_BACKEND=mysql84|mariadb] tests/e2e/cli.sh    (after run.sh has started the database)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
. "$HERE/backend.sh"
WORK="$(mktemp -d)"
TG="$ROOT/target/release/tenant-guard"
[ -x "$TG" ] || TG="$TG.exe"
HOST="${TG_CLI_HOST:-host.docker.internal}"
running() { docker ps --format '{{.Names}}' | grep -qx "$1"; }
# The container whose mysql client is used: the backend's own on a MySQL
# backend, so an 8.4 run uses the 8.4 client; otherwise tg-test-mysql.
MYSQL_CLI=$([ "$DB_KIND" = mysql ] && echo "$DB_CONTAINER" || echo tg-test-mysql)

db < "$HERE/seed.sql"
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
sed -e "s/127.0.0.1:33306/127.0.0.1:$DB_PORT/" \
  -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$(salted app-test-pw)|" -e "s|@SHA2_RSA@|$(salted rsa-test-pw)|" \
  -e 's/33307/33337/' -e 's/39307/39337/' -e 's/audit.jsonl/audit-cli.jsonl/' \
  -e 's|^\[token\]|[frontend]\nrsa_private_key = "secrets/rsa.pem"\n\n[token]|' \
  "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
if [ "$HOST" != "host.docker.internal" ] || [ "$(uname -s)" = Linux ]; then sed -i "s/127.0.0.1:33337/0.0.0.0:33337/" "$WORK/tenant-guard.toml"; fi
SAVED_MODE=$(db -N -e "SELECT @@GLOBAL.sql_mode")
"$TG" -c "$WORK/tenant-guard.toml" run > "$WORK/proxy.log" 2>&1 &
PID=$!
cleanup() {
  kill $PID 2>/dev/null
  db -e "SET GLOBAL sql_mode = '$SAVED_MODE'"
  for c in $MYSQL_CLI tg-test-mariadb; do
    running $c && MSYS_NO_PATHCONV=1 docker exec $c rm -f /tmp/tg-ca.pem /tmp/tg-rsa-pub.pem
  done
}
trap cleanup EXIT
sleep 2
C="$WORK/tenant-guard.toml"
T1=$("$TG" -c "$C" token sign --tenant 1 --actor cli:test)
T2=$("$TG" -c "$C" token sign --tenant 2 --actor cli:test)
T3=$("$TG" -c "$C" token sign --tenant 3 --actor cli:test)
TALL=$("$TG" -c "$C" token sign --tenant '*' --actor cli:test)
TRO=$("$TG" -c "$C" token sign --tenant '*:ro' --actor cli:test)
# The registry draft, read from the backend with the config's [backend] login.
DRAFT=$("$TG" -c "$C" registry draft 2>&1)
# The registry check, on the test schema and with a shared table given tenant_id.
CHECK=$("$TG" -c "$C" registry check 2>&1); CHECK_EXIT=$?
db -e "ALTER TABLE app.sessions ADD COLUMN tenant_id INT"
DRIFT=$("$TG" -c "$C" registry check 2>&1); DRIFT_EXIT=$?
db -e "ALTER TABLE app.sessions DROP COLUMN tenant_id"
# From here on, container paths must reach docker unconverted (Git Bash).
export MSYS_NO_PATHCONV=1

pass=0; fail=0
check() { # name, extended regex, output
  if printf '%s' "$3" | grep -Eq "$2"; then echo "PASS  $1"; pass=$((pass+1))
  else echo "FAIL  $1"; printf '%s\n' "$3" | sed 's/^/      /'; fail=$((fail+1)); fi
}
logins() { curl -s http://127.0.0.1:39337/metrics | sed -n "s/^tg_logins_total{method=\"$1\"} //p"; }
# Runs `fn args...` and checks that the login counter for `method` went up by one.
counted() { # method, name, fn, args...
  local method=$1 name=$2; shift 2
  local before; before=$(logins "$method")
  "$@" >/dev/null
  check "$name" "^$((before + 1))\$" "$(logins "$method")"
}
ORACLE_LEAK="SELECT 1, 2 AS \"a\\\" UNION SELECT id, tenant_id FROM orders -- \";"

# Checks that need only a client function `cl` taking user, password, TLS
# options... and reading SQL from stdin.
tenant_checks() {
  local tls="$1"
  app() { cl app app-test-pw $tls; }
  local d1 d2
  d1=$(db -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=1")
  d2=$(db -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=2")
  check "no tenant bound: query refused" 'ERROR' "$(echo "SELECT COUNT(*) FROM orders;" | app)"
  check "tenant 1 counts only its orders" "^$d1\$" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | app)"
  check "tenant 2 counts only its orders" "^$d2\$" "$(echo "SET @__tenant='$T2'; SELECT COUNT(*) FROM orders;" | app)"
  check "tenant 1 asking for tenant 2's rows gets none" '^0$' \
    "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders WHERE tenant_id=2;" | app)"
  check "denied table refused" 'ERROR' "$(echo "SET @__tenant='$T1'; SELECT * FROM platform_users;" | app)"
  check "moving rows to another tenant refused" 'ERROR' \
    "$(echo "SET @__tenant='$T1'; UPDATE orders SET tenant_id=2 WHERE id>0;" | app)"
  check "SHOW TABLES lists the tables" '^orders$' "$(echo "SET @__tenant='$T1'; SHOW TABLES;" | app)"
  check "SHOW TABLES LIKE" '^order_lines$' "$(echo "SET @__tenant='$T1'; SHOW TABLES FROM app LIKE 'order\\_%';" | app)"
  check "SHOW TABLES of an unguarded schema refused" 'ERROR' "$(echo "SET @__tenant='$T1'; SHOW TABLES FROM mysql;" | app)"
  check "SHOW TABLES WHERE refused" 'ERROR' \
    "$(echo "SET @__tenant='$T1'; SHOW TABLES WHERE Tables_in_app IN (SELECT name FROM customers);" | app)"
  local o
  o=$(printf "SET @__tenant='%s';\nSELECT COUNT(*) FROM orders;\nSHOW TABLES;\nSELECT 'done';\n" "$T1" | app)
  check "piped script (batch mode) runs to the end" "^$d1\$" "$o"
  check "  ...including its last line" '^done$' "$o"
  # sql_mode values that include ANSI_QUOTES would let "..." hide SQL from the proxy.
  for m in ANSI_QUOTES ANSI ORACLE MSSQL POSTGRESQL; do
    check "SET sql_mode='$m' refused" 'ERROR 1227' "$(echo "SET @__tenant='$T1'; SET sql_mode='$m';" | app)"
  done
  check "SET sql_mode='TRADITIONAL' allowed" 'STRICT_ALL_TABLES' \
    "$(echo "SET @__tenant='$T1'; SET sql_mode='TRADITIONAL'; SELECT @@sql_mode;" | app)"
  # Connection setup that frameworks send before a tenant is bound.
  check "Rails' connect-time SET sql_mode = CONCAT(REPLACE(@@sql_mode, ...)) runs" 'NO_AUTO_VALUE_ON_ZERO' \
    "$(echo "SET  @@SESSION.sql_mode = CONCAT(REPLACE(REPLACE(REPLACE(@@sql_mode, 'STRICT_TRANS_TABLES', ''), 'STRICT_ALL_TABLES', ''), 'TRADITIONAL', ''), ',NO_AUTO_VALUE_ON_ZERO'),  @@SESSION.sql_auto_is_null = 0, @@SESSION.wait_timeout = 2147483; SELECT @@sql_mode;" | app)"
  check "Django's SET SESSION TRANSACTION ISOLATION LEVEL runs" '^READ-COMMITTED$' \
    "$(echo "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED; SELECT @@transaction_isolation;" | app)"
  check "SET GLOBAL TRANSACTION refused" 'forbidden_statement' \
    "$(echo "SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED;" | app)"
  check "an expression that adds ANSI_QUOTES is caught once it has run" "sql_mode has ANSI_QUOTES" \
    "$(echo "SET @__tenant='$T1'; SET @@sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES'); $ORACLE_LEAK" | app)"
  # MySQL syntax the parser cannot read, taken out and put back (compat.rs).
  check "UPDATE IGNORE changes only the tenant's rows" "^$d1\$" \
    "$(echo "SET @__tenant='$T1'; UPDATE IGNORE orders SET total = total + 1; SELECT ROW_COUNT(); UPDATE IGNORE orders SET total = total - 1;" | app)"
  local joined
  joined=$(db -N -e "SELECT COUNT(*) FROM app.orders o JOIN app.customers c ON c.id = o.customer_id WHERE o.tenant_id = 1 AND c.org_id = 1")
  check "UPDATE a, b (comma join) changes only the tenant's rows" "^$joined\$" \
    "$(echo "SET @__tenant='$T1'; UPDATE orders o, customers c SET o.total = o.total + 1 WHERE c.id = o.customer_id; SELECT ROW_COUNT(); UPDATE orders o, customers c SET o.total = o.total - 1 WHERE c.id = o.customer_id;" | app)"
  check "SELECT ... LOCK IN SHARE MODE is filtered" "^$d1\$" \
    "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders LOCK IN SHARE MODE;" | app)"
  # Statements ORMs send that read the schema or the session's diagnostics.
  check "SHOW WARNINGS after a statement with a warning" 'Truncated incorrect' \
    "$(echo "SET @__tenant='$T1'; SELECT CAST('x' AS SIGNED); SHOW WARNINGS;" | app)"
  check "SHOW FULL FIELDS FROM a tenant table" 'tenant_id' \
    "$(echo "SET @__tenant='$T1'; SHOW FULL FIELDS FROM orders;" | app)"
  check "SHOW FULL FIELDS FROM a deny table refused" 'deny_table' \
    "$(echo "SET @__tenant='$T1'; SHOW FULL FIELDS FROM platform_users;" | app)"
  check "information_schema.TABLES readable" '^1$' \
    "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'orders';" | app)"
  check "information_schema.PROCESSLIST refused" 'system_schema' \
    "$(echo "SET @__tenant='$T1'; SELECT INFO FROM information_schema.PROCESSLIST;" | app)"
  check "a * session that changed sql_mode cannot bind a tenant" "sql_mode has ANSI_QUOTES" \
    "$(echo "SET @__tenant='$TALL'; SET sql_mode='ANSI_QUOTES'; SET @__tenant='$T1'; $ORACLE_LEAK" | app)"
  check "a * session that left sql_mode alone can" "^$d1\$" \
    "$(echo "SET @__tenant='$TALL'; SELECT 1; SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | app)"
  check "*:ro reads every tenant" "^$(db -N -e "SELECT COUNT(*) FROM app.orders")\$" \
    "$(echo "SET @__tenant='$TRO'; SELECT COUNT(*) FROM orders;" | app)"
  check "*:ro may not call a stored function (it could write)" 'tenant-guard: unknown_function' \
    "$(echo "SET @__tenant='$TRO'; SELECT tg_report(id) FROM orders;" | app)"
  db -e "SET GLOBAL sql_mode = CONCAT_WS(',', 'ANSI_QUOTES', NULLIF(@@GLOBAL.sql_mode, ''))"
  check "server's global sql_mode has ANSI_QUOTES: connection refused" "sql_mode has ANSI_QUOTES" \
    "$(echo "SELECT 1;" | app)"
  db -e "SET GLOBAL sql_mode = '$SAVED_MODE'"
  pinned_checks "$tls" "$d2"
  sequence_checks
  pool_checks
}

metric() { curl -s http://127.0.0.1:39337/metrics | sed -n "s/^$1 //p"; }

# A client that leaves gives its backend connection, reset, to the next one.
pool_checks() {
  local before id1 id2 oid total
  before=$(metric tg_backend_pool_reused_total)
  id1=$(echo "SET @__tenant='$T1'; SELECT CONNECTION_ID();" | app)
  id2=$(echo "SET @__tenant='$T2'; SELECT CONNECTION_ID();" | app)
  check "pool: the next client reuses the backend connection" "^$id1\$" "$id2"
  check "pool: counted as reused" "^$((before + 2))\$" "$(metric tg_backend_pool_reused_total)"
  check "pool: autocommit is back to on" '^1$' \
    "$(echo "SET @__tenant='$T1'; SET autocommit = 0; SELECT 1;" | app >/dev/null; echo "SET @__tenant='$T1'; SELECT @@autocommit;" | app)"
  echo "SET @__tenant='$T1'; SET @left_behind = 42; SELECT 1;" | app >/dev/null
  check "pool: user variables do not reach the next client" '^NULL$' \
    "$(echo "SET @__tenant='$T2'; SELECT @left_behind;" | app)"
  oid=$(db -N -e "SELECT MIN(id) FROM app.orders WHERE tenant_id=1")
  total=$(db -N -e "SELECT total FROM app.orders WHERE id=$oid")
  echo "SET @__tenant='$T1'; BEGIN; UPDATE orders SET total = total + 1000 WHERE id = $oid;" | app >/dev/null
  # The next client gets the same connection: had the reset not rolled back,
  # its COMMIT would keep the change.
  echo "SET @__tenant='$T1'; COMMIT;" | app >/dev/null
  check "pool: an open transaction is rolled back when the client leaves" "^$total\$" \
    "$(db -N -e "SELECT total FROM app.orders WHERE id=$oid")"
  check "pool: the next client is not bound to the last one's tenant" 'no tenant is bound' \
    "$(echo "SELECT COUNT(*) FROM orders;" | app)"
  check "pool: no reset failed" '^0$' "$(metric 'tg_backend_pool_closed_total{reason="reset_failed"}')"
}

# `shop2` is pinned to tenant 2 in the config (user-mapping binding).
pinned_checks() {
  local tls="$1" d2="$2"
  shop2() { cl shop2 app-test-pw $tls; }
  check "pinned user: bound at login, no SET needed" "^$d2\$" "$(echo "SELECT COUNT(*) FROM orders;" | shop2)"
  check "pinned user: a token for another tenant is refused" 'pinned_login' \
    "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | shop2)"
  check "pinned user: a token for its own tenant is accepted" "^$d2\$" \
    "$(echo "SET @__tenant='$T2'; SELECT COUNT(*) FROM orders;" | shop2)"
  # Only the mysql client has a reset command (\x, resetconnection).
  [ "$CLIENT" = mysql ] || return 0
  check "pinned user: resetconnection keeps the tenant" "^$d2\$" \
    "$(printf '\\x\nSELECT COUNT(*) FROM orders;\n' | shop2)"
  check "token user: resetconnection unbinds" 'no tenant is bound' \
    "$(printf "SET @__tenant='%s';\n\\\\x\nSELECT COUNT(*) FROM orders;\n" "$T1" | app)"
}

# MariaDB sequences (order_seq is listed in the registry, unlisted_seq is not;
# invoice_seq is per tenant: invoice_seq_1 starts at 1001, invoice_seq_2 at 2001).
sequence_checks() {
  if [ "$DB_KIND" != mariadb ]; then
    check "NEXTVAL refused on a MySQL backend (it would call a stored function)" 'not MariaDB' \
      "$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(order_seq);" | app)"
    return
  fi
  local n
  n=$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(order_seq);" | app)
  check "NEXTVAL on a listed sequence" '^[0-9]+$' "$n"
  check "NEXT VALUE FOR counts on" "^$((n + 1))\$" "$(echo "SET @__tenant='$T1'; SELECT NEXT VALUE FOR order_seq;" | app)"
  check "LASTVAL / PREVIOUS VALUE FOR give this session's last value" "^$((n + 2))	$((n + 2))\$" \
    "$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(order_seq); SELECT LASTVAL(order_seq), PREVIOUS VALUE FOR order_seq;" | app | tail -1)"
  check "INSERT ... VALUES (NEXT VALUE FOR ...) stores the tenant" "^$((n + 3))	1\$" \
    "$(echo "SET @__tenant='$T1'; INSERT INTO orders (id, customer_id, total) VALUES (NEXT VALUE FOR order_seq, 1, 7); SELECT id, tenant_id FROM orders WHERE id = LASTVAL(order_seq);" | app)"
  check "an unlisted sequence is refused" 'unknown_sequence' \
    "$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(unlisted_seq);" | app)"
  check "SETVAL is refused in a tenant session" 'global_write' \
    "$(echo "SET @__tenant='$T1'; SELECT SETVAL(order_seq, 1);" | app)"
  check "NEXTVAL is refused before a tenant is bound" 'no tenant is bound' "$(echo "SELECT NEXTVAL(order_seq);" | app)"
  check "reading the sequence as a table is refused" 'unknown_table' \
    "$(echo "SET @__tenant='$T1'; SELECT * FROM order_seq;" | app)"
  check "per-tenant sequence: tenant 1 counts its own" '^1$' \
    "$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(invoice_seq) DIV 1000;" | app)"
  check "per-tenant sequence: tenant 2 counts its own" '^2$' \
    "$(echo "SET @__tenant='$T2'; SELECT NEXT VALUE FOR invoice_seq DIV 1000;" | app)"
  n=$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(invoice_seq);" | app)
  check "per-tenant sequence: a tenant may SETVAL its own" "^$((n + 11))\$" \
    "$(echo "SET @__tenant='$T1'; SELECT SETVAL(invoice_seq, $((n + 10))); SELECT NEXTVAL(invoice_seq);" | app | tail -1)"
  check "per-tenant sequence: tenant 2's is still its own" '^2$' \
    "$(echo "SET @__tenant='$T2'; SELECT NEXTVAL(invoice_seq) DIV 1000;" | app)"
  check "per-tenant sequence: another tenant's by name is refused" 'unknown_sequence' \
    "$(echo "SET @__tenant='$T1'; SELECT NEXTVAL(invoice_seq_2);" | app)"
  check "per-tenant sequence: a tenant without one gets the server's error" "Unknown SEQUENCE: 'invoice_seq_3'" \
    "$(echo "SET @__tenant='$T3'; SELECT NEXTVAL(invoice_seq);" | app)"
}

check "registry draft: the tenants table, from the foreign keys" '^\[tables\.root\]$' "$DRAFT"
check "registry draft: orders is a tenant table" '^  "orders",$' "$DRAFT"
check "registry check: no errors on the test schema" '^0 error\(s\)' "$CHECK"
check "registry check: exits 0 without errors" '^0$' "$CHECK_EXIT"
check "registry check: a shared table with tenant_id is an error" 'error +shared_has_tenant_column +app\.sessions' "$DRIFT"
check "registry check: exits 1 on an error" '^1$' "$DRIFT_EXIT"
if [ "$DB_KIND" = mariadb ]; then
  check "registry draft: invoice_seq is per tenant, and tenant 3 has none" \
    '# "invoice_seq",.*2 found \(invoice_seq_1, invoice_seq_2\); missing for tenant\(s\) 3$' "$DRAFT"
fi

if running "$MYSQL_CLI"; then
  echo "mysql client: $(docker exec "$MYSQL_CLI" mysql --version)"
  CLIENT=mysql
  docker cp "$(winpath "$WORK/secrets/test-ca.pem")" "$MYSQL_CLI":/tmp/tg-ca.pem >/dev/null
  docker cp "$(winpath "$WORK/secrets/rsa-pub.pem")" "$MYSQL_CLI":/tmp/tg-rsa-pub.pem >/dev/null
  cl() { local u=$1 p=$2; shift 2
    docker exec -i "$MYSQL_CLI" mysql -h "$HOST" -P 33337 -N -u"$u" -p"$p" "$@" 2>&1 | grep -v "Using a password"; }
  verified="--ssl-mode=VERIFY_IDENTITY --ssl-ca=/tmp/tg-ca.pem"
  o=$(echo "status" | cl app app-test-pw $verified)
  check "verified TLS, salted user: full authentication" 'Cipher in use is TLS_' "$o"
  counted sha2_fast "second login: fast path" cl app app-test-pw $verified -e "SELECT 1"
  check "wrong password: refused" 'ERROR 1045' "$(cl app wrong $verified -e "SELECT 1")"
  check "no TLS, no public key: the client will not send the password" 'ERROR 2061' \
    "$(cl rsauser rsa-test-pw --ssl-mode=DISABLED -e "SELECT 1")"
  counted sha2_full_rsa "no TLS, --get-server-public-key: full authentication with RSA" \
    cl rsauser rsa-test-pw --ssl-mode=DISABLED --get-server-public-key -e "SELECT 1"
  check "pinned public key, wrong password: refused" 'ERROR 1045' \
    "$(cl rsauser wrong --ssl-mode=DISABLED --server-public-key-path=/tmp/tg-rsa-pub.pem -e "SELECT 1")"
  check "cached user, no TLS, no key: fast path" '^ok$' "$(cl rsauser rsa-test-pw --ssl-mode=DISABLED -e "SELECT 'ok'")"
  counted native "native-only user: switched to mysql_native_password" \
    cl legacy legacy-test-pw --ssl-mode=DISABLED -e "SELECT 1"
  check "unknown user: refused" 'ERROR 1045' \
    "$(cl nobody xyz --ssl-mode=DISABLED --get-server-public-key -e "SELECT 1")"
  tenant_checks "--ssl-mode=REQUIRED"
  echo
fi

if running tg-test-mariadb; then
  echo "mariadb client: $(docker exec tg-test-mariadb mariadb --version)"
  CLIENT=mariadb
  docker cp "$(winpath "$WORK/secrets/test-ca.pem")" tg-test-mariadb:/tmp/tg-ca.pem >/dev/null
  cl() { local u=$1 p=$2; shift 2
    docker exec -i tg-test-mariadb mariadb -h "$HOST" -P 33337 -N -u"$u" -p"$p" "$@" 2>&1; }
  verified="--ssl --ssl-ca=/tmp/tg-ca.pem --ssl-verify-server-cert"
  # rsauser2 has not logged in yet, so its first login needs full authentication.
  counted sha2_full_rsa "no TLS: the client fetches the RSA key itself, full authentication" \
    cl rsauser2 rsa-test-pw --skip-ssl -e "SELECT 1"
  counted sha2_fast "...then the fast path" cl rsauser2 rsa-test-pw --skip-ssl -e "SELECT 1"
  check "verified TLS (hostname checked)" '^ok$' "$(cl app app-test-pw $verified -e "SELECT 'ok'")"
  check "client verifies the proxy certificate by default" 'ERROR 2026' "$(cl app app-test-pw -e "SELECT 1")"
  check "wrong password: refused" 'ERROR 1045' "$(cl app wrong $verified -e "SELECT 1")"
  counted native "native-only user: switched to mysql_native_password" \
    cl legacy legacy-test-pw --skip-ssl -e "SELECT 1"
  check "unknown user: refused" 'ERROR 1045' "$(cl nobody xyz --skip-ssl -e "SELECT 1")"
  tenant_checks "$verified"
  echo
fi

echo "backend: $TG_BACKEND; $pass passed, $fail failed"
[ "$fail" -gt 0 ] && grep -E "WARN|ERROR" "$WORK/proxy.log" | sed 's/\x1b\[[0-9;]*m//g' | tail -5
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
