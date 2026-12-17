<?php
// End-to-end test of tenant-guard with a real MySQL or MariaDB and PHP mysqli.
// Usage: [TG_BACKEND=mariadb] php test.php <token tenant 1> <token tenant 2> <token *:ro> <token *>
//        <proxy CA> <other CA> <token tenant 3>
// Every connection uses TLS and checks the proxy's certificate against <proxy CA>.
mysqli_report(MYSQLI_REPORT_OFF);
[$_, $t1, $t2, $tro, $tall, $ca, $otherCa, $t3] = $argv;
$mariadb = getenv('TG_BACKEND') === 'mariadb';

$pass = 0; $fail = 0;
function check(string $name, bool $ok, string $info = ''): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "PASS  $name\n"; }
    else { $fail++; echo "FAIL  $name  $info\n"; }
}
/** A connection, or null and the error in $err. $ca = null means plain text. */
function try_connect(?string $ca, int $port = 33307, ?string &$err = null, string $user = 'app', string $pw = 'app-test-pw'): ?mysqli {
    $db = mysqli_init();
    $flags = 0;
    if ($ca !== null) {
        $db->ssl_set(null, null, $ca, null, null);
        $db->options(MYSQLI_OPT_SSL_VERIFY_SERVER_CERT, true);
        $flags = MYSQLI_CLIENT_SSL;
    }
    if (!@$db->real_connect('127.0.0.1', $user, $pw, 'app', $port, null, $flags)) {
        $err = mysqli_connect_errno() . ' ' . mysqli_connect_error();
        return null;
    }
    return $db;
}
function connect(): mysqli {
    global $ca;
    $db = try_connect($ca, 33307, $err);
    if ($db === null) { echo "connect failed: $err\n"; exit(1); }
    return $db;
}
function rows(mysqli $db, string $sql): ?array {
    $r = $db->query($sql);
    if ($r === false) return null;
    if ($r === true) return [];
    return $r->fetch_all(MYSQLI_ASSOC);
}
function col(?array $rows, string $c): array { return array_map(fn($r) => $r[$c], $rows ?? []); }
/** The first column of the first row, or the error text. */
function one(mysqli $db, string $sql): string {
    $r = $db->query($sql);
    return $r instanceof mysqli_result ? (string) $r->fetch_row()[0] : $db->error;
}
function bind(mysqli $db, string $token): bool { return $db->query("SET @__tenant = '$token'") === true; }

function logins(): array {
    preg_match_all('/^tg_logins_total\{method="(\w+)"\} (\d+)/m', (string) @file_get_contents('http://127.0.0.1:39307/metrics'), $m);
    return array_combine($m[1], array_map('intval', $m[2]));
}
$db = connect();
check('connects over TLS, proxy certificate verified (caching_sha2_password)', true);
check('first salted login used full authentication over TLS', logins()['sha2_full_tls'] === 1, json_encode(logins()));
$again = connect();
$l = logins();
check('next login takes the fast path (digest cached)', $l['sha2_full_tls'] === 1 && $l['sha2_fast'] === 1, json_encode($l));
$again->close();
$r = try_connect(null, 33307, $err, 'rsauser', 'wrong');
check('salted user, wrong password, no TLS: refused', $r === null && str_starts_with((string) $err, '1045'), (string) $err);
$r = try_connect(null, 33307, $err, 'rsauser', 'rsa-test-pw');
check('salted user without TLS: full authentication with the RSA key', $r !== null && logins()['sha2_full_rsa'] === 1, $err . ' ' . json_encode(logins()));
$r?->close();
$r = try_connect(null, 33307, $err, 'rsauser', 'rsa-test-pw');
check('...then the fast path', $r !== null && logins()['sha2_fast'] === 2, json_encode(logins()));
$r?->close();
$l = try_connect($ca, 33307, $err, 'legacy', 'legacy-test-pw');
check('native-only user is switched to mysql_native_password', $l !== null, (string) $err);
$l?->close();
$l = try_connect(null, 33307, $err, 'app', 'app-test-pw');
check('caching_sha2_password works without TLS too', $l !== null, (string) $err);
$l?->close();
foreach ([['app', 'wrong'], ['legacy', 'app-test-pw'], ['nobody', 'x']] as [$u, $p]) {
    $l = try_connect($ca, 33307, $err, $u, $p);
    check("bad login refused ($u)", $l === null && str_starts_with((string) $err, '1045'), (string) $err);
}
$ssl = rows($db, "SHOW SESSION STATUS LIKE 'Ssl_version'");
check('proxy reaches MySQL over TLS (verify_ca)', str_starts_with($ssl[0]['Value'] ?? '', 'TLSv1'), json_encode($ssl));
$plain = try_connect(null, 33307, $err);
check('plain client still accepted when TLS is optional', $plain !== null, (string) $err);
$plain?->close();
$bad = try_connect($otherCa, 33307, $err);
check('client that trusts another CA refuses the proxy', $bad === null);
$plain = try_connect(null, 33327, $err);
check('TLS-required proxy refuses a plain client (3159)', $plain === null && str_starts_with((string) $err, '3159'), (string) $err);
$req = try_connect($ca, 33327, $err);
check('TLS-required proxy accepts a TLS client', $req !== null && bind($req, $t1) && rows($req, 'SELECT id FROM orders') !== null, (string) $err);
$req?->close();
check('SELECT @@version works before binding', rows($db, 'SELECT @@version AS v') !== null);
$r = $db->query('SELECT * FROM orders');
check('tables are refused before a tenant is bound', $r === false && str_contains($db->error, 'no tenant'), $db->error);

check('binds tenant 1', bind($db, $t1), $db->error);
check('SELECT sees only tenant 1 orders', col(rows($db, 'SELECT id FROM orders ORDER BY id'), 'id') == ['100', '101']);
check('WHERE that ignores tenant still filtered', col(rows($db, 'SELECT id FROM orders WHERE id = 200 OR id = 300'), 'id') == []);
check('JOIN filtered on both tables',
    col(rows($db, 'SELECT c.name FROM orders o JOIN customers c ON c.id = o.customer_id ORDER BY c.name'), 'name') == ['Ada', 'Ben']);
$lj = rows($db, 'SELECT c.id, o.id AS oid FROM customers c LEFT JOIN orders o ON o.customer_id = c.id ORDER BY c.id');
check('LEFT JOIN keeps its meaning', count($lj) == 2 && col($lj, 'oid') == ['100', '101'], json_encode($lj));
check('subquery filtered', col(rows($db, 'SELECT id FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE vip = 1)'), 'id') == ['100']);
check('derived table (order_lines via orders)', count(rows($db, 'SELECT * FROM order_lines') ?? []) == 3);
check('root table shows only own tenant', col(rows($db, 'SELECT name FROM tenants'), 'name') == ['Alpha']);
check('global table readable', count(rows($db, 'SELECT * FROM countries') ?? []) == 3);
check('COUNT(*) over all orders is tenant-only', col(rows($db, 'SELECT COUNT(*) AS n FROM orders'), 'n') == ['2']);

// Writes
check('INSERT gets tenant column injected', $db->query("INSERT INTO customers (id, name) VALUES (12, 'Eve')") === true, $db->error);
$db->query('UPDATE orders SET paid = 1');
check('UPDATE without WHERE touches only own rows', $db->affected_rows == 2, (string)$db->affected_rows);
$db->query('DELETE FROM orders WHERE id = 200');
check("DELETE of another tenant's row affects nothing", $db->affected_rows == 0);
$r = $db->query('UPDATE orders SET tenant_id = 2 WHERE id = 100');
check('moving a row to another tenant is refused', $r === false && $db->errno == 1105, "$db->errno $db->error");
$r = $db->query("INSERT INTO orders (id, total) VALUES (200, 0) ON DUPLICATE KEY UPDATE total = 0");
check('ON DUPLICATE KEY UPDATE runs', $r === true, $db->error);
$r = $db->query("REPLACE INTO orders (id, total) VALUES (200, 0)");
check('REPLACE into tenant table refused', $r === false);
$r = $db->query("UPDATE tenants SET plan_id = 9");
check('root protected column refused', $r === false && $db->errno == 1142, "$db->errno $db->error");
check('root own row updatable', $db->query("UPDATE tenants SET name = 'Alpha Ltd'") === true && $db->affected_rows == 1);
$r = $db->query('SELECT * FROM platform_users');
check('deny table refused with 1142', $r === false && $db->errno == 1142, "$db->errno $db->error");
$r = $db->query('DROP TABLE orders');
check('DDL refused with 1227', $r === false && $db->errno == 1227, "$db->errno $db->error");
$r = $db->query('SELECT * FROM unknown_t');
check('unknown table refused', $r === false);
check('multi-statements refused', $db->multi_query('SELECT 1; SELECT 2') === false);
while ($db->more_results()) { $db->next_result(); }
check('shared table writable', $db->query("INSERT INTO sessions VALUES ('s1', 'x')") === true, $db->error);

// Prepared statements
$st = $db->prepare('SELECT id FROM orders WHERE id = ?');
check('prepare works', $st !== false, $db->error);
$id = 200; $st->bind_param('i', $id); $st->execute(); $res = $st->get_result()->fetch_all();
check("prepared SELECT cannot reach another tenant's row", $res == []);
$id = 100; $st->execute(); $res = $st->get_result()->fetch_all();
check('prepared SELECT finds own row', $res == [[100]]);

$ins = $db->prepare('INSERT INTO orders (id, tenant_id, total) VALUES (?, ?, ?)');
$oid = 500; $tid = 2; $tot = 1.0; $ins->bind_param('iid', $oid, $tid, $tot);
check('prepared INSERT with another tenant id refused', $ins->execute() === false, $ins->error);
$tid = 1;
check('prepared INSERT with own tenant id works', $ins->execute() === true, $ins->error);

// Tenant switch
check('switch to tenant 2 outside a transaction', bind($db, $t2), $db->error);
$id = 200; $okx = $st->execute(); $res = $okx ? $st->get_result()->fetch_all() : $st->error;
check('earlier prepared statement now runs for tenant 2', $res == [[200]], json_encode($res));
$id = 100; $st->execute(); $res = $st->get_result()->fetch_all();
check("...and no longer sees tenant 1's row", $res == []);
check('tenant 2 sees its order', col(rows($db, 'SELECT id FROM orders'), 'id') == ['200']);
$db->begin_transaction();
$db->query('SELECT 1 FROM orders');
check('switching inside a transaction is refused', !bind($db, $t1));
$db->rollback();
check('a forged token is refused', !bind($db, substr($t1, 0, -4) . 'AAAA'));
$db->close();

// Platform sessions
$p = connect();
check('bind *:ro', bind($p, $tro), $p->error);
check('*:ro reads all tenants', col(rows($p, 'SELECT COUNT(*) AS n FROM orders'), 'n') == ['5']);
check('*:ro cannot write', $p->query('UPDATE orders SET paid = 0') === false);
$p->close();

$a = connect();
check('bind *', bind($a, $tall), $a->error);
$row = rows($a, 'SELECT total, tenant_id FROM orders WHERE id = 200')[0] ?? [];
check("ODKU from tenant 1 left tenant 2's row 200 unchanged", ($row['total'] ?? '') == '99.00', json_encode($row));
check('injected INSERT stored tenant 1', col(rows($a, 'SELECT org_id FROM customers WHERE id = 12'), 'org_id') == ['1']);
check('prepared INSERT stored tenant 1', col(rows($a, 'SELECT tenant_id FROM orders WHERE id = 500'), 'tenant_id') == ['1']);
check("tenant 2's order 200 was not deleted", count(rows($a, 'SELECT id FROM orders WHERE id = 200') ?? []) == 1);
$a->close();

// Per-tenant sequences (tenant_sequences = ["invoice_seq"]; schema-mariadb.sql
// creates invoice_seq_1 from 1001 and invoice_seq_2 from 2001, none for tenant 3).
$s = connect();
bind($s, $t1);
if (!$mariadb) {
    check('NEXTVAL is refused on a MySQL backend', str_contains(one($s, 'SELECT NEXTVAL(invoice_seq)'), 'not MariaDB'), $s->error);
} else {
    check("tenant 1's NEXTVAL(invoice_seq) counts invoice_seq_1", one($s, 'SELECT NEXTVAL(invoice_seq)') === '1001', $s->error);
    check('NEXT VALUE FOR counts on', one($s, 'SELECT NEXT VALUE FOR invoice_seq') === '1002', $s->error);
    $st = $s->prepare('SELECT NEXTVAL(invoice_seq)');
    $ok = $st && $st->execute();
    check('prepared NEXTVAL', $ok && $st->get_result()->fetch_row()[0] == 1003, $st ? $st->error : $s->error);
    $ins = $s->prepare('INSERT INTO invoices (id, order_id, amount) VALUES (NEXT VALUE FOR invoice_seq, ?, ?)');
    $oid = 100; $amt = 12.5;
    $ok = $ins && $ins->bind_param('id', $oid, $amt) && $ins->execute();
    check('prepared INSERT with NEXT VALUE FOR', $ok, $ins ? $ins->error : $s->error);
    $row = rows($s, 'SELECT id, tenant_id FROM invoices WHERE id = LASTVAL(invoice_seq)')[0] ?? [];
    check('...stored the next number and tenant 1', $row == ['id' => '1004', 'tenant_id' => '1'], json_encode($row) . $s->error);
    check('a tenant may SETVAL its own sequence', one($s, 'SELECT SETVAL(invoice_seq, 1500)') === '1500', $s->error);
    check('...and counts on from there', one($s, 'SELECT NEXTVAL(invoice_seq)') === '1501', $s->error);
    check("another tenant's sequence by name is refused", str_contains(one($s, 'SELECT NEXTVAL(invoice_seq_2)'), 'unknown_sequence'), $s->error);
    check('switch to tenant 2', bind($s, $t2), $s->error);
    check("tenant 2 counts invoice_seq_2, untouched by tenant 1", one($s, 'SELECT NEXTVAL(invoice_seq)') === '2001', $s->error);
    check('switch to tenant 3', bind($s, $t3), $s->error);
    check('tenant 3 has no sequence: the server says so', str_contains(one($s, 'SELECT NEXTVAL(invoice_seq)'), "Unknown SEQUENCE: 'invoice_seq_3'"), $s->error);
    $p = connect();
    bind($p, $tro);
    check('*:ro cannot count a sequence', str_contains(one($p, 'SELECT NEXTVAL(invoice_seq_1)'), 'readonly_platform'), $p->error);
    $p->close();
    $a = connect();
    bind($a, $tall);
    check('* uses the real names', one($a, 'SELECT NEXTVAL(invoice_seq_2)') === '2002', $a->error);
    $a->close();
}
$s->close();

echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
