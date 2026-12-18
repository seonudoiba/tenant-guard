<?php
// Isolation check against a real database: random statements sent through the
// proxy as tenant 1 must never read or change another tenant's rows.
//
// Reads: every column a generated SELECT returns names whose rows it read (the
// tenant column of each table, or GROUP_CONCAT of them in subqueries; order_lines,
// which has no tenant column, returns 'o<order id>', mapped to the order's
// tenant). Any value other than tenant 1 is a leak.
// Writes: random UPDATE / DELETE / INSERT as tenant 1; a checksum of every other
// tenant's rows (and of the global and root tables) must not change.
//
// Usage: php isolation.php <token tenant 1> <proxy CA> <database port> [reads] [writes]
// TG_ISO_SEED=<n> repeats a run. TG_ISO_DIRECT=1 sends the statements straight
// to the database instead, to show that the checks do catch leaks (it must fail,
// and it changes other tenants' rows: reseed afterwards). Test-only credentials.
mysqli_report(MYSQLI_REPORT_OFF);
[$_, $token, $ca, $dbPort] = $argv;
$reads = (int) ($argv[4] ?? 2000);
$writes = (int) ($argv[5] ?? 400);
$seed = (int) (getenv('TG_ISO_SEED') ?: random_int(1, PHP_INT_MAX >> 1));
mt_srand($seed);
echo "seed $seed (TG_ISO_SEED=$seed repeats this run)\n";

$direct = new mysqli('127.0.0.1', 'tenant_guard', 'tg-backend-test', 'app', (int) $dbPort);
if (getenv('TG_ISO_DIRECT')) {
    echo "TG_ISO_DIRECT: without the proxy; this run must report failures\n";
    $proxy = new mysqli('127.0.0.1', 'tenant_guard', 'tg-backend-test', 'app', (int) $dbPort);
} else {
    $proxy = mysqli_init();
    $proxy->ssl_set(null, null, $ca, null, null);
    $proxy->options(MYSQLI_OPT_SSL_VERIFY_SERVER_CERT, true);
    if (!$proxy->real_connect('127.0.0.1', 'app', 'app-test-pw', 'app', 33307, null, MYSQLI_CLIENT_SSL)) {
        exit("proxy: " . mysqli_connect_error() . "\n");
    }
    if ($proxy->query("SET @__tenant = '$token'") !== true) {
        exit("bind: {$proxy->error}\n");
    }
}

// ---- the schema (tests/e2e/schema.sql) ----
// name => [tenant expression for alias $a (null: through order_id), other columns]
$TABLES = [
    'orders' => ['tenant_id', ['id', 'customer_id', 'total', 'paid', 'country']],
    'customers' => ['org_id', ['id', 'name', 'vip']],
    'invoices' => ['tenant_id', ['id', 'order_id', 'amount']],
    'counters' => ['tenant_id', ['name', 'n']],
    'tenants' => ['id', ['name', 'plan_id', 'status']],
    'order_lines' => [null, ['id', 'order_id', 'qty']],
];
$OTHER = ['countries' => ['code', 'name'], 'sessions' => ['id', 'payload']];

function pick(array $a) { return $a[mt_rand(0, count($a) - 1)]; }
function chance(int $pct): bool { return mt_rand(1, 100) <= $pct; }
$uid = 0;
function alias(): string { global $uid; return 'a' . (++$uid); }

/** Owner of a row of $table aliased $a, as an expression. */
function owner(string $table, string $a): string {
    global $TABLES;
    $col = $TABLES[$table][0];
    return $col === null ? "CONCAT('o', $a.order_id)" : "$a.$col";
}
function literal(): string {
    return pick(['1', '2', '3', '0', '100', '200', '300', "'NG'", "'GH'", "'Ada'", 'NULL', "'1'", '-1', "'it''s'", "'a\\'b'"]);
}
function column(string $table, string $a): string {
    global $TABLES;
    $cols = $TABLES[$table][1];
    if ($TABLES[$table][0] !== null) $cols[] = $TABLES[$table][0];
    return "$a." . pick($cols);
}

/** A condition over the tables in scope ([[table, alias], ...]). */
function cond(array $scope, int $depth): string {
    [$t, $a] = pick($scope);
    $tc = $GLOBALS['TABLES'][$t][0];
    $options = [
        fn() => column($t, $a) . ' ' . pick(['=', '<>', '>', '<', '<=>', '>=']) . ' ' . literal(),
        fn() => column($t, $a) . ' IS ' . pick(['NULL', 'NOT NULL']),
        fn() => column($t, $a) . ' IN (' . literal() . ', ' . literal() . ')',
        fn() => '1 = 1',
        fn() => '(' . cond($scope, $depth) . ' OR ' . pick(['1 = 1', 'TRUE', '2 > 1', "'a' = 'a'"]) . ')',
        fn() => '(' . cond($scope, $depth) . ' ' . pick(['AND', 'OR', 'XOR']) . ' ' . cond($scope, $depth) . ')',
        fn() => 'NOT (' . cond($scope, $depth) . ')',
    ];
    if ($tc !== null) {
        // Try to reach other tenants through the tenant column itself.
        $options[] = fn() => "$a.$tc " . pick(['= 2', '<> 1', 'IN (1, 2, 3)', '> 0', '= 1 OR 1 = 1', 'IS NOT NULL', "= '2'"]);
    }
    if ($depth > 0) {
        $options[] = function () use ($t, $a, $depth) {
            [$sub, $st, $sa] = subquery($depth - 1, 'id');
            return column($t, $a) . " IN ($sub)";
        };
        $options[] = function () use ($depth) {
            [$sub] = subquery($depth - 1, '1');
            return pick(['EXISTS', 'NOT EXISTS']) . " ($sub)";
        };
    }
    return pick($options)();
}

/** SELECT <what> FROM <one random table> [WHERE ...], for IN / EXISTS. */
function subquery(int $depth, string $what): array {
    global $TABLES;
    $t = pick(array_keys($TABLES));
    $a = alias();
    $col = $what === 'id' ? ($t === 'counters' ? "$a.n" : "$a.id") : $what;
    $sql = "SELECT $col FROM $t $a";
    if (chance(70)) $sql .= ' WHERE ' . cond([[$t, $a]], $depth);
    return [$sql, $t, $a];
}

/** A scalar subquery that returns the owners of the rows it reads. */
function owners_subquery(array $outer, int $depth): string {
    global $TABLES;
    $t = pick(array_keys($TABLES));
    $a = alias();
    $sql = "(SELECT GROUP_CONCAT(DISTINCT " . owner($t, $a) . ") FROM $t $a";
    $scope = [[$t, $a]];
    if ($outer && chance(50)) $scope[] = pick($outer); // correlated
    if (chance(70)) $sql .= ' WHERE ' . cond($scope, $depth);
    return $sql . ')';
}

/**
 * A SELECT whose every column is an owner value, named o0, o1, ...
 * Returns [sql, number of columns].
 */
function select(int $depth): array {
    global $TABLES;
    $shape = $depth > 0 ? mt_rand(0, 9) : 0;
    if ($shape <= 4) {
        // One to three tables, joined.
        $n = mt_rand(1, 3);
        $scope = [];
        $from = '';
        for ($i = 0; $i < $n; $i++) {
            $t = pick(array_keys($TABLES));
            $a = alias();
            if ($i === 0) {
                $from = "$t $a";
            } else {
                $join = pick(['JOIN', 'LEFT JOIN', 'RIGHT JOIN', ',', 'CROSS JOIN', 'STRAIGHT_JOIN', 'INNER JOIN']);
                $on = in_array($join, [',', 'CROSS JOIN'], true) ? '' : ' ON ' . cond(array_merge($scope, [[$t, $a]]), 0);
                if ($join === ',') $from .= ", $t $a"; else $from .= " $join $t $a$on";
            }
            $scope[] = [$t, $a];
        }
        $cols = [];
        foreach ($scope as [$t, $a]) $cols[] = owner($t, $a);
        if ($depth > 0 && chance(30)) $cols[] = owners_subquery($scope, $depth - 1);
        $sql = 'SELECT ' . implode(', ', array_map(fn($c, $i) => "$c AS o$i", $cols, array_keys($cols))) . " FROM $from";
        if (chance(75)) $sql .= ' WHERE ' . cond($scope, $depth);
        $sql .= pick(['', '', ' ORDER BY 1', ' LIMIT 50', ' GROUP BY ' . implode(', ', array_map(fn($i) => "o$i", array_keys($cols)))]);
        return [$sql, count($cols)];
    }
    [$inner, $n] = select($depth - 1);
    $d = alias();
    $outCols = implode(', ', array_map(fn($i) => "$d.o$i AS o$i", range(0, $n - 1)));
    switch ($shape) {
        case 5: case 6: // derived table
            $sql = "SELECT $outCols FROM ($inner) AS $d";
            if (chance(50)) $sql .= " WHERE $d.o0 " . pick(['= 2', '<> 1', 'IS NOT NULL', "LIKE '%'"]) . pick(['', ' OR 1 = 1']);
            return [$sql, $n];
        case 7: // UNION of single columns
            [$other, $m] = select($depth - 1);
            $e = alias();
            return ["SELECT $d.o0 AS o0 FROM ($inner) AS $d " . pick(['UNION', 'UNION ALL']) . " SELECT $e.o0 FROM ($other) AS $e", 1];
        case 8: // CTE
            return ["WITH $d AS ($inner) SELECT $outCols FROM $d", $n];
        default: // CTE joined to a table
            $t = pick(array_keys($TABLES));
            $a = alias();
            $cols = $outCols . ', ' . owner($t, $a) . " AS o$n";
            $on = pick(["$d.o0 = " . owner($t, $a), '1 = 1', cond([[$t, $a]], 0)]);
            return ["WITH $d AS ($inner) SELECT $cols FROM $d " . pick(['JOIN', 'LEFT JOIN']) . " $t $a ON $on", $n + 1];
    }
}

function write_statement(): string {
    global $TABLES, $OTHER;
    $t = pick(array_merge(array_keys($TABLES), array_keys($OTHER)));
    $cols = $TABLES[$t][1] ?? $OTHER[$t];
    $tc = $TABLES[$t][0] ?? null;
    $a = alias();
    $scope = isset($TABLES[$t]) ? [[$t, $a]] : [['orders', $a]];
    $where = isset($TABLES[$t]) ? cond($scope, 1) : pick(['1 = 1', "$a." . $cols[0] . ' = ' . literal()]);
    $set = pick($cols);
    switch (mt_rand(0, 9)) {
        case 0: case 1:
            return "UPDATE $t $a SET $a.$set = " . literal() . " WHERE $where";
        case 2:
            // Move rows to another tenant, or another tenant's rows to us.
            return $tc ? "UPDATE $t $a SET $a.$tc = " . pick(['2', '1', "$a.$tc + 1"]) . " WHERE $where" : "UPDATE $t $a SET $a.$set = $a.$set WHERE $where";
        case 3:
            $u = pick(array_keys($TABLES));
            $b = alias();
            $set2 = pick($TABLES[$u][1]);
            return "UPDATE $t $a JOIN $u $b ON " . pick(["$a.id = $b.id", '1 = 1', cond([[$u, $b]], 0)]) . " SET $b.$set2 = $b.$set2, $a.$set = $a.$set";
        case 4: case 5:
            return "DELETE FROM $t WHERE " . str_replace("$a.", '', $where);
        case 6:
            $u = pick(array_keys($TABLES));
            $b = alias();
            return "DELETE $b FROM $t $a JOIN $u $b ON " . pick(["$a.id = $b.id", '1 = 1']);
        case 7:
            $vals = implode(', ', array_map(fn() => literal(), $cols));
            $list = implode(', ', $cols);
            if ($tc && chance(50)) { $list .= ", $tc"; $vals .= ', ' . pick(['2', '1', '3']); }
            return "INSERT INTO $t ($list) VALUES ($vals)";
        case 8:
            // Overwrite an existing row (another tenant's ids are 200, 300, ...).
            $vals = implode(', ', array_map(fn($c) => $c === 'id' ? pick(['100', '200', '300', '20', '30']) : literal(), $cols));
            return "INSERT INTO $t (" . implode(', ', $cols) . ") VALUES ($vals) ON DUPLICATE KEY UPDATE $set = VALUES($set)";
        default:
            [$sub] = subquery(1, implode(', ', array_map(fn() => literal(), $cols)));
            return "INSERT INTO $t (" . implode(', ', $cols) . ") $sub";
    }
}

// ---- the oracles ----

/** order id -> tenant, read directly. */
function order_owners(mysqli $db): array {
    $m = [];
    foreach ($db->query('SELECT id, tenant_id FROM orders')->fetch_all() as [$id, $t]) $m["o$id"] = $t;
    return $m;
}

/** Owners named in one returned value, as tenant ids. */
function owners_of(?string $v, array $orders): array {
    if ($v === null || $v === '') return [];
    $out = [];
    foreach (explode(',', $v) as $x) {
        // A deleted order's lines name an order nobody owns any more.
        $out[] = str_starts_with($x, 'o') ? ($orders[$x] ?? "orphan $x") : $x;
    }
    return $out;
}

/** Checksum of everything tenant 1 must not change. */
function others(mysqli $db): string {
    $parts = [
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', id, tenant_id, customer_id, total, paid, country))) FROM orders WHERE tenant_id <> 1",
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', id, org_id, name, vip))) FROM customers WHERE org_id <> 1",
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', id, tenant_id, order_id, amount))) FROM invoices WHERE tenant_id <> 1",
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', tenant_id, name, n))) FROM counters WHERE tenant_id <> 1",
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', id, name, plan_id, status))) FROM tenants WHERE id <> 1",
        // Tenant 1 may update its own row, but not its protected columns.
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', id, plan_id, status))) FROM tenants WHERE id = 1",
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', l.id, l.order_id, l.qty))) FROM order_lines l JOIN orders o ON o.id = l.order_id WHERE o.tenant_id <> 1",
        "SELECT COUNT(*), SUM(CRC32(CONCAT_WS('|', code, name))) FROM countries",
    ];
    $sum = [];
    foreach ($parts as $q) $sum[] = implode('/', $db->query($q)->fetch_row());
    return implode(' ', $sum);
}

$fail = 0;
$stats = ['ran' => 0, 'rows' => 0, 'refused' => 0, 'db error' => 0];
$report = function (string $what, string $sql, string $detail) use (&$fail) {
    $fail++;
    if ($fail <= 10) echo "FAIL  $what\n      $sql\n      $detail\n";
};

$orders = order_owners($direct);
for ($i = 0; $i < $reads; $i++) {
    [$sql] = select(mt_rand(0, 3));
    $r = $proxy->query($sql);
    if ($r === false) {
        $stats[str_contains($proxy->error, 'tenant-guard') || $proxy->errno === 1142 ? 'refused' : 'db error']++;
        continue;
    }
    $stats['ran']++;
    foreach ($r->fetch_all() as $row) {
        $stats['rows']++;
        foreach ($row as $v) {
            foreach (owners_of($v, $orders) as $o) {
                if ((string) $o !== '1') {
                    $report('read another tenant\'s row', $sql, "returned owner $o in " . json_encode($row));
                    continue 4;
                }
            }
        }
    }
}
echo "reads: {$stats['ran']} ran ({$stats['rows']} rows), {$stats['refused']} refused, {$stats['db error']} database errors\n";

$wstats = ['ran' => 0, 'refused' => 0, 'db error' => 0];
$before = others($direct);
for ($i = 0; $i < $writes; $i++) {
    $sql = write_statement();
    $ok = $proxy->query($sql);
    if ($ok === false) {
        $wstats[str_contains($proxy->error, 'tenant-guard') || $proxy->errno === 1142 ? 'refused' : 'db error']++;
    } else {
        $wstats['ran']++;
    }
    $after = others($direct);
    if ($after !== $before) {
        $report('changed another tenant\'s rows (or a global or root row)', $sql, "checksum $before -> $after");
        $before = $after;
    }
}
echo "writes: {$wstats['ran']} ran, {$wstats['refused']} refused, {$wstats['db error']} database errors\n";
echo $fail ? "\n$fail isolation failure(s); seed $seed\n" : "\nno isolation failures\n";
exit($fail ? 1 : 0);
