<?php
// Latency of the same statements sent directly to the database and through
// tenant-guard. With TG_BACKEND=mariadb it adds a per-tenant sequence.
// Usage: php bench.php <iterations> <label>=<port>:<user>:<password>:<token or -> ...
// The first target is the baseline. Each iteration runs the statement once on
// every target in turn, so noise on the machine falls on all of them alike.
// Through the proxy (a token is given) statements rely on it for the tenant
// filter; directly ("-"), they carry the filter themselves, as an app without
// the proxy would. Prints JSON: statement => label => {p50, p90, p99, added_p50, added_p90}
// in µs, where "added" is the per-iteration difference from the baseline.
mysqli_report(MYSQLI_REPORT_STRICT | MYSQLI_REPORT_ERROR);
$n = (int) $argv[1];

$targets = [];
foreach (array_slice($argv, 2) as $spec) {
    [$label, $rest] = explode('=', $spec, 2);
    [$port, $user, $pass, $token] = explode(':', $rest, 4);
    $proxy = $token !== '-';
    $db = mysqli_init();
    $db->real_connect('127.0.0.1', $user, $pass, 'app', (int) $port);
    if ($proxy) {
        $db->query("SET @__tenant = '$token'");
    }
    $t = fn(string $col) => $proxy ? '' : " AND $col = 1";
    $stmt = $db->prepare('SELECT id, total FROM orders WHERE id = ?' . $t('tenant_id'));
    $targets[$label] = [
        'SELECT 1 (no table)' => fn($i) => $db->query('SELECT 1')->fetch_all(),
        'point select' => fn($i) => $db->query('SELECT id, total FROM orders WHERE id = ' . (1000 + $i % 500) . $t('tenant_id'))->fetch_all(),
        'prepared select' => function ($i) use ($stmt) {
            $id = 1000 + $i % 500;
            $stmt->bind_param('i', $id);
            $stmt->execute();
            return $stmt->get_result()->fetch_all();
        },
        'join, 20 rows' => fn($i) => $db->query(
            'SELECT o.id, c.name, o.total FROM orders o JOIN customers c ON c.id = o.customer_id'
            . ' WHERE o.paid = 0 AND o.country IN (\'NG\', \'GH\') AND o.total > ' . ($i % 10)
            . $t('o.tenant_id') . $t('c.org_id') . ' ORDER BY o.id DESC LIMIT 20'
        )->fetch_all(),
        'derived table' => fn($i) => $db->query(
            'SELECT l.id, l.qty FROM order_lines l WHERE l.order_id = ' . (1000 + $i % 500)
            . ($proxy ? '' : ' AND EXISTS (SELECT 1 FROM orders p WHERE p.id = l.order_id AND p.tenant_id = 1)')
        )->fetch_all(),
        'update one row' => fn($i) => $db->query('UPDATE orders SET paid = 0 WHERE id = ' . (1000 + $i % 500) . $t('tenant_id')),
    ];
    // A per-tenant counter in a table, as on MySQL, which has no sequences: two
    // round trips, the UPDATE filtered to the tenant like any other.
    $targets[$label]['counter, 2 stmts'] = function ($i) use ($db, $t) {
        $db->query("UPDATE counters SET n = LAST_INSERT_ID(n + 1) WHERE name = 'invoice'" . $t('tenant_id'));
        return $db->query('SELECT LAST_INSERT_ID()')->fetch_all();
    };
    if (getenv('TG_BACKEND') === 'mariadb') {
        // Through the proxy, invoice_seq is renamed to tenant 1's invoice_seq_1.
        $seq = $proxy ? 'invoice_seq' : 'invoice_seq_1';
        $targets[$label]['per-tenant NEXTVAL'] = fn($i) => $db->query("SELECT NEXTVAL($seq)")->fetch_all();
    }
}

$labels = array_keys($targets);
$base = $labels[0];
$pct = function (array $v, float $q): float {
    sort($v);
    return round($v[(int) round((count($v) - 1) * $q)], 1);
};
$out = [];
foreach (array_keys($targets[$base]) as $case) {
    foreach ($labels as $l) {
        for ($i = 0; $i < 200; $i++) { $targets[$l][$case]($i); }   // warm up, fill the cache
    }
    $times = array_fill_keys($labels, []);
    for ($i = 0; $i < $n; $i++) {
        foreach ($labels as $l) {
            $start = hrtime(true);
            $targets[$l][$case]($i);
            $times[$l][] = (hrtime(true) - $start) / 1000;
        }
    }
    foreach ($labels as $l) {
        $diff = array_map(fn($a, $b) => $a - $b, $times[$l], $times[$base]);
        $out[$case][$l] = [
            'p50' => $pct($times[$l], 0.5), 'p90' => $pct($times[$l], 0.9), 'p99' => $pct($times[$l], 0.99),
            'added_p50' => $pct($diff, 0.5), 'added_p90' => $pct($diff, 0.9),
        ];
    }
}
echo json_encode($out), "\n";
