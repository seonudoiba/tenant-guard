<?php
require __DIR__ . '/check.php';
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$db = mysqli_init();
$db->ssl_set(null, null, env('TG_CA'), null, null);
$db->options(MYSQLI_OPT_SSL_VERIFY_SERVER_CERT, true);
$one = fn(string $sql) => $db->query($sql)->fetch_row()[0];
$count = function (mysqli_stmt $st, int $id): int { $st->bind_param('i', $id); $st->execute(); return (int) $st->get_result()->fetch_row()[0]; };

check('connect', function () use ($db, $one) {
    $db->real_connect(env('TG_HOST'), env('TG_USER'), env('TG_PASSWORD'), 'app', (int) env('TG_PORT'), null, MYSQLI_CLIENT_SSL);
    return eq($one('SELECT 1'), 1);
});
check('unbound', fn() => refused(fn() => $one('SELECT COUNT(*) FROM orders'), 'bad_bind'));
check('bind', function () use ($db, $one) { $db->query("SET @__tenant = '" . env('TG_T1') . "'"); return eq($one('SELECT COUNT(*) FROM orders'), 2); });
$st = null;
check('prepared', function () use ($db, &$st, $count) {
    $st = $db->prepare('SELECT COUNT(*) FROM orders WHERE id = ?');
    return $count($st, 200) === 0 ? eq($count($st, 100), 1) : 'saw tenant 2\'s order';
});
check('insert', function () use ($db, $one) {
    $ins = $db->prepare('INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)');
    $c = 10; $t = '12.34'; $k = 'NG';
    $ins->bind_param('iss', $c, $t, $k); $ins->execute();
    if (($n = $one('SELECT COUNT(*) FROM orders')) != 3) return "count $n after insert";
    $db->query('DELETE FROM orders WHERE total = 12.34');
    return eq($db->affected_rows, 1);
});
check('refused', fn() => refused(fn() => $db->query('SELECT * FROM platform_users'), 'deny_table'));
check('after_error', fn() => eq($one('SELECT 1'), 1));
check('switch', function () use ($db, $one, &$st, $count) {
    $db->query("SET @__tenant = '" . env('TG_T2') . "'");
    if (($n = $one('SELECT COUNT(*) FROM orders')) != 1) return "count $n";
    return eq($count($st, 200), 1);
});
check('transaction', function () use ($db) {
    $db->begin_transaction();
    $db->query('UPDATE orders SET paid = 1 WHERE id = 100');
    $n = $db->affected_rows;
    $db->rollback();
    return eq($n, 0);
});
exit($failures ? 1 : 0);
