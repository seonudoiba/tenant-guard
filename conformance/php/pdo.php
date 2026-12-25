<?php
require __DIR__ . '/check.php';
$db = null;
$one = fn(string $sql) => $db->query($sql)->fetchColumn();
$count = function (PDOStatement $st, int $id): int { $st->execute([$id]); return (int) $st->fetchColumn(); };

check('connect', function () use (&$db, &$one) {
    $db = new PDO(sprintf('mysql:host=%s;port=%s;dbname=app', env('TG_HOST'), env('TG_PORT')), env('TG_USER'), env('TG_PASSWORD'), [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::MYSQL_ATTR_SSL_CA => env('TG_CA'),
        PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
    ]);
    $one = fn(string $sql) => $db->query($sql)->fetchColumn();
    return eq($one('SELECT 1'), 1);
});
check('unbound', fn() => refused(fn() => $one('SELECT COUNT(*) FROM orders'), 'bad_bind'));
check('bind', function () use (&$db, &$one) { $db->exec("SET @__tenant = '" . env('TG_T1') . "'"); return eq($one('SELECT COUNT(*) FROM orders'), 2); });
$st = null;
check('prepared', function () use (&$db, &$st, $count) {
    $st = $db->prepare('SELECT COUNT(*) FROM orders WHERE id = ?');
    return $count($st, 200) === 0 ? eq($count($st, 100), 1) : 'saw tenant 2\'s order';
});
check('insert', function () use (&$db, &$one) {
    $db->prepare('INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)')->execute([10, '12.34', 'NG']);
    if (($n = $one('SELECT COUNT(*) FROM orders')) != 3) return "count $n after insert";
    return eq($db->exec('DELETE FROM orders WHERE total = 12.34'), 1);
});
check('refused', fn() => refused(fn() => $db->query('SELECT * FROM platform_users'), 'deny_table'));
check('after_error', fn() => eq($one('SELECT 1'), 1));
check('switch', function () use (&$db, &$one, &$st, $count) {
    $db->exec("SET @__tenant = '" . env('TG_T2') . "'");
    if (($n = $one('SELECT COUNT(*) FROM orders')) != 1) return "count $n";
    return eq($count($st, 200), 1);
});
check('transaction', function () use (&$db) {
    $db->beginTransaction();
    $n = $db->exec('UPDATE orders SET paid = 1 WHERE id = 100');
    $db->rollBack();
    return eq($n, 0);
});
exit($failures ? 1 : 0);
