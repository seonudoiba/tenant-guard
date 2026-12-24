-- Rails 8 ActiveRecord with mysql2/trilogy, as the log prints them.
SELECT `orders`.* FROM `orders` WHERE `orders`.`id` = 17 LIMIT 1;
SELECT 1 AS one FROM `orders` WHERE `orders`.`customer_id` = 5 LIMIT 1;
SELECT COUNT(*) FROM `orders` WHERE `orders`.`status` = 'paid';
SELECT `customers`.* FROM `customers` WHERE `customers`.`id` IN (5, 6);
SELECT `orders`.* FROM `orders` WHERE `orders`.`id` = 17 LIMIT 1 FOR UPDATE;
SELECT `orders`.* FROM `orders` ORDER BY `orders`.`id` ASC LIMIT 1000;
SELECT `orders`.* FROM `orders` INNER JOIN `customers` ON `customers`.`id` = `orders`.`customer_id` WHERE `customers`.`vip` = TRUE;
SELECT `orders`.`status`, COUNT(*) AS `count_all` FROM `orders` GROUP BY `orders`.`status`;
INSERT INTO `orders` (`customer_id`, `total`, `created_at`, `updated_at`) VALUES (5, 19.99, '2026-12-24 10:00:00.123456', '2026-12-24 10:00:00.123456');
INSERT INTO `orders` (`id`,`total`) VALUES (1, 10) ON DUPLICATE KEY UPDATE `total`=VALUES(`total`);
UPDATE `orders` SET `orders`.`status` = 'paid', `orders`.`updated_at` = '2026-12-24 10:00:00.123456' WHERE `orders`.`id` = 17;
UPDATE `orders` SET `orders`.`total` = COALESCE(`orders`.`total`, 0) + 1 WHERE `orders`.`id` = 17;
DELETE FROM `orders` WHERE `orders`.`id` = 17;
BEGIN;
SAVEPOINT active_record_1;
RELEASE SAVEPOINT active_record_1;
COMMIT;
-- Connection setup (Mysql2Adapter#configure_connection).
SET  @@SESSION.sql_mode = CONCAT(REPLACE(REPLACE(REPLACE(@@sql_mode, 'STRICT_TRANS_TABLES', ''), 'STRICT_ALL_TABLES', ''), 'TRADITIONAL', ''), ',NO_AUTO_VALUE_ON_ZERO'),  @@SESSION.sql_auto_is_null = 0, @@SESSION.wait_timeout = 2147483;
