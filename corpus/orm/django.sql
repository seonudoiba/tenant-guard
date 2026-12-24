-- Django 5 ORM on MySQL, as connection.queries shows them.
SELECT `orders`.`id`, `orders`.`tenant_id`, `orders`.`customer_id`, `orders`.`total` FROM `orders` WHERE `orders`.`id` = 17 LIMIT 21;
SELECT COUNT(*) AS `__count` FROM `orders`;
SELECT 1 AS `a` FROM `orders` WHERE `orders`.`status` = 'paid' LIMIT 1;
SELECT `orders`.`id`, `customers`.`id`, `customers`.`name` FROM `orders` INNER JOIN `customers` ON (`orders`.`customer_id` = `customers`.`id`) WHERE `orders`.`status` = 'paid';
SELECT `orders`.`id` FROM `orders` WHERE `orders`.`id` = 17 LIMIT 21 FOR UPDATE;
SELECT `customers`.`id`, COUNT(`orders`.`id`) AS `n` FROM `customers` LEFT OUTER JOIN `orders` ON (`customers`.`id` = `orders`.`customer_id`) GROUP BY `customers`.`id` ORDER BY NULL;
SELECT `customers`.`id` FROM `customers` WHERE EXISTS(SELECT 1 AS `a` FROM `orders` U0 WHERE U0.`customer_id` = (`customers`.`id`) LIMIT 1);
SELECT `orders`.`id` FROM `orders` WHERE `orders`.`customer_id` IN (SELECT U0.`id` FROM `customers` U0 WHERE U0.`vip`);
SELECT `orders`.`id` FROM `orders` WHERE `orders`.`customer_id` IN (5, 6) ORDER BY `orders`.`id` ASC;
INSERT INTO `orders` (`customer_id`, `total`) VALUES (5, 19.99);
INSERT INTO `orders` (`customer_id`, `total`) VALUES (5, 1.00), (6, 2.00);
INSERT INTO `orders` (`id`, `total`) VALUES (1, 10.00) ON DUPLICATE KEY UPDATE `total` = VALUES(`total`);
UPDATE `orders` SET `status` = 'paid' WHERE `orders`.`id` = 17;
DELETE FROM `orders` WHERE `orders`.`id` IN (17, 18);
SAVEPOINT `s140_x1`;
RELEASE SAVEPOINT `s140_x1`;
ROLLBACK TO SAVEPOINT `s140_x1`;
-- Framework tables.
SELECT `django_session`.`session_key`, `django_session`.`session_data`, `django_session`.`expire_date` FROM `django_session` WHERE (`django_session`.`expire_date` > '2026-12-24 10:00:00.000000' AND `django_session`.`session_key` = 'abc') LIMIT 21;
SELECT `django_migrations`.`id`, `django_migrations`.`app`, `django_migrations`.`name` FROM `django_migrations`;
-- Connection setup.
SELECT @@SQL_AUTO_IS_NULL;
SELECT VERSION();
SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;
