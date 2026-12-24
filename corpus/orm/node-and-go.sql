-- Sequelize 6.
SELECT `id`, `total`, `createdAt`, `updatedAt` FROM `orders` AS `Order` WHERE `Order`.`id` = 17;
SELECT count(*) AS `count` FROM `orders` AS `Order`;
INSERT INTO `orders` (`id`,`total`,`createdAt`,`updatedAt`) VALUES (DEFAULT,?,?,?);
UPDATE `orders` SET `status`=?,`updatedAt`=? WHERE `id` = ?;
-- TypeORM 0.3.
SELECT `Order`.`id` AS `Order_id`, `Order`.`total` AS `Order_total` FROM `orders` `Order` WHERE ((`Order`.`id` = ?)) LIMIT 1;
SELECT DISTINCT `distinctAlias`.`Order_id` AS `ids_Order_id` FROM (SELECT `Order`.`id` AS `Order_id` FROM `orders` `Order`) `distinctAlias` ORDER BY `Order_id` ASC LIMIT 10;
-- Prisma 6.
SELECT `app`.`orders`.`id`, `app`.`orders`.`total` FROM `app`.`orders` WHERE (`app`.`orders`.`id` = ? AND 1=1) LIMIT ? OFFSET ?;
SELECT COUNT(*) AS `_count._all` FROM (SELECT `app`.`orders`.`id` FROM `app`.`orders` WHERE 1=1) AS `sub`;
INSERT INTO `app`.`orders` (`customer_id`,`total`) VALUES (?,?);
-- GORM 1.25 (soft deletes on).
SELECT * FROM `orders` WHERE `orders`.`id` = 17 AND `orders`.`deleted_at` IS NULL ORDER BY `orders`.`id` LIMIT 1;
INSERT INTO `orders` (`created_at`,`updated_at`,`deleted_at`,`customer_id`,`total`) VALUES ('2026-12-24 10:00:00.123','2026-12-24 10:00:00.123',NULL,5,19.99);
UPDATE `orders` SET `status`='paid',`updated_at`='2026-12-24 10:00:00.123' WHERE `orders`.`deleted_at` IS NULL AND `id` = 17;
UPDATE `orders` SET `deleted_at`='2026-12-24 10:00:00.123' WHERE `orders`.`id` = 17 AND `orders`.`deleted_at` IS NULL;
-- Schema introspection some tools run at startup.
SHOW FULL TABLES WHERE table_type = 'BASE TABLE';
SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE();
SHOW VARIABLES LIKE 'version';
