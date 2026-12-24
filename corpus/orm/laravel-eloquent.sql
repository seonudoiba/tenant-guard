-- Laravel 11 Eloquent and the query builder (MySQL grammar), as DB::listen prints them.
select * from `orders` where `orders`.`id` = ? limit 1;
select * from `orders` where `status` = ? and `orders`.`deleted_at` is null;
select count(*) as aggregate from `orders` where `status` = ?;
select exists(select * from `orders` where `customer_id` = ?) as `exists`;
select * from `orders` limit 15 offset 0;
select * from `customers` where `customers`.`id` in (5, 6, 7);
select * from `customers` where exists (select * from `orders` where `customers`.`id` = `orders`.`customer_id` and `status` = ?);
select `customers`.*, (select count(*) from `orders` where `customers`.`id` = `orders`.`customer_id`) as `orders_count` from `customers`;
select * from `orders` where `id` > ? order by `id` asc limit 1000;
select * from `orders` where `orders`.`id` = ? limit 1 for update;
select * from `products` where json_unquote(json_extract(`attributes`, '$."color"')) = ?;
select * from `orders` where date(`created_at`) = ?;
select `order_lines`.*, `orders`.`customer_id` as `laravel_through_key` from `order_lines` inner join `orders` on `orders`.`id` = `order_lines`.`order_id` where `orders`.`customer_id` = ?;
insert into `orders` (`customer_id`, `total`, `updated_at`, `created_at`) values (?, ?, ?, ?);
insert into `orders` (`id`, `total`) values (?, ?) on duplicate key update `total` = values(`total`);
update `orders` set `status` = ?, `orders`.`updated_at` = ? where `id` = ?;
update `orders` set `deleted_at` = ?, `orders`.`updated_at` = ? where `id` = ? and `orders`.`deleted_at` is null;
delete from `orders` where `id` = ?;
-- Framework tables: sessions, cache, queue, migrations.
select * from `sessions` where `id` = ? limit 1;
insert into `sessions` (`payload`, `last_activity`, `user_id`, `ip_address`, `user_agent`, `id`) values (?, ?, ?, ?, ?, ?);
select * from `cache` where `key` in (?);
insert into `cache` (`key`, `value`, `expiration`) values (?, ?, ?) on duplicate key update `value` = values(`value`), `expiration` = values(`expiration`);
select * from `jobs` where `queue` = ? and ((`reserved_at` is null and `available_at` <= ?) or (`reserved_at` <= ?)) order by `id` asc limit 1 for update skip locked;
update `jobs` set `reserved_at` = ?, `attempts` = ? where `id` = ?;
insert into `failed_jobs` (`uuid`, `connection`, `queue`, `payload`, `exception`, `failed_at`) values (?, ?, ?, ?, ?, ?);
select `migration` from `migrations` order by `batch` asc, `migration` asc;
-- Connection setup (MySqlConnector).
set names 'utf8mb4' collate 'utf8mb4_unicode_ci';
set session sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';
