-- Plain reads of one table.
SELECT * FROM orders;
SELECT id, total FROM orders WHERE id = 17;
SELECT * FROM orders WHERE status = 'paid' AND total > 100 ORDER BY created_at DESC LIMIT 20;
SELECT * FROM orders WHERE id IN (1, 2, 3);
SELECT * FROM orders WHERE customer_id = 5 OR customer_id = 6;
SELECT * FROM orders WHERE note LIKE '%gift%';
SELECT * FROM orders WHERE created_at BETWEEN '2026-01-01' AND '2026-01-31';
SELECT * FROM orders WHERE shipped_at IS NULL;
SELECT DISTINCT status FROM orders;
SELECT * FROM orders LIMIT 10 OFFSET 40;
SELECT * FROM orders LIMIT 40, 10;
SELECT o.* FROM orders AS o WHERE o.total >= 50;
SELECT * FROM app.orders WHERE id = 3;
SELECT * FROM `orders` WHERE `id` = 3;
SELECT * FROM `app`.`orders` `o` WHERE `o`.`status` = 'open';
SELECT * FROM orders WHERE id = 3 FOR UPDATE;
SELECT * FROM orders WHERE id = 3 FOR SHARE;
SELECT * FROM orders WHERE id = ?;
SELECT * FROM orders WHERE customer_id = ? AND status IN (?, ?) LIMIT ?;
SELECT name FROM customers WHERE email = 'ada@example.com';
SELECT * FROM users WHERE LOWER(email) = LOWER('Ada@Example.com');
SELECT * FROM products WHERE JSON_EXTRACT(attributes, '$.color') = 'red';
SELECT * FROM products WHERE attributes->>'$.size' = 'L';
SELECT * FROM products WHERE MATCH(name, description) AGAINST ('red shoes' IN NATURAL LANGUAGE MODE);
SELECT id, CASE WHEN total > 100 THEN 'big' ELSE 'small' END AS size FROM orders;
SELECT id, IFNULL(note, '') AS note, COALESCE(shipped_at, created_at) AS t FROM orders;
SELECT SQL_CALC_FOUND_ROWS * FROM orders LIMIT 10;
SELECT * FROM orders WHERE tenant_id = 42;
SELECT * FROM orders WHERE tenant_id = 7;
-- Tables that need no tenant filter.
SELECT * FROM countries ORDER BY name;
SELECT code, rate FROM currencies WHERE code = 'EUR';
SELECT * FROM plans;
SELECT payload FROM sessions WHERE id = 'k1d9c';
-- The root table: only the tenant's own row.
SELECT * FROM tenants;
SELECT name, plan_id FROM tenants WHERE id = 42;
-- Session and server information.
SELECT 1;
SELECT NOW(), CURRENT_DATE, UUID();
SELECT @@version, @@session.transaction_isolation;
SELECT DATABASE(), CONNECTION_ID(), LAST_INSERT_ID();
SELECT FOUND_ROWS();
