-- MySQL and MariaDB syntax that other databases lack.
SELECT * FROM orders PARTITION (p2026);
SELECT HIGH_PRIORITY * FROM orders;
SELECT SQL_NO_CACHE * FROM orders;
SELECT SQL_BIG_RESULT status, COUNT(*) FROM orders GROUP BY status;
SELECT * FROM orders o IGNORE INDEX FOR ORDER BY (idx_created) ORDER BY o.created_at;
SELECT * FROM orders WHERE created_at > NOW() - INTERVAL 1 DAY;
SELECT * FROM orders WHERE created_at > DATE_SUB(NOW(), INTERVAL 7 DAY);
SELECT * FROM orders WHERE created_at > TIMESTAMP '2026-01-01 00:00:00';
SELECT CONVERT(note USING utf8mb4) FROM orders;
SELECT _utf8mb4'abc' COLLATE utf8mb4_bin;
SELECT * FROM customers WHERE name COLLATE utf8mb4_bin = 'Ada';
SELECT X'ff', B'101', 0x1F;
SELECT POSITION('a' IN name), TRIM(LEADING 'x' FROM name), SUBSTRING(name FROM 2 FOR 3) FROM customers;
SELECT * FROM customers WHERE name REGEXP '^A';
SELECT * FROM customers WHERE name RLIKE '^A';
SELECT * FROM products WHERE 3 MEMBER OF (attributes->'$.sizes');
SELECT JSON_VALUE(attributes, '$.weight' RETURNING DECIMAL(6,2)) FROM products;
SELECT * FROM products WHERE MATCH(name) AGAINST ('shoe' WITH QUERY EXPANSION);
SELECT * FROM products WHERE MATCH(name) AGAINST ('+red -blue' IN BOOLEAN MODE);
SELECT id DIV 2 FROM orders;
SELECT id XOR 1 FROM orders;
SELECT GET_FORMAT(DATE, 'ISO');
SELECT CURRENT_TIMESTAMP(6), LOCALTIME, UTC_TIMESTAMP();
SELECT * FROM orders ORDER BY id LIMIT 1 FOR UPDATE NOWAIT;
SELECT * FROM orders ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED;
SELECT * FROM orders o FOR UPDATE OF o;
SELECT @rank := @rank + 1 AS r, id FROM orders;
SELECT IF(total > 100, 'big', 'small') FROM orders;
VALUES ROW(1, 2), ROW(3, 4);
INSERT INTO orders (id, total) VALUES ROW(1, 10), ROW(2, 20);
INSERT LOW_PRIORITY INTO orders (customer_id) VALUES (5);
INSERT DELAYED INTO orders (customer_id) VALUES (5);
INSERT HIGH_PRIORITY INTO orders (customer_id) VALUES (5);
-- sqlparser reads LOW_PRIORITY and IGNORE here as the table name (and `orders`
-- as its alias), so these are refused as unknown_table: safe, but the reason is
-- wrong and UPDATE IGNORE is common. Upstream: no issue found (searched 2026-12-24).
UPDATE LOW_PRIORITY orders SET status = 'x' WHERE id = 1;
UPDATE IGNORE orders SET status = 'x' WHERE id = 1;
SELECT * FROM orders ORDER BY id OFFSET 10 ROWS FETCH FIRST 5 ROWS ONLY;
SELECT * FROM orders o WHERE o.id = 1 UNION SELECT * FROM orders o2 WHERE o2.id = 2 ORDER BY 1 LIMIT 1;
SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM orders;
SELECT /*!40001 SQL_NO_CACHE */ * FROM orders;
SELECT * FROM orders # trailing hash comment
WHERE id = 1;
