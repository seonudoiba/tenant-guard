-- Doctrine ORM 3 (Symfony), as the profiler shows them.
SELECT t0.id AS id_1, t0.total AS total_2, t0.customer_id AS customer_id_3 FROM orders t0 WHERE t0.id = ?;
SELECT o0_.id AS id_0, o0_.total AS total_1 FROM orders o0_ INNER JOIN customers c1_ ON o0_.customer_id = c1_.id WHERE c1_.vip = ? LIMIT 10;
SELECT DISTINCT id_0 FROM (SELECT o0_.id AS id_0, o0_.total AS total_1 FROM orders o0_) dctrn_result LIMIT 10;
SELECT count(DISTINCT o0_.id) AS sclr_0 FROM orders o0_;
INSERT INTO orders (customer_id, total) VALUES (?, ?);
UPDATE orders SET status = ? WHERE id = ?;
DELETE FROM orders WHERE id = ?;
