-- Grouping and reports.
SELECT COUNT(*) FROM orders;
SELECT COUNT(DISTINCT customer_id) FROM orders;
SELECT status, COUNT(*), SUM(total), AVG(total), MIN(total), MAX(total) FROM orders GROUP BY status;
SELECT customer_id, SUM(total) AS spent FROM orders GROUP BY customer_id HAVING SUM(total) > 1000 ORDER BY spent DESC;
SELECT DATE(created_at) AS d, COUNT(*) FROM orders GROUP BY DATE(created_at) WITH ROLLUP;
SELECT YEAR(created_at), MONTH(created_at), SUM(total) FROM orders GROUP BY 1, 2 ORDER BY 1, 2;
SELECT customer_id, GROUP_CONCAT(id ORDER BY id SEPARATOR ',') FROM orders GROUP BY customer_id;
SELECT JSON_ARRAYAGG(id), JSON_OBJECTAGG(id, total) FROM orders;
SELECT c.country, COUNT(o.id) FROM customers c LEFT JOIN orders o ON o.customer_id = c.id GROUP BY c.country;
SELECT COUNT(*) FROM order_lines;
SELECT SUM(qty) FROM order_lines l JOIN orders o ON o.id = l.order_id WHERE o.status = 'paid';
