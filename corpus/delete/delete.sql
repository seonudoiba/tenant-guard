-- Deletes are filtered in every tenant table they touch.
DELETE FROM orders WHERE id = 17;
DELETE FROM orders WHERE status = 'void' ORDER BY created_at LIMIT 100;
DELETE FROM orders WHERE id = ?;
DELETE o FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.blocked = 1;
DELETE o, l FROM orders o JOIN order_lines l ON l.order_id = o.id WHERE o.status = 'void';
DELETE FROM orders USING orders JOIN customers ON customers.id = orders.customer_id WHERE customers.blocked = 1;
DELETE FROM order_lines WHERE qty = 0;
DELETE FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE blocked = 1);
DELETE FROM sessions WHERE last_activity < 1766400000;
DELETE FROM cache WHERE expiration < 1766400000;
DELETE FROM tenants WHERE id = 42;
DELETE FROM countries;
TRUNCATE TABLE orders;
