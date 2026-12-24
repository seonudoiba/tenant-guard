-- Inserts into tenant tables get the tenant id; a different one is refused.
INSERT INTO orders (customer_id, total) VALUES (5, 19.99);
INSERT INTO orders (customer_id, total) VALUES (5, 19.99), (6, 5.00), (7, 12.50);
INSERT INTO orders (customer_id, total, tenant_id) VALUES (5, 19.99, 42);
INSERT INTO orders (customer_id, total, tenant_id) VALUES (5, 19.99, 7);
INSERT INTO orders (customer_id, total) VALUES (?, ?);
INSERT INTO orders (customer_id, total, tenant_id) VALUES (?, ?, ?);
INSERT INTO orders SET customer_id = 5, total = 19.99;
INSERT INTO orders VALUES (1, 5, 19.99);
INSERT IGNORE INTO orders (id, customer_id) VALUES (1, 5);
INSERT INTO orders (id, total) VALUES (1, 10) ON DUPLICATE KEY UPDATE total = VALUES(total);
INSERT INTO orders (id, total) VALUES (1, 10) AS new ON DUPLICATE KEY UPDATE total = new.total;
INSERT INTO orders (id, total) VALUES (1, 10) ON DUPLICATE KEY UPDATE tenant_id = 7;
REPLACE INTO orders (id, customer_id, total) VALUES (1, 5, 10);
INSERT INTO invoices (order_id, number) SELECT id, CONCAT('INV-', id) FROM orders WHERE status = 'paid';
INSERT INTO audit_events (kind, detail) VALUES ('login', JSON_OBJECT('ip', '10.0.0.1'));
INSERT INTO `app`.`orders` (`customer_id`, `total`) VALUES (5, 1);
-- Other kinds.
INSERT INTO sessions (id, payload, last_activity) VALUES ('k1d9c', 'x', 1766500000);
INSERT INTO jobs (queue, payload, attempts) VALUES ('default', '{}', 0);
INSERT INTO countries (code, name) VALUES ('XX', 'Nowhere');
INSERT INTO tenants (name) VALUES ('evil');
INSERT INTO order_lines (order_id, qty) VALUES (17, 2);
INSERT INTO platform_users (email) VALUES ('me@example.com');
