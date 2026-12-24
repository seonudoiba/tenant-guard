-- Updates are filtered; moving rows to another tenant is refused.
UPDATE orders SET status = 'paid' WHERE id = 17;
UPDATE orders SET total = total * 1.1 WHERE status = 'open';
UPDATE orders SET status = ? WHERE id = ?;
UPDATE orders o SET o.status = 'void' WHERE o.created_at < '2025-01-01' ORDER BY o.id LIMIT 100;
UPDATE orders o JOIN customers c ON c.id = o.customer_id SET o.status = 'vip' WHERE c.vip = 1;
UPDATE orders SET customer_id = (SELECT id FROM customers WHERE email = 'ada@example.com') WHERE id = 3;
UPDATE orders SET tenant_id = 7 WHERE id = 3;
UPDATE orders SET tenant_id = 42 WHERE id = 3;
UPDATE `orders` SET `status` = 'open', `updated_at` = NOW() WHERE `id` = 3;
UPDATE order_lines SET qty = 3 WHERE id = 9;
UPDATE order_lines SET order_id = 18 WHERE id = 9;
UPDATE tenants SET name = 'Acme Ltd' WHERE id = 42;
UPDATE tenants SET plan_id = 1;
UPDATE sessions SET payload = 'y' WHERE id = 'k1d9c';
UPDATE plans SET price = 0;
