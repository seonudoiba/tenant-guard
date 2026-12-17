USE app;
-- Rows that point to tenants go first (foreign keys).
DELETE FROM counters; DELETE FROM order_lines; DELETE FROM invoices; DELETE FROM orders; DELETE FROM customers; DELETE FROM sessions; DELETE FROM tenants;
INSERT INTO tenants VALUES (1,'Alpha',1,'active'),(2,'Beta',1,'active'),(3,'Gamma',2,'active');
INSERT INTO customers VALUES (10,1,'Ada',1),(11,1,'Ben',0),(20,2,'Cy',1),(30,3,'Dee',0);
INSERT INTO orders (id,tenant_id,customer_id,total,country) VALUES (100,1,10,50,'NG'),(101,1,11,20,'NG'),(200,2,20,99,'GH'),(300,3,30,7,'KE');
INSERT INTO order_lines (order_id,qty) VALUES (100,1),(100,2),(101,1),(200,5),(300,1);
INSERT INTO invoices (tenant_id,order_id,amount) VALUES (1,100,50),(2,200,99),(3,300,7);
INSERT INTO counters VALUES (1,'invoice',0),(2,'invoice',0),(3,'invoice',0);
