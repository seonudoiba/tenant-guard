-- Recreated on every run, so a change here reaches an existing container.
DROP DATABASE IF EXISTS app;
CREATE DATABASE app;
USE app;
CREATE TABLE tenants (id INT PRIMARY KEY, name VARCHAR(50), plan_id INT, status VARCHAR(10));
CREATE TABLE customers (id INT PRIMARY KEY, org_id INT NOT NULL, name VARCHAR(50), vip TINYINT DEFAULT 0, KEY(org_id),
  FOREIGN KEY (org_id) REFERENCES tenants(id));
CREATE TABLE orders (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT NOT NULL, customer_id INT, total DECIMAL(10,2), paid TINYINT DEFAULT 0, country CHAR(2), KEY(tenant_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id));
CREATE TABLE order_lines (id INT PRIMARY KEY AUTO_INCREMENT, order_id INT NOT NULL, qty INT, KEY(order_id));
CREATE TABLE invoices (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT NOT NULL, order_id INT, amount DECIMAL(10,2),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id));
-- Per-tenant counters, the MySQL stand-in for a sequence (bench.php):
-- UPDATE counters SET n = LAST_INSERT_ID(n + 1) WHERE name = 'invoice'.
CREATE TABLE counters (tenant_id INT NOT NULL, name VARCHAR(30) NOT NULL, n BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, name), FOREIGN KEY (tenant_id) REFERENCES tenants(id));
CREATE TABLE countries (code CHAR(2) PRIMARY KEY, name VARCHAR(50));
CREATE TABLE sessions (id VARCHAR(40) PRIMARY KEY, payload TEXT);
CREATE TABLE platform_users (id INT PRIMARY KEY, email VARCHAR(80));
INSERT INTO countries VALUES ('NG','Nigeria'),('GH','Ghana'),('KE','Kenya');
INSERT INTO platform_users VALUES (1,'root@platform');
CREATE USER IF NOT EXISTS 'tenant_guard'@'%' IDENTIFIED BY 'tg-backend-test';
GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'tenant_guard'@'%';
-- A second application's database, for per-database modes (modes.mjs adds it
-- to the config for its own run).
DROP DATABASE IF EXISTS app2;
CREATE DATABASE app2;
CREATE TABLE app2.notes (id INT PRIMARY KEY, tenant_id INT NOT NULL, body VARCHAR(50), KEY(tenant_id));
INSERT INTO app2.notes VALUES (1,1,'a'),(2,1,'b'),(3,2,'c');
GRANT SELECT, INSERT, UPDATE, DELETE ON app2.* TO 'tenant_guard'@'%';
