-- The sample app's schema: a project tracker shared by several companies.
CREATE DATABASE IF NOT EXISTS saas;
USE saas;
-- Root table: one row per tenant (a company).
CREATE TABLE tenants (id INT PRIMARY KEY, name VARCHAR(50) NOT NULL, plan VARCHAR(20) NOT NULL DEFAULT 'free');
-- Global: the same for every tenant.
CREATE TABLE plans (name VARCHAR(20) PRIMARY KEY, max_projects INT NOT NULL);
-- Tenant tables: each row carries tenant_id.
CREATE TABLE users (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT NOT NULL, email VARCHAR(80) NOT NULL UNIQUE,
  name VARCHAR(50) NOT NULL, KEY (tenant_id), FOREIGN KEY (tenant_id) REFERENCES tenants(id));
CREATE TABLE projects (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT NOT NULL, name VARCHAR(80) NOT NULL,
  KEY (tenant_id), FOREIGN KEY (tenant_id) REFERENCES tenants(id));
-- Derived: a task belongs to a project, and so to the project's tenant.
CREATE TABLE tasks (id INT PRIMARY KEY AUTO_INCREMENT, project_id INT NOT NULL, title VARCHAR(120) NOT NULL,
  done TINYINT NOT NULL DEFAULT 0, KEY (project_id), FOREIGN KEY (project_id) REFERENCES projects(id));

INSERT INTO plans VALUES ('free', 3), ('team', 50);
INSERT INTO tenants VALUES (1, 'Acme', 'team'), (2, 'Globex', 'free');
INSERT INTO users (tenant_id, email, name) VALUES (1, 'ada@acme.test', 'Ada'), (1, 'ben@acme.test', 'Ben'), (2, 'cy@globex.test', 'Cy');
INSERT INTO projects (id, tenant_id, name) VALUES (1, 1, 'Rocket'), (2, 1, 'Anvil'), (3, 2, 'Laser');
INSERT INTO tasks (project_id, title) VALUES (1, 'Order fuel'), (1, 'Paint fins'), (2, 'Find a cliff'), (3, 'Point at moon');

-- The proxy's login: data rights only.
CREATE USER IF NOT EXISTS 'tenant_guard'@'%' IDENTIFIED BY 'tg-sample-pw';
GRANT SELECT, INSERT, UPDATE, DELETE ON saas.* TO 'tenant_guard'@'%';
