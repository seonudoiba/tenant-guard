-- MariaDB-only test schema, loaded after schema.sql when TG_BACKEND=mariadb.
USE app;
CREATE SEQUENCE IF NOT EXISTS order_seq START WITH 1000;
CREATE SEQUENCE IF NOT EXISTS unlisted_seq;
-- Per-tenant sequences (tenant_sequences = ["invoice_seq"]): tenants 1 and 2
-- have one, tenant 3 has none yet.
CREATE OR REPLACE SEQUENCE invoice_seq_1 START WITH 1001;
CREATE OR REPLACE SEQUENCE invoice_seq_2 START WITH 2001;
