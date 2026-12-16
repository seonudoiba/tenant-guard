-- MariaDB-only test schema, loaded after schema.sql when TG_BACKEND=mariadb.
USE app;
CREATE SEQUENCE IF NOT EXISTS order_seq START WITH 1000;
CREATE SEQUENCE IF NOT EXISTS unlisted_seq;
