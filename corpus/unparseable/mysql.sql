-- Statements sqlparser 0.64 (MySqlDialect) cannot read. In enforce mode the
-- proxy refuses them as `unparseable`; in observe mode they pass and are logged.
-- The corpus test fails when one starts parsing, so it can move to its folder.
-- Upstream: https://github.com/apache/datafusion-sqlparser-rs

-- Shared row lock, the pre-8.0 spelling of FOR SHARE. Older ORMs and Laravel's
-- sharedLock() on MySQL 5.7 grammars send it. FOR SHARE parses.
-- Upstream: no issue found (searched 2026-12-24).
SELECT * FROM orders WHERE id = 3 LOCK IN SHARE MODE;

-- Multi-table UPDATE with comma-separated tables. The JOIN form parses.
-- Upstream: no issue found (searched 2026-12-24).
UPDATE orders o, customers c SET o.country = c.country WHERE c.id = o.customer_id;

-- Compound interval units (YEAR_MONTH, DAY_HOUR, ...) in EXTRACT and INTERVAL.
-- Upstream: https://github.com/apache/datafusion-sqlparser-rs/issues/2693 (open).
SELECT EXTRACT(YEAR_MONTH FROM created_at) FROM orders;

-- A character set on the CAST target type.
-- Upstream: no issue found (searched 2026-12-24).
SELECT CAST(note AS CHAR CHARACTER SET utf8mb4) FROM orders;

-- SOUNDS LIKE.
-- Upstream: no issue found (searched 2026-12-24).
SELECT * FROM customers WHERE name SOUNDS LIKE 'Ada';

-- MOD as an infix operator in a select list: `id MOD` is read as `id AS MOD`.
-- `%` and MOD(id, 2) parse.
-- Upstream: no issue found (searched 2026-12-24).
SELECT id MOD 2 FROM orders;

-- SELECT ... INTO a user variable at the end of the statement (refused in tenant
-- sessions anyway, as INTO is).
-- Upstream: no issue found (searched 2026-12-24).
SELECT * FROM orders WHERE id = 1 INTO @x;

-- MySQL 8.0's TABLE statement.
-- Upstream: no issue found (searched 2026-12-24).
TABLE orders;

-- DELETE modifiers after LOW_PRIORITY (QUICK, IGNORE).
-- Upstream: no issue found (searched 2026-12-24).
DELETE LOW_PRIORITY QUICK IGNORE FROM orders WHERE id = 1;

-- MariaDB's LIMIT ROWS EXAMINED.
-- Upstream: no issue found (searched 2026-12-24).
SELECT * FROM orders WHERE id = 1 LIMIT ROWS EXAMINED 1000;

-- MariaDB system-versioned tables.
-- Upstream: related open PR https://github.com/apache/datafusion-sqlparser-rs/pull/3158
-- (table version qualifiers, Generic dialect only).
SELECT * FROM orders FOR SYSTEM_TIME AS OF TIMESTAMP '2026-01-01 00:00:00';
