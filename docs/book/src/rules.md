# Rewriting and refusal rules

This page shows what happens to each kind of statement in a session bound to
tenant 42. Every example is taken from the rewriter's snapshot tests
(`crates/tg-sql/tests/snapshots`). The registry in those examples is:

- `orders`, `invoices`: tenant tables, on `tenant_id`;
- `customers`: a tenant table, on `org_id` (a column override);
- `order_lines`: derived from `orders`;
- `tenants`: the root table, with `plan_id` protected;
- `countries`: global;
- `sessions`: shared;
- `platform_users`: deny.

## Reads

A tenant condition is added for every tenant, derived and root table, wherever
it appears.

| The application sends | The database receives |
|---|---|
| `SELECT * FROM orders o JOIN customers c ON c.id = o.customer_id` | `… WHERE o.tenant_id = 42 AND c.org_id = 42` |
| `SELECT * FROM orders o LEFT JOIN customers c ON c.id = o.customer_id` | `… LEFT JOIN customers c ON (c.id = o.customer_id) AND c.org_id = 42 WHERE o.tenant_id = 42` |
| `SELECT * FROM orders o JOIN countries k ON k.code = o.country` | `… WHERE o.tenant_id = 42`: global tables aren't filtered |
| `SELECT * FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE vip = 1)` | the subquery gets `AND customers.org_id = 42`, the outer query `AND orders.tenant_id = 42` |
| `WITH recent AS (SELECT * FROM orders WHERE created > '2026-01-01') SELECT * FROM recent` | the CTE gets `AND orders.tenant_id = 42` |
| `SELECT * FROM order_lines WHERE qty > 1` | `… WHERE (qty > 1) AND EXISTS (SELECT 1 FROM orders AS __tg_p1 WHERE (__tg_p1.id = order_lines.order_id) AND __tg_p1.tenant_id = 42)` |
| `SELECT * FROM tenants` | `… WHERE tenants.id = 42` |

**Outer joins.** On the outer side of a join, the condition goes into the `ON`
clause, not the `WHERE` clause, so a `LEFT JOIN` still returns its unmatched
rows.

**Everywhere a table can appear.** These are covered too:
- subqueries in `SELECT`, `WHERE`, `HAVING` and `SET @v = (…)`;
- derived tables in `FROM`;
- `EXISTS`;
- every branch of a `UNION`;
- recursive CTEs.

## Inserts

| The application sends | Result |
|---|---|
| `INSERT INTO customers (name) VALUES ('Ada')` | `INSERT INTO customers (name, org_id) VALUES ('Ada', 42)` |
| `INSERT INTO orders (id, tenant_id) VALUES (1, 42)` | Passes unchanged |
| `INSERT INTO orders (id, tenant_id) VALUES (1, 9)` | Refused: `tenant_mismatch` |
| `INSERT INTO orders (id, tenant_id) VALUES (?, ?)` | Prepared as is; the second parameter must be 42 at every execution |
| `INSERT INTO orders VALUES (1, 42)` | Refused: `insert_without_columns` |
| `INSERT INTO orders (id, total) SELECT id, total FROM invoices` | `… SELECT id, total, 42 FROM invoices WHERE invoices.tenant_id = 42` |
| `INSERT … ON DUPLICATE KEY UPDATE total = total + 1` | The update becomes `total = IF(orders.tenant_id = 42, total + 1, total)`, so a conflict with another tenant's row changes nothing |
| `INSERT … ON DUPLICATE KEY UPDATE tenant_id = 9` | Refused: `tenant_mismatch` |
| `REPLACE INTO orders …` | Refused: `replace_into_tenant`. REPLACE can delete another tenant's row on a key conflict; use `INSERT … ON DUPLICATE KEY UPDATE` |
| `INSERT INTO sessions …` | Passes: shared table |
| `INSERT INTO countries …` | Refused: `global_write` |
| `INSERT INTO tenants …` | Refused: `root_insert_delete` |
| `INSERT INTO order_lines (order_id, qty) VALUES (7, 1)` | Sent if order 7 is the tenant's: the proxy checks it on the backend first, else `tenant_mismatch`. With `?`, checked at each execute |
| `INSERT INTO order_lines … SELECT …`, a `NULL` or computed `order_id`, `ON DUPLICATE KEY UPDATE`, `REPLACE` | Refused: `derived_write` |

## Updates and deletes

| The application sends | Result |
|---|---|
| `UPDATE orders SET paid = 1 WHERE id = 7` | `… WHERE (id = 7) AND orders.tenant_id = 42` |
| `UPDATE orders SET tenant_id = 9 WHERE id = 7` | Refused: `tenant_mismatch` |
| `UPDATE orders o JOIN customers c ON … SET o.paid = 1` | Both tables filtered |
| `UPDATE orders o JOIN countries k ON … SET k.name = 'x'` | Refused: `global_write` |
| `UPDATE tenants SET name = 'New name'` | `… WHERE tenants.id = 42` |
| `UPDATE tenants SET plan_id = 1` | Refused: `root_protected_column` |
| `UPDATE order_lines SET qty = 2 WHERE id = 3` | Filtered with `EXISTS` through `orders` |
| `UPDATE order_lines SET order_id = 99 …` | Rows filtered as for any update; sent if order 99 is the tenant's, else `tenant_mismatch` |
| `DELETE FROM orders` | `DELETE FROM orders WHERE orders.tenant_id = 42` |
| `DELETE o FROM orders o JOIN customers c ON …` | Both tables filtered |
| `DELETE FROM tenants WHERE id = 42` | Refused: `root_insert_delete` |

## Other statements in a tenant session

| Statement | Result |
|---|---|
| `SET NAMES`, `SET autocommit`, session variables, `SET SESSION sql_mode = '…'` | Pass, except `sql_mode` values that change how SQL is read |
| `SET sql_mode = CONCAT(REPLACE(@@sql_mode, …), …)` (Rails does this at connect) | Passes; the proxy then reads `@@SESSION.sql_mode` back, and ends the session with an error if the new mode changes how SQL is read |
| `SET sql_mode = 4` (a number is a bit mask) | Refused: `forbidden_statement` |
| `SET [SESSION] TRANSACTION ISOLATION LEVEL …` (Django does this at connect) | Pass |
| `SET GLOBAL …`, `SET GLOBAL TRANSACTION …` | Refused: `forbidden_statement` |
| `START TRANSACTION`, `COMMIT`, `ROLLBACK`, savepoints | Pass |
| `USE app` | Passes for a guarded database; `USE other_db` is refused (`foreign_schema`) |
| `SHOW VARIABLES`, `SHOW STATUS`, `SHOW COLLATION`, `SHOW CHARACTER SET` | Pass |
| `SHOW [FULL] TABLES [FROM db] [LIKE '…' \| WHERE …]` | Passes for a guarded database; a `WHERE` with a subquery or a stored function is refused |
| `SHOW WARNINGS`, `SHOW ERRORS` (also `LIMIT` and `COUNT(*)`) | Pass |
| `SHOW [FULL] COLUMNS FROM t`, `SHOW INDEX FROM t`, `SHOW CREATE TABLE t` | Pass for a registry table that isn't `deny` |
| `SELECT … FROM information_schema.TABLES` (also `SCHEMATA`, `COLUMNS`, `STATISTICS`, `KEY_COLUMN_USAGE`, `TABLE_CONSTRAINTS`, `REFERENTIAL_CONSTRAINTS`, `CHECK_CONSTRAINTS`, `CHARACTER_SETS`, `COLLATIONS`, `ENGINES`) | Read without a filter: they describe the schema, not the rows |
| DDL (`CREATE`, `ALTER`, `DROP`, `TRUNCATE`), `GRANT`, `CALL`, `LOCK TABLES`, `HANDLER`, SQL `PREPARE` / `EXECUTE` | Refused: `forbidden_statement` |
| `SELECT … INTO OUTFILE` | Refused: `unparseable` |
| `LOAD_FILE()` | Refused: `unknown_function` |
| Other `SHOW` statements (`PROCESSLIST`, `GRANTS`, `ENGINE`, `CREATE VIEW`, …) | Refused: `forbidden_statement` |
| `SELECT my_func(1)`, `SELECT app.leak()` | Refused: `unknown_function`; only built-in functions may be called |
| `SELECT * FROM information_schema.PROCESSLIST`, other `information_schema` views, `performance_schema`, `mysql`, `sys` | Refused: `system_schema` |
| `UPDATE IGNORE`, `UPDATE LOW_PRIORITY`, `DELETE LOW_PRIORITY QUICK IGNORE` | Rewritten like the plain form; the modifiers are kept |
| `UPDATE a, b SET …` | Rewritten as `UPDATE a CROSS JOIN b SET …`, which MySQL reads the same way; every table is filtered |
| `SELECT … LOCK IN SHARE MODE` | Rewritten like the plain form; the lock clause is kept |
| `SELECT * FROM other_db.orders` | Refused: `foreign_schema` |
| `SELECT * FROM unknown_table` | Refused: `unknown_table` |
| `WITH orders AS (SELECT 1) SELECT * FROM orders` | Refused: `cte_shadows_table` |
| `SELECT 1; SELECT 2` | Refused: `multi_statement` |

## Strict mode

In `strict` mode the rewriter also refuses statements that already filter on
another tenant, instead of quietly returning nothing:

| The application sends | strict mode |
|---|---|
| `SELECT * FROM orders WHERE tenant_id = 9` | Refused: `strict_conflict` |
| `SELECT * FROM orders WHERE tenant_id IN (42, 9)` | Refused: `strict_conflict` |
| `SELECT * FROM orders WHERE tenant_id = 42` | Rewritten as usual |

## Prepared statements

- **Prepare:** a statement is rewritten when it is prepared. The tenant
  condition is added as a literal, so the number of parameters stays the same.
- **Parameters:** when the tenant column takes its value from a `?`, the value
  is checked at every execution.
- **Changes:** after a tenant switch, a reload or a change of database mode, the
  statement is prepared again on its next execution. The client's statement id
  doesn't change.

## Platform sessions

| Statement | `*` | `*:ro` |
|---|---|---|
| Reads | Pass unchanged | Pass unchanged (built-in functions only) |
| Writes, DDL, `CALL` | Pass unchanged | Refused: `readonly_platform` |

Every platform statement is audited.
