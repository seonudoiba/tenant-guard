# Driver conformance

The same checks, through the proxy, with each common driver in its own
container. They show that a driver connects (its own connection setup and
init queries included), binds, queries, prepares, switches tenant and gets
refusals as errors it can read, and that the connection stays usable after one.

```bash
conformance/run.sh                      # every driver, against MySQL 8.0
TG_BACKEND=mariadb conformance/run.sh php-pdo go-sql-driver
```

It needs Docker and a release build (`cargo build --release -p tenant-guard`),
and starts the database and the proxy as `tests/e2e/run.sh` does, on ports
33347 (proxy) and 39347 (admin). `.github/workflows/conformance.yml` runs the
matrix on MySQL 8.0, MySQL 8.4 and MariaDB 11.4.

| Directory | Driver | Prepared statements |
|---|---|---|
| `php-mysqli` | PHP mysqli (mysqlnd) | server |
| `php-pdo` | PHP PDO MySQL, `ATTR_EMULATE_PREPARES = false` | server |
| `python-pymysql` | PyMySQL | client-side |
| `python-mysqlclient` | mysqlclient (libmysqlclient) | client-side |
| `node-mysql2` | Node mysql2, `execute()` | server |
| `go-sql-driver` | Go `database/sql` with go-sql-driver/mysql | server |
| `java-connector-j` | MySQL Connector/J, `useServerPrepStmts=true` | server |
| `java-mariadb` | MariaDB Connector/J, `useServerPrepStmts=true` | server |
| `ruby-mysql2` | Ruby mysql2 (libmysqlclient) | server |

## The checks

Every driver logs in as `app` (caching_sha2_password) over TLS, verifying the
proxy's certificate against the test CA, then:

1. `connect`: `SELECT 1` returns 1.
2. `unbound`: `SELECT COUNT(*) FROM orders` before binding fails with `bad_bind`.
3. `bind`: `SET @__tenant = '<tenant 1 token>'`, then `SELECT COUNT(*) FROM orders` is 2.
4. `prepared`: `SELECT COUNT(*) FROM orders WHERE id = ?` is 0 for 200 (tenant 2's) and 1 for 100.
5. `insert`: a prepared `INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)`
   gives tenant 1 three orders; `DELETE FROM orders WHERE total = 12.34` deletes 1 row.
6. `refused`: `SELECT * FROM platform_users` fails with `deny_table`.
7. `after_error`: the same connection still answers `SELECT 1`.
8. `switch`: bind tenant 2's token; `SELECT COUNT(*) FROM orders` is 1, and the
   statement from check 4, executed again with 200, finds tenant 2's order.
9. `transaction`: in a transaction, `UPDATE orders SET paid = 1 WHERE id = 100`
   (tenant 1's) changes 0 rows; then roll back.

Each prints `ok - <check>` or `not ok - <check>: <why>`, and exits 1 if any fails.
A driver that pools connections must bind on the connection it then uses: the
Go and Java checks take one connection from the pool for all of them.
