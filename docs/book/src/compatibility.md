# Compatibility

## Databases

| Database | Status |
|---|---|
| MySQL 8.0 | Tested in the end-to-end suite, on every pull request |
| MySQL 8.4 LTS | Tested in the end-to-end suite, on every pull request |
| MariaDB 11.4 | Tested in the end-to-end suite, including sequences, on every pull request |
| MySQL 9.x | Planned for the test matrix |
| MariaDB 10.11 | Planned for the test matrix |

To run the end-to-end tests yourself, use `tests/e2e/run.sh` (MySQL 8.0),
`TG_BACKEND=mysql84 tests/e2e/run.sh` or `TG_BACKEND=mariadb tests/e2e/run.sh`.

## Clients

| Client | Status |
|---|---|
| PHP mysqli | Tested: the end-to-end, isolation and benchmark suites |
| `mysql` command-line client (MySQL 8) | Tested (`tests/e2e/cli.sh`) |
| `mariadb` command-line client | Tested (`tests/e2e/cli.sh`) |
| Node.js mysql2 | Tested for connection-attribute binding and reload (`tests/e2e/*.mjs`) |
| PHP PDO, Python PyMySQL and mysqlclient, Go go-sql-driver, Java Connector/J and MariaDB Connector/J, Ruby mysql2 | Planned for a driver test matrix |

Login methods:
- **`caching_sha2_password`**: full authentication over TLS, over a Unix
  socket, or with RSA key exchange, then the fast path from a cached digest.
- **`mysql_native_password`.**
- **TLS:** both legs support TLS 1.2 and 1.3.

## SQL

**Parsing.** The proxy parses SQL with
[sqlparser](https://github.com/apache/datafusion-sqlparser-rs)'s MySQL dialect.
SQL it can't parse is refused in enforce mode. In observe mode it's logged as
`would_refuse` with reason `unparseable`, so observe mode measures how much of
your traffic is affected before anything is blocked.

**Known gaps.** These are refused rather than passed:
- **MariaDB-only syntax:** `SET STATEMENT … FOR`, `FOR SYSTEM_TIME`, `TABLE t`,
  and `/*M! … */` executable comments.
- **Outfile:** `SELECT … INTO OUTFILE`.
- **Writes to derived tables:** `INSERT` into a derived table, and changes to
  its foreign key.
- **`REPLACE` into a tenant table:** use `INSERT … ON DUPLICATE KEY UPDATE`.
- **`sql_mode`:** values that change how SQL is read (`ANSI_QUOTES`,
  `NO_BACKSLASH_ESCAPES`, `ANSI`, and MariaDB's `ORACLE`, `MSSQL`, `DB2`,
  `POSTGRESQL`, `MAXDB`).

**Protocol commands.** Supported:
- `COM_QUERY`;
- the prepared statement commands (`COM_STMT_PREPARE`, `EXECUTE`, `CLOSE`,
  `RESET`, `SEND_LONG_DATA`);
- `COM_PING`, `COM_INIT_DB`, `COM_RESET_CONNECTION` and `COM_QUIT`.

`COM_CHANGE_USER` isn't supported. The handshake turns off compression,
multi-statements and `LOCAL INFILE`.

## Platforms

| Platform | Status |
|---|---|
| Linux x86_64 | Static binary, `.deb` (tested on Debian 13), `.rpm` (tested on Rocky Linux 9), container image, Helm chart (tested on k3s 1.34) |
| Linux aarch64 | Builds from source; no packages yet |
| macOS, Windows | Build from source; everything except the Unix socket listener (macOS has it) |
