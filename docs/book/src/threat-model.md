# Threat model

This page states what tenant-guard protects against and what it doesn't, so you
can judge whether it fits your risks.

## What it protects against

**Bugs in the application that would cross tenants.** These include:
- a query that forgets its tenant condition;
- an ORM scope that's skipped on one code path;
- a report query copied from an admin tool;
- an `UPDATE` keyed only by `id`;
- an `INSERT` that writes the wrong `tenant_id`.

When the session is bound to tenant 42, the proxy makes sure each statement can
only read or write tenant 42's rows. Otherwise it refuses the statement.

The guarantee covers every statement the proxy forwards from a tenant session:

- **Reads** see only the tenant's rows in `tenant`, `derived` and `root` tables,
  wherever the table appears: joins, subqueries, CTEs, derived tables, `EXISTS`,
  `IN (SELECT …)` and every branch of a `UNION`.
- **Writes** change only the tenant's rows.
  - An `INSERT` gets the tenant column filled in, or must already carry the
    tenant's id.
  - An `UPDATE` can't move a row to another tenant.
  - `ON DUPLICATE KEY UPDATE` can't change the tenant column.
- **`deny` tables, server schemas, stored functions, DDL and administrative
  statements** are refused.
- **Anything the proxy doesn't understand** is refused in enforce mode.

## What it doesn't protect against

- **An attacker who controls the application.** The application holds the
  signing key, so it can sign a token for any tenant. tenant-guard limits what a
  *bound* session can do; it doesn't decide which tenant a request should be
  bound to. Keep the platform key (for `*` and `*:ro`) out of web request code
  entirely.
- **Connections that bypass the proxy.** If the application, or anyone else, can
  reach the database directly, the proxy protects nothing.
- **Leaks through `shared` and `global` tables.** Every tenant reads them
  unfiltered, and every tenant can write `shared` ones. Listing a business table
  as `shared` exposes it to all tenants. `registry check` flags shared and global
  tables that have the tenant column or a foreign key to a tenant table.
- **Database objects that read tables on their own:**
  - **Views** are read as written. List a view that shows tenant rows in
    `views_as_tenant` (it must have the tenant column).
  - **Triggers** run whatever SQL they hold.
  - **Stored functions and procedures:** tenant sessions can't call them, so
    they're safe from the proxy's side, but a trigger can still call one.
- **Side channels.** Timing, error messages that reveal whether a key exists,
  `AUTO_INCREMENT` gaps, and the table list (`SHOW TABLES` is the same for every
  tenant) can reveal facts about other tenants. Their rows can't be read this
  way. Tenant sessions may also read the schema: `SHOW COLUMNS`, `SHOW INDEX`,
  `SHOW CREATE TABLE` and the `information_schema` views that describe tables
  and keys. These show row estimates and `AUTO_INCREMENT` counters for the
  whole table, as `LAST_INSERT_ID()` already does. A statement's warnings and
  errors (`SHOW WARNINGS`, and the error a statement fails with) can quote a
  value from a row the server looked at before the tenant filter ruled it out;
  the threat model assumes the application isn't trying to read them.
- **Denial of service** by one tenant, such as an expensive query. tenant-guard
  doesn't limit query cost.
- **Mistakes in the registry.** The proxy trusts the registry. A tenant table
  listed under the wrong tenant column will be filtered on that column.

## The database must only accept the proxy

This is part of the setup, not an option:

1. Give the application's traffic no direct route to the database. Use firewall
   or NetworkPolicy rules, or bind MySQL to `127.0.0.1` when the proxy runs on
   the same host.
2. Give the proxy its own database user, with data rights only (`SELECT`,
   `INSERT`, `UPDATE`, `DELETE`) on the guarded databases.
3. Give migrations and jobs that need DDL a separate direct user, or run them
   through the proxy with a `*` token.

## How the proxy reads SQL safely

The proxy must read every statement exactly as the server will. If it didn't, a
statement could look safe to the proxy and do something else on the server. So:

- **Settings that change how SQL is read are refused.** A session can't set
  `sql_mode` to include `ANSI_QUOTES` or `NO_BACKSLASH_ESCAPES`. The same goes
  for modes that include one of them: `ANSI`, and MariaDB's `ORACLE`, `MSSQL`,
  `DB2`, `POSTGRESQL` and `MAXDB`. A string is checked before it is sent. A
  value computed by an expression, such as the one Rails sets at connect, is
  only known once it has run: after any statement that sets `sql_mode` (also in
  observe mode, and from a prepared statement), the proxy reads the session's
  mode back, and ends the session with an error if it has one of these flags.
- **The server's own `sql_mode` is checked.** The proxy reads the backend
  session's `sql_mode`:
  - when the session starts;
  - after a connection reset;
  - when a `*` session binds a tenant.

  If the mode has one of those flags, for example from the server's global
  `sql_mode`, the connection is refused. A session where the server reports
  `NO_BACKSLASH_ESCAPES` is ended.
- **MariaDB's executable comments** (`/*M! … */`) are refused. MariaDB runs the
  text inside as SQL, but a parser reads it as a comment.
- **One statement per query.** Multi-statements are turned off in the handshake,
  and a query that holds two statements is refused.
- **Prepared statements** are checked when they are prepared. When the tenant
  column comes from a `?` placeholder, its value is checked again at each
  execution.

## Tokens

- **Format:** an HMAC-SHA256 over the tenant, actor, expiry and nonce (see
  [Token format](token-format.md)), compared in constant time.
- **Expiry:** checked when the token binds the session. A bound session stays
  bound until it switches tenant, resets or disconnects.
- **Leaks:** a leaked token is valid until it expires, so keep token lifetimes
  short.
- **Key rotation:** `previous_secret_file` keeps tokens signed with the old key
  valid while applications move to the new one.

## Testing behind these claims

- **Snapshot tests** of rewritten SQL, in `tg-sql`.
- **Generated statements** (`cargo test -p tg-sql --test props`) check that
  analysis never panics, that every rewrite parses again, and that the plan cache
  agrees with a full analysis.
- **An isolation test against a real database** (`tests/e2e/isolation.php`)
  sends random reads and writes as tenant 1. It fails if any returned row
  belongs to another tenant, or if any other tenant's rows change.
  `TG_ISO_DIRECT=1` sends the same statements without the proxy, to show that
  the checks catch leaks.

No external security review has been done yet. One is planned before 1.0.
