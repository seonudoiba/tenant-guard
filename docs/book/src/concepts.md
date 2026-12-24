# Concepts

## The proxy

tenant-guard speaks the MySQL protocol on both sides:
- **To applications**, it looks like a MySQL server. It runs the handshake
  itself and checks each application's login against `[[frontend.users]]`.
- **To the database**, it is one client, logging in with its own user
  (`[backend]`).

Each client connection gets its own backend connection for as long as it lasts.
Transactions, session variables, temporary tables, `USE` and prepared statements
belong to a connection, so they work as they would without the proxy.

The handshake hides three features from clients:
- **Multi-statements:** each `COM_QUERY` must hold exactly one statement.
- **Compression.**
- **`LOAD DATA LOCAL INFILE`.**

## Tenants and sessions

A **tenant** is one customer of your application. Every tenant's rows sit in the
same tables, told apart by a column such as `tenant_id`.

A **session** is one client connection. Before it can touch a table, it must be
**bound** to a tenant. There are three ways, covered in
[Binding a tenant](binding.md):

- `SET @__tenant = '<signed token>'` after connecting;
- the same token in the `tg_tenant` connection attribute;
- a login pinned to one tenant in the config.

The proxy checks the token and remembers the tenant. The `SET` never reaches the
database.

A session is always in one of these states:

| Session | What it may do |
|---|---|
| Not bound | Statements that touch no table: `SELECT @@version`, `SET NAMES`, `SET autocommit`, transactions, `SHOW VARIABLES`. Anything that names a table is refused (`bad_bind`). |
| Bound to a tenant, such as `42` | Reads and writes, rewritten so they only touch tenant 42's rows. DDL and other dangerous statements are refused. |
| Bound to `*:ro` (platform, read only) | Reads pass unchanged; every write is refused. |
| Bound to `*` (platform) | Everything passes unchanged. |

Platform sessions (`*` and `*:ro`) are for migrations, jobs and reports. Their
tokens are signed with a separate key, and every statement they run is audited.

A session may switch to another tenant with a new token, outside a transaction.
Application connection pools need this, because they reuse one connection for
many requests.

## The table registry

The proxy has to know what each table is. The **registry** in the config gives
every table one of six kinds:

| Kind | Example | A tenant session may |
|---|---|---|
| `tenant` | `orders`, `invoices` | Read and write its own rows, filtered on the tenant column |
| `derived` | `order_lines` (no tenant column; belongs to an order) | Read, update and delete rows whose parent is its own |
| `root` | `tenants` | Read and update its own row only |
| `global` | `countries`, `plans` | Read only |
| `shared` | `sessions`, `jobs`, `cache` | Read and write, with no filter |
| `deny` | `platform_users` | Nothing |

A table that isn't listed is refused, so a new table can't leak by accident.
See [The table registry](registry.md).

## Decisions

For each statement, the proxy makes one decision:

| Decision | Meaning |
|---|---|
| `pass` | Forwarded unchanged: it needs no filter, or the session is a platform session |
| `rewrite` | Forwarded with tenant conditions added, or the tenant column filled in |
| `refuse` | Not forwarded; the client gets a MySQL error such as `tenant-guard: deny_table …` |
| `would_rewrite`, `would_refuse` | Observe mode: what enforce mode would have done; the original is forwarded |

Every decision except `pass` is written to the [audit log](audit-log.md), and
all of them are counted in [metrics](metrics.md).

## Modes

| Mode | Behaviour |
|---|---|
| `observe` | Decide, log what would change, forward the original |
| `enforce` | Rewrite and refuse |
| `strict` | Enforce, and also refuse statements that already filter on another tenant |

Start in `observe` mode, fix what it reports, then switch to `enforce`. The mode
can be set for each database. See [Modes and rollout](modes-and-rollout.md).

## Fail closed

The proxy only forwards what it understands. In enforce mode, it refuses:
- SQL it can't parse;
- a table it doesn't know;
- a function that isn't built in, since a stored function can read any table;
- any position of a table that the rewriter doesn't handle.

Each refusal has a stable code, listed in [Error codes](error-codes.md).
