# FAQ

### Why a proxy, and not a library or an ORM scope?

An ORM scope protects the queries that go through it. Raw SQL, report queries,
a forgotten `withoutGlobalScopes()` and code in another language all bypass it.
A proxy sees every statement, whatever produced it. It also works for
applications you can only change a little: you change the port, and add one
line to bind the tenant.

### Why not PostgreSQL row-level security?

On PostgreSQL, use it. tenant-guard exists because MySQL and MariaDB have
nothing like it.

### Does the application need to change?

Two things change:
- it connects to the proxy's port instead of the database's;
- it binds the tenant, either with `SET @__tenant = '<token>'` per request, or a
  connection attribute.

Statements that the proxy refuses in enforce mode need changing too. Observe
mode lists them in advance.

### How much latency does it add?

Measured with PHP mysqli against MySQL 8.0 in Docker, the median added time is
about 120–250 µs per statement, most of it the extra network hop. Deciding takes
7–41 µs for a statement shape already in the plan cache.

`tests/e2e/bench.sh` runs the measurement, and `tg_decision_seconds` reports it
in production.

### What happens to a query that already has `WHERE tenant_id = 42`?

The condition is added anyway: `WHERE (tenant_id = 42) AND orders.tenant_id = 42`.
The database's optimizer treats the duplicate as free.

In `strict` mode, a query that filters on *another* tenant is refused, instead
of quietly returning nothing.

### Can a platform admin see every tenant?

Yes, with a `*` or `*:ro` token signed with the platform key, and every
statement is audited. For support work, sign a token for the tenant you're
helping, with your own actor. You then see exactly what that tenant sees. See
[Platform access](binding.md#platform-access).

### Some of my tables have no `tenant_id`. What do I do?

It depends on the table:
- **It belongs to a tenant through a parent row**, like order lines: list it as
  `derived`.
- **It's reference data**, like countries: `global`.
- **It's a framework table keyed by something private**, like sessions:
  `shared`.
- **It's the tenants table itself:** `root`.

See [The table registry](registry.md).

### Can the tenant column have different names in different tables?

Yes. Set `default_column`, and use `[tables.column_overrides]` for the tables
that use another name.

### Are string tenant ids supported?

Yes, with `id_type = "string"`. Tokens then carry the string, and the condition
compares strings. String ids used in per-tenant sequence names may hold only
letters, digits and `-`.

### What about stored procedures, triggers and views?

- **Stored procedures and functions:** tenant sessions can't call them.
- **Triggers:** they run whatever they hold, which the proxy can't see.
- **Views:** read as written, unless listed in `views_as_tenant`.

See [Threat model](threat-model.md).

### Does it work with connection pools?

Yes. A pooled connection binds the tenant at the start of each request.
Switching tenants is allowed outside a transaction, and a connection reset
returns the session to its login binding.

### Does tenant-guard change my data or schema?

No. It only rewrites or refuses statements in flight. Removing it means pointing
the application back at the database.

### Is it production ready?

Not yet: it's at 0.0.x, with no external security review. Run it in observe mode
first, and read the [threat model](threat-model.md).
