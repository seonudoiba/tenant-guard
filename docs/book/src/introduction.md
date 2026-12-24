# tenant-guard

**Row-level tenant isolation for MySQL and MariaDB.**

tenant-guard is a proxy that sits between your application and the database. It
makes sure every statement only touches the current tenant's rows, even when the
application forgets the `WHERE tenant_id = …` condition. Anything it can't prove
safe, it refuses.

```text
application ──▶ tenant-guard :3307 ──▶ MySQL / MariaDB :3306
                     │
          audit log (JSON lines) · /metrics (Prometheus)
```

Say the application is serving tenant 42 and sends a query that forgot the
tenant condition:

```sql
SELECT * FROM invoices WHERE status = 'unpaid'
```

tenant-guard rewrites it before the database sees it:

```sql
SELECT * FROM invoices WHERE status = 'unpaid' AND invoices.tenant_id = 42
```

| The application sends | tenant-guard does |
|---|---|
| `UPDATE orders SET paid = 1 WHERE id = 7` | Adds `AND tenant_id = 42`, so another tenant's order 7 can't change |
| `INSERT INTO customers (name) VALUES ('Ada')` | Fills in `tenant_id = 42` |
| `INSERT … (tenant_id, …) VALUES (9, …)` | Refuses it (`tenant_mismatch`) |
| `SELECT * FROM tenants` | Returns only tenant 42's own row |
| `DELETE FROM tenants WHERE id = 42` | Refuses it: tenants can't delete themselves |
| `SELECT … FROM platform_users` | Refuses it: the table is on the deny list |
| `DROP TABLE orders` | Refuses it: only platform sessions may |
| SQL it can't parse | Refuses it in enforce mode. In observe mode, lets it through and logs it |

Joins, subqueries, CTEs, `UNION` and prepared statements are all covered. Every
rewrite and refusal goes to an audit log and is counted in Prometheus metrics.

## Who it's for

- Teams on **MySQL or MariaDB** that keep many tenants in **one shared schema**.
- Codebases too large or too old to trust that every query filters by tenant.
- Applications where a leak between tenants would be serious, such as school,
  medical, financial or personal data.

**Not a fit:** on PostgreSQL, use its built-in row-level security. With only a
few tenants, one database per tenant is simpler.

**What it does not protect against:** an attacker who controls the application.
An application that holds the signing key can sign a token for any tenant.
tenant-guard protects against bugs in the application. The
[threat model](threat-model.md) spells out the limits.

## Where to start

- [Quick start](quick-start.md): run it against a test database in a few minutes.
- [Concepts](concepts.md): sessions, tenants, table kinds and modes.
- [Modes and rollout](modes-and-rollout.md): how to put it in front of a live
  application without breaking anything.

> **Status:** tenant-guard is pre-release (0.0.x). The configuration and the audit
> format may still change before 1.0. The behaviour described here is what the
> current code does. Planned work is marked as planned.
