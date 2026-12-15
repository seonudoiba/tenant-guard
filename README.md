# tenant-guard

**Row-level tenant isolation for MySQL and MariaDB.**

tenant-guard is a proxy between your application and the database. It makes sure every
query only touches the current tenant's rows, even when the application code forgets
the `WHERE tenant_id = …` condition. It refuses what it cannot prove safe.

> **Status:** in planning, not usable yet. This README describes the intended
> behaviour. See [PLAN.md](PLAN.md) for the design and roadmap.

---

## What it does

Your app serves many customers (tenants) from one database, and each table has a
column such as `tenant_id`. Say the app is serving tenant 42 and sends a buggy query:

```sql
SELECT * FROM invoices WHERE status = 'unpaid'
```

tenant-guard rewrites it before the database sees it:

```sql
SELECT * FROM invoices WHERE status = 'unpaid' AND invoices.tenant_id = 42
```

| The app sends | tenant-guard does |
|---|---|
| `UPDATE orders SET paid = 1 WHERE id = 7` | Adds `AND tenant_id = 42`, so another tenant's order 7 can't change |
| `INSERT INTO customers (name) VALUES ('Ada')` | Fills in `tenant_id = 42` |
| `INSERT … (tenant_id, …) VALUES (9, …)` | Refuses it with a MySQL error (wrong tenant) |
| `SELECT * FROM tenants` | Returns only tenant 42's own row |
| `DELETE FROM tenants WHERE id = 42` | Refuses it (tenants can't delete themselves) |
| `SELECT … FROM platform_users` | Refuses it (table is on the deny list) |
| `DROP TABLE orders` | Refuses it (only admin sessions may) |
| SQL it can't parse | Refuses it in enforce mode; lets it through and logs it in observe mode |

Joins, subqueries, CTEs, `UNION` and prepared statements are all covered. Every
rewrite and refusal is written to an audit log and counted in Prometheus metrics.

```
application ──▶ tenant-guard :3307 ──▶ MySQL / MariaDB :3306
                     │
          audit log (JSON lines) · /metrics (Prometheus)
```

---

## Install

Pick one:

```bash
# Docker
docker run -p 3307:3307 -v ./tenant-guard.toml:/etc/tenant-guard.toml ghcr.io/<org>/tenant-guard

# Debian/Ubuntu or RHEL (includes a systemd service)
sudo apt install ./tenant-guard_<version>_amd64.deb
sudo dnf install ./tenant-guard-<version>.x86_64.rpm

# Single static binary (Linux x86_64 / aarch64)
curl -LO https://github.com/<org>/tenant-guard/releases/latest/download/tenant-guard-linux-x86_64
chmod +x tenant-guard-linux-x86_64

# From source
cargo install tenant-guard

# Kubernetes, as a sidecar or a standalone service
helm install tenant-guard ./deploy/helm/tenant-guard
```

---

## Set up

### 1. Generate the table list from your schema

```bash
tenant-guard registry draft --host 127.0.0.1:3306 --user tenant_guard \
  --password-file secrets/backend.pass --database app --column tenant_id \
  --out registry-draft.toml
```

The draft goes to `registry-draft.toml` (or standard output without `--out`); copy
its `[tenancy]` and `[tables]` sections into `tenant-guard.toml` once you have
reviewed them. Without `--host` and `--user` it uses the `[backend]` settings of an
existing config file.

Not every table has a `tenant_id`, so each table gets one of six kinds:

| Kind | Example | What a tenant session may do |
|---|---|---|
| `tenant` | `orders`, `invoices` | Read and write its own rows (filtered on `tenant_id`) |
| `derived` | `order_lines` (no `tenant_id`, belongs to an order) | Read and write rows whose parent is its own |
| `root` | `tenants` | Read and update its own row only; no insert or delete; protected columns can't change |
| `global` | `countries`, `plans` | Read only |
| `shared` | `sessions`, `jobs`, `cache` | Read and write, no filter, for framework tables without a tenant column |
| `deny` | `platform_users` | Nothing |

A table that isn't listed is refused, so a new table can't leak by accident.

The draft marks every table with `tenant_id` as `tenant`, suggests `root`, `derived`
and framework `shared` tables, and lists the rest for you to decide:

```toml
[tenancy]
default_column = "tenant_id"

[tables]
tenant = ["customers", "orders", "invoices"]
global = ["countries", "currencies", "plans"]
shared = ["sessions", "jobs", "cache"]
deny   = ["platform_users"]

[tables.root]
table = "tenants"
key = "id"
protected_columns = ["id", "plan_id", "status"]

[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
parent_key = "id"
```

Use `shared` only for tables whose rows are keyed by something private to the
request, such as a session id. Never use it for business data.

### 2. Fill in the rest of the config

```toml
[listen]
addr = "127.0.0.1:3307"
admin_addr = "127.0.0.1:9307"     # /healthz, /readyz, /metrics

[backend]
addr = "127.0.0.1:3306"
user = "tenant_guard"             # the proxy's own database user (DML rights only)
password_file = "/etc/tenant-guard/backend.pass"

[token]
secret_file = "/etc/tenant-guard/token.key"
platform_secret_file = "/etc/tenant-guard/platform.key"   # for * and *:ro tokens

[policy]
mode = "observe"                  # observe | enforce | strict
```

See [`tenant-guard.example.toml`](tenant-guard.example.toml) for every option.

### 3. Start it

```bash
tenant-guard check-config
sudo systemctl start tenant-guard
```

### 4. Change two things in your app

Point the database port at `3307` instead of `3306`. Then, after connecting, tell
the proxy who the tenant is with a signed token from the signing library for your
language:

```php
// PHP
$token = TenantToken::sign($tenantId, $secret, ttl: 3600);
$db->query("SET @__tenant = '$token'");
```

```python
# Python
cur.execute("SET @__tenant = %s", [tenant_token.sign(tenant_id, secret)])
```

```js
// Node.js
await conn.query("SET @__tenant = ?", [sign(tenantId, secret)]);
```

The token is checked by the proxy and never reaches the database. Signers are
available for PHP, Python, Node.js, Go, Java and Ruby, and the format is documented
in [`docs/spec/token-v1.md`](docs/spec/token-v1.md) so you can write your own.

Framework guides show where this line goes (middleware or a connection hook):
Laravel, Symfony, Django, Rails, Spring Boot, Express/NestJS and Go `database/sql`.

You can also pass an optional **actor** (for example the user id), which is written
to every audit line of the session:

```php
$token = TenantToken::sign($tenantId, $secret, ttl: 3600, actor: "user:$userId");
```

### Platform admin access

| Need | Token | Effect |
|---|---|---|
| Support: see what one tenant sees | tenant `42`, actor `admin:17` | Exactly the tenant's view, fully filtered; the audit log shows the admin acting as tenant 42 |
| Reports across all tenants | tenant `*:ro` | Reads pass unchanged; every write is refused |
| Migrations, cron jobs, platform tools | tenant `*` | Everything passes unchanged |

All platform statements are audited. Platform tokens (`*`, `*:ro`) need a separate
platform key, so ordinary request code can't create one by mistake. Use impersonation
for support work, and keep `*` for jobs.

### 5. Lock the database down

The database must accept application traffic **only from the proxy** (firewall rules,
or bind MySQL to localhost when the proxy runs on the same host). Otherwise anyone can
connect to port 3306 directly and skip the protection.

---

## Roll out safely

1. **Observe mode (1–2 weeks):** nothing is blocked. The audit log lists every query
   that *would* have been rewritten or refused. These are your hidden tenant-leak
   bugs, found without risk.
2. **Fix what it finds:** fix the app, fix the table list, or allowlist an unusual
   statement by its fingerprint.
3. **Enforce mode:** set `mode = "enforce"` and reload. From now on, queries are
   rewritten or refused.
4. **Rollback** at any time: point the app back to port 3306. tenant-guard changes
   no data or schema, so there is nothing to undo.

---

## Modes

| Mode | Behaviour |
|---|---|
| `observe` | Parse and decide, log what would change, forward the original statement |
| `enforce` | Rewrite and refuse |
| `strict` | Enforce, and also refuse statements that already filter on a different tenant |

---

## Who it's for

- Teams on **MySQL or MariaDB** with many tenants in **one shared schema**.
- Codebases too large or too old to trust that every query filters by tenant.
- Apps where a leak between tenants would be serious: school, medical, financial or
  personal data.

**Not a fit:** on PostgreSQL, use its built-in row-level security. With only a few
tenants, one database per tenant is simpler.

**What it does not protect against:** a compromised application that holds the
signing key can sign any tenant. tenant-guard protects against bugs in the
application, not against an attacker who controls it. See the threat model in the
docs.

---

## Compatibility (planned)

| Databases | Drivers |
|---|---|
| MySQL 8.0, 8.4, 9.x | PHP mysqli and PDO, Python PyMySQL and mysqlclient, Node.js mysql2, Go go-sql-driver, Java Connector/J and MariaDB Connector/J, Ruby mysql2 |
| MariaDB 10.11, 11.4 | |

---

## Contributing

The project is in planning. The easiest way to help is to contribute real SQL
statements from your application (with literals removed) to [`corpus/`](corpus/).
They become test cases. See [CONTRIBUTING.md](CONTRIBUTING.md).

Security issues: please follow [SECURITY.md](SECURITY.md) instead of opening a public
issue.

## Licence

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT),
at your option.
