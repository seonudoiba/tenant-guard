# tenant-guard

**Row-level tenant isolation for MySQL and MariaDB.**

tenant-guard is a proxy between your application and the database. It makes sure every
query only touches the current tenant's rows, even when the application code forgets
the `WHERE tenant_id = …` condition. It refuses what it cannot prove safe.

> **Status:** in planning, not usable yet. This README describes the intended
> behaviour. See [PLAN.md](PLAN.md) for the design and roadmap.

**Documentation:** the [docs site](docs/book/src/introduction.md) describes what the
code does today: a quick start, concepts, the threat model, and reference pages
for the configuration, error codes, audit log and metrics. Build it with
[mdBook](https://rust-lang.github.io/mdBook/): `mdbook serve docs/book`.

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
# Docker (see "Running in Docker" below)
docker build -f deploy/docker/Dockerfile -t tenant-guard .
docker run -d -p 3307:3307 -v /etc/tenant-guard:/etc/tenant-guard:ro tenant-guard

# Debian/Ubuntu or RHEL/Rocky/Fedora (includes the systemd service; see "Packages" below)
sudo apt install ./tenant-guard_<version>-1_amd64.deb
sudo dnf install ./tenant-guard-<version>-1.x86_64.rpm

# Single static binary (Linux x86_64; no dependencies, any distribution)
chmod +x tenant-guard-<version>-linux-x86_64

# From source
cargo install tenant-guard

# Kubernetes, as a standalone service or a sidecar (see "On Kubernetes" below)
helm install tenant-guard ./deploy/helm/tenant-guard \
  --set secrets.existingSecret=tenant-guard-secrets --set-file config=tenant-guard.toml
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

On MariaDB, list the sequences tenants use as `sequences = ["order_seq"]`.
Tenant sessions can then call `NEXTVAL(order_seq)`, `NEXT VALUE FOR order_seq`,
`LASTVAL()` and `PREVIOUS VALUE FOR`. A sequence is one counter for all tenants,
so `SETVAL` is refused, and so is any sequence not on the list. On a MySQL
backend these names would call stored functions, so the proxy refuses them there.

For a counter of each tenant's own, such as invoice numbers, list the sequence as
`tenant_sequences = ["invoice_seq"]` and create one sequence per tenant, named
`invoice_seq_<tenant id>`. The application keeps writing `NEXTVAL(invoice_seq)`,
and the proxy sends tenant 42's call to `invoice_seq_42`. A tenant may also call
`SETVAL` on its own sequence, but may not name another tenant's. A tenant that has
no sequence yet gets MariaDB's error that it does not exist, so create one when
you add a tenant: `CREATE SEQUENCE invoice_seq_43`. The registry draft suggests
these families when it finds names like `invoice_seq_1` and `invoice_seq_2`, and
lists the tenants that do not have one yet. String tenant ids may hold only
letters, digits and `-` to be used in a name. Platform sessions (`*`) use the
real names, such as `invoice_seq_42`.

Once the registry is in your config, check it against the live schema, and keep
checking it in CI after every migration:

```sh
tenant-guard -c tenant-guard.toml registry check          # exit 1 on errors
tenant-guard -c tenant-guard.toml registry check --strict # exit 1 on warnings too
```

Errors are mismatches that break isolation: a `global` or `shared` table that has
the tenant column or a foreign key to a tenant table (so every tenant would see
every tenant's rows), a tenant table without its tenant column, or a derived or
root table missing the columns its filter uses. Warnings are risks and stale
entries: views read without a filter, derived links that no foreign key enforces,
listed tables or sequences that are gone, and tenants without their per-tenant
sequence. Notes list tables and sequences that are not in the registry yet; those
are refused, so they fail closed. Each line starts with a stable code, such as
`shared_has_tenant_column`, for scripts.

### 2. Fill in the rest of the config

```toml
[listen]
addr = "127.0.0.1:3307"
admin_addr = "127.0.0.1:9307"     # /healthz, /readyz, /metrics
# socket = "/run/tenant-guard/mysqld.sock"   # Unix socket, on its own or with addr
# socket_mode = 0o660                         # who may connect (default owner and group)

[listen.tls]                      # optional: TLS for application connections
cert = "/etc/tenant-guard/proxy-cert.pem"
key = "/etc/tenant-guard/proxy-key.pem"
required = true                   # refuse clients that do not use TLS

[backend]
addr = "127.0.0.1:3306"
user = "tenant_guard"             # the proxy's own database user (DML rights only)
password_file = "/etc/tenant-guard/backend.pass"

[backend.tls]                     # as MySQL's --ssl-mode
mode = "verify_ca"                # disabled | preferred (default) | required | verify_ca | verify_identity
ca = "/etc/tenant-guard/mysql-ca.pem"

[[frontend.users]]                # what the app logs in to the proxy with
name = "app"
caching_sha2_hash = "$A$005$…"    # printed by: echo "$APP_PW" | tenant-guard hash-password

[token]
secret_file = "/etc/tenant-guard/token.key"
platform_secret_file = "/etc/tenant-guard/platform.key"   # for * and *:ro tokens

[policy]
mode = "observe"                  # observe | enforce | strict
```

See [`tenant-guard.example.toml`](tenant-guard.example.toml) for every option.

**TLS.** The proxy can encrypt both legs. Applications connect with their
driver's usual TLS options (`MYSQLI_CLIENT_SSL`, `ssl_ca`, `sslmode`), as they
would to MySQL. The proxy reaches the database the way `mysql --ssl-mode` does.
It uses TLS 1.2 or 1.3 through rustls, with post-quantum key exchange
(X25519MLKEM768) when both ends support it. Over TLS, `caching_sha2_password`
sends the backend password inside the encrypted channel, so it needs no RSA key
exchange.

### 3. Start it

```bash
tenant-guard check-config
sudo systemctl start tenant-guard
```

**Changing the config later** does not need a restart. Edit the file, then
reload, with `tenant-guard reload`, SIGHUP (`kill -HUP <pid>`), or
`POST /reload` on the admin endpoint. The table registry, the modes, token keys
(rotate with `previous_secret_file`), frontend users and the client TLS
certificate are replaced; every open connection follows the new config from its
next statement, and prepared statements are prepared again under it. A config
that does not load is refused and the running one stays in force. Listen
addresses, the backend, `[audit]`, `[limits]`, `tenancy.id_type` and the RSA key
need a restart; a reload says so if they changed. Sessions stay bound to the
tenant they had, and a login removed from the config keeps its open connections,
as in MySQL.

**Packages.** `deploy/packaging/build.sh` builds, in Docker, a static binary
(musl, so it needs no C library) and, with [nfpm](https://nfpm.goreleaser.com),
a `.deb` and an `.rpm` around it, all in `target/dist/` with `SHA256SUMS`. A
package:
- creates the `tenant-guard` system user;
- installs the binary in `/usr/bin` and the systemd unit;
- puts the example config at `/etc/tenant-guard/tenant-guard.toml`, readable
  only by root and the `tenant-guard` group, with an empty `secrets/` folder
  beside it.

It does not enable the service: edit the config first, then
`sudo systemctl enable --now tenant-guard`. An upgrade restarts a running
service and keeps the edited config. Removing the package stops the service and
keeps the config, the secrets and the user. `apt purge` also removes the config
file; `dnf remove` saves an edited one as `tenant-guard.toml.rpmsave`.

**Under systemd without a package**, install the same files by hand, from
[`deploy/systemd/`](deploy/systemd/tenant-guard.service):

```bash
sudo install -m 755 tenant-guard /usr/bin/tenant-guard
sudo install -m 644 deploy/systemd/tenant-guard.sysusers /usr/lib/sysusers.d/tenant-guard.conf
sudo systemd-sysusers                       # creates the tenant-guard user and group
sudo install -m 644 deploy/systemd/tenant-guard.service /etc/systemd/system/
sudo chown -R root:tenant-guard /etc/tenant-guard && sudo chmod -R u=rwX,g=rX,o= /etc/tenant-guard
sudo systemctl daemon-reload && sudo systemctl enable --now tenant-guard
```

The service runs as the `tenant-guard` user with no capabilities and a read-only
view of the system. It runs `check-config` before each start, restarts after a
crash, and stops on SIGTERM. `systemctl reload` runs `tenant-guard reload`, so it
fails, and says why, when the new config is refused. A Unix socket goes in
`/run/tenant-guard/` (`socket = "/run/tenant-guard/mysqld.sock"`): add the
application's user to the `tenant-guard` group so it can connect. Audit lines
written to `-` go to the journal (`journalctl -u tenant-guard`); an audit file
belongs in `/var/log/tenant-guard/`, the only other directory the service can
write to.

**Running in Docker.** The image ([`deploy/docker/Dockerfile`](deploy/docker/Dockerfile))
is a release build on distroless Debian: no shell, running as `nonroot`
(uid 65532). It reads `/etc/tenant-guard/tenant-guard.toml`, so mount the
directory holding the config and its secrets there, read-only. Inside a
container, listen on `0.0.0.0`:

```toml
[listen]
addr = "0.0.0.0:3307"
admin_addr = "0.0.0.0:9307"   # publish it only to the host: -p 127.0.0.1:9307:9307

[audit]
path = "-"                    # to docker logs
```

```bash
docker run -d --name tenant-guard -p 3307:3307 -p 127.0.0.1:9307:9307 \
  -v /etc/tenant-guard:/etc/tenant-guard:ro tenant-guard
docker exec tenant-guard tenant-guard reload       # or: docker kill -s HUP tenant-guard
docker exec tenant-guard tenant-guard token sign --tenant 42
```

The image's health check runs `tenant-guard health`, which asks the admin
endpoint for `/healthz`. `docker stop` sends SIGTERM, and the proxy shuts down
cleanly. Any command that takes `-c` also reads the config path from
`TENANT_GUARD_CONFIG`, which the image sets. Pass `--build-arg CARGO_BUILD_JOBS=2`
if the build runs out of memory.

**On Kubernetes**, use the Helm chart in
[`deploy/helm/tenant-guard`](deploy/helm/tenant-guard/README.md). It runs the
image in one of two ways:
- **Standalone** (the default): two replicas behind a Service. The chart also
  adds a PodDisruptionBudget.
- **Sidecar**: the chart holds only the config and secrets, and its notes print
  the container to add to your application's pod. The container is a native
  sidecar that listens on `127.0.0.1`.

`config` is your `tenant-guard.toml`. The files it names go in a Secret mounted
at `/etc/tenant-guard/secrets/`. A `helm upgrade` that changes the config
replaces the pods one at a time. Set `rollOnConfigChange=false` to keep the pods
and run `kubectl exec <pod> -- tenant-guard reload` instead.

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

The token is checked by the proxy and never reaches the database. The format is
documented, with test vectors, on the
[Token format](docs/book/src/token-format.md) page, so you can write your own
signer. That page also has short tested signers for PHP, Python and Node.js to
copy. Signing libraries for PHP, Python, Node.js, Go, Java and Ruby are planned.

Framework guides show where this line goes (middleware or a connection hook):
Laravel, Symfony, Django, Rails, Spring Boot, Express/NestJS and Go `database/sql`.

You can also pass an optional **actor** (for example the user id), which is written
to every audit line of the session:

```php
$token = TenantToken::sign($tenantId, $secret, ttl: 3600, actor: "user:$userId");
```

**Two other ways to bind**, for when a `SET` after connecting does not fit:

- **Connection attribute.** Drivers that let you set connection attributes can
  send the same token as `tg_tenant` in the handshake, so the session is bound
  from its first statement:

  ```js
  // Node.js mysql2
  mysql.createConnection({ /* ... */ connectAttributes: { tg_tenant: sign(tenantId, secret) } });
  ```

  In enforce mode a bad or expired token refuses the login. The token's expiry
  is checked at login only, and a connection reset (`COM_RESET_CONNECTION`,
  which pools send between uses) returns the session to this tenant.
- **User mapping.** A login can be pinned to one tenant in the config, for a
  service that only ever serves one tenant. Its sessions are bound from login,
  survive a connection reset, and refuse a token for any other tenant
  (`pinned_login`):

  ```toml
  [[frontend.users]]
  name = "shop42"
  caching_sha2_hash = "$A$005$…"
  tenant = 42                      # or "*:ro" for a reporting login
  actor = "service:shop42"         # in the audit log; default: the login name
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
   statement by its fingerprint. Run `registry check` until it reports no errors.
3. **Enforce mode:** set `mode = "enforce"` and reload. From now on, queries are
   rewritten or refused. With several applications, enforce one database at a time
   under `[policy.databases]` (see [Modes](#modes)).
4. **Rollback** at any time: point the app back to port 3306. tenant-guard changes
   no data or schema, so there is nothing to undo.

---

## Modes

| Mode | Behaviour |
|---|---|
| `observe` | Parse and decide, log what would change, forward the original statement |
| `enforce` | Rewrite and refuse |
| `strict` | Enforce, and also refuse statements that already filter on a different tenant |

**One mode per database.** When one proxy serves several applications, each in its
own database, roll them out one at a time: `mode` is the default, and
`[policy.databases]` overrides it for a guarded database.

```toml
[policy]
mode = "enforce"

[policy.databases]
crm = "observe"        # still in its observe weeks
```

A statement runs under the mode of the session's current database, or a stricter
one if it names another database: from `crm`, `SELECT … FROM shop.orders` is
enforced. Naming a laxer database never lowers the mode, and `information_schema`
and the other server schemas do not count. `USE` moves the session to the new
database's mode, and a prepared statement is prepared again when that changes its
mode. Each audit line records the mode the statement ran under.

---

## Performance

Statements of the same shape share one plan: tenant-guard parses and rewrites
`SELECT … WHERE id = 5` once, and for `id = 6` it only fills the new literal into
the cached rewrite. A statement whose handling depends on a literal's value (a
tenant id written in the query, a `sql_mode`, the tenant token) is always analysed
in full. `plan_cache_mb` under `[limits]` sets the cache size (default 64; 0 turns
it off).

Measured with PHP mysqli against MySQL 8.0 in Docker on a 4-core Windows laptop,
3000 runs per statement. The "added" columns are the median per-run difference
from sending the same statement straight to MySQL:

| Statement | Direct p50 | Through proxy p50 | Added p50 | Added p50, cache off |
|---|---:|---:|---:|---:|
| `SELECT 1` | 1715 µs | 1911 µs | 158 µs | 316 µs |
| Point select | 1770 µs | 2025 µs | 203 µs | 420 µs |
| Prepared select | 1748 µs | 1916 µs | 124 µs | 141 µs |
| Join, 20 rows | 2214 µs | 2523 µs | 250 µs | 651 µs |
| Derived table (`EXISTS` added) | 1937 µs | 2191 µs | 201 µs | 554 µs |
| Update one row | 1688 µs | 1925 µs | 190 µs | 359 µs |

Most of the added time is the extra network hop. These figures are with plain
TCP on both legs. With `[backend.tls]` on and the direct baseline still plain,
the added time rose by roughly 50–70 µs at the median. Deciding what to do with a
statement takes 7–41 µs on a cache hit and 44–241 µs without the cache
(`cargo run --release -p tg-sql --example decision_time`). Prepared statements
are analysed once, at prepare time.

**Connection pool.** When a client disconnects, its backend connection is reset
(`COM_RESET_CONNECTION`: an open transaction is rolled back, and variables,
temporary tables, prepared statements and locks are dropped) and kept for the
next client that logs in with the same options (capabilities, character set,
database). That client skips the TCP, TLS and login round trips, which matters
most for PHP and other stacks that connect once per request. A connection is
never shared by two clients at once; one whose reset fails, or that no longer
answers, is closed. `pool_max_idle` (default 16; 0 turns the pool off) and
`pool_idle_seconds` (default 60) under `[backend]` set the size and how long an
idle connection is kept. `tg_backend_pool_*` metrics count reuse and closes.

Run the measurement yourself with `tests/e2e/bench.sh`. In production, the
`tg_decision_seconds` histogram (by cache result) and `tg_plan_cache_lookups_total`
show the same numbers.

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

**SQL that changes how SQL is read is refused.** tenant-guard must read every
statement the way the server will. So it refuses `sql_mode` values with
`NO_BACKSLASH_ESCAPES` or `ANSI_QUOTES`, or a mode that includes it: `ANSI`, and
MariaDB's `ORACLE`, `MSSQL`, `DB2`, `POSTGRESQL` and `MAXDB`. It also refuses
MariaDB's `/*M! … */` executable comments. Before using a backend session, and
again after a reset, after any statement that sets `sql_mode` (Rails sets it
with an expression at connect), and when a `*` session binds a tenant, it reads
the session's `sql_mode`. If that value has one of these modes, for example from the server's
global `sql_mode`, it refuses the connection. It also ends any session where the
server reports `NO_BACKSLASH_ESCAPES`.

---

## Compatibility (planned)

| Databases | Drivers |
|---|---|
| MySQL 8.0, 8.4, 9.x | PHP mysqli and PDO, Python PyMySQL and mysqlclient, Node.js mysql2, Go go-sql-driver, Java Connector/J and MariaDB Connector/J, Ruby mysql2 |
| MariaDB 10.11, 11.4 | |

The end-to-end tests run today against MySQL 8.0, MySQL 8.4 and MariaDB 11.4
(`TG_BACKEND=mysql84` or `TG_BACKEND=mariadb tests/e2e/run.sh`). The clients are PHP mysqli, the `mysql`
command-line client and the `mariadb` command-line client (`tests/e2e/cli.sh`). In
a tenant session the command-line clients can run queries, `SHOW TABLES`,
`SHOW WARNINGS`, `SHOW FULL FIELDS` and piped scripts. Listed MariaDB sequences work (`NEXTVAL`, `NEXT VALUE FOR`, `LASTVAL`),
and so do per-tenant ones, including `SETVAL`.
MariaDB-only syntax the parser does not read is refused, not passed:
`SET STATEMENT … FOR`, `FOR SYSTEM_TIME` and `TABLE t`.

The Unix socket listener is tested on Linux: `tests/e2e/linux.sh` builds and
tests in Docker (from any system), and `tests/e2e/socket.sh` runs that build
inside the database container, with the `mysql` and `mariadb` clients
connecting over the socket.

The packaging has its own tests:
- `tests/e2e/docker.sh` builds the image and runs it against the test database.
- `tests/e2e/systemd.sh` installs the unit under a real systemd in a Debian
  container and checks start, reload, restart after a crash, the socket's group
  access and stop.
- `tests/e2e/packages.sh` runs the static binary on an image with no C library.
  It then installs, configures, upgrades and removes the `.deb` on Debian 13 and
  the `.rpm` on Rocky Linux 9.
- `tests/e2e/helm.sh` lints the Helm chart, then installs it in k3s, in Docker,
  in both modes. It checks logins and isolation through it, metrics, reload, and
  upgrades with and without a restart.

`tests/e2e/docs.sh` tests the docs site:
- it builds the book and checks every internal link;
- it compares the error codes and metrics pages with the code;
- it verifies the token signers and test vectors with the proxy;
- it runs the quick start against MySQL 8.4.

Two generated-input tests look for what hand-written cases miss:

- `cargo test -p tg-sql --test props` writes statements from a grammar (joins,
  subqueries, CTEs, `UNION`, writes, odd literals and comments) and random text,
  and checks for every session kind that analysis never panics or overflows the
  proxy's 2 MiB thread stack, that every rewrite parses again, and that the plan
  cache agrees with a full analysis. Run more cases with `PROPTEST_CASES=50000`.
- `tests/e2e/isolation.php`, part of `run.sh`, sends random reads and writes
  through the proxy as tenant 1 against the real database. Every column a read
  returns names whose rows it came from, and any other tenant fails the run; a
  checksum of the other tenants' rows must survive every write. It prints its
  seed, and `TG_ISO_SEED` repeats a run. `TG_ISO_DIRECT=1` sends the same
  statements without the proxy, to show the checks catch leaks.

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
