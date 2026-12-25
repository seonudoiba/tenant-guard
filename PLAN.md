# tenant-guard — project plan

Status: draft v2 (general open-source product) · 2026-12-15 · original spec: [DESIGN.md](DESIGN.md)

---

## 1. Summary

tenant-guard is an open-source proxy that gives MySQL and MariaDB **row-level tenant
isolation**, the feature PostgreSQL offers as row-level security. It sits between any
application and the database. It parses every statement and adds the tenant
condition to it, or refuses the statement, so that a query cannot read or write
another tenant's rows, even when the application forgets the tenant filter. When it
cannot prove a statement is safe, it refuses it.

It is meant for shared-schema multi-tenant applications (SaaS, school, clinic,
accounting and similar systems) that use one tenant column such as `tenant_id`,
`org_id` or `school_id`.

---

## 2. Goals

### 2.1 Product goals

| # | Goal | Measured by |
|---|---|---|
| G1 | **Isolation:** a tenant session cannot read, insert, update or delete rows of another tenant | Isolation suite (§9.3) and property tests (§9.4) find no leak |
| G2 | **Fail closed:** unparseable, unknown or ambiguous statements are refused in enforce mode with a clear MySQL error | Every refusal has a documented error code and an audit entry |
| G3 | **Drop-in:** works with the common drivers and frameworks with a config change and one line of code | Driver conformance matrix (§9.7) is green |
| G4 | **Low overhead:** p99 added latency under 300 µs on cached statements | Benchmark gate in CI |
| G5 | **Safe adoption:** observe mode shows what would change before anything is blocked | Every user can run observe mode with no change in behaviour |
| G6 | **Auditability:** every rewrite, refusal and admin statement is logged | JSON-lines audit log; Prometheus metrics |
| G7 | **Robustness:** no crash on any input from the client or the backend | 24 h of fuzzing without a crash before each minor release |
| G8 | **Trust:** users can check the safety claims | Public threat model, test corpus, external security review before 1.0 |

### 2.2 Project goals (open source)

- Apache-2.0 OR MIT dual licence, as is usual for Rust projects.
- Release `0.1` (observe only) early, so users can measure their own applications
  before enforce mode exists.
- Documented, versioned token format with test vectors, so anyone can write a signer.
- A public compatibility matrix for database versions and drivers.
- A security disclosure process from the first public release.

### 2.3 Non-goals

- Not a general MySQL proxy: no load balancing, read/write splitting or sharding
  (use ProxySQL or Vitess for those).
- No protection against a compromised application that holds the signing key. The
  proxy protects against application **bugs**, not against an attacker who controls
  the application.
- No row policies other than one tenant column, and no column masking (maybe later).
- No database-per-tenant routing (maybe later, see §13).
- Stored procedures, triggers and functions that touch tenant tables are not
  analysed; `CALL` is refused for tenant sessions.
- No multi-statement queries.

---

## 3. Architecture

```
application ──TCP/Unix socket──▶ tenant-guard ──TCP──▶ MySQL / MariaDB
                                       │
                        ┌──────────────┼───────────────────────────┐
                        │ client codec │ session state (tenant id) │
                        │ SQL parser   │ table registry            │
                        │ rewriter     │ plan cache (fingerprint)  │
                        │ policy       │ backend pool              │
                        └──────────────┴───────────────────────────┘
                                       │
                     metrics (Prometheus) · audit log (JSON lines)
```

### 3.1 Request path for one `COM_QUERY`

```
client packet
  → codec: decode the command
  → session: is a tenant bound? (no → only binding, driver init queries, PING, QUIT)
  → fingerprint(normalized SQL) + tenant → plan cache
       hit  → fill the cached template with the literals → forward
       miss → parse (sqlparser, MySqlDialect)
              → classify (statement kind, table references with scope and alias)
              → policy: Pass | Rewrite(ast) | Refuse(code, reason)
              → rewrite (VisitorMut) → print → cache the template
  → mode: observe → forward the original, log the decision
          enforce / strict → forward the rewrite, or send ERR to the client
  → backend: stream the result packets back without buffering
  → audit + metrics
```

### 3.2 Connection flow

1. The client connects. The proxy runs the server side of the handshake itself and
   terminates auth: `caching_sha2_password` or `mysql_native_password`, switching
   each client to a plugin its user has a hash for. caching_sha2 hashes are
   MySQL's salted `$A$005$` form (copyable from `mysql.user`): the first login after
   a start does full authentication (password over TLS, or RSA-encrypted), and
   later logins take the fast path from an in-memory digest, as MySQL does. An
   unsalted SHA256(SHA256(password)) is also accepted for fast-path-only users. `CLIENT_MULTI_STATEMENTS`, compression and
   `LOCAL INFILE` are removed from the capabilities it offers.
2. The proxy takes a backend connection from its pool. It logs in with **its own**
   credentials (`caching_sha2_password` is required, since MySQL 8.4 disables
   `mysql_native_password` by default and 9.x removes it).
3. The session gets bound to a tenant (§3.3).
4. Every later statement is parsed, classified, rewritten or refused, then forwarded.
5. Platform sessions (§3.5) bind to the special tenant `*` (all tenants, read and
   write) or `*:ro` (all tenants, read only). `*` passes statements unchanged; `*:ro`
   passes reads unchanged and refuses every write. Each statement is audited.

### 3.3 Tenant binding methods

Different stacks need different ways to say who the tenant is. All methods produce
the same session state.

| Method | How | Good for |
|---|---|---|
| **Signed token** (default) | `SET @__tenant = 'v1.<tenant>.<actor>.<expiry>.<nonce>.<hmac>'`, intercepted and never sent to the database | Any driver; per-request binding in PHP, Python, Ruby |
| **Connection attribute** | Same token in the handshake's connection attributes (`CLIENT_CONNECT_ATTRS`, key `tg_tenant`) | Drivers that let you set attributes; no extra round-trip |
| **User mapping** | Each proxy login user is mapped to one tenant in the config (`tenant` in `[[frontend.users]]`) | Few tenants, or separate services per tenant |

Bindings made at login (connection attribute, user mapping) are checked before the
login's OK: in enforce mode a bad token refuses the login, in observe mode it is
audited and the session starts as it would without it. `COM_RESET_CONNECTION`
returns the session to its login binding rather than to unbound. A pinned login
refuses any token for another tenant (`pinned_login`); a token for its own tenant
is accepted, and sets the actor.

The token format is specified in `docs/spec/token-v1.md`, with test vectors in
`spec/token-v1-vectors.json`. The HMAC is SHA-256 and is compared in constant time.

Token fields:

| Field | Value |
|---|---|
| `tenant` | A tenant id, `*` (all tenants) or `*:ro` (all tenants, read only) |
| `actor` | Optional, free text chosen by the app, e.g. `user:381` or `admin:17`. Empty when not used. Written to every audit line of the session; never used for decisions |
| `expiry` | Unix seconds |
| `nonce` | Random, so two tokens for the same tenant differ |

Fields are base64url-encoded, so tenant ids and actors may contain any character.
Signers can be configured to refuse `*` and `*:ro` unless a separate platform key is
used (`[token] platform_secret_file`), so a normal web request can never produce a
platform token by mistake.

### 3.5 Platform admin access

| Need | Token | Effect |
|---|---|---|
| Support: see what one tenant sees | `tenant = 42`, `actor = admin:17` | Exactly the tenant's view, fully filtered. The audit log shows the admin acting as tenant 42 |
| Reports across tenants | `tenant = *:ro`, `actor = job:monthly-report` | Reads pass unchanged; any write is refused |
| Migrations, cron jobs that write, platform tools | `tenant = *`, `actor = job:billing` | Everything passes unchanged and is audited |

The docs recommend impersonation for support work and keeping `*` for jobs. A metric
counts `*` statements per actor, and an alert can fire when `*` is used outside the
expected actors (`[policy] platform_actors = ["job:*", "migrate"]`).

### 3.4 Session rules

| Topic | Rule |
|---|---|
| Backend affinity | A client connection keeps one backend connection for its whole life, because transactions, variables, temporary tables, `USE` and prepared statements belong to the connection. The pool only saves the cost of opening connections. |
| Returning to the pool | Only when the client leaves between commands (`COM_QUIT` or a closed socket); after an error the connection is closed. `COM_RESET_CONNECTION`, then a check that it left the connection as a new login would be (no transaction, the login's character set, a `sql_mode` that is read safely), then back to the pool, keyed by capabilities, character set and current database. Anything else closes it. A pooled connection is checked before reuse (it answers, and the global `sql_mode` would still let a new login in). `[backend] pool_max_idle` (default 16, 0 = off) and `pool_idle_seconds` (default 60). |
| Switching tenants | Allowed with a new valid token **only outside a transaction**. Application connection pools (Java, Node, Go) reuse a connection for several tenants, so a switch must be possible. A switch inside a transaction is refused. |
| Prepared statements after a switch | Rewritten statements carry the old tenant as a literal. On a switch, the proxy marks every mapped statement as stale and prepares it again on the backend when it is next executed. The client keeps its statement ids. |
| `COM_RESET_CONNECTION` from the client | Clears the statement map and returns to the login binding (unbound, or the tenant from the connection attribute or user mapping). `COM_CHANGE_USER` is not supported. |
| Token expiry | `expiry_mode = "at_bind"` (default) or `"per_statement"`. |
| No tenant bound yet | Only binding, `COM_PING`, `COM_QUIT` and the driver init queries on the allowlist (`SET NAMES`, `SET autocommit`, `SELECT @@…`, `SHOW VARIABLES LIKE …` and similar, per driver) are accepted. |
| Statements in a tenant session | Queries and writes (rewritten), session `SET`, transactions, `USE` of a guarded schema, `SHOW VARIABLES` / `STATUS` / `COLLATION` / `CHARSET`, `SHOW [FULL] TABLES [FROM db] [LIKE … | WHERE …]` for a guarded schema (the table list is the same for every tenant; a `WHERE` may not hold a subquery or a stored function), `SHOW WARNINGS` / `ERRORS`, `SHOW [FULL] COLUMNS`, `SHOW INDEX` / `KEYS` and `SHOW CREATE TABLE` for a registry table that isn't `deny`, and on MariaDB the listed sequences (`NEXTVAL`, `LASTVAL`, `NEXT` / `PREVIOUS VALUE FOR`, not `SETVAL`). Everything else, including DDL and other `SHOW` statements, is refused. |
| Server sql_mode | ANSI_QUOTES has no status flag, so after the backend login (and after `COM_RESET_CONNECTION`, after any statement that sets `sql_mode` in a session other than `*`, and when a `*` session binds a tenant) the proxy reads `@@SESSION.sql_mode`. A string value is also checked before it is sent; an expression (Rails' connect-time `CONCAT(REPLACE(@@sql_mode, …))`) is known only after it runs, and a bad result ends the session with an error. A mode that changes how SQL is read (`ANSI_QUOTES`, `NO_BACKSLASH_ESCAPES`, or `ANSI`, `ORACLE`, `MSSQL`, `DB2`, `POSTGRESQL`, `MAXDB`, which include it) refuses the connection. |
| Unknown tables | A table not listed in the registry is refused in enforce mode and logged as `unknown_table` in observe mode. |

---

## 4. Table registry

```toml
[tenancy]
default_column = "tenant_id"
id_type = "int"                 # int | string (for UUIDs, slugs)
databases = ["app"]             # schemas the proxy guards; others are refused

[tables]
# Tables that carry the tenant column directly.
tenant = ["customers", "orders", "invoices", "app.audit_events"]

# Shared, read-only for tenant sessions.
global = ["countries", "currencies", "plans", "migrations"]

# Shared, read AND write, no tenant filter. Opt in table by table.
# For framework tables that have no tenant column (sessions, queues, cache).
shared = ["sessions", "jobs", "failed_jobs", "cache", "password_reset_tokens"]

# Tenant sessions may never touch these.
deny = ["platform_users", "api_keys_platform"]

# Views that read tenant tables. They are treated as tenant tables.
views_as_tenant = ["v_customer_balances"]

# MariaDB sequences tenants may use: NEXTVAL / NEXT VALUE FOR and LASTVAL /
# PREVIOUS VALUE FOR. One counter shared by all tenants, so SETVAL is refused in
# tenant sessions and NEXTVAL / SETVAL in `*:ro` sessions. Allowed only when the
# backend's handshake says MariaDB: on MySQL these names call stored functions.
sequences = ["order_seq"]

# MariaDB sequences with one counter per tenant: in tenant 42's session the proxy
# renames NEXTVAL(invoice_seq) to NEXTVAL(`invoice_seq_42`). Tenants may SETVAL
# their own, never name another's. Tenant ids in names: letters, digits and `-`;
# a shared sequence may not be named like a tenant's own (invoice_seq_7).
tenant_sequences = ["invoice_seq"]

# The tenants table itself: the tenant is the row's own key.
# A tenant may read and update only its own row; insert and delete are refused.
[tables.root]
table = "tenants"
key = "id"
protected_columns = ["id", "plan_id", "status"]   # tenants may not change these

# Tables whose tenant column has another name.
[tables.column_overrides]
legacy_contacts = "org_id"

# Tables that have no tenant column and belong to a tenant through a parent (§5.2).
[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
parent_key = "id"
```

Tables can be named with or without a schema; patterns such as `app.tmp_*` are
allowed in `global` and `deny`.

### 4.1 Table kinds

| Kind | Example | Rule for tenant sessions |
|---|---|---|
| `tenant` | `orders`, `invoices` | Filtered on the tenant column |
| `derived` | `order_lines` | Filtered through the parent table (§5.2) |
| `root` | `tenants` | Only its own row (`tenants.id = N`); read and update allowed; insert and delete refused; protected columns can't change (§5.3) |
| `global` | `countries`, `plans` | Read-only, no filter |
| `shared` | `sessions`, `jobs`, `cache` | Read and write, no filter. Explicit opt-in; counted in metrics; flagged by `registry check` if the table gains a tenant column |
| `deny` | `platform_users` | Refused |
| (not listed) | — | Refused in enforce mode as `unknown_table` |

`shared` is the one kind that lets a tenant session write rows that other tenants can
read. The docs explain the risk: use it only for tables whose rows are keyed by
something secret or private to the request (a session id, a job id), never for
business data.

### 4.2 Draft and drift check

`tenant-guard registry draft --host … --user … --database …` reads `information_schema` and writes a draft:

- every table with the tenant column becomes `tenant`;
- the table that the tenant columns' foreign keys point to is suggested as `root`;
- every foreign key that leads to a tenant table is suggested as `derived`;
- well-known framework tables (Laravel, Django, Rails, Symfony, Spring Session) are
  suggested as `shared`, commented out, for a person to confirm;
- everything else is listed as `unclassified` for a person to decide on. `tenant-guard registry check` compares the
registry with the live schema and reports drift, and can run in CI.

---

## 5. Rewriting and refusal rules

### 5.1 Tables with a tenant column

| Statement | Rule |
|---|---|
| `SELECT` | For every tenant table reference (FROM, JOIN, subquery, CTE, derived table, `IN (SELECT …)`, `EXISTS`, every `UNION` branch), add `alias.<col> = N` to that scope's WHERE (inner joins) or to the ON clause (outer joins, so the LEFT JOIN meaning is kept). |
| `INSERT … VALUES` | If the tenant column is in the column list, it must equal N in every row, otherwise refuse. If it is missing, inject the column and the value. |
| `INSERT … SELECT` | The target as above, and the SELECT rewritten. |
| `UPDATE` / `DELETE` (single and multi-table) | Add the predicate for each tenant table. Refuse `SET <col> = …` to any other value. |
| `REPLACE`, `INSERT … ON DUPLICATE KEY UPDATE` | As INSERT, and the update part may not change the tenant column. |
| Writes to `global` tables | Refused for tenant sessions. |
| Any reference to `deny` tables | Refused for tenant sessions. |
| DDL, `LOAD DATA`, `CALL`, `SET GLOBAL`, `GRANT`, `SELECT … INTO OUTFILE`, `HANDLER`, SQL-level `PREPARE`/`EXECUTE`, `LOCK TABLES` | Refused for tenant sessions; only `*` allows them. |
| `information_schema`, `performance_schema`, `mysql.*`, `sys.*` | Tenant sessions may read the `information_schema` views that describe the schema (`SCHEMATA`, `TABLES`, `COLUMNS`, `STATISTICS`, `KEY_COLUMN_USAGE`, `TABLE_CONSTRAINTS`, `REFERENTIAL_CONSTRAINTS`, `CHECK_CONSTRAINTS`, `CHARACTER_SETS`, `COLLATIONS`, `COLLATION_CHARACTER_SET_APPLICABILITY`, `ENGINES`), unfiltered and never written. Everything else in them is refused. |
| Unparseable SQL | Refused in enforce mode unless its fingerprint is allowlisted; passed and logged in observe mode. |
| Multi-statements | `CLIENT_MULTI_STATEMENTS` is removed in the handshake. |
| Prepared statements | Rewritten at `COM_STMT_PREPARE`. The predicate is injected as a literal, so the parameter count does not change. Statement ids are mapped from client to backend per session. If the tenant column comes from a `?` placeholder, its value is checked at `COM_STMT_EXECUTE`. |
| strict mode | Also refuse queries that already have a tenant condition with a different value, including inside `OR` and `IN` lists. |

### 5.2 Derived tables (tenant through a parent)

| Statement | Rule |
|---|---|
| `SELECT`, `UPDATE`, `DELETE` | Add `EXISTS (SELECT 1 FROM <parent> p WHERE p.<parent_key> = alias.<foreign_key> AND p.<col> = N)`. The parent may itself be derived, so this nests. |
| `INSERT` / `REPLACE` | The proxy checks with a query on the backend that every foreign key value belongs to tenant N before it forwards the insert. If the value is not a literal or a parameter, the statement is refused. |
| `UPDATE … SET <foreign_key> = …` | Checked the same way. |

The documentation recommends adding the tenant column to derived tables where
possible, because a direct column is faster and simpler.

### 5.3 The root table

| Statement | Rule |
|---|---|
| `SELECT` (and every reference in joins and subqueries) | Add `alias.<key> = N`, so a tenant sees only its own row |
| `UPDATE` | Add `<key> = N`; refuse any `SET` of a protected column |
| `INSERT`, `REPLACE`, `DELETE` | Refused for tenant sessions; only `*` may create or delete tenants |

### 5.4 Shared and global tables

| Statement | `global` | `shared` |
|---|---|---|
| `SELECT` | Passes unchanged | Passes unchanged |
| `INSERT`, `UPDATE`, `DELETE`, `REPLACE` | Refused | Passes unchanged |
| Join with a tenant table | Only the tenant table is filtered | Only the tenant table is filtered |
| `INSERT … SELECT` from a tenant table into it | — | The SELECT is filtered |

### 5.5 Platform sessions

| Statement | `*` | `*:ro` |
|---|---|---|
| Reads | Pass unchanged, audited | Pass unchanged, audited |
| Writes, DDL, `CALL`, `LOAD DATA` | Pass unchanged, audited | Refused (`readonly_platform`) |
| `deny` tables | Allowed | Read only |

### 5.6 Plan cache

Key: the statement's shape, meaning its text with number and string literals
replaced by slots, plus the tenant kind (integer, string, `*`, `*:ro`) and strict
mode. The tenant id itself is a slot, so the cache size does not grow with the
number of tenants. Value: the rewritten SQL cut into a template with literal and
tenant slots, or the pass or refusal. Most application traffic repeats, so most
statements skip the parser. The cache is cleared when the registry is reloaded.

A plan is shared only when no decision depended on a literal's value. On a miss,
the shape is analysed with unique markers in the slots, and the plan is kept only
if, filled with the real literals, it gives exactly the real analysis. The
rewriter flags every decision that reads a value (tenant column checks, strict
mode, the token, `sql_mode`); a flagged shape is stored as uncacheable and always
analysed in full. Statements with `/*! … */` comments skip the cache. Built in
`tg-sql/src/cache.rs` (moka, weighted by bytes); a test runs the whole snapshot
corpus through it with changed literals and compares each result with a full
analysis.

---

## 6. Modes

- **observe:** parse and decide, log what would have been rewritten or refused,
  forward the original. For the first weeks on a live system.
- **enforce:** rewrite and refuse.
- **strict:** enforce, and also refuse statements that already carry a tenant
  condition with another value.

The mode can be set globally and overridden per database (`[policy.databases]`),
so a team can enforce on one schema while it observes another. A statement runs
under the strictest mode among the session's current database and every guarded
database it names (`USE` and `COM_INIT_DB` count their target); the server's own
schemas do not count. Naming a laxer database never lowers the mode. A token bind
uses the current database's mode. A prepared statement is prepared again when the
session moves to a database with another mode.

---

## 7. Deliverables

| ID | Deliverable | Form |
|---|---|---|
| D1 | `tenant-guard` binary | Static musl builds for x86_64 and aarch64 Linux; macOS builds for development |
| D2 | Container image | Distroless, non-root, multi-arch, signed (cosign), with an SBOM |
| D3 | Packages | `.deb` and `.rpm` with a systemd unit; Homebrew formula; `cargo install` |
| D4 | Config | `tenant-guard.example.toml` and `tenant-guard check-config` |
| D5 | Registry tools | `registry draft` and `registry check` |
| D6 | Token spec and signers | `docs/spec/token-v1.md`, test vectors, signers for PHP, Python, Node.js, Go, Java, Ruby |
| D7 | Framework guides | Laravel, Symfony, Django, Rails, Spring Boot, Express/NestJS, Go `database/sql` |
| D8 | Helm chart | Sidecar and standalone deployment on Kubernetes |
| D9 | Observability | `/healthz`, `/readyz` and `/metrics`; Grafana dashboard; Prometheus alert rules |
| D10 | Test suites | Unit, insta snapshots, public SQL corpus, isolation tests, proptest, fuzz targets, driver conformance |
| D11 | Benchmarks | criterion and an end-to-end load test, with a CI gate |
| D12 | Documentation site | mdBook: quick start, concepts, threat model, configuration reference, error codes, audit-log schema, runbook, FAQ |
| D13 | Example application | A small multi-tenant app in `examples/` used in the quick start and the e2e tests |
| D14 | Security review | External review report published before 1.0 |

---

## 8. Folder structure

```
tenant-guard/
├── Cargo.toml                    # workspace: members, shared deps, lints, release profile
├── Cargo.lock
├── rust-toolchain.toml           # pinned stable + musl targets; MSRV documented
├── deny.toml                     # cargo-deny: licences, advisories, sources
├── rustfmt.toml
├── clippy.toml
├── tenant-guard.example.toml
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md                   # disclosure process, supported versions
├── GOVERNANCE.md
├── LICENSE-APACHE
├── LICENSE-MIT
├── DESIGN.md                     # original spec
├── PLAN.md                       # this file
│
├── crates/
│   ├── tg-protocol/              # MySQL/MariaDB wire protocol
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── packet.rs         # length + sequence id framing, 16 MiB split/join
│   │   │   ├── codec.rs          # tokio-util Decoder/Encoder
│   │   │   ├── capabilities.rs   # strips MULTI_STATEMENTS, COMPRESS, LOCAL_FILES
│   │   │   ├── handshake.rs      # HandshakeV10, HandshakeResponse41, SSLRequest, connect attrs
│   │   │   ├── auth/
│   │   │   │   ├── mod.rs
│   │   │   │   ├── native.rs     # mysql_native_password
│   │   │   │   └── caching_sha2.rs   # fast auth, full auth over TLS / RSA
│   │   │   ├── command.rs        # COM_QUERY, COM_STMT_*, COM_PING, COM_QUIT, COM_INIT_DB, COM_RESET_CONNECTION, COM_CHANGE_USER
│   │   │   ├── response.rs       # OK, ERR, EOF, column definitions, text and binary rows
│   │   │   ├── stmt.rs           # PREPARE_OK, EXECUTE parameters, SEND_LONG_DATA
│   │   │   ├── flavor.rs         # MySQL vs MariaDB differences
│   │   │   ├── lenenc.rs
│   │   │   └── error.rs
│   │   └── tests/
│   │
│   ├── tg-sql/                   # parsing, classification, rewriting; pure functions
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── parse.rs          # sqlparser + MySqlDialect wrapper
│   │   │   ├── normalize.rs      # literals → placeholders
│   │   │   ├── fingerprint.rs    # xxh3
│   │   │   ├── classify.rs       # statement kind, table references
│   │   │   ├── scope.rs          # query, subquery, CTE, derived table, EXISTS, IN, UNION
│   │   │   ├── rewrite/
│   │   │   │   ├── mod.rs        # rewrite(stmt, tenant, registry) -> Decision
│   │   │   │   ├── select.rs
│   │   │   │   ├── insert.rs     # VALUES, SELECT, ON DUPLICATE KEY UPDATE, REPLACE
│   │   │   │   ├── update.rs
│   │   │   │   ├── delete.rs
│   │   │   │   ├── derived.rs    # EXISTS predicate through parent tables
│   │   │   │   ├── root.rs       # own-row filter, protected columns
│   │   │   │   ├── shared.rs     # global (read-only) and shared (read-write) tables
│   │   │   │   ├── platform.rs   # * and *:ro sessions
│   │   │   │   └── predicate.rs
│   │   │   ├── strict.rs
│   │   │   └── template.rs       # rewritten SQL with literal slots
│   │   ├── tests/
│   │   │   ├── snapshots/        # insta
│   │   │   ├── select.rs
│   │   │   ├── insert.rs
│   │   │   ├── update_delete.rs
│   │   │   ├── derived.rs
│   │   │   ├── root.rs
│   │   │   ├── shared.rs
│   │   │   ├── platform.rs
│   │   │   └── refusals.rs
│   │   └── benches/
│   │       └── rewrite.rs
│   │
│   ├── tg-policy/                # registry, binding, modes, decisions
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── registry.rs       # tenant / derived / root / global / shared / deny / views / overrides
│   │   │   ├── draft.rs          # information_schema → draft TOML
│   │   │   ├── drift.rs          # registry check against the live schema
│   │   │   ├── token.rs          # v1 token parse + verify (tenant, actor), key rotation, platform key
│   │   │   ├── binding.rs        # token, connection attribute, user mapping
│   │   │   ├── mode.rs
│   │   │   ├── decision.rs
│   │   │   ├── allowlist.rs      # driver init queries; fingerprints accepted after review
│   │   │   └── errors.rs         # refusal → ERR packet (§10)
│   │   └── tests/
│   │
│   ├── tg-proxy/                 # running proxy
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── listener.rs       # TCP and Unix socket; TLS (rustls)
│   │   │   ├── session.rs        # per-client state machine
│   │   │   ├── frontend.rs       # server-side handshake and auth
│   │   │   ├── backend.rs        # client-side handshake to the database
│   │   │   ├── pool.rs           # pool, reset on return, health checks
│   │   │   ├── stmt_map.rs       # statement id mapping; re-prepare after a tenant switch
│   │   │   ├── derived_check.rs  # foreign key ownership checks for derived inserts
│   │   │   ├── plan_cache.rs     # moka
│   │   │   ├── relay.rs          # streamed result sets
│   │   │   ├── reload.rs         # SIGHUP / admin / `tenant-guard reload`: registry, mode, keys, users, client TLS
│   │   │   └── shutdown.rs       # graceful drain
│   │   └── tests/
│   │
│   ├── tg-observe/
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── audit.rs          # JSON lines, non-blocking, rotation, literal redaction
│   │       └── metrics.rs
│   │
│   └── tenant-guard/             # binary
│       ├── src/
│       │   ├── main.rs
│       │   ├── cli.rs            # run | check-config | registry draft|check | token sign|verify
│       │   ├── config.rs
│       │   └── admin.rs          # /healthz, /readyz, /metrics, /reload
│       └── tests/
│
├── tests/                        # end-to-end test crate (tg-e2e)
│   ├── Cargo.toml
│   ├── common/
│   │   ├── db.rs                 # testcontainers: MySQL 8.0, 8.4, 9.x; MariaDB 10.11, 11.4
│   │   └── proxy.rs
│   ├── fixtures/
│   │   ├── schema.sql            # sample SaaS schema, 3 tenants, derived tables
│   │   └── seed.sql
│   ├── passthrough.rs
│   ├── observe.rs
│   ├── isolation.rs              # rewritten result == hand-written tenant query
│   ├── derived.rs
│   ├── root_and_shared.rs
│   ├── platform.rs               # impersonation, * and *:ro
│   ├── prepared.rs
│   ├── tenant_switch.rs
│   ├── refusals.rs
│   └── proptest_isolation.rs
│
├── conformance/                  # driver matrix, each in its own container
│   ├── php-mysqli/
│   ├── php-pdo/
│   ├── python-pymysql/
│   ├── python-mysqlclient/
│   ├── node-mysql2/
│   ├── go-sql-driver/
│   ├── java-connector-j/
│   ├── java-mariadb/
│   ├── ruby-mysql2/
│   └── run.sh
│
├── corpus/                       # public SQL corpus, also used for snapshots
│   ├── select/
│   ├── insert/
│   ├── update/
│   ├── delete/
│   ├── orm/                      # queries as Eloquent, Django ORM, ActiveRecord, Hibernate print them
│   ├── unparseable/              # known parser gaps, with upstream issue links
│   ├── registry.toml             # the schema every corpus statement is written against
│   └── README.md                 # how to contribute queries from your own app
│
├── fuzz/
│   ├── Cargo.toml
│   └── fuzz_targets/
│       ├── packet_codec.rs
│       ├── handshake_response.rs
│       ├── parse_and_rewrite.rs  # never panics; output re-parses; predicate present
│       └── token.rs
│
├── bench/
│   ├── e2e/
│   └── baseline.json
│
├── spec/
│   └── token-v1-vectors.json
│
├── clients/                      # tiny token signers, one package per language
│   ├── php/
│   ├── python/
│   ├── node/
│   ├── go/
│   ├── java/
│   └── ruby/
│
├── examples/
│   ├── docker-compose/           # app + proxy + MySQL quick start
│   ├── sample-saas/              # D13
│   ├── laravel/
│   ├── django/
│   ├── rails/
│   ├── spring-boot/
│   └── express/
│
├── deploy/
│   ├── docker/Dockerfile          # release build on distroless Debian, nonroot, HEALTHCHECK
│   ├── systemd/tenant-guard.service  # hardened unit; reload = `tenant-guard reload`
│   ├── systemd/tenant-guard.sysusers
│   ├── helm/tenant-guard/        # standalone (Deployment, Service, PDB) or sidecar (config and secrets, snippet in NOTES)
│   ├── packaging/                # nfpm.yaml, install scripts, build.sh (static musl binary, .deb, .rpm)
│   ├── prometheus/alerts.yml
│   └── grafana/tenant-guard.json
│
├── docs/
│   ├── book/                     # mdBook site (D12)
│   │   ├── book.toml
│   │   └── src/
│   │       ├── SUMMARY.md
│   │       ├── introduction.md
│   │       ├── quick-start.md    # includes quick-start.sh, which tests/e2e/docs.sh runs
│   │       ├── installation.md
│   │       ├── concepts.md
│   │       ├── threat-model.md
│   │       ├── binding.md
│   │       ├── token-format.md   # includes signers/sign.{php,py,mjs}; test vectors
│   │       ├── registry.md
│   │       ├── rules.md
│   │       ├── modes-and-rollout.md
│   │       ├── configuration.md
│   │       ├── cli.md
│   │       ├── error-codes.md
│   │       ├── audit-log.md
│   │       ├── metrics.md
│   │       ├── runbook.md
│   │       ├── compatibility.md
│   │       └── faq.md
│   ├── spec/
│   │   └── token-v1.md
│   └── adr/
│       ├── 0001-own-protocol-codec.md
│       ├── 0002-one-backend-per-session.md
│       ├── 0003-literal-predicate-in-prepared-statements.md
│       ├── 0004-tenant-switch-outside-transactions.md
│       └── 0005-derived-tables-via-exists.md
│
└── .github/
    ├── ISSUE_TEMPLATE/           # bug, parser gap (with the SQL), feature
    ├── PULL_REQUEST_TEMPLATE.md
    └── workflows/
        ├── ci.yml                # fmt, clippy, test, cargo-deny, insta check
        ├── e2e.yml               # database version matrix
        ├── conformance.yml       # driver matrix
        ├── bench.yml             # benchmark gate
        ├── fuzz.yml              # nightly fuzz run
        ├── docs.yml              # build and publish the mdBook site
        └── release.yml           # binaries, packages, signed images, SBOM
```

---

## 9. Test strategy

| Layer | Tool | What it proves |
|---|---|---|
| 9.1 Unit | `cargo test` | Framing, lenenc, token verify against the vectors, registry lookup |
| 9.2 Snapshots | insta | Every corpus statement produces the expected rewrite; changes are reviewed as diffs |
| 9.3 Isolation | testcontainers, 3 seeded tenants, every supported database version | Each query through the proxy as tenant A returns exactly what the hand-written `tenant_id = A` query returns, and no row of B or C |
| 9.4 Property | proptest | Generated SELECT/UPDATE/DELETE over the fixture schema never return or change another tenant's rows; rewritten SQL always re-parses |
| 9.5 Fuzz | cargo-fuzz | Codec, handshake, parser+rewriter and token never panic |
| 9.6 Benchmark | criterion + e2e load test | p50/p99 added latency, cached and uncached; CI fails on a p99 regression over 10 % |
| 9.7 Conformance | one container per driver | Connect, init queries, binding, queries, prepared statements, tenant switch and refusals behave the same in every driver |

---

## 10. Refusal error codes

All refusals are MySQL ERR packets whose message begins `tenant-guard:` and names a
stable reason, for example `tenant-guard: deny_table platform_users`.

| Code | SQLSTATE | Reasons |
|---|---|---|
| 1142 `ER_TABLEACCESS_DENIED_ERROR` | 42000 | `deny_table`, `global_write`, `root_insert_delete`, `root_protected_column`, `unknown_table`, `foreign_schema`, `readonly_platform` |
| 1227 `ER_SPECIFIC_ACCESS_DENIED_ERROR` | 42000 | `forbidden_statement` (DDL, LOAD DATA, CALL, SET GLOBAL, GRANT, …) |
| 1064 `ER_PARSE_ERROR` | 42000 | `unparseable` |
| 1045 `ER_ACCESS_DENIED_ERROR` | 28000 | Bad login to the proxy |
| 1105 `ER_UNKNOWN_ERROR` | HY000 | `no_tenant`, `bad_token`, `expired_token`, `switch_in_transaction`, `tenant_mismatch`, `derived_owner_mismatch`, `strict_conflict` |

The full list is part of the public API and only changes in a major version.

---

## 11. Observability

**Metrics:** `tg_connections_active`, `tg_connections_total`,
`tg_statements_total{kind,decision}`, `tg_refusals_total{reason}`,
`tg_parse_errors_total`, `tg_plan_cache_{hits,misses,entries}`,
`tg_added_latency_seconds` (histogram), `tg_backend_pool_idle`,
`tg_backend_connections_opened_total`, `tg_backend_pool_{reused,returned}_total`,
`tg_backend_pool_closed_total{reason}`,
`tg_backend_errors_total`, `tg_bind_failures_total{reason}`,
`tg_tenant_switches_total`, `tg_platform_statements_total{scope,actor}`,
`tg_shared_writes_total{table}`.

**Alerts:** refusal spike; `would_refuse` above zero in observe mode; pool exhausted;
`/readyz` failing; rising parse-error rate; `*` used by an actor outside
`platform_actors`.

**Audit log** (JSON lines), one line per rewrite, refusal, parse error and
platform-session statement. Every line carries the session's `actor`, so
impersonation is visible:

```json
{"ts":"2026-12-15T10:56:00.123Z","conn":812,"tenant":"42","actor":"admin:17","mode":"enforce",
 "decision":"rewrite","kind":"select","fingerprint":"9f2c…","tables":["orders"],
 "reason":null,"sql_original":"SELECT …","sql_rewritten":"SELECT … AND o.tenant_id = 42",
 "latency_us":41}
```

Literals can be redacted (`audit.redact_literals = true`). The schema is versioned
and documented.

---

## 12. Milestones and releases

About 26 weeks to 1.0. Public releases start after M1.

| # | Weeks | Deliverable | Done when | Release |
|---|---|---|---|---|
| M0 | 3 | Pass-through proxy: handshake (incl. `caching_sha2_password` to the backend), COM_QUERY, COM_STMT_*, COM_PING, COM_QUIT, COM_INIT_DB, result sets, pool, TCP and Unix socket | The sample app and the driver conformance suite run through it on MySQL 8.0/8.4 and MariaDB 11.4; latency recorded | — |
| M1 | 3 | Parse and classify; registry with all table kinds, `draft` and `check`; observe mode; audit log; metrics | The public corpus and the ORM corpus are parsed; parser gaps are listed with upstream issues | **0.1** observe-only |
| M2 | 4 | Rewriting SELECT, UPDATE, DELETE with joins, subqueries, CTEs, UNION; root, global and shared table rules | Snapshots pass on the corpus; isolation suite equals hand-written queries on all databases | 0.2 (enforce behind a flag) |
| M3 | 3 | INSERT variants, prepared statements, tenant switch with re-prepare, plan cache | p99 added latency under 300 µs on cached statements | 0.3 |
| M4 | 3 | Enforce and strict modes, TLS, token v1 (tenant + actor) and signers, `*` / `*:ro` platform sessions, platform key, connection-attribute and user-mapping binding, fuzzing, error codes | 24 h of fuzzing without a crash; every refusal has a documented code | **0.4** enforce |
| M5 | 3 | Derived tables, per-database modes, config reload, Helm chart, packages, framework guides, docs site | Derived-table isolation tests pass; quick start works from a clean machine in 10 minutes | 0.5 |
| M6 | 4 | Beta with 3–5 design partners (observe, then enforce in production); external security review; fixes | Each partner runs two weeks in observe mode with zero unexplained `would_refuse`, then enforces; review findings fixed | 0.9 RC |
| M7 | 3 | Hardening, API freeze (config, token v1, error codes, audit schema), 1.0 release | No open high-severity issues; compatibility matrix published | **1.0** |

```
Week  1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26
M0    ███████
M1          ███████
M2                ██████████
M3                          ████████
M4                                   ████████
M5                                            ████████
M6                                                     ██████████
M7                                                                ███████
```

---

## 13. Roadmap after 1.0 (not committed)

- Database-per-tenant routing as a second isolation mode
- Column masking and per-role read rules
- A second tenant column (for example tenant plus workspace)
- Stored-procedure allowlists with reviewed bodies
- Statement-level rate limits per tenant
- MySQL compressed protocol
- PostgreSQL frontend, if users ask for a portable option

---

## 14. Deployment patterns

| Pattern | Where | Notes |
|---|---|---|
| On the database host | systemd unit on `127.0.0.1:3307` or a Unix socket; the database only on localhost | Simplest for a single server |
| Sidecar | One proxy per application pod (Helm chart) | No extra network hop; each pod has its own pool |
| Central | A proxy service in front of the database | Fewer backend connections; run at least two behind a TCP load balancer |

In every pattern the database must accept the application's traffic **only** from
the proxy (network rules or `GRANT … @'proxy-host'`), otherwise the protection can be
bypassed. The proxy's backend user has DML rights only. Migrations and cron jobs use a
`*` session or a separate direct user.

**Health:** `/healthz`, `/readyz` and `/metrics` on a separate admin port.

**Rollback:** point the application at the database directly again. tenant-guard
changes no data or schema, so there is no data step. Take a backup before the first
production switch.

**Key rotation:** set the new key in `secret_file` and the old one in
`previous_secret_file`, reload, deploy the new key to the application, and remove the
old key after the longest token lifetime.

---

## 15. Open-source project setup

- **Licence:** Apache-2.0 OR MIT.
- **Versioning:** SemVer. Until 1.0, minor versions may break config. From 1.0, the
  stable API is the config format, token v1, error codes, audit schema and metric names.
- **Security:** `SECURITY.md` with a private reporting address and GitHub security
  advisories; fixes for the latest minor version and the one before.
- **Contributions:** DCO sign-off. A "parser gap" issue template that asks for the
  SQL. Corpus contributions are welcome and are the easiest way to help.
- **CI:** every pull request runs lint, unit tests, snapshots, e2e on one database
  version, and the benchmark gate. The full database and driver matrix and fuzzing
  run nightly.
- **Name:** check that `tenant-guard` is free on crates.io, Docker Hub and GitHub
  before 0.1.

---

## 16. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| SQL that sqlparser cannot read | Refusals in enforce mode | Observe mode measures it; fix upstream in sqlparser; allowlist by fingerprint; corpus from real ORMs |
| A business table marked `shared` by mistake | Leak | `shared` needs explicit opt-in; `registry check` flags shared tables that have a tenant column or foreign keys to tenant tables; writes are counted per table |
| Platform tokens issued from ordinary request code | All-tenant access from a web request | Separate platform key; `platform_actors` alert; `*:ro` for reporting |
| Views, functions or triggers that hide tenant tables | Leak | `views_as_tenant`; `CALL` refused; docs warn about triggers; `registry check` flags views |
| Rewrite changes query meaning (outer joins, aggregates, `NOT EXISTS`) | Wrong results | ON-clause injection for outer joins; isolation suite compares against hand-written queries |
| Direct database access bypasses the proxy | Protection bypassed | Documented as required setup; `/readyz` warns if the backend user has rights beyond DML |
| Driver differences (init queries, auth, prepared-statement behaviour) | Broken connections | Driver conformance matrix; per-driver init allowlists |
| MySQL vs MariaDB protocol and SQL differences | Bugs on one of them | `flavor.rs`; e2e matrix across both |
| Overstated safety claims | Lost trust after a leak | Public threat model with clear limits; external review; fast disclosure process |
| Performance regression | Slower apps | Plan cache; benchmark gate |
| Maintainer load | Slow fixes | Clear scope (§2.3), good first issues, design partners who contribute |
| sqlparser upgrades change printed SQL | Snapshot churn, possible bugs | Pin the version; review snapshot diffs on every upgrade |

