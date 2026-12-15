# tenant-guard — design

## Goal

A proxy between the app and MySQL that makes it impossible for a query to read or
write another tenant's rows, even when the application code forgets the `school_id`
condition. It refuses what it cannot prove safe.

## Architecture

```
PHP-FPM (mysqli) ──TCP 3307──▶ tenant-guard ──TCP 3306──▶ MySQL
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

## Connection flow

1. The client connects. The proxy does the MySQL handshake itself (it terminates
   auth) with `mysql_native_password`, and `caching_sha2_password` over TLS.
2. The proxy takes a backend connection from its own pool and uses its own database
   credentials.
3. The app's first statement sets the tenant:
   `SET @__tenant = 'v1.<school_id>.<expiry>.<hmac>'`. The proxy intercepts it,
   checks the HMAC (a secret shared with the app) and stores the tenant on the
   session. The statement never reaches MySQL.
4. Every later statement is parsed, classified, rewritten or refused, then forwarded.
5. A special signed token `all` (for cron and platform admin) passes statements
   unchanged but audits each one.

## Table registry (`tenant-guard.toml`)

```toml
[tables]
tenant_column = "school_id"
tenant = ["students", "student_fees_deposite", "fee_payment_lines", "..."]  # must carry school_id
global = ["sch_settings_global", "languages", "migrations"]                # shared, read-only for tenants
deny   = ["users_platform"]                                                 # tenants never touch
```

At startup it can generate a draft from `information_schema` (every table with a
`school_id` column becomes `tenant`) for a person to review.

## Rewriting rules

| Statement | Rule |
|---|---|
| `SELECT` | For every tenant table reference (FROM, JOIN, subquery, CTE, `IN (SELECT …)`, `EXISTS`), add `alias.school_id = N` to that scope's WHERE (for inner joins) or ON clause (for outer joins, so LEFT JOIN meaning is kept). |
| `INSERT … VALUES` | If `school_id` is in the column list it must equal N, otherwise refuse. If missing, inject the column and value. |
| `INSERT … SELECT` | Both rules: the target as above and the SELECT rewritten. |
| `UPDATE` / `DELETE` (single and multi-table) | Add the predicate for each tenant table, and refuse `SET school_id = …` to another value. |
| `REPLACE`, `INSERT … ON DUPLICATE KEY UPDATE` | As INSERT, and the update part may not change `school_id`. |
| DDL, `LOAD DATA`, `CALL`, `SET GLOBAL`, `GRANT` | Refused for tenant sessions; only the `all` token allows them. |
| Unparseable SQL | Refused in enforce mode; passed and logged in observe mode. |
| Multi-statements | The `CLIENT_MULTI_STATEMENTS` capability is removed in the handshake. |

**Prepared statements:** rewrite at `COM_STMT_PREPARE`. The predicate is injected as
a literal, so the parameter count does not change. Statement ids are mapped from
client to backend for each session.

## Modes

- **observe**: parse and decide, log what would have been rewritten or refused,
  forward the original. For the first weeks on a live system.
- **enforce**: rewrite and refuse.
- **strict**: also refuse queries on tenant tables that already contain a
  `school_id` condition with a different value.

**Plan cache:** the key is a fingerprint of the normalized statement (literals
replaced) plus the tenant. The value is the rewritten SQL template. Most PHP traffic
repeats, so most statements skip the parser.

## Crates

| Need | Crate |
|---|---|
| Async runtime, TCP | tokio, tokio-util (codec), bytes |
| MySQL protocol | Own codec for packets on both sides; opensrv-mysql as a reference for the server side |
| SQL parsing and printing | sqlparser (MySqlDialect), using its `VisitorMut` to rewrite the parsed query |
| Plan cache | moka |
| Fingerprint | xxhash-rust |
| TLS | rustls, tokio-rustls |
| Tenant token | hmac, sha2, subtle (constant-time compare) |
| Config | serde, toml |
| Observability | tracing, tracing-subscriber, metrics, metrics-exporter-prometheus |
| Errors | thiserror (library), anyhow (binary) |
| Tests | testcontainers (real MySQL 8), proptest, insta (snapshots of rewritten SQL), cargo-fuzz on parser and codec |

## Milestones

| # | Weeks | Deliverable | Done when |
|---|---|---|---|
| M0 | 2 | Transparent pass-through proxy: handshake, COM_QUERY, COM_STMT_*, COM_PING, COM_QUIT, result sets | edusys runs fully through it; latency recorded |
| M1 | 3 | Parse and classify every statement; table registry; observe mode with audit log | A week of edusys traffic is parsed; a list of unparseable statements exists |
| M2 | 4 | Rewriting SELECT, UPDATE and DELETE including joins, subqueries and CTEs | Snapshot tests on a corpus taken from edusys queries; results equal to hand-written school_id queries |
| M3 | 3 | INSERT variants, prepared statements, plan cache | p99 added latency under 300 µs on cached statements |
| M4 | 3 | Enforce mode, TLS, signed tokens, fuzzing, Prometheus metrics | 24 h of fuzzing without a crash; refusals give clear MySQL error codes |
| M5 | 3+ | Pilot: staging in enforce mode, then production in observe mode, then enforce | Two weeks in observe mode on production with zero unexplained "would refuse" entries |

About 18 weeks to production enforcement.

## Deployment

- A single static binary (`x86_64-unknown-linux-musl`) and a distroless Docker image.
- On the database server: a systemd unit listening on `127.0.0.1:3307`, with MySQL
  kept on 3306 and reachable only from localhost.
- edusys change: the hostname and port in `application/config/database.php`, plus
  one line in the database connection hook that sends the signed tenant `SET`.
- Rollback: point `database.php` back to 3306. Take a dump before the first
  production switch.
- Health: `/healthz` and `/metrics` on a separate admin port, and an alert when the
  refused count spikes.

## Risks

| Risk | Mitigation |
|---|---|
| SQL the parser cannot read (MySQL-specific syntax) | Observe mode measures how much there is; fix it upstream in sqlparser or allowlist it by fingerprint. |
| Functions and views that hide tenant tables | Register views as tenant tables and refuse `CALL` by default. |
| Performance regression | The plan cache and a benchmark gate in CI. |
