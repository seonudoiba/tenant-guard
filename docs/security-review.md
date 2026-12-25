# External security review: scope

This is the brief for the external review planned before 1.0 (PLAN §7, D14).
The report is published with the 1.0 release, along with how each finding
was handled.

## The question

> Can a client bound to one tenant read, change or learn the rows of another
> tenant, or escape the proxy's rules, through any statement, packet sequence or
> configuration the documentation allows?

The guarantees are stated in the [threat model](book/src/threat-model.md). A
finding is any way to break them, and any guarantee the documentation claims but
the code doesn't keep.

## In scope

| Area | Code | What to look at |
|---|---|---|
| SQL analysis and rewriting | `crates/tg-sql/src/rewrite.rs`, `compat.rs`, `functions.rs`, `sequence.rs`, `strict.rs` | Statements whose rewrite misses a table (subqueries, CTEs, derived tables, `UNION`, joins in `UPDATE`/`DELETE`, `ON DUPLICATE KEY UPDATE`); places where the proxy reads SQL differently from the server (comments, quoting, `sql_mode`, character sets, MariaDB syntax); functions that read tables |
| Plan cache | `crates/tg-sql/src/cache.rs` | A cached plan reused for a statement whose decision depends on a literal |
| Tenant binding | `crates/tg-proxy/src/session.rs`, `crates/tg-policy/src/token.rs` | Token forgery, replay after expiry, tenant switches inside transactions, pinned logins, connection-attribute binding, `*` and `*:ro` sessions |
| Prepared statements | `crates/tg-proxy/src/session.rs`, `crates/tg-protocol/src/stmt.rs` | Parameter checks at execute, re-prepare after a tenant, mode or config change, `SEND_LONG_DATA` |
| Wire protocol and login | `crates/tg-protocol/src/` | Malformed packets before and after login; `caching_sha2_password` and `mysql_native_password`; RSA key exchange; TLS downgrade; capability flags (multi-statements, `LOCAL INFILE`, compression) |
| Backend pool | `crates/tg-proxy/src/pool.rs` | State that survives from one session to the next on a reused backend connection (variables, temporary tables, prepared statements, `sql_mode`, transactions) |
| Config and reload | `crates/tenant-guard/src/config.rs`, `reload.rs`, `admin.rs` | Configs that load but weaken isolation; a reload that mixes generations; the admin endpoint |
| Registry tools | `crates/tg-policy/src/draft.rs`, `drift.rs` | Drafts or checks that would let a tenant table be registered as `global` or `shared` without a warning |

## Out of scope

- The documented limits in the threat model: direct database access that
  bypasses the proxy, a compromised application or signing key, side channels,
  denial of service by expensive queries.
- The database server itself, and the signer libraries in other languages
  beyond checking them against the [token test vectors](book/src/token-format.md#test-vectors).
- The Helm chart, packages and container image, except where they make the
  documented setup unsafe by default.

## What the reviewers get

- The repository at a tagged release candidate (0.9.0-rc.N).
- The test suites and how to run them: `cargo test --workspace`; property tests
  (`PROPTEST_CASES=50000 cargo test -p tg-sql --test props`); fuzz targets in
  `fuzz/` (`cargo +nightly fuzz run sql`); the end-to-end and isolation suites
  in `tests/e2e/` against MySQL 8.0, 8.4 and MariaDB 11.4.
- The SQL corpus (`corpus/`) and the snapshot tests, which show the rewrite of
  every statement we know of.
- A call with the maintainers at the start, and a shared channel for questions.

## What we ask for

- Findings rated by severity, each with a reproduction (the statement or packet
  sequence, the registry, the session).
- A re-test of the fixes for high and critical findings.
- Permission to publish the report.

## After the review

Each finding becomes a private security advisory until it's fixed. It's fixed,
or accepted with a written reason in the threat model. Fixed findings get a
regression test: a corpus statement, a snapshot, an isolation case or a fuzz
seed. 1.0 doesn't ship with an open high or critical finding.
