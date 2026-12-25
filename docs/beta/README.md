# Design-partner beta (M6)

The 0.9 release candidates run in production at three to five design partners
before 1.0. Each partner runs tenant-guard in observe mode for two weeks, clears
every refusal, then enforces. This page is the plan we share with partners.

## Who fits

A partner has:
- a multi-tenant application on MySQL 8.0/8.4 or MariaDB 11.4 that keeps a
  tenant column in its tables;
- a staging environment, and a production environment where they can put a
  proxy between the application and the database;
- someone who can read the audit log and change the application or the
  registry, a few hours a week for four weeks.

We aim for a mix: at least two ORMs (for example Laravel and Django or Rails),
one MariaDB user, one Kubernetes deployment, and one with string tenant ids.

## The four weeks

| Week | Partner | We |
|---|---|---|
| 0 | Install in staging ([quick start](../book/src/quick-start.md)). `registry draft`, review the registry, `registry check --strict`. Run the test suite through the proxy in observe mode | Pair on the registry. Collect the parser gaps from staging |
| 1–2 | Production in `observe` mode. Weekly: `tenant-guard audit report --explained explained.txt` and send us the summary (not the log) | Triage every unexplained group within two working days: a tenant-guard bug, a registry fix, or an application change |
| 3 | Gate: `audit report --check` passes over the full two weeks. Switch one database to `enforce` with a reload. Keep the rollback ready (`mode = "observe"` and reload) | On call for the switch. Watch `refuse` and latency metrics with the partner |
| 4 | Stay in enforce. Optional: `strict` in staging | Exit interview |

**Done for a partner** (the M6 bar): two weeks in observe mode with no
unexplained `would_refuse`, then enforce in production.

## What partners send us

Only what they choose to, and never the raw audit log, because it holds their
customers' data:
- the **text summary** of `audit report`, with example statements removed or
  rewritten if they prefer: the fingerprints have no literals;
- **parser gaps** as an issue with the statement shape (the "parser gap" issue
  template), or privately;
- the **latency** numbers from `tg_decision_seconds` (p50, p99), cached and
  uncached;
- anything that surprised them in the docs.

Security findings go through [SECURITY.md](../../SECURITY.md), not the shared
channel.

## What we track per partner

| Partner | Stack | Database | Deploy | Staging done | Observe start | Gate passed | Enforce date | Open issues |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

Triage outcomes for each refusal group: **bug** (fix in tenant-guard, add the
statement to `corpus/`), **registry** (the partner's registry was wrong; if
`registry draft` or `registry check` should have caught it, that's a bug too),
**application** (the refusal was right), **gap** (valid SQL we don't handle yet;
it goes in the compatibility page's known gaps or gets fixed before 1.0).

## Exit criteria for M6

- Every partner has passed the gate and enforced, or left with a written reason.
- Every **bug** and **gap** found is fixed or documented in
  [Compatibility](../book/src/compatibility.md), with a corpus statement.
- The external security review ([scope](../security-review.md)) is done and its
  findings are fixed or accepted in writing.
- 0.9.0 is tagged from the commit that passed all of the above.
