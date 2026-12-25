# Metrics

`GET /metrics` on `admin_addr` serves Prometheus text format. `GET /healthz`
answers `ok` while the proxy runs. `GET /readyz` answers `ready` while the
database answers too, and 503 with the reason when it doesn't. It opens a TCP
connection to `[backend] addr` and reads the greeting, without logging in. Use
it for readiness probes and load-balancer health checks.

The admin endpoint listens on `127.0.0.1:9307` by default. Anything that can
reach it can also `POST /reload`, so don't expose it beyond your monitoring.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `tg_connections_total` | counter | | Client connections accepted |
| `tg_connections_active` | gauge | | Client connections open |
| `tg_connections_tls_total` | counter | | Client connections that used TLS |
| `tg_logins_total` | counter | `method`: `native`, `sha2_fast`, `sha2_full_tls`, `sha2_full_rsa`, `sha2_full_socket` | Successful logins, by authentication path |
| `tg_statements_total` | counter | `decision`: `pass`, `rewrite`, `refuse`, `would_rewrite`, `would_refuse` | Statements, by decision |
| `tg_parse_errors_total` | counter | | Statements the parser couldn't read |
| `tg_bind_failures_total` | counter | | Rejected tenant tokens |
| `tg_backend_errors_total` | counter | | Failed connections or logins to the database |
| `tg_platform_statements_total` | counter | | Statements in `*` and `*:ro` sessions |
| `tg_platform_unexpected_actor_total` | counter | | `*` and `*:ro` bindings by an actor that isn't in `[policy] platform_actors` |
| `tg_decision_seconds` | histogram | `cache`: `hit`, `miss`, `uncacheable`, `bypass`, `disabled` | Time from receiving a statement to forwarding or refusing it |
| `tg_plan_cache_lookups_total` | counter | `result`: `hit`, `miss`, `uncacheable`, `bypass` | Plan cache lookups |
| `tg_plan_cache_entries` | gauge | | Statement shapes in the plan cache |
| `tg_config_reloads_total` | counter | `result`: `ok`, `failed` | Config reloads |
| `tg_config_generation` | gauge | | The running config's generation; starts at 1, and goes up with each successful reload |

## What to watch

| Signal | Query | Why |
|---|---|---|
| Refusals rising | `rate(tg_statements_total{decision="refuse"}[5m])` | A deploy that sends SQL the proxy refuses, or a registry that's out of date |
| What enforce mode would break | `increase(tg_statements_total{decision="would_refuse"}[1d])` | During observe weeks, this should fall to zero |
| Bad tokens | `rate(tg_bind_failures_total[5m])` | Wrong or rotated keys, clock skew, expired tokens |
| Database trouble | `rate(tg_backend_errors_total[5m])` | The database is down or refuses the proxy's login |
| Platform use | `rate(tg_platform_statements_total[5m])` | `*` sessions outside expected job times |
| Failed reloads | `increase(tg_config_reloads_total{result="failed"}[1h])` | A config change didn't take effect |
| Added latency | `histogram_quantile(0.99, sum by (le) (rate(tg_decision_seconds_bucket[5m])))` | Time spent deciding; cache hits take tens of microseconds |

Example alert rules:

```yaml
groups:
  - name: tenant-guard
    rules:
      - alert: TenantGuardRefusals
        expr: rate(tg_statements_total{decision="refuse"}[5m]) > 0.1
        for: 10m
        annotations:
          summary: tenant-guard is refusing statements; check the audit log for the reasons
      - alert: TenantGuardBackendErrors
        expr: rate(tg_backend_errors_total[5m]) > 0
        for: 5m
        annotations:
          summary: tenant-guard cannot reach or log in to the database
      - alert: TenantGuardReloadFailed
        expr: increase(tg_config_reloads_total{result="failed"}[15m]) > 0
        annotations:
          summary: a tenant-guard config reload was refused; the old config is still running
```
