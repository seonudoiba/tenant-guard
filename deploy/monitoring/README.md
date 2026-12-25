# Monitoring

- `alerts.yml`: Prometheus alert rules on the metrics at `GET /metrics` on the
  admin address (see `docs/book/src/metrics.md`). They assume the scrape job is
  named `tenant-guard`.
- `grafana-dashboard.json`: a Grafana dashboard (Dashboards → New → Import) with
  decisions, decision time, the plan cache, connections, logins, errors and
  platform sessions, per instance.

The alert to wire to a pager is `TenantGuardUnexpectedPlatformActor`: a `*` or
`*:ro` binding by an actor that is not in `[policy] platform_actors`. Set that
list to the jobs that should bind as the platform (for example
`["job:*", "migrate"]`); with it empty, the check is off.

With the Helm chart, scrape the admin port (`9307` by default) and load the
rules through a `PrometheusRule` or your Prometheus config.
