# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org); see
[Stability and versioning](docs/book/src/stability.md) for what counts as a
breaking change from 1.0.

## Unreleased

### Added
- `tenant-guard audit report`: summarizes audit logs, groups refusals by reason
  and statement fingerprint with stable ids, and with `--explained` and
  `--check` gates the switch from observe to enforce mode.
- `GET /readyz` on the admin endpoint, and `tenant-guard health --ready`: ready
  while the database answers. The Helm chart's readiness probe uses it.
- Writes to derived tables: an `INSERT` or `UPDATE` that sets the foreign key is
  checked against the parent table (it must be a parent row the tenant can
  read) instead of being refused.
- `[policy] expiry_mode = "per_statement"`: refuse statements once the
  session's token has expired.
- `[policy] platform_actors`: the actors expected to bind `*` / `*:ro`; any
  other is logged and counted in the `tg_platform_unexpected_actor_total` metric.
- Prometheus alert rules and a Grafana dashboard (`deploy/monitoring`).
- Release workflow: static Linux binaries and packages for x86_64 and aarch64,
  macOS binaries, a signed multi-arch image with an SBOM, signed checksums, a
  Homebrew formula.
- Driver conformance suite (`conformance/`): nine drivers on MySQL 8.0, 8.4 and
  MariaDB 11.4.
- Fuzz targets (`fuzz/`), run nightly; a CI gate on the 300 µs p99 decision
  time on plan cache hits.
- A sample app and a compose quick start (`examples/`); framework guides for
  Laravel, Symfony, Django, Rails, Spring Boot, Express/NestJS and Go; token
  signers for Go, Java and Ruby.
- SECURITY.md, licence files, a "parser gap" issue template.
- Docs: stability and versioning (the 1.0 API freeze), the design-partner beta
  plan, and the scope of the external security review.

### Changed
- Compatibility: MySQL 8.4 LTS is tested on every pull request.
