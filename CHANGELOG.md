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
- `tg_platform_unexpected_actor_total` metric.
- SECURITY.md, licence files, a "parser gap" issue template.
- Docs: stability and versioning (the 1.0 API freeze), the design-partner beta
  plan, and the scope of the external security review.

### Changed
- Compatibility: MySQL 8.4 LTS is tested on every pull request.
