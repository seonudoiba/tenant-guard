# Stability and versioning

tenant-guard follows [Semantic Versioning](https://semver.org). Before 1.0, a
minor version (0.x) may break any of the interfaces below; the release notes say
how. From 1.0, they change incompatibly only in a new major version.

## The stable interfaces

| Interface | Reference | Compatible changes (any release) | Breaking changes (major version only) |
|---|---|---|---|
| Config file | [Configuration](configuration.md) | New optional keys with a default that keeps the old behaviour | Removing or renaming a key; changing a default; refusing a config that loaded before |
| Token format v1 | [Token format](token-format.md) | None: v1 is fixed. A new format gets a new version prefix, and v1 stays accepted for at least one major version | Any change to how v1 is signed or read |
| Refusal reasons and error codes | [Error codes](error-codes.md) | New reasons, for statements that were not handled before | Renaming or removing a reason; changing the MySQL error number or SQLSTATE of one; the `tenant-guard: <reason>` message prefix |
| Audit log schema v1 | [Audit log](audit-log.md) | New fields; new `decision`, `kind` and `command` values | Removing or renaming a field, or changing its type or meaning. A breaking change raises `v` |
| Metric names and labels | [Metrics](metrics.md) | New metrics; new label values | Renaming or removing a metric or label; changing its type or unit |
| Command line | [Command line](cli.md) | New commands and options | Removing or renaming a command or option; changing an exit status; changing `token sign`, `token verify` or `audit report --check` output that scripts read |
| Admin endpoints | [Metrics](metrics.md) | New endpoints | Removing `/healthz`, `/readyz`, `/metrics` or `POST /reload`, or changing their status codes |

## What isn't covered

- **Which statements are refused.** A new release may handle SQL that an older
  one refused, so fewer statements are refused. It may also refuse SQL that an
  older one passed, when that SQL turns out to cross tenants. That is a security
  fix, not a breaking change, and the release notes list it. Run a new version
  in `observe` mode first if you depend on exact behaviour, and compare
  `tenant-guard audit report` before and after.
- **The exact rewritten SQL.** The filter a rewrite adds may be written
  differently between releases, as long as it selects the same rows.
- **Log lines** on standard error (`RUST_LOG` output), and the text of error
  messages after the reason code.
- **The Rust crates** (`tg-sql`, `tg-protocol`, …). They are internal and
  versioned with the binary; their APIs may change in any release.
- **Group ids in `audit report`** are stable for a given statement fingerprint,
  but a release that changes how fingerprints are made may change them. The
  release notes say so.

## Supported versions

Security fixes are released for the latest minor version and the one before it.
See [SECURITY.md](https://github.com/seonudoiba/tenant-guard/blob/main/SECURITY.md)
for how to report a vulnerability.
