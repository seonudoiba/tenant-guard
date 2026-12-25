# Command line

```text
tenant-guard [-c <config>] <command>
```

`-c` (or `--config`) names the config file. Without it, the path comes from
`TENANT_GUARD_CONFIG`, and then defaults to `tenant-guard.toml` in the current
directory. Every command takes `-c`.

| Command | What it does |
|---|---|
| `run` | Runs the proxy |
| `check-config` | Loads and checks the config, including keys, hashes, TLS files and the registry, then exits. Prints `configuration OK` |
| `reload` | Asks the running proxy to reload its config, through `POST /reload` on `admin_addr`, and prints the result. Exits non-zero if the new config is refused |
| `health [--ready]` | Checks that the running proxy answers `GET /healthz` on `admin_addr`. With `--ready`, checks `GET /readyz` instead: the database answers too. Exits non-zero if not. For container health checks |
| `audit report [<file>…] [--explained <file>] [--check] [--top <n>]` | Summarizes audit logs: decisions, refusals grouped by reason and statement, and the statements that would be rewritten. Reads standard input without files. Needs no config. See [Audit log](audit-log.md#reports) |
| `token sign --tenant <id> [--actor <a>] [--ttl <seconds>]` | Signs a token with the config's keys. `--tenant` takes an id, `*` or `*:ro`; `--ttl` defaults to 3600 |
| `token verify <token>` | Checks a token and prints its tenant, actor and expiry |
| `registry draft` | Reads `information_schema` and writes a draft registry. See [The table registry](registry.md#generate-a-draft) |
| `registry check [--strict]` | Compares the registry with the live schema. Exits 1 on errors, or on warnings too with `--strict` |
| `hash-password [--unsalted]` | Reads a password from standard input and prints the `[[frontend.users]]` hash lines |

`registry draft` and `registry check` log in with the `[backend]` settings,
unless you pass all of these:
- `--host <addr>` and `--user <name>`;
- `--password-file <file>` or `--password-env <var>`.

`registry draft` also takes:
- `--database <db>`, repeatable;
- `--column <name>`;
- `--out <file>` and `--force`.

Examples:

```bash
tenant-guard -c /etc/tenant-guard/tenant-guard.toml check-config
echo "$APP_PASSWORD" | tenant-guard hash-password
tenant-guard token sign --tenant '*:ro' --actor job:monthly-report --ttl 600
tenant-guard registry check --strict
```

## Signals

| Signal | Effect |
|---|---|
| SIGHUP | Reload the config, like `tenant-guard reload` (Unix) |
| SIGTERM, SIGINT (Ctrl-C) | Stop accepting connections and shut down. A Unix socket file is removed |
