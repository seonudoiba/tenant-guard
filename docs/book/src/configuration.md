# Configuration

tenant-guard reads one TOML file:
- `tenant-guard.toml` in the current directory, by default;
- or the path given with `-c`, or in `TENANT_GUARD_CONFIG`.

Relative paths in the file are relative to the file itself. Unknown keys are
errors, so a typo fails at load time instead of being ignored. Check a config
without starting the proxy with `tenant-guard check-config`.

[`tenant-guard.example.toml`](https://github.com/seonudoiba/tenant-guard/blob/master/tenant-guard.example.toml)
in the repository has every option, with comments.

The **Reload** column says whether `tenant-guard reload` (or SIGHUP, or
`POST /reload`) applies a change. "Restart" means the change needs the proxy
restarted. A reload that finds a restart-only change applies the rest and says
which settings need a restart.

## `[listen]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `addr` | `"127.0.0.1:3307"`, or none when `socket` is set | restart | TCP address applications connect to |
| `socket` | none | restart | Unix socket path (Unix systems only). With `addr`, the proxy listens on both |
| `socket_mode` | `0o660` | restart | Permissions of the socket file, in octal |
| `admin_addr` | `"127.0.0.1:9307"` | restart | Admin HTTP endpoint: `GET /healthz`, `GET /metrics`, `POST /reload` |

A Unix socket counts as a secure transport, as in MySQL:
- TLS isn't required on it;
- `caching_sha2_password` logins send the password in clear, with no RSA key.

## `[listen.tls]`

TLS for application connections. Without this section, clients connect in plain
text.

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `cert` | required | yes | PEM certificate chain shown to clients |
| `key` | required | yes | PEM private key |
| `required` | `false` | yes | Refuse clients that don't use TLS (error 3159), like MySQL's `require_secure_transport` |

TLS 1.2 and 1.3 are supported, through rustls, with post-quantum key exchange
(X25519MLKEM768) when both ends support it.

## `[backend]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `addr` | `"127.0.0.1:3306"` | restart | The database server |
| `user` | required | restart | The proxy's own database user. Give it data rights only |
| `password_file` | | restart | File holding the password (whitespace trimmed) |
| `password_env` | | restart | Environment variable holding the password, if there's no `password_file` |
| `database` | none | restart | Database used when the client names none |

The proxy logs in to the database with `caching_sha2_password` or
`mysql_native_password`, whichever the server asks for.

## `[backend.tls]`

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"preferred"` | As MySQL's `--ssl-mode`: `disabled`, `preferred` (TLS if offered, certificate not checked), `required` (certificate not checked unless `ca` is set), `verify_ca`, `verify_identity` |
| `ca` | | PEM CA certificate(s) the server's certificate must chain to |
| `server_name` | the host in `backend.addr` | Name checked by `verify_identity` |
| `cert`, `key` | | Client certificate and key, for servers that require one |

A change to `[backend.tls]` needs a restart.

## `[[frontend.users]]`

The logins applications use to connect to the proxy. All of this section reloads.

| Key | Meaning |
|---|---|
| `name` | The login name |
| `caching_sha2_hash` | `caching_sha2_password` hash, in MySQL's salted form `$A$005$…`. The hex of `mysql.user.authentication_string` also works, and with `--unsalted`, 64 hex digits of SHA256(SHA256(password)) |
| `password_hash` | `mysql_native_password` hash: `*` and 40 hex digits |
| `tenant` | Pins the login to one tenant: an id, `"*"` or `"*:ro"`. See [User mapping](binding.md#user-mapping) |
| `actor` | Actor for a pinned login's audit lines. Default: the login name |

Give `caching_sha2_hash`, `password_hash` or both.
`echo "$PASSWORD" | tenant-guard hash-password` prints both lines.

How the hashes are used:
- **Which method clients are asked for:** `caching_sha2_password`, when any
  user has that hash. A user with only `password_hash` is switched to
  `mysql_native_password`.
- **First login after a start:** with a salted hash, each user needs full
  authentication: the password over TLS, or encrypted with the proxy's RSA key.
- **Later logins:** a quick check against a digest kept in memory, as MySQL
  does.

## `[frontend]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `rsa_private_key` | generated at each start | restart | PEM RSA key for full authentication without TLS. Clients that pin the server's public key (`MYSQLI_SERVER_PUBLIC_KEY`, `serverRSAPublicKeyFile`) need a fixed one |

## `[token]`

| Key | Reload | Meaning |
|---|---|---|
| `secret_file` | yes | Key for tenant tokens, at least 32 bytes |
| `previous_secret_file` | yes | Also accepted, during a key rotation |
| `platform_secret_file` | yes | Key for `*` and `*:ro` tokens. When set, those tokens are accepted only if signed with it |

See [Token format](token-format.md) for how keys are read.

## `[policy]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `mode` | `"observe"` | yes | `observe`, `enforce` or `strict` |
| `[policy.databases]` | none | yes | A mode for each guarded database, overriding `mode` for it |

## `[audit]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `path` | `"-"` | restart | A file to append to, or `-` for standard output |
| `log_passes` | `false` | restart | Also log statements that pass unchanged. Platform statements are always logged |

## `[limits]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `max_packet_mb` | `64` | restart | Largest packet accepted |
| `plan_cache_mb` | `64` | restart | Memory for the plan cache; `0` turns it off |

## `[tenancy]` and `[tables]`

The table registry: see [The table registry](registry.md). Every part of it
reloads, except `tenancy.id_type`: a reload that changes it is refused, and it
needs a restart.

| Key | Default | Meaning |
|---|---|---|
| `tenancy.default_column` | `"tenant_id"` | The tenant column |
| `tenancy.id_type` | `"int"` | `int` or `string` |
| `tenancy.databases` | required | The guarded databases |
| `tables.tenant`, `global`, `shared`, `deny` | `[]` | Table lists |
| `tables.views_as_tenant` | `[]` | Views filtered like tenant tables |
| `tables.sequences`, `tenant_sequences` | `[]` | MariaDB sequences |
| `tables.column_overrides` | `{}` | Table → tenant column |
| `tables.root` | none | `table`, `key` (default `"id"`), `protected_columns` |
| `tables.derived` | `[]` | `table`, `parent`, `foreign_key`, `parent_key` (default `"id"`) |

## Environment

| Variable | Meaning |
|---|---|
| `TENANT_GUARD_CONFIG` | Config path, when `-c` isn't given |
| `RUST_LOG` | Log level for the proxy's own log on standard error (default `info`), such as `RUST_LOG=debug` |
