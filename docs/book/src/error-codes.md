# Error codes

When tenant-guard refuses a statement, the client gets an ordinary MySQL error.
Its message starts with `tenant-guard:`, then a stable reason code, then details:

```text
ERROR 1142 (42000): tenant-guard: deny_table `platform_users`
```

The reason codes are part of the public interface. They appear in error
messages, in the audit log's `reason` field, and in metrics, and they only change
in a major version. The details after the code are for people, and may change.

## Statement refusals

| Reason | MySQL error | When |
|---|---|---|
| `unparseable` | 1064 (42000) | The parser can't read the statement, or it holds a MariaDB `/*M! … */` comment |
| `multi_statement` | 1064 (42000) | More than one statement in one query |
| `deny_table` | 1142 (42000) | The statement names a `deny` table |
| `global_write` | 1142 (42000) | A write to a `global` table or a column of one, or `SETVAL` on a shared sequence |
| `root_insert_delete` | 1142 (42000) | `INSERT`, `REPLACE` or `DELETE` on the root table |
| `root_protected_column` | 1142 (42000) | An `UPDATE` of a protected column of the root table |
| `unknown_table` | 1142 (42000) | A table in a guarded database that isn't in the registry |
| `unknown_sequence` | 1142 (42000) | A MariaDB sequence that isn't listed, or a per-tenant sequence the tenant can't use |
| `foreign_schema` | 1142 (42000) | A table, `USE` or `SHOW TABLES FROM` in a database that isn't guarded |
| `system_schema` | 1142 (42000) | `information_schema`, `mysql`, `performance_schema` or `sys` in a tenant session |
| `readonly_platform` | 1142 (42000) | A write in a `*:ro` session |
| `forbidden_statement` | 1227 (42000) | DDL, `GRANT`, `CALL`, `LOCK TABLES`, `SET GLOBAL`, a `sql_mode` that changes how SQL is read, and other statements a tenant session may not run |
| `tenant_mismatch` | 1105 (HY000) | An `INSERT` or `UPDATE` that sets the tenant column to another tenant, or a `?` that does so at execution; or a derived table's key that isn't one of the tenant's parent rows |
| `strict_conflict` | 1105 (HY000) | Strict mode: the statement already filters on another tenant |
| `insert_without_columns` | 1105 (HY000) | `INSERT` into a tenant table without a column list |
| `replace_into_tenant` | 1105 (HY000) | `REPLACE` into a tenant table |
| `derived_write` | 1105 (HY000) | A write to a derived table whose key can't be checked: `NULL`, an expression, `INSERT … SELECT`, `ON DUPLICATE KEY UPDATE`, `REPLACE`, or no key at all |
| `cte_shadows_table` | 1105 (HY000) | A CTE named like a registered table |
| `unhandled_relation` | 1105 (HY000) | A table appears where the rewriter can't add a filter |
| `unknown_function` | 1105 (HY000) | A function that isn't built in (stored functions can read any table), or a MariaDB sequence function on MySQL |
| `bad_bind` | 1105 (HY000) | A tenant binding failed; see below |
| `unsupported` | 1105 (HY000) | Valid SQL the rewriter doesn't handle yet |

In observe mode, these are logged as `would_refuse` and the statement is
forwarded.

### `bad_bind` details

| Detail | Meaning |
|---|---|
| `expired_token` | The token's expiry has passed |
| `bad_token: malformed token` | Not six dot-separated fields, or bad base64 |
| `bad_token: unsupported token version` | Not `v1` |
| `bad_token: bad signature` | Signed with another key, or altered |
| `bad_token: tenant id is not valid for the configured id type` | A non-integer tenant with `id_type = "int"` |
| `bad_token: platform tokens need the platform key` | `*` or `*:ro` signed with the ordinary key |
| `switch_in_transaction` | A token for another tenant while a transaction is open |
| `pinned_login: …` | A token for another tenant on a pinned login |
| `no tenant is bound to this session` | A statement that names a table, before any binding |
| `the tenant token must be a string literal` | `SET @__tenant = CONCAT(…)` and the like |
| `bind the tenant in its own SET statement` | `SET @a = 1, @__tenant = '…'` |

## Login and connection errors

| MySQL error | Message | Cause |
|---|---|---|
| 1045 (28000) | `Access denied for user '…' (tenant-guard)` | Wrong login name or password for `[[frontend.users]]` |
| 3159 (HY000) | `Connections using insecure transport are prohibited (tenant-guard requires TLS)` | `[listen.tls] required = true` and the client didn't use TLS |
| 1043 (08S01) | `tenant-guard: …` | A malformed handshake |
| 1044 (42000) | ``tenant-guard: foreign_schema database `…` is not guarded`` | The client asked for a database that isn't guarded, in enforce mode |
| 2003 (HY000) | `tenant-guard: backend unavailable` | The proxy can't reach `[backend] addr` |
| 2003 (HY000) | `tenant-guard: backend login failed: …` | The proxy's own database login failed |
| 1105 (HY000) | `tenant-guard: … sql_mode has …` | The database session's `sql_mode` changes how SQL is read |
| 1105 (HY000) | `tenant-guard: bad_bind …` | A bad `tg_tenant` connection attribute, in enforce mode |
| 1047 (08S01) | `tenant-guard: command 0x… is not supported` | A protocol command the proxy doesn't support, such as `COM_CHANGE_USER` |
| 1243 (HY000) | `Unknown prepared statement handler (…)` | An unknown prepared statement id, as MySQL reports it |
