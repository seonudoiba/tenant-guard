# Runbook

Tasks and incidents, with what to do for each.

## Change the config

1. Edit the file, then check it:
   `tenant-guard -c /etc/tenant-guard/tenant-guard.toml check-config`.
2. Reload, in whichever way fits how the proxy runs:
   - `tenant-guard reload`;
   - `systemctl reload tenant-guard`;
   - `kill -HUP <pid>`;
   - `docker kill -s HUP <container>`;
   - `kubectl exec <pod> -- tenant-guard reload`.
3. Read the answer. `config reloaded (generation N): …` lists what's now in
   force, and names any changed settings that need a restart.

A config that doesn't load is refused, and the running one stays in force.

When a reload is applied:
- every open connection follows the new config from its next statement;
- prepared statements are prepared again under it;
- sessions keep their tenant;
- a login removed from the config keeps its open connections, as in MySQL.

Listen addresses, `[backend]`, `[audit]`, `[limits]`, the RSA key and
`tenancy.id_type` need a restart.

## Add a table

A table that a migration adds is refused in tenant sessions (`unknown_table`)
until it's in the registry.

1. Run `tenant-guard registry check`. The new table shows as `unlisted_table`.
2. Add it to the right list in `[tables]`.
3. Run `registry check` again, then reload.

Add `registry check` to CI after migrations, so this happens before a deploy
instead of after one.

## Rotate the token key

1. Write the new key to a new file, and set `previous_secret_file` to the old
   key's file and `secret_file` to the new one. Reload. Both keys are now
   accepted.
2. Move the applications to the new key.
3. Wait for the longest token lifetime to pass, then remove
   `previous_secret_file` and reload.

The platform key has no previous-key setting. Rotate it when no platform jobs
are running, or accept that tokens signed with the old key fail until they're
re-signed.

## Rotate the database password

`[backend]` needs a restart:
1. Add the new password on the database side, for example with MySQL 8's
   `ALTER USER … IDENTIFIED BY '…' RETAIN CURRENT PASSWORD`.
2. Update `password_file`, then restart the proxy.
3. Discard the old password: `ALTER USER … DISCARD OLD PASSWORD`.

## Incidents

### Applications get `tenant-guard: …` errors after a deploy

1. Find the reasons:
   `jq -r 'select(.decision=="refuse") | .reason' audit.jsonl | sort | uniq -c`.
2. Look up each reason in [Error codes](error-codes.md):
   - `unknown_table`: list the new table and reload.
   - `insert_without_columns`, `replace_into_tenant`: the new code needs
     changing.
   - `unparseable`: the SQL isn't supported. Rewrite it, or move that code path
     to a platform session.
3. To stop the errors right away while you fix them, set that database's mode
   to `observe` under `[policy.databases]` and reload. Statements are then
   forwarded unchecked, so treat this as a short-term measure.

### `bad_bind` errors

- **`bad signature`:** the application signs with a different key than the
  proxy holds. Check that the key files match byte for byte; surrounding
  whitespace is trimmed on the proxy's side.
- **`expired_token`:** the token's lifetime is too short for how it's used, or
  the clocks differ. Check NTP on the application and proxy hosts.
- **`switch_in_transaction`:** the application binds a new tenant inside a
  transaction. Commit or roll back first. A pool that returns connections with a
  transaction open is the usual cause.
- **`no tenant is bound`:** a code path runs queries before binding, often a
  connection reused from a pool before the binding middleware ran.

### `backend unavailable` or `backend login failed`

The proxy can't reach or log in to the database, and `tg_backend_errors_total`
rises. Check:
- that the database is up;
- the `[backend] addr`;
- that the proxy user and password work: `mysql -h <addr> -u tenant_guard -p`;
- that `[backend.tls]` matches the server.

### A session is refused because of `sql_mode`

The database's global `sql_mode` includes `ANSI_QUOTES` or
`NO_BACKSLASH_ESCAPES`, or a mode such as `ANSI` that includes one. tenant-guard
can't read SQL safely under them.

Remove the flag from the server's global `sql_mode`, or from the proxy user's
init commands. Applications that need ANSI quoting must write standard MySQL
quoting instead.

### The proxy is slow

1. Check `tg_decision_seconds` by `cache` label. Mostly `miss` or `uncacheable`
   means the plan cache isn't helping. Statements whose literals change their
   handling are always analysed in full.
2. Check `tg_plan_cache_entries` against `plan_cache_mb`. A cache that's full
   all the time needs more memory.
3. If decisions are fast but queries slow, look at the database. Derived-table
   filters add an `EXISTS` subquery, which needs an index on the parent's key and
   on the foreign key.

### Find the database session behind an audit line

The proxy sends its connection id to the database as the connection attribute
`tg_conn`:

```sql
SELECT a.PROCESSLIST_ID, a.ATTR_VALUE AS tg_conn
FROM performance_schema.session_connect_attrs a
WHERE a.ATTR_NAME = 'tg_conn' AND a.ATTR_VALUE = '70';
```

## Roll back

Point the application back at the database's own port. tenant-guard changes no
data or schema, so there is nothing else to undo. While you investigate, you can
also set `mode = "observe"` and reload, which keeps the audit log running and
blocks nothing.
