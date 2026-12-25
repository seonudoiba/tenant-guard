# Modes and rollout

## The three modes

| Mode | Rewrites | Refusals | Forwards |
|---|---|---|---|
| `observe` | Logged as `would_rewrite` | Logged as `would_refuse` | The original statement |
| `enforce` | Applied | Sent to the client as MySQL errors | The rewritten statement |
| `strict` | Applied | Also refuses statements that already filter on another tenant (`strict_conflict`) | The rewritten statement |

In observe mode, a bad token is also only logged: the `SET @__tenant` gets `OK`,
and the session stays as it was.

```toml
[policy]
mode = "observe"
```

## One mode per database

When one proxy serves several applications, each in its own database, roll them
out one at a time. `mode` is the default, and `[policy.databases]` overrides it
for one guarded database:

```toml
[policy]
mode = "enforce"

[policy.databases]
crm = "observe"        # still in its observe weeks
```

**Which mode a statement runs under.** The mode of the session's current
database, or a stricter one if the statement names another database:

| Current database | Statement | Mode |
|---|---|---|
| `crm` (observe) | `SELECT … FROM contacts` | observe |
| `crm` (observe) | `SELECT … FROM shop.orders` | enforce: `shop` is stricter |
| `shop` (enforce) | `SELECT … FROM crm.contacts` | enforce: naming a laxer database never lowers the mode |

Some details:
- **Server schemas** such as `information_schema` don't count.
- **`USE`** moves the session to the new database's mode.
- **Prepared statements** are prepared again when the mode they would run under
  changes.
- **Audit:** each audit line records the mode its statement ran under.
- **Typos:** an override must name a guarded database, and the config is
  refused if it doesn't.

## Rolling out

1. **Observe, for a week or two.** Point the application at the proxy in
   `observe` mode. Nothing is blocked. Every `would_rewrite` and `would_refuse`
   line in the audit log is a statement that enforce mode would change:
   - A **`would_rewrite`** on a statement that already had the right condition
     is harmless. One on a statement that *didn't* is a tenant leak in your
     application, found with no risk.
   - A **`would_refuse`** is something that would break in enforce mode.
2. **Fix what it finds.** For each `would_refuse`, either fix the application
   or fix the registry, depending on the reason:
   - `unknown_table`: list the table.
   - `insert_without_columns`: add a column list to the `INSERT`.
   - `replace_into_tenant`: use `INSERT … ON DUPLICATE KEY UPDATE`.
   - `forbidden_statement`: move DDL and admin work to a platform session.

   Run `registry check` until it reports no errors. Watch
   `tg_statements_total{decision="would_refuse"}` fall to zero.
   `tenant-guard audit report` groups the `would_refuse` lines by statement;
   keep an [explained file](audit-log.md#explained-refusals) of the groups you
   have dealt with.
3. **Gate the switch.** Before you enforce, run
   `tenant-guard audit report --explained explained.txt --check` over at least
   a week of logs that include your busiest days, monthly jobs and deploys. It
   passes when every refusal is explained.
4. **Enforce.** Set `mode = "enforce"` and [reload](runbook.md#change-the-config).
   No restart is needed. From then on, statements are rewritten or refused.
   With several databases, enforce one at a time.
5. **Strict, if you want it.** `strict` also turns statements that ask for
   another tenant's rows into errors, instead of empty results. That catches
   bugs earlier, but breaks code that relies on such queries returning nothing.

**Rollback** at any time: set the mode back to `observe` and reload, or point the
application back at the database. tenant-guard changes no data or schema, so
there is nothing to undo.
