# Audit log

The audit log has one JSON object per line. It goes to standard output
(`[audit] path = "-"`, the default) or is appended to a file.

**What's logged:**
- every decision except `pass`: rewrites, refusals, their observe-mode
  versions, and bindings;
- every statement of a platform session;
- with `log_passes = true`, also statements that pass unchanged.

**How lines are written:** a background thread writes them, so a statement never
waits for the disk. If the disk falls behind, sessions wait rather than lose
lines.

```json
{"v":1,"ts_ms":1797789230373,"conn":70,"tenant":"1","actor":null,"mode":"enforce","decision":"refuse","kind":"select","command":"query","tables":["countries"],"reason":"deny_table","detail":"`countries`","sql_original":"SELECT * FROM countries","sql_rewritten":null,"latency_us":21}
```

## Fields (schema version 1)

| Field | Type | Meaning |
|---|---|---|
| `v` | number | Schema version, `1` |
| `ts_ms` | number | Time, in milliseconds since the Unix epoch |
| `conn` | number | The proxy's connection id. The proxy also sends it to the database as the connection attribute `tg_conn`, so you can find the session in `performance_schema.session_connect_attrs` |
| `tenant` | string or null | The bound tenant: an id, `*` or `*:ro`; null before binding |
| `actor` | string or null | The actor from the token or the pinned login |
| `mode` | string | `observe`, `enforce` or `strict`: the mode the statement ran under |
| `decision` | string | See below |
| `kind` | string | `select`, `insert`, `update`, `delete`, `set`, `transaction`, `show`, `use` or `other` |
| `command` | string | `query` (text protocol), `prepare`, `reprepare` (prepared again after a tenant, config or mode change), `execute`, or `connect` (a binding at login) |
| `tables` | array | The tables and sequences the statement names, as `name` or `schema.name` |
| `reason` | string or null | The [reason code](error-codes.md) of a refusal |
| `detail` | string or null | Details of a refusal, or how a login was bound (`connection_attribute`, `pinned_user`) |
| `sql_original` | string or null | The statement as the client sent it |
| `sql_rewritten` | string or null | What the database received (`rewrite`) or would have received (`would_rewrite`) |
| `latency_us` | number | Time the proxy spent deciding, in microseconds |

Field names and meanings are stable within schema version 1. New fields may be
added; a consumer should ignore fields it doesn't know.

## Decisions

| `decision` | Meaning |
|---|---|
| `pass` | Forwarded unchanged (logged only with `log_passes`, or in platform sessions) |
| `rewrite` | Forwarded as `sql_rewritten` |
| `refuse` | Refused with an error; nothing reached the database |
| `would_rewrite` | Observe mode: forwarded unchanged; enforce mode would have sent `sql_rewritten` |
| `would_refuse` | Observe mode: forwarded unchanged; enforce mode would have refused it |
| `bind` | The session was bound to `tenant` |
| `bind_failed` | A binding was refused (enforce mode) |

## Privacy

`sql_original` and `sql_rewritten` hold the full statement, including literal
values such as names or email addresses. Treat the audit log as personal data:
- restrict who can read it;
- rotate it;
- set how long it's kept.

Tokens never appear in the audit log: a `SET @__tenant` is logged as a `bind`,
with no SQL.

## Reports

`tenant-guard audit report` summarizes one or more audit logs. It needs no
config, so it can run on a copy of the log on another machine:

```bash
tenant-guard audit report /var/log/tenant-guard/audit.jsonl*
zcat audit-*.jsonl.gz | tenant-guard audit report
```

It prints:
- how many events of each decision the logs hold, and the time they cover;
- every **refusal group**: `refuse`, `would_refuse` and `bind_failed` events
  with the same reason and the same statement once literals are taken out.
  Each has the number of events and tenants, first and last time seen, and an
  example statement;
- the most frequent statements that **would be rewritten** (`--top`, default 20).

```text
  3f1a9c07d2be  unknown_table  NOT EXPLAINED
    would_refuse 1204
    37 tenant(s), 2026-12-02 08:00 to 2026-12-15 17:42 UTC
    detail:    `report_cache`
    statement: SELECT * FROM report_cache WHERE k = ?
```

### Explained refusals

Each refusal group has a 12-digit id, the same in every run. Once you've looked
at a group (fixed the application, fixed the registry, or decided the refusal is
right), add its id to an *explained file*, one per line, with a note:

```text
# Refusals we have looked at.
3f1a9c07d2be  report_cache is a cache table: listed as shared in v2 of the registry
b04e11c9a5d3  nightly job; moves to a *:ro session
```

`--explained <file>` marks those groups as explained. `--check` exits 1 while
any refusal group isn't, so it can gate the switch to enforce mode in CI:

```bash
tenant-guard audit report --explained explained.txt --check audit.jsonl
```

The report shows statements with literals taken out, but the *example* line is
a real statement from the log, with its values. Treat the report like the log
itself before you share it.

## Useful queries

With [jq](https://jqlang.org):

```bash
# What enforce mode would refuse, by reason
jq -r 'select(.decision == "would_refuse") | .reason' audit.jsonl | sort | uniq -c | sort -rn

# Statements that would be rewritten: each one is a query missing its tenant filter
jq -r 'select(.decision == "would_rewrite") | .sql_original' audit.jsonl | sort | uniq -c | sort -rn | head

# Everything platform sessions did, with who did it
jq -c 'select(.tenant == "*" or .tenant == "*:ro") | {ts_ms, actor, sql_original}' audit.jsonl
```
