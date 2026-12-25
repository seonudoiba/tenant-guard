# The table registry

The registry tells the proxy what each table is. It lives in two sections of
`tenant-guard.toml`, `[tenancy]` and `[tables]`. A table that isn't in the
registry is refused, so a table added by a migration fails closed until you
list it.

## Generate a draft

```bash
tenant-guard registry draft --host 127.0.0.1:3306 --user tenant_guard \
  --password-file secrets/backend.pass --database app --column tenant_id \
  --out registry-draft.toml
```

The draft reads `information_schema` and suggests a kind for every table:

| It suggests | For |
|---|---|
| `tenant` | Every table with the tenant column (a view: `views_as_tenant`) |
| `root` | The table the tenant columns' foreign keys point to |
| `derived` | A table with no tenant column whose foreign key leads to a tenant or derived table |
| `shared` or `global`, commented out | Well-known framework tables, such as Laravel's `sessions` |
| `sequences`, commented out | MariaDB sequences |
| `tenant_sequences` | MariaDB sequence families like `invoice_seq_1`, `invoice_seq_2`, with the tenants that have none yet |

It lists every other table as unclassified, for you to decide on. Without a
foreign key from the tenant column, it can't find the root table; add
`[tables.root]` by hand.

Options:
- Without `--host` and `--user`, it logs in with the `[backend]` settings of
  the config file.
- `--database` can be repeated, once for each database to guard.
- Without `--out`, the draft goes to standard output.

Review the draft before you copy its `[tenancy]` and `[tables]` sections into
your config. It is a draft, not a decision.

## `[tenancy]`

```toml
[tenancy]
default_column = "tenant_id"   # the tenant column, unless overridden
id_type = "int"                # int | string
databases = ["app"]            # the guarded databases
```

**Guarded databases.** Tenant sessions may only use the databases listed here.
A statement that names another database is refused (`foreign_schema`), and so
is one that names a server schema such as `information_schema`, `mysql`,
`performance_schema` or `sys` (`system_schema`).

**Table names.** Names in `[tables]` are matched in any guarded database.
Write `schema.table` to mean one database only.

## `[tables]`

```toml
[tables]
tenant = ["customers", "orders", "invoices"]
global = ["countries", "currencies", "plans", "migrations"]
shared = ["sessions", "jobs", "cache"]
deny = ["platform_users", "audit_*"]
views_as_tenant = ["v_open_orders"]

[tables.column_overrides]
legacy_contacts = "org_id"     # this tenant table uses another column

[tables.root]
table = "tenants"
key = "id"                     # default "id"
protected_columns = ["plan_id", "status"]

[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
parent_key = "id"              # default "id"
```

### The six kinds

| Kind | Example | A tenant session may | Filter added |
|---|---|---|---|
| `tenant` | `orders` | Read and write its own rows | `orders.tenant_id = 42` |
| `derived` | `order_lines` | Read, update and delete rows whose parent is its own | `EXISTS (SELECT 1 FROM orders p WHERE p.id = order_lines.order_id AND p.tenant_id = 42)` |
| `root` | `tenants` | Read and update its own row, except protected columns | `tenants.id = 42` |
| `global` | `countries` | Read only | none |
| `shared` | `sessions` | Read and write | none |
| `deny` | `platform_users` | Nothing | |

**Tenant tables.** These carry the tenant column, which every statement on them
is filtered on. The column defaults to `default_column`, and `column_overrides`
can set another one for a table.

**Derived tables.** These belong to a tenant through a parent table: here,
`order_lines.order_id` points at `orders.id`. The parent may itself be derived,
and the filters then nest.

Writes that set the foreign key are checked before they are sent: the proxy
asks the backend whether every key is a parent row the tenant can read. An
`INSERT` must give the key as a literal or a `?` (not `NULL`, an expression or
`INSERT … SELECT`), and can't use `ON DUPLICATE KEY UPDATE` or `REPLACE`: a
derived table has no tenant column to guard a key conflict with, so the row in
conflict could be another tenant's. Each such write costs one extra query to the
backend.

Adding the tenant column to a derived table makes it a plain tenant table,
which is simpler and faster.

**The root table.** This is the table of tenants itself: tenant 42 is the row
whose `key` is 42. A tenant may read and update its own row. It may not insert
or delete tenants (`root_insert_delete`), or change a protected column
(`root_protected_column`).

**Global tables.** Reference data that every tenant reads, such as countries or
plans. Writes are refused (`global_write`).

**Shared tables.** Tables without a tenant column that every tenant must write,
such as framework session, job and cache tables. Writes pass unfiltered. Use
`shared` only for tables whose rows are keyed by something private to the
request, like a session id. Never use it for business data.

**Deny.** Tables a tenant may never name, such as platform users or audit
tables (`deny_table`).

**Views.** A view is read as written. A view that shows tenant rows and has the
tenant column can be listed in `views_as_tenant`, and is then filtered like a
tenant table. Any other view must be `global`, `deny` or left out.

**Patterns.** A name in `global`, `shared` or `deny` that ends in `*` matches
every table with that prefix, such as `audit_*`.

A table may appear in only one list.

### MariaDB sequences

```toml
sequences = ["order_seq"]            # one counter for all tenants
tenant_sequences = ["invoice_seq"]   # one counter per tenant
```

**`sequences`.** These are counted by every tenant. A tenant session may call:
- `NEXTVAL(order_seq)` and `NEXT VALUE FOR order_seq`;
- `LASTVAL(order_seq)` and `PREVIOUS VALUE FOR order_seq`.

`SETVAL` is refused, and so is any sequence that isn't listed.

**`tenant_sequences`.** These give each tenant its own counter, such as invoice
numbers:
- **Naming:** create one sequence per tenant, named `invoice_seq_<tenant id>`.
- **Calls:** the application keeps writing `NEXTVAL(invoice_seq)`, and the
  proxy sends tenant 42's call to `invoice_seq_42`.
- **`SETVAL`:** a tenant may also call it on its own sequence, but may not name
  another tenant's.
- **Missing sequence:** a tenant with no sequence of its own gets MariaDB's
  "doesn't exist" error. Create `invoice_seq_<id>` when you add a tenant.
- **String ids:** to be used in a name, they may hold only letters, digits and
  `-`.

On a MySQL backend these names would call stored functions, so the proxy
refuses them there.

## Check the registry against the schema

```bash
tenant-guard -c tenant-guard.toml registry check            # exit 1 on errors
tenant-guard -c tenant-guard.toml registry check --strict   # exit 1 on warnings too
```

Run it in CI after every migration. Each line starts with a stable code:

| Code | Level | Meaning |
|---|---|---|
| `tenant_column_missing` | error | A tenant table has no tenant column |
| `derived_column_missing` | error | A derived table, or its parent, lacks a column its filter uses |
| `derived_parent_missing` | error | A derived table's parent isn't in the schema |
| `root_key_missing` | error | The root table has no key column |
| `global_has_tenant_column`, `shared_has_tenant_column` | error | A global or shared table has the tenant column, so every tenant sees every tenant's rows |
| `global_references_tenant_table`, `shared_references_tenant_table` | error | A global or shared table has a foreign key to a tenant table |
| `global_view`, `shared_view` | warning | A view listed as global or shared is read with no filter |
| `tenant_column_type` | warning | The tenant column's type doesn't match `id_type` |
| `derived_without_foreign_key` | warning | No foreign key enforces a derived link |
| `protected_column_missing` | warning | A protected column of the root table doesn't exist |
| `listed_table_missing` | warning | A listed table no longer exists |
| `sequence_missing` | warning | A listed sequence no longer exists |
| `tenant_sequence_missing` | warning | Tenants that have no `<base>_<id>` sequence |
| `unlisted_table`, `unlisted_sequence` | note | Not in the registry, so tenant sessions are refused it |

A changed registry takes effect on a [reload](runbook.md#change-the-config),
with no restart.
