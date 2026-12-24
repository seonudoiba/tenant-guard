# SQL corpus

Real statements, as applications, ORMs and drivers send them, and what
tenant-guard does with each. `cargo test -p tg-sql --test corpus` runs them all
through the rewriter as tenant 42's session and checks that:

- every statement outside `unparseable/` parses;
- every statement in `unparseable/` still fails to parse (when a parser upgrade
  reads one, the test fails until it moves to its folder);
- every rewrite parses again;
- the plan cache gives exactly what a full analysis gives, also with every
  literal changed, for tenant sessions and `*` / `*:ro`.

What each statement became is in a snapshot per file, in
[`crates/tg-sql/tests/corpus_snapshots/`](../crates/tg-sql/tests/corpus_snapshots/),
so a change in behaviour shows up as a diff in review.

| Folder | What goes in it |
|---|---|
| `select/` | Reads: plain, joins, subqueries and CTEs, aggregates, MySQL-only syntax |
| `insert/` | `INSERT`, `INSERT ... SELECT`, `ON DUPLICATE KEY UPDATE`, `REPLACE` |
| `update/` | Single- and multi-table `UPDATE` |
| `delete/` | Single- and multi-table `DELETE`, `TRUNCATE` |
| `orm/` | Statements exactly as an ORM or driver prints them, one file per framework, with the connection setup it runs |
| `unparseable/` | Statements the SQL parser cannot read yet, each with a note and its upstream issue |

## The schema

Every statement is written against the tables in [`registry.toml`](registry.toml):
`orders`, `customers`, `invoices` and others with a `tenant_id` column, `tenants`
as the root table, `order_lines` derived through `orders`, global tables such as
`countries`, shared framework tables such as `sessions` and `jobs`, and
`platform_users`, which tenant sessions may not touch.

## Contributing statements from your app

The most useful statements are the ones your application really sends.

1. Capture them: run tenant-guard in observe mode and take `sql_original` from
   the audit log, or use your ORM's query log (Laravel `DB::listen`, Django
   `connection.queries`, the Rails log, Hibernate `show-sql`).
2. Remove anything private. Replace literal values with `?` or made-up values,
   and rename your tables and columns to the closest ones in `registry.toml` (a
   table with a tenant column becomes `orders`, `customers` or `invoices`; a child
   table without one becomes `order_lines`).
3. Add them to the file for their kind, or to `orm/<framework>.sql`. Keep the
   ORM's own spelling: case, backticks, aliases and spacing are what the parser
   has to handle.
4. Run `INSTA_UPDATE=always cargo test -p tg-sql --test corpus`, review the new
   lines in the snapshots, and send both in one pull request.

If the test says a statement does not parse, move it to `unparseable/mysql.sql`
with a `--` note: what it is, which app sends it, and the upstream issue at
[datafusion-sqlparser-rs](https://github.com/apache/datafusion-sqlparser-rs/issues)
(search first; open one if there is none).

## File format

Plain `.sql`. A statement ends with `;` at the end of a line and may span
several lines. Lines that start with `-- ` between statements are notes and
are not sent.
