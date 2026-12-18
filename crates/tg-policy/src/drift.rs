//! `registry check`: compare the registry with the live schema and report what
//! no longer matches, so drift is caught in CI and not by a tenant.
//!
//! Errors are mismatches that break isolation or the rewriting the registry
//! promises: a `global` or `shared` table that holds tenant rows (it has the
//! tenant column, or a foreign key to a tenant table), a tenant table without
//! its tenant column, a derived or root table without the columns the filter
//! uses. Warnings are risks or stale entries: views read without a filter,
//! derived links no foreign key enforces, listed tables and sequences that are
//! gone, tenants without their per-tenant sequence. Notes list what the
//! registry does not cover yet; those objects are refused, so they fail closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::draft::SchemaFacts;
use crate::registry::{IdType, Lookup, Registry, TableKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
    Note,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub severity: Severity,
    /// Stable, for scripts: `global_has_tenant_column`, ...
    pub code: &'static str,
    /// `schema.table` (or the registry entry) it is about.
    pub object: String,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:<7}  {}  {}: {}", self.severity, self.code, self.object, self.message)
    }
}

type Key = (String, String);

fn key(schema: &str, name: &str) -> Key {
    (schema.to_ascii_lowercase(), name.to_ascii_lowercase())
}

fn is_int_type(t: &str) -> bool {
    matches!(t, "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint")
}

/// The live objects named by a registry key: `schema.name` names one,
/// `name` the one in every guarded schema that has it.
fn named<'a, V>(map: &'a BTreeMap<Key, V>, entry: &str) -> Vec<&'a Key> {
    match entry.split_once('.') {
        Some((s, n)) => map.get_key_value(&key(s, n)).map(|(k, _)| k).into_iter().collect(),
        None => map.keys().filter(|(_, n)| n == entry).collect(),
    }
}

/// Compares `reg` with `facts`. `tenant_ids`, the keys of the root table, lets
/// it report tenants that have no per-tenant sequence yet.
pub fn check(reg: &Registry, facts: &SchemaFacts, tenant_ids: Option<&[String]>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |severity, code, object: String, message: String| {
        out.push(Finding { severity, code, object, message });
    };
    let show = |(s, n): &Key| format!("{s}.{n}");

    let tables: BTreeMap<Key, bool> = facts.tables.iter().map(|t| (key(&t.schema, &t.name), t.is_view)).collect();
    // (schema, table) -> column -> data type
    let mut columns: BTreeMap<Key, BTreeMap<String, String>> = BTreeMap::new();
    for (s, t, c, ty) in &facts.columns {
        columns.entry(key(s, t)).or_default().insert(c.to_ascii_lowercase(), ty.to_ascii_lowercase());
    }
    let column = |t: &Key, c: &str| columns.get(t).and_then(|cs| cs.get(&c.to_ascii_lowercase()));
    let kind_of = |t: &Key| match reg.lookup(Some(&t.0), &t.1) {
        Lookup::Known(k) => Some(k),
        _ => None,
    };
    let default = reg.default_column.as_str();

    for (t, &is_view) in &tables {
        let name = show(t);
        match kind_of(t) {
            Some(TableKind::Tenant { column: c }) => match column(t, c) {
                None => add(
                    Severity::Error,
                    "tenant_column_missing",
                    name,
                    format!("listed as a tenant table, but has no `{c}` column; its statements fail or are refused"),
                ),
                Some(ty) => {
                    let int = is_int_type(ty);
                    if int != (reg.id_type == IdType::Int) {
                        let want = if reg.id_type == IdType::Int { "int" } else { "string" };
                        add(
                            Severity::Warning,
                            "tenant_column_type",
                            name,
                            format!("`{c}` is {ty}, but id_type is {want}; the tenant filter compares them across types"),
                        );
                    }
                }
            },
            Some(TableKind::Derived { parent, foreign_key, parent_key }) => {
                if column(t, foreign_key).is_none() {
                    add(
                        Severity::Error,
                        "derived_column_missing",
                        name.clone(),
                        format!("derived through `{foreign_key}`, which the table does not have"),
                    );
                }
                // The parent in the same schema, or as qualified in the registry.
                let parent_table = match parent.split_once('.') {
                    Some((s, n)) => key(s, n),
                    None => (t.0.clone(), parent.clone()),
                };
                if !tables.contains_key(&parent_table) {
                    add(
                        Severity::Error,
                        "derived_parent_missing",
                        name,
                        format!("its parent `{}` is not in the schema", show(&parent_table)),
                    );
                    continue;
                }
                if column(&parent_table, parent_key).is_none() {
                    add(
                        Severity::Error,
                        "derived_column_missing",
                        name,
                        format!("its parent `{}` has no `{parent_key}` column", show(&parent_table)),
                    );
                    continue;
                }
                let enforced = facts.foreign_keys.iter().any(|fk| {
                    key(&fk.schema, &fk.table) == *t
                        && fk.column.eq_ignore_ascii_case(foreign_key)
                        && key(&fk.ref_schema, &fk.ref_table) == parent_table
                        && fk.ref_column.eq_ignore_ascii_case(parent_key)
                });
                if !enforced && !is_view {
                    add(
                        Severity::Warning,
                        "derived_without_foreign_key",
                        name,
                        format!(
                            "no foreign key from `{foreign_key}` to `{}`.`{parent_key}`; a row whose parent is gone is hidden from every tenant",
                            show(&parent_table)
                        ),
                    );
                }
            }
            Some(TableKind::Root { key: k, protected }) => {
                if column(t, k).is_none() {
                    add(
                        Severity::Error,
                        "root_key_missing",
                        name.clone(),
                        format!("the tenants table has no `{k}` column; tenant sessions cannot read their row"),
                    );
                }
                for p in protected {
                    if column(t, p).is_none() {
                        add(
                            Severity::Warning,
                            "protected_column_missing",
                            name.clone(),
                            format!("protected column `{p}` is not in the table"),
                        );
                    }
                }
            }
            Some(k @ (TableKind::Global | TableKind::Shared)) => {
                let kind = k.name();
                let (code_col, code_fk, code_view) = match k {
                    TableKind::Global => ("global_has_tenant_column", "global_references_tenant_table", "global_view"),
                    _ => ("shared_has_tenant_column", "shared_references_tenant_table", "shared_view"),
                };
                let effect = if matches!(k, TableKind::Global) {
                    "every tenant reads every tenant's rows"
                } else {
                    "every tenant reads and writes every tenant's rows"
                };
                if column(t, default).is_some() {
                    add(
                        Severity::Error,
                        code_col,
                        name.clone(),
                        format!("listed as {kind}, but has `{default}`: {effect}. List it in `tenant`"),
                    );
                }
                let mut seen = BTreeSet::new();
                for fk in facts.foreign_keys.iter().filter(|fk| key(&fk.schema, &fk.table) == *t) {
                    let target = key(&fk.ref_schema, &fk.ref_table);
                    let tenant_data =
                        matches!(kind_of(&target), Some(TableKind::Tenant { .. } | TableKind::Derived { .. } | TableKind::Root { .. }));
                    if tenant_data && seen.insert(target.clone()) {
                        add(
                            Severity::Error,
                            code_fk,
                            name.clone(),
                            format!(
                                "listed as {kind}, but `{}` refers to `{}`, which belongs to tenants: {effect}",
                                fk.column,
                                show(&target)
                            ),
                        );
                    }
                }
                if is_view {
                    add(
                        Severity::Warning,
                        code_view,
                        name,
                        format!(
                            "a view listed as {kind} is read without a filter; if it reads tenant tables, list it in `views_as_tenant`"
                        ),
                    );
                }
            }
            Some(TableKind::Deny) => {}
            None => {
                let what = if is_view { "view" } else { "table" };
                let hint = if column(t, default).is_some() {
                    format!("; it has `{default}`, so it probably belongs in `tenant`")
                } else {
                    String::new()
                };
                add(
                    Severity::Note,
                    "unlisted_table",
                    name,
                    format!("{what} not in the registry, so tenant sessions are refused it{hint}"),
                );
            }
        }
    }

    // Registry entries the schema no longer has.
    for (entry, kind) in reg.entries() {
        if named(&tables, entry).is_empty() {
            add(
                Severity::Warning,
                "listed_table_missing",
                entry.to_owned(),
                format!("listed as {}, but no guarded schema has it", kind.name()),
            );
        }
    }

    // Sequences.
    let sequences: BTreeMap<Key, ()> = facts.sequences.iter().map(|(s, n)| (key(s, n), ())).collect();
    let (shared, per_tenant) = reg.sequence_keys();
    let mut covered: BTreeSet<Key> = BTreeSet::new();
    for entry in shared {
        let found = named(&sequences, entry);
        if found.is_empty() {
            add(Severity::Warning, "sequence_missing", entry.to_owned(), "listed in `sequences`, but not in the schema".into());
        }
        covered.extend(found.into_iter().cloned());
    }
    for entry in per_tenant {
        let (schema, base) = match entry.split_once('.') {
            Some((s, b)) => (Some(s), b),
            None => (None, entry),
        };
        // Instances: `<base>_<suffix>` in the schema (or any guarded schema).
        let prefix = format!("{base}_");
        let mut have: BTreeSet<String> = BTreeSet::new();
        for k in sequences.keys() {
            if schema.is_some_and(|s| s != k.0) {
                continue;
            }
            if let Some(suffix) = k.1.strip_prefix(&prefix) {
                have.insert(suffix.to_owned());
                covered.insert(k.clone());
            }
        }
        match tenant_ids {
            Some(ids) => {
                let missing: Vec<&str> =
                    ids.iter().map(String::as_str).filter(|i| !have.contains(&i.to_ascii_lowercase())).collect();
                if !missing.is_empty() {
                    let mut list = missing.iter().take(10).copied().collect::<Vec<_>>().join(", ");
                    if missing.len() > 10 {
                        list.push_str(&format!(" and {} more", missing.len() - 10));
                    }
                    add(
                        Severity::Warning,
                        "tenant_sequence_missing",
                        entry.to_owned(),
                        format!("{} tenant(s) have no `{base}_<id>`, and their NEXTVAL fails: {list}", missing.len()),
                    );
                }
            }
            None if have.is_empty() => add(
                Severity::Warning,
                "tenant_sequence_missing",
                entry.to_owned(),
                format!("listed in `tenant_sequences`, but no `{base}_<tenant id>` sequence exists"),
            ),
            None => {}
        }
    }
    for k in sequences.keys().filter(|k| !covered.contains(*k)) {
        add(
            Severity::Note,
            "unlisted_sequence",
            show(k),
            "sequence not in `sequences` or `tenant_sequences`, so tenant sessions are refused it".into(),
        );
    }

    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::draft::{ForeignKey, TableInfo};

    const REGISTRY: &str = r#"
[tenancy]
databases = ["app"]
[tables]
tenant = ["orders", "customers", "gone"]
global = ["countries", "plans", "v_*"]
shared = ["sessions", "jobs"]
deny = ["platform_users"]
sequences = ["order_seq", "old_seq"]
tenant_sequences = ["invoice_seq"]
[tables.root]
table = "tenants"
protected_columns = ["plan_id", "status"]
[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
[[tables.derived]]
table = "line_notes"
parent = "order_lines"
foreign_key = "line_id"
"#;

    fn facts() -> SchemaFacts {
        let t = |n: &str| TableInfo { schema: "app".into(), name: n.into(), is_view: n.starts_with("v_") };
        let c = |t: &str, c: &str, ty: &str| ("app".to_owned(), t.to_owned(), c.to_owned(), ty.to_owned());
        let fk = |t: &str, c: &str, rt: &str, rc: &str| ForeignKey {
            schema: "app".into(),
            table: t.into(),
            constraint: format!("fk_{t}_{c}"),
            column: c.into(),
            ref_schema: "app".into(),
            ref_table: rt.into(),
            ref_column: rc.into(),
        };
        SchemaFacts {
            tables: ["tenants", "orders", "customers", "order_lines", "line_notes", "countries", "plans", "sessions", "jobs", "platform_users", "audit", "v_totals", "v_plans"]
                .into_iter()
                .map(t)
                .collect(),
            columns: vec![
                c("tenants", "id", "int"),
                c("tenants", "plan_id", "int"),
                c("orders", "id", "int"),
                c("orders", "tenant_id", "int"),
                c("customers", "id", "int"),
                c("customers", "tenant_id", "varchar"),
                c("order_lines", "id", "int"),
                c("order_lines", "order_id", "int"),
                c("line_notes", "id", "int"),
                c("countries", "code", "char"),
                c("plans", "id", "int"),
                c("sessions", "id", "varchar"),
                c("sessions", "tenant_id", "int"),
                c("jobs", "id", "int"),
                c("jobs", "order_id", "int"),
                c("audit", "tenant_id", "int"),
                c("v_totals", "tenant_id", "int"),
            ],
            tenant_columns: vec![],
            foreign_keys: vec![fk("orders", "tenant_id", "tenants", "id"), fk("order_lines", "order_id", "orders", "id"), fk("jobs", "order_id", "orders", "id")],
            sequences: vec![
                ("app".into(), "order_seq".into()),
                ("app".into(), "invoice_seq_1".into()),
                ("app".into(), "invoice_seq_2".into()),
                ("app".into(), "stray_seq".into()),
            ],
        }
    }

    fn codes(f: &[Finding]) -> Vec<(Severity, &'static str, &str)> {
        f.iter().map(|x| (x.severity, x.code, x.object.as_str())).collect()
    }

    #[test]
    fn reports_drift() {
        let reg = Registry::from_toml(REGISTRY).unwrap();
        let ids: Vec<String> = ["1", "2", "3"].map(String::from).to_vec();
        let found = check(&reg, &facts(), Some(&ids));
        for f in &found {
            eprintln!("{f}");
        }
        use Severity::*;
        assert_eq!(
            codes(&found),
            vec![
                (Error, "derived_column_missing", "app.line_notes"),
                (Error, "global_has_tenant_column", "app.v_totals"),
                (Error, "shared_has_tenant_column", "app.sessions"),
                (Error, "shared_references_tenant_table", "app.jobs"),
                (Warning, "derived_without_foreign_key", "app.line_notes"),
                (Warning, "global_view", "app.v_plans"),
                (Warning, "global_view", "app.v_totals"),
                (Warning, "listed_table_missing", "gone"),
                (Warning, "protected_column_missing", "app.tenants"),
                (Warning, "sequence_missing", "old_seq"),
                (Warning, "tenant_column_type", "app.customers"),
                (Warning, "tenant_sequence_missing", "invoice_seq"),
                (Note, "unlisted_sequence", "app.stray_seq"),
                (Note, "unlisted_table", "app.audit"),
            ]
        );
        // A global view with the tenant column is an error too.
        let mut f = facts();
        f.columns.push(("app".into(), "v_plans".into(), "tenant_id".into(), "int".into()));
        assert!(codes(&check(&reg, &f, None)).contains(&(Error, "global_has_tenant_column", "app.v_plans")));
        let audit = found.iter().find(|x| x.code == "unlisted_table").unwrap();
        assert!(audit.message.contains("probably belongs in `tenant`"), "{audit}");
        let missing = found.iter().find(|x| x.code == "tenant_sequence_missing").unwrap();
        assert!(missing.message.contains("1 tenant(s)") && missing.message.ends_with(": 3"), "{missing}");
    }

    #[test]
    fn a_matching_schema_is_clean() {
        let reg = Registry::from_toml(
            "[tenancy]\ndatabases = [\"app\"]\n[tables]\ntenant = [\"orders\"]\ntenant_sequences = [\"inv\"]\n[tables.root]\ntable = \"tenants\"",
        )
        .unwrap();
        let facts = SchemaFacts {
            tables: ["tenants", "orders"].map(|n| TableInfo { schema: "app".into(), name: n.into(), is_view: false }).to_vec(),
            columns: vec![
                ("app".into(), "tenants".into(), "id".into(), "bigint".into()),
                ("app".into(), "orders".into(), "tenant_id".into(), "bigint".into()),
            ],
            sequences: vec![("app".into(), "inv_1".into())],
            ..SchemaFacts::default()
        };
        assert_eq!(check(&reg, &facts, Some(&["1".into()])), vec![]);
        // Without tenant ids, one instance is enough.
        assert_eq!(check(&reg, &facts, None), vec![]);
    }
}
