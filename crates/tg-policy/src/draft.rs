//! `registry draft`: classify a schema from `information_schema` facts and write a
//! registry for a person to review.
//!
//! * every table with the tenant column → `tenant` (views → `views_as_tenant`)
//! * the table the tenant columns' foreign keys point to → `root`
//! * a table without the tenant column whose foreign key leads to a tenant (or
//!   derived) table → `derived`
//! * well-known framework tables → suggested `shared` / `global`, commented out
//! * everything else → listed as unclassified (refused until someone decides)
//! * MariaDB sequences → suggested `sequences`, commented out; families named
//!   `<name>_<tenant id>` → suggested `tenant_sequences`, with the tenants that
//!   have none yet (see [`Draft::note_tenants`])

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// A table or view.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TableInfo {
    pub schema: String,
    pub name: String,
    pub is_view: bool,
}

/// One column of a foreign key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKey {
    pub schema: String,
    pub table: String,
    pub constraint: String,
    pub column: String,
    pub ref_schema: String,
    pub ref_table: String,
    pub ref_column: String,
}

/// What `information_schema` says about the guarded schemas.
#[derive(Debug, Clone, Default)]
pub struct SchemaFacts {
    pub tables: Vec<TableInfo>,
    /// Tables that have the tenant column, with its data type (`int`, `varchar`, ...).
    pub tenant_columns: Vec<(String, String, String)>,
    pub foreign_keys: Vec<ForeignKey>,
    /// MariaDB sequences: (schema, name).
    pub sequences: Vec<(String, String)>,
    /// Every column: (schema, table, column, data type). Used by `registry check`.
    pub columns: Vec<(String, String, String, String)>,
}

/// Framework tables that usually have no tenant column.
const SHARED_SUGGESTIONS: &[(&str, &str)] = &[
    ("sessions", "Laravel sessions"),
    ("jobs", "Laravel queue"),
    ("job_batches", "Laravel queue"),
    ("failed_jobs", "Laravel queue"),
    ("cache", "Laravel cache"),
    ("cache_locks", "Laravel cache"),
    ("password_reset_tokens", "Laravel password resets"),
    ("password_resets", "Laravel password resets"),
    ("django_session", "Django sessions"),
    ("spring_session", "Spring Session"),
    ("spring_session_attributes", "Spring Session"),
];

const GLOBAL_SUGGESTIONS: &[(&str, &str)] = &[
    ("migrations", "Laravel migrations"),
    ("schema_migrations", "Rails migrations"),
    ("ar_internal_metadata", "Rails metadata"),
    ("django_migrations", "Django migrations"),
    ("django_content_type", "Django content types"),
    ("doctrine_migration_versions", "Doctrine migrations"),
    ("flyway_schema_history", "Flyway migrations"),
    ("databasechangelog", "Liquibase"),
    ("databasechangeloglock", "Liquibase"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub table: String,
    pub parent: String,
    pub foreign_key: String,
    pub parent_key: String,
    /// Other parents it could have used.
    pub alternatives: Vec<String>,
}

/// The classification, before rendering.
#[derive(Debug, Clone, Default)]
pub struct Draft {
    pub column: String,
    pub databases: Vec<String>,
    pub id_type: &'static str,
    pub id_type_note: Option<String>,
    pub tenant: Vec<String>,
    pub views_as_tenant: Vec<String>,
    pub root: Option<(String, String)>,
    pub root_note: Option<String>,
    pub derived: Vec<Derived>,
    pub shared_suggested: Vec<(String, &'static str)>,
    pub global_suggested: Vec<(String, &'static str)>,
    pub unclassified: Vec<(String, &'static str)>,
    pub sequences: Vec<String>,
    pub tenant_sequences: Vec<TenantSequence>,
    /// The tenants table as `information_schema` spells it: (schema, table, key).
    pub root_source: Option<(String, String, String)>,
}

/// Sequences named `<name>_<tenant id>`: one per tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSequence {
    pub name: String,
    /// The tenant ids that have one.
    pub ids: Vec<String>,
    /// Tenants that have none, once [`Draft::note_tenants`] has run.
    pub missing: Option<Vec<String>>,
}

impl Draft {
    /// Records the ids in the tenants table, so the draft can list the tenants
    /// that have no sequence yet.
    pub fn note_tenants(&mut self, ids: &[String]) {
        for ts in &mut self.tenant_sequences {
            let have: BTreeSet<&str> = ts.ids.iter().map(String::as_str).collect();
            ts.missing = Some(ids.iter().filter(|i| !have.contains(i.as_str())).cloned().collect());
        }
    }
}

fn key(schema: &str, table: &str) -> (String, String) {
    (schema.to_ascii_lowercase(), table.to_ascii_lowercase())
}

pub fn classify(facts: &SchemaFacts, column: &str, databases: &[String]) -> Draft {
    let qualify = databases.len() > 1;
    let display = |(s, t): &(String, String)| if qualify { format!("{s}.{t}") } else { t.clone() };

    let tables: BTreeMap<(String, String), bool> =
        facts.tables.iter().map(|t| (key(&t.schema, &t.name), t.is_view)).collect();
    let with_col: BTreeMap<(String, String), String> = facts
        .tenant_columns
        .iter()
        .map(|(s, t, ty)| (key(s, t), ty.to_ascii_lowercase()))
        .collect();

    // Id type from the column's data type.
    let types: BTreeSet<&str> = with_col
        .values()
        .map(|t| if is_int_type(t) { "int" } else { "string" })
        .collect();
    let (id_type, id_type_note) = match types.len() {
        0 | 1 => (types.iter().next().copied().unwrap_or("int"), None),
        _ => ("int", Some(format!("`{column}` has both integer and text types; check id_type"))),
    };

    // Single-column foreign keys only.
    let mut cols_per_constraint: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for fk in &facts.foreign_keys {
        *cols_per_constraint
            .entry((fk.schema.to_ascii_lowercase(), fk.table.to_ascii_lowercase(), fk.constraint.clone()))
            .or_default() += 1;
    }
    let single: Vec<&ForeignKey> = facts
        .foreign_keys
        .iter()
        .filter(|fk| {
            cols_per_constraint[&(fk.schema.to_ascii_lowercase(), fk.table.to_ascii_lowercase(), fk.constraint.clone())]
                == 1
        })
        .collect();

    // Root: what the tenant columns point to.
    let mut root_votes: BTreeMap<((String, String), String), usize> = BTreeMap::new();
    for fk in &single {
        if fk.column.eq_ignore_ascii_case(column) && with_col.contains_key(&key(&fk.schema, &fk.table)) {
            *root_votes.entry((key(&fk.ref_schema, &fk.ref_table), fk.ref_column.clone())).or_default() += 1;
        }
    }
    let mut ranked: Vec<_> = root_votes.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let root_key = ranked.first().map(|((t, c), _)| (t.clone(), c.clone()));
    let root_note = match ranked.len() {
        0 => Some(format!(
            "no foreign key from `{column}` found; if there is a tenants table, add [tables.root] by hand"
        )),
        1 => None,
        _ => Some(format!(
            "`{column}` points to several tables ({}); the most referenced was chosen",
            ranked.iter().map(|((t, _), n)| format!("{} x{n}", display(t))).collect::<Vec<_>>().join(", ")
        )),
    };

    let mut draft = Draft {
        column: column.to_owned(),
        databases: databases.to_vec(),
        id_type,
        id_type_note,
        root: root_key.as_ref().map(|(t, c)| (display(t), c.clone())),
        root_note,
        ..Draft::default()
    };

    draft.root_source = root_key.as_ref().and_then(|(t, c)| {
        single
            .iter()
            .find(|fk| key(&fk.ref_schema, &fk.ref_table) == *t && fk.ref_column == *c)
            .map(|fk| (fk.ref_schema.clone(), fk.ref_table.clone(), fk.ref_column.clone()))
    });

    // `<name>_<id>` with two or more ids is a per-tenant family.
    let id_like = |suffix: &str| match id_type {
        "int" => suffix.parse::<i64>().is_ok(),
        _ => !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
    };
    let mut families: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (s, n) in &facts.sequences {
        if let Some((base, suffix)) = n.rsplit_once('_') {
            if !base.is_empty() && id_like(suffix) {
                families.entry(key(s, base)).or_default().push(suffix.to_owned());
            }
        }
    }
    families.retain(|_, ids| ids.len() >= 2);
    for (k, ids) in &mut families {
        sort_ids(ids);
        draft.tenant_sequences.push(TenantSequence { name: display(k), ids: ids.clone(), missing: None });
    }
    draft.sequences = facts
        .sequences
        .iter()
        .filter(|(s, n)| {
            !n.rsplit_once('_').is_some_and(|(b, x)| id_like(x) && families.contains_key(&key(s, b)))
        })
        .map(|(s, n)| display(&key(s, n)))
        .collect();
    draft.sequences.sort();

    for (k, is_view) in &tables {
        if with_col.contains_key(k) && Some(k) != root_key.as_ref().map(|(t, _)| t) {
            if *is_view {
                draft.views_as_tenant.push(display(k));
            } else {
                draft.tenant.push(display(k));
            }
        }
    }

    // Derived: follow foreign keys from unlinked tables to linked ones, repeatedly.
    let mut linked: BTreeSet<(String, String)> = with_col.keys().cloned().collect();
    if let Some((r, _)) = &root_key {
        linked.insert(r.clone());
    }
    let mut derived: BTreeMap<(String, String), Derived> = BTreeMap::new();
    loop {
        let mut added = false;
        for (k, is_view) in &tables {
            if *is_view || linked.contains(k) {
                continue;
            }
            let parents: Vec<&&ForeignKey> = single
                .iter()
                .filter(|fk| key(&fk.schema, &fk.table) == *k && linked.contains(&key(&fk.ref_schema, &fk.ref_table)))
                .filter(|fk| Some(key(&fk.ref_schema, &fk.ref_table)) != root_key.as_ref().map(|(t, _)| t.clone()))
                .collect();
            if let Some(first) = parents.first() {
                let parent_key = key(&first.ref_schema, &first.ref_table);
                derived.insert(
                    k.clone(),
                    Derived {
                        table: display(k),
                        parent: display(&parent_key),
                        foreign_key: first.column.clone(),
                        parent_key: first.ref_column.clone(),
                        alternatives: parents[1..]
                            .iter()
                            .map(|fk| format!("{} via {}", display(&key(&fk.ref_schema, &fk.ref_table)), fk.column))
                            .collect(),
                    },
                );
                linked.insert(k.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    draft.derived = derived.into_values().collect();

    for (k, is_view) in &tables {
        if linked.contains(k) {
            continue;
        }
        let name = k.1.as_str();
        if let Some((_, why)) = SHARED_SUGGESTIONS.iter().find(|(n, _)| *n == name) {
            draft.shared_suggested.push((display(k), why));
        } else if let Some((_, why)) = GLOBAL_SUGGESTIONS.iter().find(|(n, _)| *n == name) {
            draft.global_suggested.push((display(k), why));
        } else if *is_view {
            draft.unclassified.push((display(k), "view without the tenant column: check what it reads"));
        } else {
            draft.unclassified.push((display(k), ""));
        }
    }
    draft
}

/// Sorts tenant ids, numerically when they are all numbers.
pub fn sort_ids(ids: &mut [String]) {
    if ids.iter().all(|i| i.parse::<i64>().is_ok()) {
        ids.sort_by_key(|i| i.parse::<i64>().unwrap_or_default());
    } else {
        ids.sort();
    }
}

/// `a, b, c and 7 more`.
fn some(items: &[String], max: usize) -> String {
    let mut out = items.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > max {
        let _ = write!(out, " and {} more", items.len() - max);
    }
    out
}

fn is_int_type(t: &str) -> bool {
    matches!(t, "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint")
}

fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list(out: &mut String, name: &str, items: &[String]) {
    if items.is_empty() {
        let _ = writeln!(out, "{name} = []");
        return;
    }
    let _ = writeln!(out, "{name} = [");
    for i in items {
        let _ = writeln!(out, "  {},", toml_str(i));
    }
    let _ = writeln!(out, "]");
}

fn suggested_list(out: &mut String, name: &str, items: &[(String, &str)]) {
    if items.is_empty() {
        let _ = writeln!(out, "{name} = []");
        return;
    }
    let _ = writeln!(out, "{name} = [");
    for (t, why) in items {
        let _ = writeln!(out, "  # {},   # suggested: {why}", toml_str(t));
    }
    let _ = writeln!(out, "]");
}

/// Renders the draft as a registry TOML fragment (`[tenancy]` and `[tables]`).
pub fn render(d: &Draft, source: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Draft table registry generated by `tenant-guard registry draft` from {source}.");
    let _ = writeln!(out, "# Review every entry before using it. Tables that are not listed are refused");
    let _ = writeln!(out, "# in enforce mode, so a missing table fails closed.");
    let _ = writeln!(out);
    let _ = writeln!(out, "[tenancy]");
    let _ = writeln!(out, "default_column = {}", toml_str(&d.column));
    if let Some(n) = &d.id_type_note {
        let _ = writeln!(out, "# WARNING: {n}");
    }
    let _ = writeln!(out, "id_type = {}", toml_str(d.id_type));
    let dbs: Vec<String> = d.databases.iter().map(|s| toml_str(s)).collect();
    let _ = writeln!(out, "databases = [{}]", dbs.join(", "));
    let _ = writeln!(out);
    let _ = writeln!(out, "[tables]");
    let _ = writeln!(out, "# {} table(s) carry `{}`.", d.tenant.len(), d.column);
    list(&mut out, "tenant", &d.tenant);
    if !d.views_as_tenant.is_empty() {
        let _ = writeln!(out, "# Views with `{}`: they are filtered like tenant tables.", d.column);
    }
    list(&mut out, "views_as_tenant", &d.views_as_tenant);
    let _ = writeln!(out, "# Shared, read-only for tenants. Uncomment what applies.");
    suggested_list(&mut out, "global", &d.global_suggested);
    let _ = writeln!(out, "# Shared, read AND write, no filter. Only for rows keyed by something private");
    let _ = writeln!(out, "# to the request (a session id, a job id); never for business data.");
    suggested_list(&mut out, "shared", &d.shared_suggested);
    let _ = writeln!(out, "deny = []");
    if !d.sequences.is_empty() {
        let _ = writeln!(out, "# MariaDB sequences. Each is one counter shared by every tenant: a tenant");
        let _ = writeln!(out, "# session may count it up (NEXTVAL) but not set it. Uncomment what tenants use.");
        let seqs: Vec<(String, &str)> = d.sequences.iter().map(|s| (s.clone(), "MariaDB sequence")).collect();
        suggested_list(&mut out, "sequences", &seqs);
    }
    if !d.tenant_sequences.is_empty() {
        let _ = writeln!(out, "# MariaDB sequences with one counter per tenant: in tenant 42's session,");
        let _ = writeln!(out, "# NEXTVAL(invoice_seq) counts invoice_seq_42. Create one for each new tenant.");
        let seqs: Vec<(String, String)> = d
            .tenant_sequences
            .iter()
            .map(|ts| {
                let names: Vec<String> = ts.ids.iter().map(|i| format!("{}_{i}", ts.name)).collect();
                let found = format!("{} found ({})", ts.ids.len(), some(&names, 3));
                let missing = match &ts.missing {
                    None => String::new(),
                    Some(m) if m.is_empty() => "; every tenant has one".to_owned(),
                    Some(m) => format!("; missing for tenant(s) {}", some(m, 10)),
                };
                (ts.name.clone(), format!("{found}{missing}"))
            })
            .collect();
        let seqs: Vec<(String, &str)> = seqs.iter().map(|(n, why)| (n.clone(), why.as_str())).collect();
        suggested_list(&mut out, "tenant_sequences", &seqs);
    }
    if !d.unclassified.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "# Unclassified: no `{}` and no link to a tenant table. Put each one in", d.column);
        let _ = writeln!(out, "# global, shared or deny (or add the column). Until then they are refused.");
        for (t, note) in &d.unclassified {
            if note.is_empty() {
                let _ = writeln!(out, "#   {t}");
            } else {
                let _ = writeln!(out, "#   {t}   ({note})");
            }
        }
    }
    if let Some((table, key)) = &d.root {
        let _ = writeln!(out);
        let _ = writeln!(out, "# The tenants table: each tenant sees and updates only its own row.");
        if let Some(n) = &d.root_note {
            let _ = writeln!(out, "# NOTE: {n}");
        }
        let _ = writeln!(out, "[tables.root]");
        let _ = writeln!(out, "table = {}", toml_str(table));
        let _ = writeln!(out, "key = {}", toml_str(key));
        let _ = writeln!(out, "protected_columns = []   # columns tenants must not change, e.g. plan or status");
    } else if let Some(n) = &d.root_note {
        let _ = writeln!(out);
        let _ = writeln!(out, "# NOTE: {n}");
    }
    for der in &d.derived {
        let _ = writeln!(out);
        if !der.alternatives.is_empty() {
            let _ = writeln!(out, "# Other possible parents: {}", der.alternatives.join(", "));
        }
        let _ = writeln!(out, "[[tables.derived]]");
        let _ = writeln!(out, "table = {}", toml_str(&der.table));
        let _ = writeln!(out, "parent = {}", toml_str(&der.parent));
        let _ = writeln!(out, "foreign_key = {}", toml_str(&der.foreign_key));
        let _ = writeln!(out, "parent_key = {}", toml_str(&der.parent_key));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Registry;

    fn t(name: &str) -> TableInfo {
        TableInfo { schema: "app".into(), name: name.into(), is_view: false }
    }

    fn fk(table: &str, column: &str, ref_table: &str, ref_column: &str) -> ForeignKey {
        ForeignKey {
            schema: "app".into(),
            table: table.into(),
            constraint: format!("fk_{table}_{column}"),
            column: column.into(),
            ref_schema: "app".into(),
            ref_table: ref_table.into(),
            ref_column: ref_column.into(),
        }
    }

    fn facts() -> SchemaFacts {
        SchemaFacts {
            tables: vec![
                t("tenants"),
                t("orders"),
                t("customers"),
                t("order_lines"),
                t("line_notes"),
                t("countries"),
                t("sessions"),
                t("migrations"),
                TableInfo { schema: "app".into(), name: "v_totals".into(), is_view: true },
            ],
            tenant_columns: vec![
                ("app".into(), "orders".into(), "int".into()),
                ("app".into(), "customers".into(), "int".into()),
                ("app".into(), "v_totals".into(), "int".into()),
            ],
            foreign_keys: vec![
                fk("orders", "tenant_id", "tenants", "id"),
                fk("customers", "tenant_id", "tenants", "id"),
                fk("orders", "customer_id", "customers", "id"),
                fk("order_lines", "order_id", "orders", "id"),
                fk("line_notes", "line_id", "order_lines", "id"),
                fk("orders", "country", "countries", "code"),
            ],
            sequences: vec![
                ("app".into(), "order_seq".into()),
                ("app".into(), "Inv_Seq_1".into()),
                ("app".into(), "inv_seq_12".into()),
                ("app".into(), "inv_seq_2".into()),
                ("app".into(), "lone_seq_1".into()),
            ],
            columns: vec![],
        }
    }

    #[test]
    fn classifies_a_typical_schema() {
        let d = classify(&facts(), "tenant_id", &["app".into()]);
        assert_eq!(d.tenant, vec!["customers", "orders"]);
        assert_eq!(d.views_as_tenant, vec!["v_totals"]);
        assert_eq!(d.root, Some(("tenants".into(), "id".into())));
        let derived: Vec<(&str, &str)> = d.derived.iter().map(|x| (x.table.as_str(), x.parent.as_str())).collect();
        assert_eq!(derived, vec![("line_notes", "order_lines"), ("order_lines", "orders")]);
        assert_eq!(d.shared_suggested.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["sessions"]);
        assert_eq!(d.global_suggested.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["migrations"]);
        assert_eq!(d.unclassified.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["countries"]);
        assert_eq!(d.id_type, "int");
    }

    #[test]
    fn rendered_draft_is_a_valid_registry() {
        let d = classify(&facts(), "tenant_id", &["app".into()]);
        let text = render(&d, "test");
        let reg = Registry::from_toml(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert!(matches!(reg.lookup(None, "order_lines"), crate::Lookup::Known(crate::TableKind::Derived { .. })));
        assert!(matches!(reg.lookup(None, "tenants"), crate::Lookup::Known(crate::TableKind::Root { .. })));
        assert_eq!(reg.lookup(None, "countries"), crate::Lookup::Unknown);
        // Sequences are suggested, not enabled.
        assert!(text.contains("# \"order_seq\",   # suggested: MariaDB sequence"), "{text}");
        assert!(!reg.is_sequence(None, "order_seq"));
        let enabled = text.replace("  # \"order_seq\",", "  \"order_seq\",");
        let reg = Registry::from_toml(&enabled).unwrap_or_else(|e| panic!("{e}\n{enabled}"));
        assert!(reg.is_sequence(None, "order_seq") && reg.is_sequence(Some("APP"), "Order_Seq"));
        assert!(!reg.is_sequence(Some("other"), "order_seq"));
    }

    #[test]
    fn per_tenant_sequence_families() {
        let mut d = classify(&facts(), "tenant_id", &["app".into()]);
        assert_eq!(d.sequences, vec!["lone_seq_1", "order_seq"]);
        assert_eq!(d.tenant_sequences.len(), 1);
        assert_eq!((d.tenant_sequences[0].name.as_str(), &d.tenant_sequences[0].ids), ("inv_seq", &vec!["1".into(), "2".into(), "12".into()]));
        assert_eq!(d.root_source, Some(("app".into(), "tenants".into(), "id".into())));
        let text = render(&d, "test");
        assert!(text.contains("# \"inv_seq\",   # suggested: 3 found (inv_seq_1, inv_seq_2, inv_seq_12)\n"), "{text}");
        d.note_tenants(&["1".into(), "2".into(), "3".into(), "12".into(), "40".into()]);
        let text = render(&d, "test");
        assert!(text.contains("3 found (inv_seq_1, inv_seq_2, inv_seq_12); missing for tenant(s) 3, 40\n"), "{text}");
        // Uncommented, the suggestion is a valid registry.
        let enabled = text.replace("  # \"inv_seq\",", "  \"inv_seq\",").replace("  # \"order_seq\",", "  \"order_seq\",");
        let reg = Registry::from_toml(&enabled).unwrap_or_else(|e| panic!("{e}\n{enabled}"));
        assert!(reg.is_tenant_sequence(None, "inv_seq") && reg.is_sequence(None, "order_seq"));
    }

    #[test]
    fn sequences_in_the_registry() {
        let base = "[tenancy]\ndatabases = [\"app\"]\n[tables]\n";
        let reg = Registry::from_toml(&format!("{base}sequences = [\"app.s1\", \"s2\"]")).unwrap();
        assert!(reg.is_sequence(None, "s2") && reg.is_sequence(Some("app"), "s2"));
        assert!(reg.is_sequence(Some("app"), "s1") && !reg.is_sequence(None, "s1"));
        assert!(!reg.is_sequence(Some("mysql"), "s2"));
        let bad = |s: &str| Registry::from_toml(&format!("{base}sequences = [{s}]")).unwrap_err();
        assert_eq!(bad("\"other.s\""), crate::RegistryError::SequenceSchema("other.s".into()));
        assert_eq!(bad("\"s*\""), crate::RegistryError::PatternNotAllowed("s*".into()));
        assert_eq!(bad("\"s\", \"S\""), crate::RegistryError::Duplicate("S".into()));
    }

    #[test]
    fn composite_keys_and_text_ids() {
        let mut f = facts();
        f.tenant_columns = vec![("app".into(), "orders".into(), "char".into())];
        f.foreign_keys = vec![
            ForeignKey { constraint: "pair".into(), ..fk("order_lines", "order_id", "orders", "id") },
            ForeignKey { constraint: "pair".into(), ..fk("order_lines", "tenant_x", "orders", "x") },
        ];
        let d = classify(&f, "tenant_id", &["app".into()]);
        assert_eq!(d.id_type, "string");
        assert!(d.derived.is_empty(), "composite foreign keys are not used");
        assert!(d.root.is_none());
        assert!(render(&d, "t").contains("add [tables.root] by hand"));
    }

    #[test]
    fn several_databases_are_qualified() {
        let mut f = facts();
        f.tables.push(TableInfo { schema: "billing".into(), name: "orders".into(), is_view: false });
        let d = classify(&f, "tenant_id", &["app".into(), "billing".into()]);
        assert!(d.tenant.contains(&"app.orders".to_owned()));
        assert!(d.unclassified.iter().any(|(t, _)| t == "billing.orders"));
        Registry::from_toml(&render(&d, "t")).unwrap();
    }
}
