//! The table registry: which kind every table is, and how it is tied to a tenant.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

/// Schemas that belong to the server, not to the application.
const SYSTEM_SCHEMAS: &[&str] = &["information_schema", "performance_schema", "mysql", "sys"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("invalid registry TOML: {0}")]
    Toml(String),
    #[error("table `{0}` is listed more than once")]
    Duplicate(String),
    #[error("derived table `{table}` has parent `{parent}`, which is not a tenant, derived or root table")]
    BadParent { table: String, parent: String },
    #[error("derived tables form a cycle through `{0}`")]
    Cycle(String),
    #[error("patterns are only allowed in `global`, `shared` and `deny`: `{0}`")]
    PatternNotAllowed(String),
    #[error("`databases` must name at least one schema")]
    NoDatabases,
    #[error("sequence `{0}` is in a schema not listed in `databases`")]
    SequenceSchema(String),
    #[error("tenant sequence `{name}`: {why}")]
    TenantSequence { name: String, why: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IdType {
    #[default]
    Int,
    String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    pub tenancy: TenancyConfig,
    #[serde(default)]
    pub tables: TablesConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenancyConfig {
    #[serde(default = "default_column")]
    pub default_column: String,
    #[serde(default)]
    pub id_type: IdType,
    pub databases: Vec<String>,
}

fn default_column() -> String {
    "tenant_id".to_owned()
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TablesConfig {
    #[serde(default)]
    pub tenant: Vec<String>,
    #[serde(default)]
    pub global: Vec<String>,
    #[serde(default)]
    pub shared: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub views_as_tenant: Vec<String>,
    /// MariaDB sequences tenant sessions may use with NEXTVAL / LASTVAL (and
    /// NEXT / PREVIOUS VALUE FOR): `name` or `schema.name`. One counter shared by
    /// every tenant, like a global table that can only be counted up.
    #[serde(default)]
    pub sequences: Vec<String>,
    /// MariaDB sequences with one counter per tenant: in a tenant session,
    /// `NEXTVAL(invoice_seq)` counts `invoice_seq_<tenant id>`. `name` or
    /// `schema.name`. Tenants may also SETVAL them.
    #[serde(default)]
    pub tenant_sequences: Vec<String>,
    #[serde(default)]
    pub column_overrides: HashMap<String, String>,
    pub root: Option<RootConfig>,
    #[serde(default)]
    pub derived: Vec<DerivedConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootConfig {
    pub table: String,
    #[serde(default = "default_key")]
    pub key: String,
    #[serde(default)]
    pub protected_columns: Vec<String>,
}

fn default_key() -> String {
    "id".to_owned()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedConfig {
    pub table: String,
    pub parent: String,
    pub foreign_key: String,
    #[serde(default = "default_key")]
    pub parent_key: String,
}

/// What a table is, as far as tenant isolation is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableKind {
    /// Carries the tenant column directly.
    Tenant { column: String },
    /// Belongs to a tenant through a parent table.
    Derived {
        parent: String,
        foreign_key: String,
        parent_key: String,
    },
    /// The tenants table: the tenant is the row's own key.
    Root { key: String, protected: Vec<String> },
    /// Shared, read-only for tenants.
    Global,
    /// Shared, read and write, no filter.
    Shared,
    /// Tenants may never touch it.
    Deny,
}

impl TableKind {
    pub fn name(&self) -> &'static str {
        match self {
            TableKind::Tenant { .. } => "tenant",
            TableKind::Derived { .. } => "derived",
            TableKind::Root { .. } => "root",
            TableKind::Global => "global",
            TableKind::Shared => "shared",
            TableKind::Deny => "deny",
        }
    }
}

/// Result of looking a table name up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<'a> {
    Known(&'a TableKind),
    /// In a guarded schema, but not in the registry.
    Unknown,
    /// Qualified with a schema the proxy does not guard.
    ForeignSchema,
    /// `information_schema`, `mysql` and the like.
    SystemSchema,
}

#[derive(Debug, Clone)]
pub struct Registry {
    pub id_type: IdType,
    /// The tenant column of tables without an override.
    pub default_column: String,
    databases: HashSet<String>,
    /// Exact names: `table` (any guarded schema) or `schema.table`.
    exact: HashMap<String, TableKind>,
    /// Prefix patterns from entries ending in `*`, with their kind.
    patterns: Vec<(String, TableKind)>,
    /// Sequences: `name` (any guarded schema) or `schema.name`.
    sequences: HashSet<String>,
    /// Per-tenant sequences, keyed the same way.
    tenant_sequences: HashSet<String>,
}

/// The longest name MariaDB allows for a table or sequence.
pub const MAX_NAME_LEN: usize = 64;

/// The suffix a tenant's own sequence has: `invoice_seq` is `invoice_seq_42` for
/// tenant 42. `None` if the id cannot be part of a name: only letters, digits
/// and `-`, so a name splits at its last `_` into base and id, and two tenants
/// can never share a sequence.
pub fn tenant_sequence_suffix(id: &crate::TenantId) -> Option<String> {
    match id {
        crate::TenantId::Int(n) => Some(n.to_string()),
        crate::TenantId::Str(s) => is_suffix(s).then(|| s.clone()),
    }
}

fn is_suffix(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn norm(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

impl Registry {
    pub fn from_toml(text: &str) -> Result<Self, RegistryError> {
        let cfg: RegistryConfig =
            toml::from_str(text).map_err(|e| RegistryError::Toml(e.to_string()))?;
        Self::from_config(&cfg)
    }

    pub fn from_config(cfg: &RegistryConfig) -> Result<Self, RegistryError> {
        if cfg.tenancy.databases.is_empty() {
            return Err(RegistryError::NoDatabases);
        }
        let mut reg = Registry {
            id_type: cfg.tenancy.id_type,
            default_column: cfg.tenancy.default_column.clone(),
            databases: cfg.tenancy.databases.iter().map(|d| norm(d)).collect(),
            exact: HashMap::new(),
            patterns: Vec::new(),
            sequences: HashSet::new(),
            tenant_sequences: HashSet::new(),
        };
        let t = &cfg.tables;
        let column_for = |name: &str| {
            t.column_overrides
                .iter()
                .find(|(k, _)| norm(k) == norm(name))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| cfg.tenancy.default_column.clone())
        };

        for name in t.tenant.iter().chain(&t.views_as_tenant) {
            reg.insert(name, TableKind::Tenant { column: column_for(name) }, false)?;
        }
        if let Some(root) = &t.root {
            reg.insert(
                &root.table,
                TableKind::Root {
                    key: root.key.clone(),
                    protected: root.protected_columns.iter().map(|c| norm(c)).collect(),
                },
                false,
            )?;
        }
        for d in &t.derived {
            reg.insert(
                &d.table,
                TableKind::Derived {
                    parent: norm(&d.parent),
                    foreign_key: d.foreign_key.clone(),
                    parent_key: d.parent_key.clone(),
                },
                false,
            )?;
        }
        for name in &t.global {
            reg.insert(name, TableKind::Global, true)?;
        }
        for name in &t.shared {
            reg.insert(name, TableKind::Shared, true)?;
        }
        for name in &t.deny {
            reg.insert(name, TableKind::Deny, true)?;
        }
        let shared = t.sequences.iter().map(|n| (n, false));
        for (name, per_tenant) in shared.chain(t.tenant_sequences.iter().map(|n| (n, true))) {
            let key = norm(name);
            if key.contains('*') {
                return Err(RegistryError::PatternNotAllowed(name.to_owned()));
            }
            if let Some((schema, _)) = key.split_once('.') {
                if !reg.databases.contains(schema) {
                    return Err(RegistryError::SequenceSchema(name.to_owned()));
                }
            }
            if reg.sequences.contains(&key) || reg.tenant_sequences.contains(&key) {
                return Err(RegistryError::Duplicate(name.to_owned()));
            }
            if per_tenant {
                reg.check_tenant_sequence(name, &key)?;
                reg.tenant_sequences.insert(key);
            } else {
                reg.sequences.insert(key);
            }
        }
        reg.check_sequence_names(&t.sequences)?;
        reg.check_derived()?;
        Ok(reg)
    }

    fn check_tenant_sequence(&self, name: &str, key: &str) -> Result<(), RegistryError> {
        let bad = |why: String| Err(RegistryError::TenantSequence { name: name.to_owned(), why });
        let base = key.rsplit_once('.').map_or(key, |(_, n)| n);
        if base.is_empty() || !base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            return bad("the name may hold only letters, digits, `_` and `$`".into());
        }
        // An integer id has at most 20 characters (-9223372036854775808).
        if self.id_type == IdType::Int && base.len() + 1 + 20 > MAX_NAME_LEN {
            return bad(format!("`{base}_<tenant id>` can be longer than {MAX_NAME_LEN} characters"));
        }
        Ok(())
    }

    /// A shared sequence named like a tenant's own (`invoice_seq_7` next to the
    /// per-tenant `invoice_seq`) would be counted, and set, by that tenant.
    fn check_sequence_names(&self, shared: &[String]) -> Result<(), RegistryError> {
        for name in shared {
            let key = norm(name);
            let (schema, n) = match key.rsplit_once('.') {
                Some((s, n)) => (Some(s), n),
                None => (None, key.as_str()),
            };
            let Some((base, suffix)) = n.rsplit_once('_') else { continue };
            let id_like = match self.id_type {
                IdType::Int => suffix.parse::<i64>().is_ok(),
                IdType::String => is_suffix(suffix),
            };
            if id_like && self.has_tenant_sequence(schema, base, true) {
                return Err(RegistryError::TenantSequence {
                    name: name.to_owned(),
                    why: format!("a shared sequence may not be named like a tenant's own `{base}`"),
                });
            }
        }
        Ok(())
    }

    /// Whether the per-tenant sequence `base` (normalized) is listed for
    /// `schema`. With `any_schema`, no schema matches one listed in any schema.
    fn has_tenant_sequence(&self, schema: Option<&str>, base: &str, any_schema: bool) -> bool {
        let listed = &self.tenant_sequences;
        match schema {
            Some(s) => listed.contains(base) || listed.contains(&format!("{s}.{base}")),
            None => {
                listed.contains(base)
                    || (any_schema && listed.iter().any(|k| k.rsplit_once('.').is_some_and(|(_, n)| n == base)))
            }
        }
    }

    fn insert(&mut self, name: &str, kind: TableKind, pattern_ok: bool) -> Result<(), RegistryError> {
        let key = norm(name);
        if let Some(prefix) = key.strip_suffix('*') {
            if !pattern_ok {
                return Err(RegistryError::PatternNotAllowed(name.to_owned()));
            }
            if self.patterns.iter().any(|(p, _)| p == prefix) {
                return Err(RegistryError::Duplicate(name.to_owned()));
            }
            self.patterns.push((prefix.to_owned(), kind));
            return Ok(());
        }
        if self.exact.insert(key, kind).is_some() {
            return Err(RegistryError::Duplicate(name.to_owned()));
        }
        Ok(())
    }

    fn check_derived(&self) -> Result<(), RegistryError> {
        for (name, kind) in &self.exact {
            let mut seen = HashSet::new();
            let mut cur_name = name.clone();
            let mut cur = kind;
            while let TableKind::Derived { parent, .. } = cur {
                if !seen.insert(cur_name.clone()) {
                    return Err(RegistryError::Cycle(name.clone()));
                }
                match self.exact.get(parent) {
                    Some(k @ (TableKind::Tenant { .. } | TableKind::Derived { .. } | TableKind::Root { .. })) => {
                        cur_name = parent.clone();
                        cur = k;
                    }
                    _ => {
                        return Err(RegistryError::BadParent {
                            table: cur_name,
                            parent: parent.clone(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether `schema` is one the proxy guards.
    pub fn guards_schema(&self, schema: &str) -> bool {
        self.databases.contains(&norm(schema))
    }

    /// Whether `name` (with `schema` as written, if any) is a listed sequence in a
    /// guarded schema.
    pub fn is_sequence(&self, schema: Option<&str>, name: &str) -> bool {
        let name = norm(name);
        match schema {
            Some(s) => {
                let s = norm(s);
                self.databases.contains(&s)
                    && (self.sequences.contains(&format!("{s}.{name}")) || self.sequences.contains(&name))
            }
            None => self.sequences.contains(&name),
        }
    }

    /// Whether `name` (with `schema` as written, if any) is a listed per-tenant
    /// sequence in a guarded schema.
    pub fn is_tenant_sequence(&self, schema: Option<&str>, name: &str) -> bool {
        let name = norm(name);
        match schema {
            Some(s) => {
                let s = norm(s);
                self.databases.contains(&s) && self.has_tenant_sequence(Some(&s), &name, false)
            }
            None => self.tenant_sequences.contains(&name),
        }
    }

    /// Looks up a table. `schema` is the qualifier as written, if any.
    pub fn lookup(&self, schema: Option<&str>, table: &str) -> Lookup<'_> {
        let table = norm(table);
        if let Some(schema) = schema {
            let schema = norm(schema);
            if SYSTEM_SCHEMAS.contains(&schema.as_str()) {
                return Lookup::SystemSchema;
            }
            if !self.databases.contains(&schema) {
                return Lookup::ForeignSchema;
            }
            let qualified = format!("{schema}.{table}");
            if let Some(k) = self.exact.get(&qualified) {
                return Lookup::Known(k);
            }
            if let Some(k) = self.match_pattern(&qualified) {
                return Lookup::Known(k);
            }
        }
        if let Some(k) = self.exact.get(&table) {
            return Lookup::Known(k);
        }
        if let Some(k) = self.match_pattern(&table) {
            return Lookup::Known(k);
        }
        Lookup::Unknown
    }

    fn match_pattern(&self, name: &str) -> Option<&TableKind> {
        self.patterns
            .iter()
            .filter(|(p, _)| name.starts_with(p.as_str()))
            .max_by_key(|(p, _)| p.len())
            .map(|(_, k)| k)
    }

    /// Kind of a registered table by its normalized key (used for derived parents).
    pub fn get(&self, key: &str) -> Option<&TableKind> {
        self.exact.get(&norm(key))
    }

    /// Lowercase names of all tenant columns (for strict mode).
    pub fn tenant_columns(&self) -> HashSet<String> {
        self.exact
            .values()
            .chain(self.patterns.iter().map(|(_, k)| k))
            .filter_map(|k| match k {
                TableKind::Tenant { column } => Some(column.to_ascii_lowercase()),
                _ => None,
            })
            .collect()
    }

    /// The guarded schemas (lowercase, sorted).
    pub fn databases(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.databases.iter().map(String::as_str).collect();
        out.sort_unstable();
        out
    }

    /// Exact entries as (key, kind): `table` or `schema.table`, lowercase, sorted.
    pub fn entries(&self) -> Vec<(&str, &TableKind)> {
        let mut out: Vec<(&str, &TableKind)> = self.exact.iter().map(|(k, v)| (k.as_str(), v)).collect();
        out.sort_unstable_by_key(|(k, _)| *k);
        out
    }

    /// Listed shared and per-tenant sequences: `name` or `schema.name`, lowercase, sorted.
    pub fn sequence_keys(&self) -> (Vec<&str>, Vec<&str>) {
        fn sorted(set: &HashSet<String>) -> Vec<&str> {
            let mut v: Vec<&str> = set.iter().map(String::as_str).collect();
            v.sort_unstable();
            v
        }
        (sorted(&self.sequences), sorted(&self.tenant_sequences))
    }

    /// Whether a name is registered under any kind (exact names only).
    pub fn is_registered(&self, table: &str) -> bool {
        let t = norm(table);
        self.exact.contains_key(&t) || self.exact.keys().any(|k| k.rsplit('.').next() == Some(t.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"
[tenancy]
default_column = "tenant_id"
databases = ["app"]

[tables]
tenant = ["orders", "customers"]
global = ["countries", "app.tmp_*"]
shared = ["sessions"]
deny = ["platform_users"]
views_as_tenant = ["v_balances"]

[tables.column_overrides]
customers = "org_id"

[tables.root]
table = "tenants"
protected_columns = ["id", "plan_id"]

[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"

[[tables.derived]]
table = "line_notes"
parent = "order_lines"
foreign_key = "line_id"
"#;

    #[test]
    fn lookups() {
        let r = Registry::from_toml(CFG).unwrap();
        assert_eq!(
            r.lookup(None, "Orders"),
            Lookup::Known(&TableKind::Tenant { column: "tenant_id".into() })
        );
        assert_eq!(
            r.lookup(None, "customers"),
            Lookup::Known(&TableKind::Tenant { column: "org_id".into() })
        );
        assert_eq!(r.lookup(Some("app"), "tmp_x"), Lookup::Known(&TableKind::Global));
        assert_eq!(r.lookup(None, "tmp_x"), Lookup::Unknown);
        assert_eq!(r.lookup(Some("other"), "orders"), Lookup::ForeignSchema);
        assert_eq!(r.lookup(Some("INFORMATION_SCHEMA"), "tables"), Lookup::SystemSchema);
        assert_eq!(r.lookup(None, "nope"), Lookup::Unknown);
        assert!(matches!(r.lookup(None, "tenants"), Lookup::Known(TableKind::Root { .. })));
        assert!(matches!(r.lookup(None, "line_notes"), Lookup::Known(TableKind::Derived { .. })));
    }

    #[test]
    fn rejects_duplicates_and_bad_parents() {
        let dup = CFG.replace("shared = [\"sessions\"]", "shared = [\"orders\"]");
        assert_eq!(Registry::from_toml(&dup).unwrap_err(), RegistryError::Duplicate("orders".into()));

        let bad = CFG.replace("parent = \"orders\"", "parent = \"countries\"");
        assert!(matches!(Registry::from_toml(&bad).unwrap_err(), RegistryError::BadParent { .. }));
    }

    #[test]
    fn rejects_cycles() {
        let cyc = r#"
[tenancy]
databases = ["app"]
[[tables.derived]]
table = "a"
parent = "b"
foreign_key = "b_id"
[[tables.derived]]
table = "b"
parent = "a"
foreign_key = "a_id"
"#;
        assert!(matches!(Registry::from_toml(cyc).unwrap_err(), RegistryError::Cycle(_)));
    }
}
