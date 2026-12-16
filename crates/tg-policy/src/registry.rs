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
    databases: HashSet<String>,
    /// Exact names: `table` (any guarded schema) or `schema.table`.
    exact: HashMap<String, TableKind>,
    /// Prefix patterns from entries ending in `*`, with their kind.
    patterns: Vec<(String, TableKind)>,
    /// Sequences: `name` (any guarded schema) or `schema.name`.
    sequences: HashSet<String>,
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
            databases: cfg.tenancy.databases.iter().map(|d| norm(d)).collect(),
            exact: HashMap::new(),
            patterns: Vec::new(),
            sequences: HashSet::new(),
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
        for name in &t.sequences {
            let key = norm(name);
            if key.contains('*') {
                return Err(RegistryError::PatternNotAllowed(name.to_owned()));
            }
            if let Some((schema, _)) = key.split_once('.') {
                if !reg.databases.contains(schema) {
                    return Err(RegistryError::SequenceSchema(name.to_owned()));
                }
            }
            if !reg.sequences.insert(key) {
                return Err(RegistryError::Duplicate(name.to_owned()));
            }
        }
        reg.check_derived()?;
        Ok(reg)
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
