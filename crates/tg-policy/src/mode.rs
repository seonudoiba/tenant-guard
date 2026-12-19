use std::collections::HashMap;

use serde::Deserialize;

/// How decisions are applied. Ordered from the most lenient to the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Decide and log, but forward the original statement.
    #[default]
    Observe,
    /// Rewrite and refuse.
    Enforce,
    /// Enforce, and also refuse statements that filter on a different tenant.
    Strict,
}

impl Mode {
    pub fn enforces(self) -> bool {
        !matches!(self, Mode::Observe)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Enforce => "enforce",
            Mode::Strict => "strict",
        }
    }
}

/// Schemas that belong to the server, not to an application.
pub const SYSTEM_SCHEMAS: &[&str] = &["information_schema", "performance_schema", "mysql", "sys"];

/// The mode of each database: a default, and overrides by database name, so
/// one proxy can enforce for one application while it still observes another.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Modes {
    default: Mode,
    /// Lowercase database name to mode.
    databases: HashMap<String, Mode>,
}

impl Modes {
    /// One mode for every database.
    pub fn uniform(mode: Mode) -> Self {
        Modes { default: mode, databases: HashMap::new() }
    }

    pub fn new<'a>(default: Mode, databases: impl IntoIterator<Item = (&'a str, Mode)>) -> Self {
        let databases = databases.into_iter().map(|(db, m)| (db.trim().to_ascii_lowercase(), m)).collect();
        Modes { default, databases }
    }

    pub fn default_mode(&self) -> Mode {
        self.default
    }

    /// The overrides, sorted by database name.
    pub fn overrides(&self) -> Vec<(&str, Mode)> {
        let mut v: Vec<_> = self.databases.iter().map(|(k, m)| (k.as_str(), *m)).collect();
        v.sort();
        v
    }

    /// The mode for statements run with `db` as the current database (or none).
    pub fn for_db(&self, db: Option<&str>) -> Mode {
        db.and_then(|d| self.databases.get(&d.trim().to_ascii_lowercase()).copied()).unwrap_or(self.default)
    }

    /// The mode a statement runs under: the strictest of the current database's
    /// and those of the schemas it names (`schema.table`, lowercase, as in
    /// `Analysis::tables`). The server's own schemas do not count.
    pub fn for_statement<'a>(&self, current: Option<&str>, named: impl IntoIterator<Item = &'a str>) -> Mode {
        named
            .into_iter()
            .filter(|s| !SYSTEM_SCHEMAS.contains(&s.to_ascii_lowercase().as_str()))
            .map(|s| self.for_db(Some(s)))
            .fold(self.for_db(current), Mode::max)
    }

    /// A one-line description, as `enforce` or `observe (shop: enforce, crm: strict)`.
    pub fn describe(&self) -> String {
        let o = self.overrides();
        if o.is_empty() {
            return self.default.as_str().to_owned();
        }
        let list: Vec<String> = o.iter().map(|(db, m)| format!("{db}: {}", m.as_str())).collect();
        format!("{} ({})", self.default.as_str(), list.join(", "))
    }
}

/// The schema part of a table key as `Analysis::tables` writes it, if qualified.
pub fn schema_of(key: &str) -> Option<&str> {
    key.split_once('.').map(|(s, _)| s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_and_overrides() {
        assert!(Mode::Observe < Mode::Enforce && Mode::Enforce < Mode::Strict);
        let m = Modes::new(Mode::Observe, [("Shop", Mode::Enforce), ("crm", Mode::Strict)]);
        assert_eq!(m.for_db(None), Mode::Observe);
        assert_eq!(m.for_db(Some("other")), Mode::Observe);
        assert_eq!(m.for_db(Some("SHOP")), Mode::Enforce);
        // The strictest of the current database and the ones named.
        assert_eq!(m.for_statement(Some("shop"), ["crm"]), Mode::Strict);
        assert_eq!(m.for_statement(Some("crm"), ["shop"]), Mode::Strict);
        assert_eq!(m.for_statement(None, ["shop", "other"]), Mode::Enforce);
        // Naming a laxer database never lowers the mode.
        assert_eq!(m.for_statement(Some("shop"), ["other"]), Mode::Enforce);
        // The server's schemas do not count.
        let e = Modes::new(Mode::Enforce, [("app", Mode::Observe)]);
        assert_eq!(e.for_statement(Some("app"), ["information_schema", "MySQL"]), Mode::Observe);
        assert_eq!(e.for_statement(Some("app"), ["other"]), Mode::Enforce);
        assert_eq!(m.describe(), "observe (crm: strict, shop: enforce)");
        assert_eq!(Modes::uniform(Mode::Enforce).describe(), "enforce");
        assert_eq!(schema_of("shop.orders"), Some("shop"));
        assert_eq!(schema_of("orders"), None);
    }
}
