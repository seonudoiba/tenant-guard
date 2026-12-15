use std::fmt;

/// A tenant identifier as it is stored in the tenant column.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TenantId {
    Int(i64),
    Str(String),
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TenantId::Int(n) => write!(f, "{n}"),
            TenantId::Str(s) => f.write_str(s),
        }
    }
}

/// Who a session acts for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Tenant {
    /// One tenant: every statement is filtered.
    One(TenantId),
    /// Platform session, all tenants, read and write (`*`).
    All,
    /// Platform session, all tenants, read only (`*:ro`).
    AllReadOnly,
}

impl Tenant {
    pub fn is_platform(&self) -> bool {
        !matches!(self, Tenant::One(_))
    }
}

impl fmt::Display for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Tenant::One(id) => id.fmt(f),
            Tenant::All => f.write_str("*"),
            Tenant::AllReadOnly => f.write_str("*:ro"),
        }
    }
}
