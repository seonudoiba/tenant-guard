use std::fmt;

/// Why a statement was refused. The string codes are part of the public API
/// (they appear in error messages, the audit log and metrics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    Unparseable,
    MultiStatement,
    DenyTable,
    GlobalWrite,
    RootInsertDelete,
    RootProtectedColumn,
    UnknownTable,
    ForeignSchema,
    SystemSchema,
    ForbiddenStatement,
    ReadonlyPlatform,
    TenantMismatch,
    StrictConflict,
    InsertWithoutColumns,
    ReplaceIntoTenant,
    DerivedWrite,
    CteShadowsTable,
    UnhandledRelation,
    BadBind,
    UnknownFunction,
    UnknownSequence,
    Unsupported,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::Unparseable => "unparseable",
            Reason::MultiStatement => "multi_statement",
            Reason::DenyTable => "deny_table",
            Reason::GlobalWrite => "global_write",
            Reason::RootInsertDelete => "root_insert_delete",
            Reason::RootProtectedColumn => "root_protected_column",
            Reason::UnknownTable => "unknown_table",
            Reason::ForeignSchema => "foreign_schema",
            Reason::SystemSchema => "system_schema",
            Reason::ForbiddenStatement => "forbidden_statement",
            Reason::ReadonlyPlatform => "readonly_platform",
            Reason::TenantMismatch => "tenant_mismatch",
            Reason::StrictConflict => "strict_conflict",
            Reason::InsertWithoutColumns => "insert_without_columns",
            Reason::ReplaceIntoTenant => "replace_into_tenant",
            Reason::DerivedWrite => "derived_write",
            Reason::CteShadowsTable => "cte_shadows_table",
            Reason::UnhandledRelation => "unhandled_relation",
            Reason::BadBind => "bad_bind",
            Reason::UnknownFunction => "unknown_function",
            Reason::UnknownSequence => "unknown_sequence",
            Reason::Unsupported => "unsupported",
        }
    }

    /// MySQL error number and SQLSTATE sent to the client.
    pub fn mysql_error(self) -> (u16, &'static str) {
        match self {
            Reason::DenyTable
            | Reason::GlobalWrite
            | Reason::RootInsertDelete
            | Reason::RootProtectedColumn
            | Reason::UnknownTable
            | Reason::UnknownSequence
            | Reason::ForeignSchema
            | Reason::SystemSchema
            | Reason::ReadonlyPlatform => (1142, "42000"),
            Reason::ForbiddenStatement => (1227, "42000"),
            Reason::Unparseable | Reason::MultiStatement => (1064, "42000"),
            _ => (1105, "HY000"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: Reason,
    pub detail: String,
}

impl Refusal {
    pub fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Refusal { reason, detail: detail.into() }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tenant-guard: {} {}", self.reason.code(), self.detail)
    }
}

impl std::error::Error for Refusal {}
