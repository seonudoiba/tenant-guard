//! `tenant-guard registry check`: compare the config's registry with the live
//! schema (see `tg_policy::drift`) and fail if they disagree.

use tg_policy::drift::{Severity, check};
use tg_policy::{Registry, TableKind};

use crate::draft::{Conn, Login};

/// Prints the findings; returns whether the check passed: no errors, and no
/// warnings either when `strict`.
pub async fn run(reg: &Registry, login: &Login, strict: bool) -> anyhow::Result<bool> {
    let databases: Vec<String> = reg.databases().into_iter().map(str::to_owned).collect();
    let mut conn = Conn::open(login, "tenant-guard-check").await?;
    let facts = conn.schema(&databases, &reg.default_column).await?;

    // The tenants' ids, to find tenants without their per-tenant sequences.
    let mut tenant_ids = None;
    let root = reg.entries().into_iter().find_map(|(entry, kind)| match kind {
        TableKind::Root { key, .. } => Some((entry.to_owned(), key.clone())),
        _ => None,
    });
    if let (false, Some((entry, key))) = (reg.sequence_keys().1.is_empty(), root) {
        // The table as information_schema spells it, in the schema that has it.
        let (schema, name) = match entry.split_once('.') {
            Some((s, n)) => (Some(s.to_owned()), n.to_owned()),
            None => (None, entry.clone()),
        };
        let found = facts.tables.iter().find(|t| {
            t.name.eq_ignore_ascii_case(&name) && schema.as_deref().is_none_or(|s| t.schema.eq_ignore_ascii_case(s))
        });
        if let Some(t) = found {
            tenant_ids = conn.tenant_ids(&t.schema, &t.name, &key).await?;
        }
    }
    conn.quit().await;

    let findings = check(reg, &facts, tenant_ids.as_deref());
    for f in &findings {
        println!("{f}");
    }
    let count = |s| findings.iter().filter(|f| f.severity == s).count();
    let (errors, warnings, notes) = (count(Severity::Error), count(Severity::Warning), count(Severity::Note));
    let tables = facts.tables.len();
    if findings.is_empty() {
        println!("registry matches the schema ({tables} tables in {})", databases.join(", "));
    } else {
        println!("{errors} error(s), {warnings} warning(s), {notes} note(s) ({tables} tables in {})", databases.join(", "));
    }
    Ok(errors == 0 && (!strict || warnings == 0))
}
