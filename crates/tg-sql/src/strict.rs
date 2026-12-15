//! Strict mode: refuse statements that already filter on a different tenant.
//!
//! Such a statement can never return rows once it is rewritten, so it is almost
//! certainly a bug (or an attempt to read another tenant) worth surfacing.

use std::ops::ControlFlow;

use sqlparser::ast::{BinaryOperator, Expr, InTarget, Statement, Value, visit_expressions};
use tg_policy::{Registry, TenantId};

use crate::refusal::{Reason, Refusal};
use crate::rewrite::mysql_unescape;

fn column_name(e: &Expr) -> Option<String> {
    match e {
        Expr::Identifier(i) => Some(i.value.to_ascii_lowercase()),
        Expr::CompoundIdentifier(parts) => parts.last().map(|i| i.value.to_ascii_lowercase()),
        Expr::Nested(inner) => column_name(inner),
        _ => None,
    }
}

/// `Some(true)` if the literal is a different tenant, `None` if not a literal.
fn other_tenant(e: &Expr, id: &TenantId) -> Option<bool> {
    let Expr::Value(v) = e else { return None };
    if !matches!(v.value, Value::Placeholder(_)) {
        crate::rewrite::note_literal();
    }
    let same = match (&v.value, id) {
        (Value::Number(n, _), TenantId::Int(t)) => n.parse::<i64>().ok() == Some(*t),
        (Value::SingleQuotedString(s), TenantId::Int(t)) => mysql_unescape(s, '\'').parse::<i64>().ok() == Some(*t),
        (Value::SingleQuotedString(s), TenantId::Str(t)) => mysql_unescape(s, '\'') == *t,
        (Value::Placeholder(_), _) => return None,
        _ => false,
    };
    Some(!same)
}

pub fn check(stmt: &Statement, reg: &Registry, id: &TenantId) -> Result<(), Refusal> {
    let cols = reg.tenant_columns();
    let is_tenant_col = |e: &Expr| column_name(e).is_some_and(|c| cols.contains(&c));
    let flow = visit_expressions(stmt, |e| {
        let conflict = match e {
            Expr::BinaryOp { left, op: BinaryOperator::Eq, right } => {
                (is_tenant_col(left) && other_tenant(right, id) == Some(true))
                    || (is_tenant_col(right) && other_tenant(left, id) == Some(true))
            }
            Expr::In { expr, target: InTarget::List(list), negated: false, .. } => {
                is_tenant_col(expr) && list.iter().any(|v| other_tenant(v, id) == Some(true))
            }
            _ => false,
        };
        if conflict {
            ControlFlow::Break(Refusal::new(
                Reason::StrictConflict,
                format!("condition `{e}` names a different tenant"),
            ))
        } else {
            ControlFlow::Continue(())
        }
    });
    match flow {
        ControlFlow::Break(r) => Err(r),
        ControlFlow::Continue(()) => Ok(()),
    }
}
