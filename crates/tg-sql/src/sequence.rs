//! MariaDB sequences: `NEXTVAL(s)`, `LASTVAL(s)`, `SETVAL(s, n, ...)` and the
//! standard `NEXT VALUE FOR s` / `PREVIOUS VALUE FOR s`.
//!
//! A sequence in `sequences` is one counter shared by every tenant. Tenant
//! sessions may count it up and read their own last value; they may not set it,
//! which would disturb every other tenant. A sequence in `tenant_sequences` has
//! one counter per tenant: the proxy renames `invoice_seq` to the tenant's own
//! `invoice_seq_42`, which the tenant may also set. On a MySQL backend the same
//! function names would call stored functions, which can read any table, so they
//! are allowed only when the backend is MariaDB.

use std::ops::ControlFlow;

use sqlparser::ast::{
    Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, Ident, ObjectNamePart, Statement,
    visit_expressions, visit_expressions_mut,
};
use sqlparser::dialect::MySqlDialect;
use sqlparser::tokenizer::{Location, Token, Tokenizer};
use tg_policy::TenantId;
use tg_policy::registry::{MAX_NAME_LEN, tenant_sequence_suffix};

use crate::refusal::{Reason, Refusal};
use crate::rewrite::{Context, note_literal};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeqFn {
    Next,
    Last,
    Set,
}

impl SeqFn {
    fn name(self) -> &'static str {
        match self {
            SeqFn::Next => "NEXTVAL",
            SeqFn::Last => "LASTVAL",
            SeqFn::Set => "SETVAL",
        }
    }
}

/// The sequence function a call names, if it is one.
pub(crate) fn seq_fn(f: &Function) -> Option<SeqFn> {
    let [ObjectNamePart::Identifier(i)] = f.name.0.as_slice() else { return None };
    if i.quote_style.is_some() {
        return None;
    }
    match i.value.to_ascii_uppercase().as_str() {
        "NEXTVAL" => Some(SeqFn::Next),
        "LASTVAL" => Some(SeqFn::Last),
        "SETVAL" => Some(SeqFn::Set),
        _ => None,
    }
}

/// The sequence a call names: (schema as written, name). `None` if the first
/// argument is not a plain `name` or `schema.name`, or the call has extras
/// (OVER, FILTER, DISTINCT, ...) or the wrong number of arguments.
fn target(f: &Function, kind: SeqFn) -> Option<(Option<String>, String)> {
    if f.over.is_some() || f.filter.is_some() || !f.within_group.is_empty() || f.null_treatment.is_some() {
        return None;
    }
    if !matches!(f.parameters, FunctionArguments::None) {
        return None;
    }
    let FunctionArguments::List(list) = &f.args else { return None };
    if list.duplicate_treatment.is_some() || !list.clauses.is_empty() {
        return None;
    }
    let n = list.args.len();
    let count_ok = match kind {
        SeqFn::Next | SeqFn::Last => n == 1,
        SeqFn::Set => (2..=4).contains(&n),
    };
    if !count_ok {
        return None;
    }
    match list.args.first()? {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Identifier(i))) => Some((None, i.value.clone())),
        FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::CompoundIdentifier(parts))) => match parts.as_slice() {
            [s, n] => Some((Some(s.value.clone()), n.value.clone())),
            _ => None,
        },
        _ => None,
    }
}

fn key(schema: &Option<String>, name: &str) -> String {
    match schema {
        Some(s) => format!("{}.{}", s.to_ascii_lowercase(), name.to_ascii_lowercase()),
        None => name.to_ascii_lowercase(),
    }
}

/// Sequences the statement uses, as audit keys (`name` or `schema.name`).
pub(crate) fn keys(stmt: &Statement) -> Vec<String> {
    let mut out = Vec::new();
    let _ = visit_expressions(stmt, |e| {
        if let Expr::Function(f) = e {
            if let Some((schema, name)) = seq_fn(f).and_then(|k| target(f, k)) {
                out.push(key(&schema, &name));
            }
        }
        ControlFlow::<()>::Continue(())
    });
    out
}

/// Whether the statement counts a sequence up or sets it. Matches the names
/// quoted or not, and qualified or not: whatever they call, it may write.
pub(crate) fn writes(stmt: &Statement) -> bool {
    visit_expressions(stmt, |e| match e {
        Expr::Function(f)
            if matches!(f.name.0.last(), Some(ObjectNamePart::Identifier(i))
                if i.value.eq_ignore_ascii_case("NEXTVAL") || i.value.eq_ignore_ascii_case("SETVAL")) =>
        {
            ControlFlow::Break(())
        }
        _ => ControlFlow::Continue(()),
    })
    .is_break()
}

/// Checks every sequence call in a tenant session.
pub(crate) fn check_tenant(stmt: &Statement, ctx: &Context<'_>) -> Result<(), Refusal> {
    let flow = visit_expressions(stmt, |e| {
        let Expr::Function(f) = e else { return ControlFlow::Continue(()) };
        let Some(kind) = seq_fn(f) else { return ControlFlow::Continue(()) };
        let refuse = |reason, detail: String| ControlFlow::Break(Refusal::new(reason, detail));
        if !ctx.mariadb {
            return refuse(
                Reason::UnknownFunction,
                format!("`{}` is a MariaDB sequence function and the backend is not MariaDB", kind.name()),
            );
        }
        let Some((schema, name)) = target(f, kind) else {
            return refuse(Reason::UnknownSequence, format!("`{}` must name a sequence: {f}", kind.name()));
        };
        if ctx.registry.is_tenant_sequence(schema.as_deref(), &name) {
            // The tenant's own counter, renamed by `rename_for_tenant`.
            return ControlFlow::Continue(());
        }
        if !ctx.registry.is_sequence(schema.as_deref(), &name) {
            return refuse(Reason::UnknownSequence, format!("`{}` is not a listed sequence", key(&schema, &name)));
        }
        if kind == SeqFn::Set {
            return refuse(
                Reason::GlobalWrite,
                format!("a tenant session cannot SETVAL `{}`, which every tenant shares", key(&schema, &name)),
            );
        }
        ControlFlow::Continue(())
    });
    match flow {
        ControlFlow::Break(r) => Err(r),
        ControlFlow::Continue(()) => Ok(()),
    }
}

/// Renames every per-tenant sequence to the tenant's own: `invoice_seq` (or
/// `app.invoice_seq`) becomes `` `invoice_seq_42` ``. Runs after `check_tenant`.
/// Returns whether anything was renamed.
pub(crate) fn rename_for_tenant(stmt: &mut Statement, ctx: &Context<'_>, id: &TenantId) -> Result<bool, Refusal> {
    let mut renamed = false;
    let mut suffix: Option<Result<String, Refusal>> = None;
    let flow = visit_expressions_mut(stmt, |e| {
        let Expr::Function(f) = e else { return ControlFlow::Continue(()) };
        let Some((schema, name)) = seq_fn(f).and_then(|k| target(f, k)) else { return ControlFlow::Continue(()) };
        if !ctx.registry.is_tenant_sequence(schema.as_deref(), &name) {
            return ControlFlow::Continue(());
        }
        let suffix = suffix.get_or_insert_with(|| {
            if matches!(id, TenantId::Str(_)) {
                // Whether the id fits in a name depends on its value.
                note_literal();
            }
            tenant_sequence_suffix(id).ok_or_else(|| {
                Refusal::new(
                    Reason::UnknownSequence,
                    format!("tenant id `{id}` cannot name a sequence (letters, digits and `-` only)"),
                )
            })
        });
        let suffix = match suffix {
            Ok(s) => s,
            Err(r) => return ControlFlow::Break(r.clone()),
        };
        let own = format!("{name}_{suffix}");
        if own.len() > MAX_NAME_LEN {
            return ControlFlow::Break(Refusal::new(
                Reason::UnknownSequence,
                format!("`{own}` is longer than {MAX_NAME_LEN} characters"),
            ));
        }
        let own = Ident::with_quote('`', own);
        let FunctionArguments::List(list) = &mut f.args else { return ControlFlow::Continue(()) };
        match list.args.first_mut() {
            Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Identifier(i)))) => *i = own,
            Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::CompoundIdentifier(parts)))) if parts.len() == 2 => {
                parts[1] = own;
            }
            // `target` accepts only those two forms.
            _ => return ControlFlow::Break(Refusal::new(Reason::UnknownSequence, "unexpected sequence argument")),
        }
        renamed = true;
        ControlFlow::Continue(())
    });
    match flow {
        ControlFlow::Break(r) => Err(r),
        ControlFlow::Continue(()) => Ok(renamed),
    }
}

/// Rewrites `NEXT VALUE FOR s` to `NEXTVAL(s)` and `PREVIOUS VALUE FOR s` to
/// `LASTVAL(s)`, which MariaDB treats the same and the parser can read. Works on
/// tokens, so text in strings and comments is left alone. `None` if there is
/// nothing to rewrite (or the text does not tokenize; parsing then fails).
pub(crate) fn normalize(sql: &str) -> Option<String> {
    if !sql.as_bytes().windows(5).any(|w| w.eq_ignore_ascii_case(b"VALUE")) {
        return None;
    }
    let tokens = Tokenizer::new(&MySqlDialect {}, sql).with_unescape(false).tokenize_with_location().ok()?;
    let word = |i: usize, w: &str| {
        matches!(tokens.get(i).map(|t| &t.token), Some(Token::Word(x)) if x.quote_style.is_none() && x.value.eq_ignore_ascii_case(w))
    };
    let is_name = |i: usize| matches!(tokens.get(i).map(|t| &t.token), Some(Token::Word(_)));
    // Index of the next token that is not whitespace or a comment.
    let next = |mut i: usize| {
        while matches!(tokens.get(i).map(|t| &t.token), Some(Token::Whitespace(_))) {
            i += 1;
        }
        i
    };
    let offsets = LineOffsets::new(sql);
    let mut out = String::with_capacity(sql.len());
    let mut copied = 0; // byte offset in `sql` up to which `out` has the text
    let mut i = 0;
    while i < tokens.len() {
        let func = if word(i, "NEXT") {
            "NEXTVAL"
        } else if word(i, "PREVIOUS") {
            "LASTVAL"
        } else {
            i += 1;
            continue;
        };
        let v = next(i + 1);
        let f = next(v + 1);
        let n = next(f + 1);
        if !(word(v, "VALUE") && word(f, "FOR") && is_name(n)) {
            i += 1;
            continue;
        }
        let mut last = n;
        let dot = next(n + 1);
        if matches!(tokens.get(dot).map(|t| &t.token), Some(Token::Period)) && is_name(next(dot + 1)) {
            last = next(dot + 1);
        }
        let start = offsets.byte(sql, tokens[i].span.start)?;
        let name_start = offsets.byte(sql, tokens[n].span.start)?;
        let end = offsets.byte(sql, tokens[last].span.end)?;
        out.push_str(&sql[copied..start]);
        out.push_str(func);
        out.push('(');
        out.push_str(&sql[name_start..end]);
        out.push(')');
        copied = end;
        i = last + 1;
    }
    if copied == 0 {
        return None;
    }
    out.push_str(&sql[copied..]);
    Some(out)
}

/// Maps the tokenizer's (line, column) locations, counted in characters from
/// 1, to byte offsets.
pub(crate) struct LineOffsets(Vec<usize>);

impl LineOffsets {
    pub(crate) fn new(sql: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(sql.match_indices('\n').map(|(i, _)| i + 1));
        LineOffsets(starts)
    }

    pub(crate) fn byte(&self, sql: &str, loc: Location) -> Option<usize> {
        let line_start = *self.0.get(usize::try_from(loc.line).ok()?.checked_sub(1)?)?;
        let col = usize::try_from(loc.column).ok()?.checked_sub(1)?;
        let line = &sql[line_start..];
        match line.char_indices().nth(col) {
            Some((b, _)) => Some(line_start + b),
            // Just past the last character of the text.
            None if line.chars().count() == col => Some(sql.len()),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn value_for_forms() {
        let n = |s: &str| normalize(s).unwrap_or_else(|| s.to_owned());
        assert_eq!(n("SELECT NEXT VALUE FOR s"), "SELECT NEXTVAL(s)");
        assert_eq!(n("select next  value\n for app.s, 1"), "select NEXTVAL(app.s), 1");
        assert_eq!(n("SELECT PREVIOUS VALUE FOR `s`"), "SELECT LASTVAL(`s`)");
        assert_eq!(
            n("INSERT INTO t (id, name) VALUES (NEXT VALUE FOR s, 'é'), (NEXT VALUE FOR s, 'x')"),
            "INSERT INTO t (id, name) VALUES (NEXTVAL(s), 'é'), (NEXTVAL(s), 'x')"
        );
        assert_eq!(n("SELECT 'é', NEXT VALUE FOR s /* c */"), "SELECT 'é', NEXTVAL(s) /* c */");
        assert_eq!(n("SELECT NEXT /* c */ VALUE FOR s"), "SELECT NEXTVAL(s)");
        // Strings, comments and other uses of the words are left alone.
        assert_eq!(normalize("SELECT 'NEXT VALUE FOR s'"), None);
        assert_eq!(normalize("SELECT 1 -- NEXT VALUE FOR s"), None);
        assert_eq!(normalize("INSERT INTO t VALUES (1)"), None);
        assert_eq!(normalize("SELECT `NEXT` VALUE FOR s"), None);
        assert_eq!(normalize("SELECT NEXT VALUE FOR"), None);
    }
}
