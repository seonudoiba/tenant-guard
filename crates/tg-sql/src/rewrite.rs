//! The rewriter.
//!
//! Every table reference is classified against the registry. Tenant tables get a
//! predicate in the WHERE clause of their scope (or in the ON clause of the outer
//! join that makes them nullable), derived tables get an `EXISTS` on their parent,
//! and writes are checked. Nested queries (subqueries, derived tables, CTEs) are
//! rewritten recursively, each in its own scope.
//!
//! As a final safety net, every relation in the rewritten statement must have been
//! seen by the rewriter; otherwise the statement is refused (`unhandled_relation`).
//! This keeps the rewriter fail-closed when the parser grows new syntax.

use std::collections::HashMap;
use std::ops::ControlFlow;

use sqlparser::ast::{
    Assignment, AssignmentTarget, BinaryOperator, ContextModifier, Delete, Expr, FromTable, Ident,
    Insert, JoinConstraint, JoinOperator, ObjectName, ObjectNamePart, OnInsert, Query, Select,
    SelectItem, Set, SetExpr, ShowCreateObject, ShowStatementFilter, ShowStatementFilterPosition, ShowStatementOptions,
    Statement, TableFactor, TableObject, TableWithJoins, Update, Use,
    Value, VisitMut, VisitorMut, visit_expressions, visit_relations,
};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::{Parser, ParserError, ParserOptions};
use sqlparser::keywords::Keyword;
use sqlparser::tokenizer::{Location, Token, Tokenizer};
use tg_policy::{Lookup, Registry, TableKind, Tenant, TenantId};

use crate::compat;
use crate::functions;
use crate::sequence;
use crate::refusal::{Reason, Refusal};
use crate::strict;

/// The session variable the application uses to bind a tenant.
pub const TENANT_VARIABLE: &str = "@__tenant";

type R<T> = Result<T, Refusal>;

/// Names of CTEs visible in a scope (lowercase).
type Scope = Vec<String>;

/// What the rewriter needs to know about the session.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub registry: &'a Registry,
    pub tenant: &'a Tenant,
    /// Refuse statements that filter on a different tenant.
    pub strict: bool,
    /// The backend is MariaDB: its sequence functions are built in. On MySQL the
    /// same names would call stored functions.
    pub mariadb: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Set,
    Transaction,
    Show,
    Use,
    Other,
}

impl StatementKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StatementKind::Select => "select",
            StatementKind::Insert => "insert",
            StatementKind::Update => "update",
            StatementKind::Delete => "delete",
            StatementKind::Set => "set",
            StatementKind::Transaction => "transaction",
            StatementKind::Show => "show",
            StatementKind::Use => "use",
            StatementKind::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `SET @__tenant = '<token>'`: the proxy verifies and binds; never forwarded.
    Bind { token: String },
    /// Forward the original statement unchanged.
    Pass,
    /// Forward this statement instead.
    Rewrite {
        sql: String,
        /// Zero-based indexes of `?` parameters that must equal the tenant id when
        /// the prepared statement is executed.
        param_checks: Vec<usize>,
        /// Foreign keys the write sets on derived tables: each value must be the
        /// key of a parent row the tenant can read, checked on the backend before
        /// the write is sent (see [`parent_check_sql`]).
        parent_checks: Vec<ParentCheck>,
    },
    Refuse(Refusal),
}

/// A foreign key value a write sets on a derived table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyValue {
    /// A literal, as written in the statement.
    Literal(String),
    /// The zero-based index of a `?` parameter.
    Param(usize),
}

/// The foreign key values one write sets on a derived table, and the parent
/// they must point to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentCheck {
    /// The parent table, as the registry names it.
    pub parent: String,
    /// The parent's key column.
    pub parent_key: String,
    pub values: Vec<KeyValue>,
}

/// The query that checks a [`ParentCheck`] given its values as SQL literals,
/// rewritten for the session's tenant: it returns the number of values that
/// are not the key of a parent row the tenant can read, so 0 means the write
/// may go ahead. A parent that is itself derived is filtered through its own
/// parent, as in a SELECT.
pub fn parent_check_sql(ctx: &Context<'_>, parent: &str, parent_key: &str, values: &[String]) -> Result<String, Refusal> {
    if values.is_empty() {
        return Err(Refusal::new(Reason::DerivedWrite, "no foreign key values to check"));
    }
    let keys: Vec<String> = values.iter().map(|v| format!("SELECT {v} AS k")).collect();
    let parent_sql: Vec<String> = parent.split('.').map(|p| ident(p).to_string()).collect();
    let sql = format!(
        "SELECT COUNT(*) FROM ({}) AS __tg_keys WHERE NOT EXISTS (SELECT 1 FROM {} AS __tg_parent WHERE __tg_parent.{} = __tg_keys.k)",
        keys.join(" UNION "),
        parent_sql.join("."),
        ident(parent_key),
    );
    let ctx = Context { strict: false, ..*ctx };
    match analyze(&sql, &ctx).outcome {
        Outcome::Rewrite { sql, .. } => Ok(sql),
        Outcome::Pass => Ok(sql),
        Outcome::Refuse(r) => Err(r),
        Outcome::Bind { .. } => Err(Refusal::new(Reason::DerivedWrite, "unexpected parent check")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    pub kind: StatementKind,
    pub outcome: Outcome,
    /// Tables referenced, lowercase, as written (for the audit log).
    pub tables: Vec<String>,
}

/// Parser options: string literals are kept exactly as written (no unescaping),
/// so a statement prints back with the same escapes MySQL will read. With
/// unescaping, `'x\\'` would print as `'x\'`, and MySQL would read the closing
/// quote as part of the string.
fn options() -> ParserOptions {
    ParserOptions { trailing_commas: false, unescape: false, require_semicolon_stmt_delimiter: true }
}

pub(crate) fn parse_statements(sql: &str) -> Result<Vec<Statement>, ParserError> {
    Parser::new(&MySqlDialect {}).with_options(options()).try_with_sql(sql)?.parse_statements()
}

/// Reads a raw (still escaped) MySQL string literal body the way MySQL does with
/// the default sql_mode.
pub(crate) fn mysql_unescape(raw: &str, quote: char) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('0') => out.push('\0'),
                Some('b') => out.push('\u{8}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('Z') => out.push('\u{1a}'),
                Some(c @ ('%' | '_')) => {
                    out.push('\\');
                    out.push(c);
                }
                Some(c) => out.push(c),
                None => out.push('\\'),
            }
        } else if c == quote && chars.peek() == Some(&quote) {
            chars.next();
            out.push(quote);
        } else {
            out.push(c);
        }
    }
    out
}

thread_local! {
    static LITERAL_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Records that a decision depended on the value of a literal in the statement.
/// The plan cache never shares a plan for such a statement between literal values.
pub(crate) fn note_literal() {
    LITERAL_READ.with(|c| c.set(true));
}

/// Like [`analyze`], and also says whether any decision read a literal's value.
pub(crate) fn analyze_tracked(sql: &str, ctx: &Context<'_>) -> (Analysis, bool) {
    LITERAL_READ.with(|c| c.set(false));
    let a = analyze(sql, ctx);
    (a, LITERAL_READ.with(std::cell::Cell::take))
}

/// Escapes a value for a raw single-quoted literal body.
pub(crate) fn mysql_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{1a}' => out.push_str("\\Z"),
            c => out.push(c),
        }
    }
    out
}

/// MariaDB runs the text of `/*M! ... */` as SQL, but the parser reads it as a
/// comment: a statement passed through unchanged would carry SQL that was never
/// checked. (A `/*M!` inside a string literal is not a comment and is fine.)
fn has_mariadb_executable_comment(sql: &str) -> bool {
    use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};
    match Tokenizer::new(&MySqlDialect {}, sql).with_unescape(false).tokenize() {
        Ok(tokens) => tokens
            .iter()
            .any(|t| matches!(t, Token::Whitespace(Whitespace::MultiLineComment(c)) if c.starts_with("M!"))),
        Err(_) => true,
    }
}

/// Parses and analyzes one statement for a session.
pub fn analyze(sql: &str, ctx: &Context<'_>) -> Analysis {
    if sql.contains("/*M!") && has_mariadb_executable_comment(sql) {
        return Analysis {
            kind: StatementKind::Other,
            outcome: Outcome::Refuse(Refusal::new(
                Reason::Unparseable,
                "MariaDB executable comments (/*M! ... */) are not supported",
            )),
            tables: vec![],
        };
    }
    let normalized = sequence::normalize(sql);
    let sql = normalized.as_deref().unwrap_or(sql);
    // MySQL syntax the parser cannot read; put back into a rewrite below. A
    // statement that passes is sent as the client wrote it.
    let compat = compat::normalize(sql);
    let (sql, restore) = match &compat {
        Some((s, r)) => (s.as_str(), Some(r)),
        None => (sql, None),
    };
    let mut stmts = match parse_statements(sql) {
        Ok(s) => s,
        Err(e) => {
            return Analysis {
                kind: StatementKind::Other,
                outcome: Outcome::Refuse(Refusal::new(Reason::Unparseable, e.to_string())),
                tables: vec![],
            };
        }
    };
    if stmts.len() != 1 {
        return Analysis {
            kind: StatementKind::Other,
            outcome: Outcome::Refuse(Refusal::new(
                Reason::MultiStatement,
                format!("expected one statement, found {}", stmts.len()),
            )),
            tables: vec![],
        };
    }
    let mut stmt = stmts.remove(0);
    let kind = kind_of(&stmt);

    if let Some(bind) = bind_token(&stmt) {
        let outcome = match bind {
            Ok(token) => Outcome::Bind { token },
            Err(r) => Outcome::Refuse(r),
        };
        return Analysis { kind, outcome, tables: vec![] };
    }

    if matches!(&stmt, Statement::Set(Set::SetTransaction { .. }))
        && !matches!(ctx.tenant, Tenant::All)
        && !set_transaction_scope_ok(sql)
    {
        return Analysis {
            kind,
            outcome: Outcome::Refuse(Refusal::new(
                Reason::ForbiddenStatement,
                "SET TRANSACTION may change only this session (SET [SESSION] TRANSACTION ...)",
            )),
            tables: vec![],
        };
    }

    // SHOW forms sqlparser reads only loosely (it drops LIMIT counts and
    // COUNT(*)): decided on the tokens. Any SHOW is a read, so `*:ro` passes it.
    if let (Statement::ShowVariable { .. }, Tenant::One(_)) = (&stmt, ctx.tenant) {
        let outcome = match show_by_tokens(sql, ctx) {
            Ok(()) => Outcome::Pass,
            Err(r) => Outcome::Refuse(r),
        };
        return Analysis { kind, outcome, tables: vec![] };
    }

    let mut tables = relation_keys(&stmt);
    // Sequences count as tables for the audit log and for sessions with no
    // tenant bound yet.
    tables.extend(sequence::keys(&stmt));
    let outcome = match ctx.tenant {
        Tenant::All => Outcome::Pass,
        Tenant::AllReadOnly => {
            if !is_read_only(&stmt) || sequence::writes(&stmt) {
                Outcome::Refuse(Refusal::new(
                    Reason::ReadonlyPlatform,
                    "read-only platform session cannot write",
                ))
            } else if let Err(r) = check_functions(&stmt, ctx.mariadb) {
                // A stored function can write, so read-only sessions, like tenant
                // sessions, may call only built-in functions.
                Outcome::Refuse(r)
            } else {
                Outcome::Pass
            }
        }
        Tenant::One(id) => match rewrite_for_tenant(&mut stmt, ctx, id) {
            Ok(Outcome::Rewrite { sql, param_checks, parent_checks }) => Outcome::Rewrite {
                sql: match restore {
                    Some(r) => r.apply(sql),
                    None => sql,
                },
                param_checks,
                parent_checks,
            },
            Ok(o) => o,
            Err(r) => Outcome::Refuse(r),
        },
    };
    tables.sort();
    tables.dedup();
    Analysis { kind, outcome, tables }
}

fn kind_of(stmt: &Statement) -> StatementKind {
    match stmt {
        Statement::Query(_) => StatementKind::Select,
        Statement::Insert(_) => StatementKind::Insert,
        Statement::Update(_) => StatementKind::Update,
        Statement::Delete(_) => StatementKind::Delete,
        Statement::Set(_) => StatementKind::Set,
        Statement::StartTransaction { .. }
        | Statement::Commit { .. }
        | Statement::Rollback { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. } => StatementKind::Transaction,
        Statement::ShowVariables { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowCollation { .. }
        | Statement::ShowCharset(_)
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowVariable { .. } => StatementKind::Show,
        Statement::Use(_) => StatementKind::Use,
        _ => StatementKind::Other,
    }
}

fn is_read_only(stmt: &Statement) -> bool {
    match stmt {
        Statement::Query(q) => !query_writes(q),
        Statement::Set(set) => session_set_ok(set),
        _ => matches!(
            kind_of(stmt),
            StatementKind::Transaction | StatementKind::Show | StatementKind::Use
        ),
    }
}

fn query_writes(q: &Query) -> bool {
    fn setexpr_writes(e: &SetExpr) -> bool {
        match e {
            SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => true,
            SetExpr::Query(q) => query_writes(q),
            SetExpr::SetOperation { left, right, .. } => setexpr_writes(left) || setexpr_writes(right),
            _ => false,
        }
    }
    setexpr_writes(&q.body)
}

/// `SET @__tenant = '...'` → the token. Any other mention of the variable in a SET
/// is refused so that it can never reach the database.
fn bind_token(stmt: &Statement) -> Option<R<String>> {
    let Statement::Set(set) = stmt else { return None };
    let is_tenant_var = |n: &ObjectName| n.to_string().eq_ignore_ascii_case(TENANT_VARIABLE);
    match set {
        Set::SingleAssignment { scope: None, variable, values, .. } if is_tenant_var(variable) => {
            Some(match values.as_slice() {
                [Expr::Value(v)] => match &v.value {
                    Value::SingleQuotedString(s) => {
                        note_literal();
                        Ok(mysql_unescape(s, '\''))
                    }
                    Value::DoubleQuotedString(s) => {
                        note_literal();
                        Ok(mysql_unescape(s, '"'))
                    }
                    _ => Err(Refusal::new(Reason::BadBind, "the tenant token must be a string literal")),
                },
                _ => Err(Refusal::new(Reason::BadBind, "the tenant token must be a string literal")),
            })
        }
        Set::SingleAssignment { variable, .. } if is_tenant_var(variable) => {
            Some(Err(Refusal::new(Reason::BadBind, "malformed tenant binding")))
        }
        Set::ParenthesizedAssignments { variables, .. } if variables.iter().any(is_tenant_var) => {
            Some(Err(Refusal::new(Reason::BadBind, "bind the tenant in its own SET statement")))
        }
        Set::MultipleAssignments { assignments } if assignments.iter().any(|a| is_tenant_var(&a.name)) => {
            Some(Err(Refusal::new(Reason::BadBind, "bind the tenant in its own SET statement")))
        }
        _ => None,
    }
}

/// sql_mode flags that change how the server reads SQL text, so that the
/// rewriter's parse would no longer match the server's: NO_BACKSLASH_ESCAPES
/// moves where strings end, ANSI_QUOTES turns "..." into identifiers. The rest are
/// combinations that include ANSI_QUOTES: ANSI in MySQL and MariaDB, and ORACLE,
/// MSSQL, DB2, POSTGRESQL and MAXDB in MariaDB (and MySQL 5.7).
const LEXICAL_MODES: &[&str] =
    &["NO_BACKSLASH_ESCAPES", "ANSI_QUOTES", "ANSI", "ORACLE", "MSSQL", "DB2", "POSTGRESQL", "MAXDB"];

/// The first flag in a comma-separated sql_mode that changes how SQL is read,
/// if any. The proxy checks the backend session's own `@@sql_mode` with this.
pub fn lexical_sql_mode(modes: &str) -> Option<&'static str> {
    modes
        .split(',')
        .find_map(|m| LEXICAL_MODES.iter().find(|l| m.trim().eq_ignore_ascii_case(l)).copied())
}

fn is_sql_mode(name: &ObjectName) -> bool {
    let n = name.to_string().to_ascii_lowercase();
    let n = n.strip_prefix("@@").unwrap_or(&n);
    let n = n.strip_prefix("session.").or_else(|| n.strip_prefix("local.")).unwrap_or(n);
    n == "sql_mode"
}

/// A new sql_mode: a string literal must not hold a flag that changes how SQL is
/// read. A number is refused (it is a bit mask, and the bits are not checked
/// here), as is a placeholder. An expression, such as the one Rails sends at
/// connect (`CONCAT(REPLACE(@@sql_mode, ...), ...)`), is allowed: its value is
/// only known once it runs, so the proxy reads `@@SESSION.sql_mode` back after
/// every statement that sets it, and ends the session if the new mode changes
/// how SQL is read.
fn sql_mode_ok(value: &Expr) -> bool {
    match value {
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => {
                note_literal();
                let quote = if matches!(v.value, Value::SingleQuotedString(_)) { '\'' } else { '"' };
                lexical_sql_mode(&mysql_unescape(s, quote)).is_none()
            }
            _ => false,
        },
        Expr::Identifier(i) => i.value.eq_ignore_ascii_case("DEFAULT"),
        _ => true,
    }
}

/// `SET [SESSION | LOCAL] TRANSACTION ...` changes only this session; `SET GLOBAL
/// TRANSACTION ...` changes the server. sqlparser drops the scope word from
/// the tree (all three read as the same `SetTransaction`), so it is read from
/// the tokens. Executable comments (`SET /*!GLOBAL*/ TRANSACTION`) are unwrapped
/// by the tokenizer, as MySQL runs them.
fn set_transaction_scope_ok(sql: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(&MySqlDialect {}, sql).tokenize() else { return false };
    let mut words = tokens.iter().filter(|t| !matches!(t, Token::Whitespace(_)));
    let is = |t: Option<&Token>, k: Keyword| matches!(t, Some(Token::Word(w)) if w.keyword == k);
    is(words.next(), Keyword::SET)
        && matches!(words.next(), Some(Token::Word(w)) if matches!(w.keyword, Keyword::SESSION | Keyword::LOCAL | Keyword::TRANSACTION))
}

/// Session-level SETs are allowed; GLOBAL / PERSIST, role changes and sql_mode
/// flags that change how SQL is read are not.
fn session_set_ok(set: &Set) -> bool {
    let var_ok = |scope: &Option<ContextModifier>, name: &ObjectName, value: Option<&Expr>| {
        let n = name.to_string().to_ascii_lowercase();
        let scope_ok = !matches!(scope, Some(ContextModifier::Global))
            && !n.starts_with("@@global.")
            && !n.starts_with("@@persist");
        scope_ok && (!is_sql_mode(name) || value.is_some_and(sql_mode_ok))
    };
    match set {
        Set::SingleAssignment { scope, variable, values, .. } => {
            var_ok(scope, variable, if values.len() == 1 { values.first() } else { None })
        }
        Set::ParenthesizedAssignments { variables, .. } => variables.iter().all(|v| var_ok(&None, v, None)),
        Set::MultipleAssignments { assignments } => {
            assignments.iter().all(|a| var_ok(&a.scope, &a.name, Some(&a.value)))
        }
        Set::SetNames { .. } | Set::SetNamesDefault {} | Set::SetTimeZone { .. } => true,
        // The scope (SESSION, not GLOBAL) is checked on the tokens; see
        // set_transaction_scope_ok.
        Set::SetTransaction { .. } => true,
        _ => false,
    }
}

fn rewrite_for_tenant(stmt: &mut Statement, ctx: &Context<'_>, id: &TenantId) -> R<Outcome> {
    if ctx.strict {
        strict::check(stmt, ctx.registry, id)?;
    }
    let placeholders = placeholder_order(stmt);
    let mut rw = Rewriter::new(ctx.registry, id);
    match stmt {
        Statement::Query(q) => rw.rewrite_query(q, &Scope::new())?,
        Statement::Insert(ins) => rw.rewrite_insert(ins)?,
        Statement::Update(up) => rw.rewrite_update(up)?,
        Statement::Delete(del) => rw.rewrite_delete(del)?,
        Statement::Set(set) => {
            if !session_set_ok(set) {
                return Err(Refusal::new(
                    Reason::ForbiddenStatement,
                    "only session variables may be set, and sql_mode not to a number or a mode \
                     with ANSI_QUOTES, NO_BACKSLASH_ESCAPES or a mode that includes them (ANSI, \
                     ORACLE, MSSQL, DB2, POSTGRESQL, MAXDB)",
                ));
            }
            rw.visit_subqueries(set, &Scope::new())?;
        }
        Statement::Use(u) => {
            let name = match u {
                Use::Object(n) | Use::Database(n) | Use::Schema(n) => n.to_string(),
                _ => return Err(Refusal::new(Reason::ForbiddenStatement, "unsupported USE")),
            };
            let name = name.trim_matches('`');
            if !ctx.registry.guards_schema(name) {
                return Err(Refusal::new(Reason::ForeignSchema, format!("schema `{name}` is not guarded")));
            }
        }
        Statement::ShowTables { terse, history, extended, external, show_options, .. } => {
            show_tables_ok(ctx, *terse || *history || *extended || *external, show_options)?;
            // Nothing in it reads rows; the table list is the same for every tenant.
            return Ok(Outcome::Pass);
        }
        // Schema, not rows: the same for every tenant. Rails reads a model's
        // columns with SHOW FULL FIELDS FROM t.
        Statement::ShowColumns { extended: false, show_options, .. } => {
            show_columns_ok(ctx, show_options)?;
            return Ok(Outcome::Pass);
        }
        Statement::ShowCreate { obj_type: ShowCreateObject::Table, obj_name } => {
            let (schema, table) = split_name(obj_name)?;
            schema_object_ok(ctx, schema, table)?;
            return Ok(Outcome::Pass);
        }
        // Read on the tokens in analyze(); anything that gets here is refused.
        Statement::ShowColumns { .. } | Statement::ShowCreate { .. } | Statement::ShowVariable { .. } => {
            return Err(Refusal::new(
                Reason::ForbiddenStatement,
                "statement is not allowed in a tenant session",
            ));
        }
        _ => match kind_of(stmt) {
            StatementKind::Transaction | StatementKind::Show => {}
            _ => {
                return Err(Refusal::new(
                    Reason::ForbiddenStatement,
                    "statement is not allowed in a tenant session",
                ));
            }
        },
    }
    rw.audit_relations(stmt)?;
    sequence::check_tenant(stmt, ctx)?;
    check_functions(stmt, ctx.mariadb)?;
    if sequence::rename_for_tenant(stmt, ctx, id)? {
        rw.changed = true;
    }

    let parent_checks = rw.parent_checks(&placeholders);
    if !rw.changed && rw.param_checks.is_empty() && parent_checks.is_empty() {
        return Ok(Outcome::Pass);
    }
    // Unchanged text may still carry checks: a placeholder that must equal the
    // tenant at execute time, or a parent key to look up before the write.
    Ok(Outcome::Rewrite {
        sql: stmt.to_string(),
        param_checks: rw.param_indexes(&placeholders),
        parent_checks,
    })
}

/// `SHOW [FULL] TABLES [{FROM | IN} db] [LIKE 'pattern' | WHERE expr]` in a
/// tenant session: only a guarded database; see [`show_filter_ok`] for WHERE.
fn show_tables_ok(ctx: &Context<'_>, non_mysql: bool, o: &ShowStatementOptions) -> R<()> {
    let refuse = |why: &str| Err(Refusal::new(Reason::ForbiddenStatement, why.to_owned()));
    if non_mysql || o.starts_with.is_some() || o.limit.is_some() || o.limit_from.is_some() {
        return refuse("only SHOW [FULL] TABLES [FROM db] [LIKE 'pattern'] is allowed");
    }
    show_filter_ok(ctx, o, "SHOW TABLES")?;
    if let Some(show_in) = &o.show_in {
        let Some(name) = &show_in.parent_name else {
            return refuse("SHOW TABLES needs a database name after FROM");
        };
        let db = match name.0.as_slice() {
            [ObjectNamePart::Identifier(i)] => i.value.clone(),
            _ => return refuse("SHOW TABLES FROM takes a database name"),
        };
        if !ctx.registry.guards_schema(&db) {
            return Err(Refusal::new(Reason::ForeignSchema, format!("schema `{db}` is not guarded")));
        }
    }
    Ok(())
}

/// The filter of a SHOW: `LIKE`, or a `WHERE` with no subquery and only
/// built-in functions. A subquery or a stored function could read rows, and
/// whether the SHOW returns anything would tell the client what they hold.
fn show_filter_ok(ctx: &Context<'_>, o: &ShowStatementOptions, what: &str) -> R<()> {
    let filter = match &o.filter_position {
        Some(ShowStatementFilterPosition::Infix(f) | ShowStatementFilterPosition::Suffix(f)) => f,
        None => return Ok(()),
    };
    match filter {
        ShowStatementFilter::Like(_) => Ok(()),
        ShowStatementFilter::Where(e) => {
            // Any query inside: a subquery, EXISTS, IN (SELECT ...), ANY (...).
            struct AnyQuery;
            impl sqlparser::ast::Visitor for AnyQuery {
                type Break = ();
                fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<()> {
                    ControlFlow::Break(())
                }
            }
            if sqlparser::ast::Visit::visit(e, &mut AnyQuery).is_break() {
                return Err(Refusal::new(Reason::ForbiddenStatement, format!("{what} WHERE may not hold a subquery")));
            }
            check_functions(e, ctx.mariadb)
        }
        _ => Err(Refusal::new(Reason::ForbiddenStatement, format!("{what} may filter only with LIKE or WHERE"))),
    }
}

/// `SHOW [FULL] {COLUMNS | FIELDS} {FROM | IN} t [{FROM | IN} db] [LIKE | WHERE]`
/// for a table in the registry.
fn show_columns_ok(ctx: &Context<'_>, o: &ShowStatementOptions) -> R<()> {
    if o.starts_with.is_some() || o.limit.is_some() || o.limit_from.is_some() {
        return Err(Refusal::new(Reason::ForbiddenStatement, "only SHOW [FULL] COLUMNS FROM t [FROM db] [LIKE | WHERE]"));
    }
    show_filter_ok(ctx, o, "SHOW COLUMNS")?;
    let Some(name) = o.show_in.as_ref().and_then(|i| i.parent_name.as_ref()) else {
        return Err(Refusal::new(Reason::ForbiddenStatement, "SHOW COLUMNS needs a table"));
    };
    let (schema, table) = split_name(name)?;
    schema_object_ok(ctx, schema, table)
}

/// The schema of a table may be shown if a tenant may read the table at all:
/// it is in the registry, in a guarded database, and not `deny`.
fn schema_object_ok(ctx: &Context<'_>, schema: Option<&str>, table: &str) -> R<()> {
    let name = schema.map_or_else(|| format!("`{table}`"), |s| format!("`{s}.{table}`"));
    match ctx.registry.lookup(schema, table) {
        Lookup::Known(TableKind::Deny) => Err(Refusal::new(Reason::DenyTable, name)),
        Lookup::Known(_) => Ok(()),
        Lookup::Unknown => Err(Refusal::new(Reason::UnknownTable, format!("{name} is not in the registry"))),
        Lookup::ForeignSchema => Err(Refusal::new(Reason::ForeignSchema, name)),
        Lookup::SystemSchema => Err(Refusal::new(Reason::SystemSchema, name)),
    }
}

/// SHOW statements sqlparser reads only loosely, decided on the tokens:
/// - `SHOW {WARNINGS | ERRORS} [LIMIT [offset,] n]` and `SHOW COUNT(*) {WARNINGS |
///   ERRORS}`: about this session's last statement. Hibernate's driver sends
///   SHOW WARNINGS whenever a statement leaves warnings.
/// - `SHOW [EXTENDED] {INDEX | INDEXES | KEYS} {FROM | IN} t [{FROM | IN} db]`, for a
///   table in the registry (no WHERE).
fn show_by_tokens(sql: &str, ctx: &Context<'_>) -> R<()> {
    let refuse = || Err(Refusal::new(Reason::ForbiddenStatement, "statement is not allowed in a tenant session"));
    let Ok(tokens) = Tokenizer::new(&MySqlDialect {}, sql).tokenize() else { return refuse() };
    let mut t: Vec<&Token> = tokens.iter().filter(|t| !matches!(t, Token::Whitespace(_) | Token::EOF)).collect();
    if matches!(t.last(), Some(Token::SemiColon)) {
        t.pop();
    }
    let kw = |i: usize, words: &[&str]| {
        matches!(t.get(i), Some(Token::Word(w)) if w.quote_style.is_none() && words.iter().any(|x| w.value.eq_ignore_ascii_case(x)))
    };
    let num = |i: usize| matches!(t.get(i), Some(Token::Number(..)));
    let name = |i: usize| match t.get(i) {
        Some(Token::Word(w)) => Some(w.value.as_str()),
        _ => None,
    };
    if !kw(0, &["SHOW"]) {
        return refuse();
    }
    let diag = ["WARNINGS", "ERRORS"];
    // SHOW COUNT(*) WARNINGS
    if kw(1, &["COUNT"])
        && matches!(t.get(2), Some(Token::LParen))
        && matches!(t.get(3), Some(Token::Mul))
        && matches!(t.get(4), Some(Token::RParen))
        && kw(5, &diag)
        && t.len() == 6
    {
        return Ok(());
    }
    // SHOW WARNINGS [LIMIT [offset,] n]
    if kw(1, &diag) {
        let ok = match t.len() {
            2 => true,
            4 => kw(2, &["LIMIT"]) && num(3),
            6 => kw(2, &["LIMIT"]) && num(3) && matches!(t.get(4), Some(Token::Comma)) && num(5),
            _ => false,
        };
        return if ok { Ok(()) } else { refuse() };
    }
    // SHOW [EXTENDED] {INDEX | INDEXES | KEYS} {FROM | IN} t[.x] [{FROM | IN} db]
    let mut i = 1;
    if kw(i, &["EXTENDED"]) {
        i += 1;
    }
    if !(kw(i, &["INDEX", "INDEXES", "KEYS"]) && kw(i + 1, &["FROM", "IN"])) {
        return refuse();
    }
    let Some(first) = name(i + 2) else { return refuse() };
    let (schema, table) = match (t.get(i + 3), name(i + 4)) {
        (None, _) => (None, first),
        (Some(Token::Period), Some(table)) if t.len() == i + 5 => (Some(first), table),
        (Some(Token::Word(_)), Some(db)) if kw(i + 3, &["FROM", "IN"]) && t.len() == i + 5 => (Some(db), first),
        _ => return refuse(),
    };
    schema_object_ok(ctx, schema, table)
}

/// `information_schema` views that describe the schema, not the rows, read
/// without a tenant filter: ORMs and migration tools look up tables, columns
/// and keys in them. Not PROCESSLIST (other sessions' statements), the INNODB_*
/// views, or COLUMN_STATISTICS (histograms hold column values).
const INFORMATION_SCHEMA_READABLE: &[&str] = &[
    "schemata",
    "tables",
    "columns",
    "statistics",
    "key_column_usage",
    "table_constraints",
    "referential_constraints",
    "check_constraints",
    "character_sets",
    "collations",
    "collation_character_set_applicability",
    "engines",
];

fn information_schema_readable(name: &ObjectName) -> bool {
    matches!(split_name(name), Ok((Some(s), t))
        if s.eq_ignore_ascii_case("information_schema")
            && INFORMATION_SCHEMA_READABLE.iter().any(|r| t.eq_ignore_ascii_case(r)))
}

/// Only built-in functions may be called: a stored function can read any table.
/// On MariaDB the sequence functions are built in (and checked by `sequence`).
fn check_functions<V: sqlparser::ast::Visit>(stmt: &V, mariadb: bool) -> R<()> {
    let flow = visit_expressions(stmt, |e| {
        if let Expr::Function(f) = e {
            let ok = match f.name.0.as_slice() {
                [ObjectNamePart::Identifier(i)] => {
                    functions::is_builtin(&i.value) || (mariadb && sequence::seq_fn(f).is_some())
                }
                _ => false,
            };
            if !ok {
                return ControlFlow::Break(Refusal::new(
                    Reason::UnknownFunction,
                    format!("`{}` is not a built-in function", f.name),
                ));
            }
        }
        ControlFlow::Continue(())
    });
    match flow {
        ControlFlow::Break(r) => Err(r),
        ControlFlow::Continue(()) => Ok(()),
    }
}

/// Position of every `?` placeholder, in text order.
fn placeholder_order(stmt: &Statement) -> HashMap<(u64, u64), usize> {
    let mut locs: Vec<(u64, u64)> = Vec::new();
    let _ = visit_expressions(stmt, |e| {
        if let Expr::Value(v) = e {
            if matches!(v.value, Value::Placeholder(_)) {
                locs.push((v.span.start.line, v.span.start.column));
            }
        }
        ControlFlow::<()>::Continue(())
    });
    locs.sort_unstable();
    locs.into_iter().enumerate().map(|(i, l)| (l, i)).collect()
}

fn relation_keys(stmt: &Statement) -> Vec<String> {
    let mut out = Vec::new();
    let _ = visit_relations(stmt, |r| {
        out.push(name_key(r));
        ControlFlow::<()>::Continue(())
    });
    out
}

fn name_key(name: &ObjectName) -> String {
    name.0
        .iter()
        .map(|p| match p {
            ObjectNamePart::Identifier(i) => i.value.to_ascii_lowercase(),
            ObjectNamePart::Function(f) => format!("{f}").to_ascii_lowercase(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Splits `schema.table` / `table` into its parts.
fn split_name(name: &ObjectName) -> R<(Option<&str>, &str)> {
    let mut idents = Vec::with_capacity(2);
    for p in &name.0 {
        match p {
            ObjectNamePart::Identifier(i) => idents.push(i.value.as_str()),
            ObjectNamePart::Function(_) => {
                return Err(Refusal::new(Reason::Unsupported, format!("table name `{name}`")));
            }
        }
    }
    match idents.as_slice() {
        [t] => Ok((None, t)),
        [s, t] => Ok((Some(s), t)),
        _ => Err(Refusal::new(Reason::Unsupported, format!("table name `{name}`"))),
    }
}

fn last_ident(name: &ObjectName) -> Option<String> {
    match name.0.last() {
        Some(ObjectNamePart::Identifier(i)) => Some(i.value.to_ascii_lowercase()),
        _ => None,
    }
}

/// Identifier for generated SQL: quoted unless it is a plain lowercase name.
fn ident(s: &str) -> Ident {
    let plain = !s.is_empty()
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !s.starts_with(|c: char| c.is_ascii_digit());
    if plain { Ident::new(s) } else { Ident::with_quote('`', s) }
}

fn tenant_literal(id: &TenantId) -> Expr {
    match id {
        TenantId::Int(n) => Expr::value(Value::Number(n.to_string(), false)),
        TenantId::Str(s) => Expr::value(Value::SingleQuotedString(mysql_escape(s))),
    }
}

/// `left = right`.
fn eq(left: Expr, right: Expr) -> Expr {
    Expr::BinaryOp { left: Box::new(left), op: BinaryOperator::Eq, right: Box::new(right) }
}

fn column(qualifier: &[Ident], col: &str) -> Expr {
    let mut parts = qualifier.to_vec();
    parts.push(ident(col));
    if parts.len() == 1 { Expr::Identifier(parts.remove(0)) } else { Expr::CompoundIdentifier(parts) }
}

/// `(existing) AND p1 AND p2 ...`. The existing condition is always parenthesized,
/// so the added predicates can never be absorbed by an OR / XOR in it.
fn and_all(existing: Option<Expr>, preds: Vec<Expr>) -> Option<Expr> {
    let mut acc = existing.map(|e| Expr::Nested(Box::new(e)));
    for p in preds {
        acc = Some(match acc {
            None => p,
            Some(a) => Expr::BinaryOp { left: Box::new(a), op: BinaryOperator::And, right: Box::new(p) },
        });
    }
    acc
}

fn parse_expr(sql: &str) -> R<Expr> {
    Parser::new(&MySqlDialect {})
        .with_options(options())
        .try_with_sql(sql)
        .and_then(|mut p| p.parse_expr())
        .map_err(|e| Refusal::new(Reason::Unsupported, format!("internal: {e}")))
}

/// Does a literal equal the tenant id? `?` is accepted and checked at execute time.
enum PendingKey {
    Literal(String),
    Param(Location),
}

enum LiteralCheck {
    Equal,
    Placeholder(Location),
    Different,
}

fn check_literal(e: &Expr, id: &TenantId) -> LiteralCheck {
    let Expr::Value(v) = e else { return LiteralCheck::Different };
    if !matches!(v.value, Value::Placeholder(_)) {
        note_literal();
    }
    let equal = match (&v.value, id) {
        (Value::Placeholder(_), _) => return LiteralCheck::Placeholder(v.span.start),
        (Value::Number(n, _), TenantId::Int(t)) => n.parse::<i64>().ok() == Some(*t),
        (Value::SingleQuotedString(s), TenantId::Int(t)) => mysql_unescape(s, '\'').parse::<i64>().ok() == Some(*t),
        (Value::DoubleQuotedString(s), TenantId::Int(t)) => mysql_unescape(s, '"').parse::<i64>().ok() == Some(*t),
        (Value::SingleQuotedString(s), TenantId::Str(t)) => mysql_unescape(s, '\'') == *t,
        (Value::DoubleQuotedString(s), TenantId::Str(t)) => mysql_unescape(s, '"') == *t,
        _ => false,
    };
    if equal { LiteralCheck::Equal } else { LiteralCheck::Different }
}

/// A table seen in the current statement or scope.
#[derive(Debug, Clone)]
struct TableRef {
    /// Alias if given, else the table name (lowercase).
    qual: String,
    kind: Option<TableKind>,
}

struct Rewriter<'a> {
    reg: &'a Registry,
    id: &'a TenantId,
    /// Relation keys the rewriter classified (multiset).
    handled: HashMap<String, usize>,
    /// Tables seen by the last `walk_twj`, for write checks.
    seen: Vec<TableRef>,
    param_checks: Vec<Location>,
    /// (parent, parent key, values) for each write to a derived table's key.
    parent_keys: Vec<(String, String, Vec<PendingKey>)>,
    changed: bool,
    alias_seq: usize,
    dummy: Query,
}

impl<'a> Rewriter<'a> {
    fn new(reg: &'a Registry, id: &'a TenantId) -> Self {
        let dummy = match parse_statements("SELECT 1").map(|mut v| v.remove(0)) {
            Ok(Statement::Query(q)) => *q,
            _ => unreachable!("`SELECT 1` always parses"),
        };
        Rewriter {
            reg,
            id,
            handled: HashMap::new(),
            seen: Vec::new(),
            param_checks: Vec::new(),
            parent_keys: Vec::new(),
            changed: false,
            alias_seq: 0,
            dummy,
        }
    }

    fn mark(&mut self, name: &ObjectName) {
        *self.handled.entry(name_key(name)).or_default() += 1;
    }

    fn parent_checks(&self, order: &HashMap<(u64, u64), usize>) -> Vec<ParentCheck> {
        self.parent_keys
            .iter()
            .map(|(parent, parent_key, values)| ParentCheck {
                parent: parent.clone(),
                parent_key: parent_key.clone(),
                values: values
                    .iter()
                    .filter_map(|v| match v {
                        PendingKey::Literal(s) => Some(KeyValue::Literal(s.clone())),
                        PendingKey::Param(l) => order.get(&(l.line, l.column)).map(|&i| KeyValue::Param(i)),
                    })
                    .collect(),
            })
            .collect()
    }

    /// A derived table's foreign key value: a literal or a parameter, checked
    /// against the parent before the write is sent. NULL would leave the row
    /// with no tenant; an expression cannot be checked.
    fn key_value(&self, e: &Expr, table: &str, fk: &str) -> R<PendingKey> {
        // The values decide the check: never cached as a plan.
        note_literal();
        let of = if table.is_empty() { "a derived table".to_owned() } else { format!("derived table `{table}`") };
        let refuse = |why: &str| Err(Refusal::new(Reason::DerivedWrite, format!("`{fk}` of {of} {why}")));
        let Expr::Value(v) = e else { return refuse("must be a literal or a parameter") };
        match &v.value {
            Value::Placeholder(_) => Ok(PendingKey::Param(v.span.start)),
            Value::Number(..) | Value::SingleQuotedString(_) | Value::DoubleQuotedString(_) => {
                Ok(PendingKey::Literal(e.to_string()))
            }
            Value::Null => refuse("may not be NULL"),
            _ => refuse("must be a literal or a parameter"),
        }
    }

    /// The foreign key values an INSERT gives a derived table, one per row.
    fn insert_key_values(&self, ins: &Insert, table: &str, fk: &str) -> R<Vec<PendingKey>> {
        let fk_l = fk.to_ascii_lowercase();
        if !ins.assignments.is_empty() {
            let a = ins.assignments.iter().find(|a| assignment_columns(&a.target).any(|c| c == fk_l));
            return match a {
                Some(a) => Ok(vec![self.key_value(&a.value, table, fk)?]),
                None => Err(Refusal::new(Reason::DerivedWrite, format!("INSERT into derived table `{table}` must set `{fk}`"))),
            };
        }
        if ins.columns.is_empty() {
            return Err(Refusal::new(
                Reason::InsertWithoutColumns,
                "INSERT into a derived table needs an explicit column list",
            ));
        }
        let Some(pos) = ins.columns.iter().position(|c| last_ident(c).as_deref() == Some(fk_l.as_str())) else {
            return Err(Refusal::new(Reason::DerivedWrite, format!("INSERT into derived table `{table}` must set `{fk}`")));
        };
        match ins.source.as_ref().map(|s| s.body.as_ref()) {
            Some(SetExpr::Values(values)) => values
                .rows
                .iter()
                .map(|row| match row.get(pos) {
                    Some(e) => self.key_value(e, table, fk),
                    None => Err(Refusal::new(Reason::Unsupported, "short VALUES row")),
                })
                .collect(),
            _ => Err(Refusal::new(
                Reason::DerivedWrite,
                format!("INSERT ... SELECT into derived table `{table}` is not supported; insert the values"),
            )),
        }
    }

    fn param_indexes(&self, order: &HashMap<(u64, u64), usize>) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .param_checks
            .iter()
            .filter_map(|l| order.get(&(l.line, l.column)).copied())
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Every relation in the final statement must have been classified.
    fn audit_relations(&self, stmt: &Statement) -> R<()> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        let _ = visit_relations(stmt, |r| {
            *counts.entry(name_key(r)).or_default() += 1;
            ControlFlow::<()>::Continue(())
        });
        for (name, n) in counts {
            if self.handled.get(&name).copied().unwrap_or(0) < n {
                return Err(Refusal::new(
                    Reason::UnhandledRelation,
                    format!("`{name}` appears in a position the rewriter does not understand"),
                ));
            }
        }
        Ok(())
    }

    /// Rewrites every query nested inside `node` (subqueries, derived tables,
    /// EXISTS, IN (SELECT ...)), each exactly once, in `scope`.
    fn visit_subqueries<T: VisitMut>(&mut self, node: &mut T, scope: &Scope) -> R<()> {
        struct V<'r, 'a> {
            rw: &'r mut Rewriter<'a>,
            scope: &'r Scope,
            stack: Vec<Query>,
        }
        impl VisitorMut for V<'_, '_> {
            type Break = Refusal;
            fn pre_visit_query(&mut self, q: &mut Query) -> ControlFlow<Refusal> {
                // Take the query out so the visitor does not descend into it again;
                // it walks the (table-less) placeholder instead.
                let mut taken = std::mem::replace(q, self.rw.dummy.clone());
                if let Err(e) = self.rw.rewrite_query(&mut taken, self.scope) {
                    return ControlFlow::Break(e);
                }
                self.stack.push(taken);
                ControlFlow::Continue(())
            }
            fn post_visit_query(&mut self, q: &mut Query) -> ControlFlow<Refusal> {
                if let Some(done) = self.stack.pop() {
                    *q = done;
                }
                ControlFlow::Continue(())
            }
        }
        let mut v = V { rw: self, scope, stack: Vec::new() };
        match node.visit(&mut v) {
            ControlFlow::Continue(()) => Ok(()),
            ControlFlow::Break(e) => Err(e),
        }
    }

    // ---------------------------------------------------------------- queries

    fn rewrite_query(&mut self, q: &mut Query, scope: &Scope) -> R<()> {
        let mut inner = scope.clone();
        if let Some(with) = &mut q.with {
            let names: Vec<String> =
                with.cte_tables.iter().map(|c| c.alias.name.value.to_ascii_lowercase()).collect();
            if let Some(n) = names.iter().find(|n| self.reg.is_registered(n)) {
                return Err(Refusal::new(
                    Reason::CteShadowsTable,
                    format!("CTE `{n}` has the same name as a registered table"),
                ));
            }
            for (i, cte) in with.cte_tables.iter_mut().enumerate() {
                let mut s = scope.clone();
                if with.recursive {
                    s.extend(names.iter().cloned());
                } else {
                    s.extend(names[..i].iter().cloned());
                }
                self.rewrite_query(&mut cte.query, &s)?;
            }
            inner.extend(names);
        }
        self.rewrite_setexpr(&mut q.body, &inner)?;

        // ORDER BY, LIMIT and the rest may hold subqueries too.
        let with = q.with.take();
        let body = std::mem::replace(&mut q.body, self.dummy.body.clone());
        let r = self
            .visit_subqueries(&mut q.order_by, &inner)
            .and_then(|_| self.visit_subqueries(&mut q.limit_clause, &inner))
            .and_then(|_| self.visit_subqueries(&mut q.fetch, &inner));
        q.with = with;
        q.body = body;
        r
    }

    fn rewrite_setexpr(&mut self, e: &mut SetExpr, scope: &Scope) -> R<()> {
        match e {
            SetExpr::Select(s) => self.rewrite_select(s, scope),
            SetExpr::Query(q) => self.rewrite_query(q, scope),
            SetExpr::SetOperation { left, right, .. } => {
                self.rewrite_setexpr(left, scope)?;
                self.rewrite_setexpr(right, scope)
            }
            SetExpr::Values(v) => self.visit_subqueries(v, scope),
            SetExpr::Table(_) => Err(Refusal::new(Reason::Unsupported, "TABLE statement")),
            _ => Err(Refusal::new(Reason::Unsupported, "data-changing statement inside a query")),
        }
    }

    fn rewrite_select(&mut self, sel: &mut Select, scope: &Scope) -> R<()> {
        if sel.into.is_some() {
            return Err(Refusal::new(Reason::Unsupported, "SELECT ... INTO"));
        }
        let mut preds = Vec::new();
        for twj in &mut sel.from {
            preds.extend(self.walk_twj(twj, scope)?);
        }
        if !preds.is_empty() {
            self.changed = true;
            sel.selection = and_all(sel.selection.take(), preds);
        }
        self.visit_subqueries(sel, scope)
    }

    /// Walks a FROM item. Predicates for tables on a nullable side of an outer join
    /// are placed in that join's ON clause; the rest are returned for the caller's
    /// WHERE clause.
    fn walk_twj(&mut self, twj: &mut TableWithJoins, scope: &Scope) -> R<Vec<Expr>> {
        let mut pending = self.factor_preds(&mut twj.relation, scope)?;
        for join in &mut twj.joins {
            let right = self.factor_preds(&mut join.relation, scope)?;
            match &mut join.join_operator {
                JoinOperator::Join(_)
                | JoinOperator::Inner(_)
                | JoinOperator::CrossJoin(_)
                | JoinOperator::StraightJoin(_) => pending.extend(right),
                JoinOperator::Left(c) | JoinOperator::LeftOuter(c) => {
                    if !right.is_empty() {
                        if let JoinConstraint::On(_) = c {
                            add_to_on(c, right);
                        } else {
                            // USING / NATURAL: filter the table inside a derived table;
                            // the subquery pass adds the predicate there.
                            wrap_in_derived(&mut join.relation)?;
                        }
                        self.changed = true;
                    }
                }
                JoinOperator::Right(c) | JoinOperator::RightOuter(c) => {
                    let left = std::mem::take(&mut pending);
                    if !left.is_empty() {
                        if let JoinConstraint::On(_) = c {
                            add_to_on(c, left);
                            self.changed = true;
                        } else {
                            return Err(Refusal::new(
                                Reason::Unsupported,
                                "RIGHT JOIN without ON over a guarded table",
                            ));
                        }
                    }
                    pending = right;
                }
                other => {
                    return Err(Refusal::new(Reason::Unsupported, format!("join type {other:?}")));
                }
            }
        }
        Ok(pending)
    }

    fn factor_preds(&mut self, f: &mut TableFactor, scope: &Scope) -> R<Vec<Expr>> {
        match f {
            TableFactor::Table { name, alias, args, .. } => {
                if args.is_some() {
                    return Err(Refusal::new(Reason::Unsupported, format!("table function `{name}`")));
                }
                self.mark(name);
                let (schema, table) = split_name(name)?;
                let lower = table.to_ascii_lowercase();
                if schema.is_none() && (scope.contains(&lower) || lower == "dual") {
                    return Ok(vec![]);
                }
                let qualifier: Vec<Ident> = match alias {
                    Some(a) => vec![a.name.clone()],
                    None => name
                        .0
                        .iter()
                        .filter_map(|p| match p {
                            ObjectNamePart::Identifier(i) => Some(i.clone()),
                            _ => None,
                        })
                        .collect(),
                };
                let qual = qualifier.last().map(|i| i.value.to_ascii_lowercase()).unwrap_or_default();
                let lookup = self.reg.lookup(schema, table);
                let kind = match lookup {
                    Lookup::Known(k) => Some(k.clone()),
                    // Read like a global table, and never written.
                    Lookup::SystemSchema if information_schema_readable(name) => Some(TableKind::Global),
                    _ => None,
                };
                self.seen.push(TableRef { qual, kind });
                self.read_preds(lookup, &qualifier, name)
            }
            // Rewritten by the subquery pass, in its own scope.
            TableFactor::Derived { .. } => Ok(vec![]),
            TableFactor::NestedJoin { table_with_joins, alias } => {
                if alias.is_some() {
                    return Err(Refusal::new(Reason::Unsupported, "aliased nested join"));
                }
                self.walk_twj(table_with_joins, scope)
            }
            // Reads only its argument; columns of other tables are already filtered.
            TableFactor::JsonTable { .. } => Ok(vec![]),
            other => Err(Refusal::new(Reason::Unsupported, format!("table factor `{other}`"))),
        }
    }

    /// Predicates that restrict a table to the tenant, for reading.
    fn read_preds(&mut self, lookup: Lookup<'_>, qualifier: &[Ident], name: &ObjectName) -> R<Vec<Expr>> {
        let kind = match lookup {
            Lookup::Known(k) => k,
            Lookup::Unknown => {
                return Err(Refusal::new(Reason::UnknownTable, format!("`{name}` is not in the registry")));
            }
            Lookup::ForeignSchema => {
                return Err(Refusal::new(Reason::ForeignSchema, format!("`{name}` is in an unguarded schema")));
            }
            Lookup::SystemSchema if information_schema_readable(name) => return Ok(vec![]),
            Lookup::SystemSchema => {
                return Err(Refusal::new(Reason::SystemSchema, format!("`{name}`")));
            }
        };
        match kind {
            TableKind::Tenant { column: col } => Ok(vec![eq(column(qualifier, col), tenant_literal(self.id))]),
            TableKind::Root { key, .. } => Ok(vec![eq(column(qualifier, key), tenant_literal(self.id))]),
            TableKind::Derived { parent, foreign_key, parent_key } => {
                Ok(vec![self.exists_parent(qualifier, parent, foreign_key, parent_key)?])
            }
            TableKind::Global | TableKind::Shared => Ok(vec![]),
            TableKind::Deny => Err(Refusal::new(Reason::DenyTable, format!("`{name}`"))),
        }
    }

    /// `EXISTS (SELECT 1 FROM parent AS __tg_pN WHERE __tg_pN.key = q.fk)`. The
    /// parent's own tenant predicate is added when the subquery is rewritten.
    fn exists_parent(&mut self, qualifier: &[Ident], parent: &str, fk: &str, pk: &str) -> R<Expr> {
        self.alias_seq += 1;
        let alias = format!("__tg_p{}", self.alias_seq);
        let parent_sql: Vec<String> = parent.split('.').map(|p| ident(p).to_string()).collect();
        let sql = format!(
            "EXISTS (SELECT 1 FROM {} AS {alias} WHERE {alias}.{} = {})",
            parent_sql.join("."),
            ident(pk),
            column(qualifier, fk),
        );
        parse_expr(&sql)
    }

    // ---------------------------------------------------------------- writes

    fn rewrite_insert(&mut self, ins: &mut Insert) -> R<()> {
        let TableObject::TableName(name) = &ins.table else {
            return Err(Refusal::new(Reason::Unsupported, "INSERT INTO a table function"));
        };
        let name = name.clone();
        self.mark(&name);
        let (schema, table) = split_name(&name)?;
        let kind = match self.reg.lookup(schema, table) {
            Lookup::Known(k) => k.clone(),
            Lookup::Unknown => {
                return Err(Refusal::new(Reason::UnknownTable, format!("`{name}` is not in the registry")));
            }
            Lookup::ForeignSchema => return Err(Refusal::new(Reason::ForeignSchema, format!("`{name}`"))),
            Lookup::SystemSchema => return Err(Refusal::new(Reason::SystemSchema, format!("`{name}`"))),
        };
        match &kind {
            TableKind::Shared => {}
            TableKind::Tenant { column } => {
                if ins.replace_into {
                    return Err(Refusal::new(
                        Reason::ReplaceIntoTenant,
                        "REPLACE can delete another tenant's row on a key conflict; use INSERT ... ON DUPLICATE KEY UPDATE",
                    ));
                }
                self.insert_tenant_column(ins, column)?;
                match &mut ins.on {
                    None => {}
                    Some(OnInsert::DuplicateKeyUpdate(assigns)) => self.guard_odku(assigns, &name, column)?,
                    Some(_) => return Err(Refusal::new(Reason::Unsupported, "ON CONFLICT")),
                }
            }
            TableKind::Derived { parent, foreign_key, parent_key } => {
                // No tenant column to guard a key conflict with, as INSERT does
                // for tenant tables: the conflicting row may be another tenant's.
                if ins.replace_into {
                    return Err(Refusal::new(
                        Reason::DerivedWrite,
                        format!("REPLACE into derived table `{name}` can delete another tenant's row on a key conflict"),
                    ));
                }
                if ins.on.is_some() {
                    return Err(Refusal::new(
                        Reason::DerivedWrite,
                        format!("ON DUPLICATE KEY UPDATE on derived table `{name}` can change another tenant's row on a key conflict"),
                    ));
                }
                let values = self.insert_key_values(ins, &name.to_string(), foreign_key)?;
                self.parent_keys.push((parent.clone(), parent_key.clone(), values));
            }
            TableKind::Root { .. } => {
                return Err(Refusal::new(Reason::RootInsertDelete, format!("`{name}`")));
            }
            TableKind::Global => return Err(Refusal::new(Reason::GlobalWrite, format!("`{name}`"))),
            TableKind::Deny => return Err(Refusal::new(Reason::DenyTable, format!("`{name}`"))),
        }
        self.visit_subqueries(ins, &Scope::new())
    }

    fn insert_tenant_column(&mut self, ins: &mut Insert, col: &str) -> R<()> {
        let col_l = col.to_ascii_lowercase();
        // INSERT ... SET a = 1, b = 2
        if !ins.assignments.is_empty() {
            let mut found = false;
            for a in &ins.assignments {
                if assignment_columns(&a.target).any(|c| c == col_l) {
                    found = true;
                    self.require_tenant_value(&a.value, col)?;
                }
            }
            if !found {
                ins.assignments.push(Assignment {
                    target: AssignmentTarget::ColumnName(ObjectName::from(vec![ident(col)])),
                    value: tenant_literal(self.id),
                });
                self.changed = true;
            }
            return Ok(());
        }
        if ins.columns.is_empty() {
            return Err(Refusal::new(
                Reason::InsertWithoutColumns,
                "INSERT into a tenant table needs an explicit column list",
            ));
        }
        let pos = ins.columns.iter().position(|c| last_ident(c).as_deref() == Some(col_l.as_str()));
        let Some(source) = ins.source.as_mut() else {
            return Err(Refusal::new(Reason::Unsupported, "INSERT without a source"));
        };
        let id = self.id;
        match (pos, source.body.as_mut()) {
            (Some(i), SetExpr::Values(values)) => {
                for row in &mut values.rows {
                    let e = row.get(i).ok_or_else(|| Refusal::new(Reason::Unsupported, "short VALUES row"))?;
                    self.require_tenant_value(e, col)?;
                }
            }
            (Some(i), SetExpr::Select(sel)) => match sel.projection.get(i) {
                Some(SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. }) => {
                    let e = e.clone();
                    self.require_tenant_value(&e, col)?;
                }
                _ => {
                    return Err(Refusal::new(
                        Reason::TenantMismatch,
                        format!("`{col}` must be the literal tenant id in INSERT ... SELECT"),
                    ));
                }
            },
            (None, SetExpr::Values(values)) => {
                for row in &mut values.rows {
                    row.content.push(tenant_literal(id));
                }
                ins.columns.push(ObjectName::from(vec![ident(col)]));
                self.changed = true;
            }
            (None, SetExpr::Select(sel)) => {
                sel.projection.push(SelectItem::UnnamedExpr(tenant_literal(id)));
                ins.columns.push(ObjectName::from(vec![ident(col)]));
                self.changed = true;
            }
            _ => {
                return Err(Refusal::new(
                    Reason::Unsupported,
                    "INSERT source must be VALUES or a single SELECT",
                ));
            }
        }
        Ok(())
    }

    fn require_tenant_value(&mut self, e: &Expr, col: &str) -> R<()> {
        match check_literal(e, self.id) {
            LiteralCheck::Equal => Ok(()),
            LiteralCheck::Placeholder(loc) => {
                self.param_checks.push(loc);
                Ok(())
            }
            LiteralCheck::Different => Err(Refusal::new(
                Reason::TenantMismatch,
                format!("`{col}` must equal the session's tenant"),
            )),
        }
    }

    /// `ON DUPLICATE KEY UPDATE c = v` becomes `c = IF(tenant_col = N, v, c)`: a key
    /// conflict with another tenant's row then changes nothing in that row.
    fn guard_odku(&mut self, assigns: &mut [Assignment], table: &ObjectName, col: &str) -> R<()> {
        let qualifier: Vec<Ident> = table
            .0
            .iter()
            .filter_map(|p| match p {
                ObjectNamePart::Identifier(i) => Some(i.clone()),
                _ => None,
            })
            .collect();
        let col_l = col.to_ascii_lowercase();
        for a in assigns.iter_mut() {
            if assignment_columns(&a.target).any(|c| c == col_l) {
                return Err(Refusal::new(
                    Reason::TenantMismatch,
                    format!("ON DUPLICATE KEY UPDATE may not change `{col}`"),
                ));
            }
            let AssignmentTarget::ColumnName(target) = &a.target else {
                return Err(Refusal::new(Reason::Unsupported, "tuple assignment in ON DUPLICATE KEY UPDATE"));
            };
            let sql = format!(
                "IF({} = {}, {}, {})",
                column(&qualifier, col),
                tenant_literal(self.id),
                a.value,
                target
            );
            a.value = parse_expr(&sql)?;
            self.changed = true;
        }
        Ok(())
    }

    fn rewrite_update(&mut self, up: &mut Update) -> R<()> {
        if up.from.is_some() {
            return Err(Refusal::new(Reason::Unsupported, "UPDATE ... FROM"));
        }
        self.seen.clear();
        let preds = self.walk_twj(&mut up.table, &Scope::new())?;
        let tables = std::mem::take(&mut self.seen);
        for a in &up.assignments {
            self.check_update_assignment(a, &tables)?;
        }
        if !preds.is_empty() {
            self.changed = true;
            up.selection = and_all(up.selection.take(), preds);
        }
        self.visit_subqueries(up, &Scope::new())
    }

    fn check_update_assignment(&mut self, a: &Assignment, tables: &[TableRef]) -> R<()> {
        let targets: Vec<&ObjectName> = match &a.target {
            AssignmentTarget::ColumnName(n) => vec![n],
            AssignmentTarget::Tuple(ns) => ns.iter().collect(),
        };
        for target in targets {
            let parts: Vec<String> = target
                .0
                .iter()
                .filter_map(|p| match p {
                    ObjectNamePart::Identifier(i) => Some(i.value.to_ascii_lowercase()),
                    _ => None,
                })
                .collect();
            let Some((col, qual)) = parts.split_last() else { continue };
            let table = match qual.last() {
                Some(q) => tables.iter().find(|t| &t.qual == q),
                None if tables.len() == 1 => tables.first(),
                None => None,
            };
            match table {
                Some(t) => self.check_column_write(t.kind.as_ref(), col, &a.value)?,
                None => {
                    // Unqualified in a multi-table UPDATE: refuse if it could hit any
                    // protected column of any table in the statement.
                    for t in tables {
                        if column_is_sensitive(t.kind.as_ref(), col) || matches!(t.kind, Some(TableKind::Global)) {
                            return Err(Refusal::new(
                                Reason::Unsupported,
                                format!("qualify `{col}` with its table in a multi-table UPDATE"),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn check_column_write(&mut self, kind: Option<&TableKind>, col: &str, value: &Expr) -> R<()> {
        match kind {
            Some(TableKind::Tenant { column }) if column.eq_ignore_ascii_case(col) => {
                self.require_tenant_value(value, column)
            }
            Some(TableKind::Derived { parent, foreign_key, parent_key }) if foreign_key.eq_ignore_ascii_case(col) => {
                let v = self.key_value(value, "", col)?;
                self.parent_keys.push((parent.clone(), parent_key.clone(), vec![v]));
                Ok(())
            }
            Some(TableKind::Root { key, protected }) if key.eq_ignore_ascii_case(col) || protected.iter().any(|p| p == col) => {
                Err(Refusal::new(Reason::RootProtectedColumn, format!("`{col}`")))
            }
            Some(TableKind::Global) => Err(Refusal::new(Reason::GlobalWrite, format!("column `{col}`"))),
            _ => Ok(()),
        }
    }

    fn rewrite_delete(&mut self, del: &mut Delete) -> R<()> {
        let scope = Scope::new();
        self.seen.clear();
        let mut preds = Vec::new();
        // Target names, as written, and the FROM items that hold the actual tables.
        let targets: Vec<ObjectName>;
        if let Some(using) = &mut del.using {
            // DELETE FROM t1, t2 USING t1 JOIN t2 ...
            for twj in using.iter_mut() {
                preds.extend(self.walk_twj(twj, &scope)?);
            }
            targets = from_tables(&del.from)
                .iter()
                .filter_map(|t| match &t.relation {
                    TableFactor::Table { name, .. } => Some(name.clone()),
                    _ => None,
                })
                .collect();
            if targets.len() != from_tables(&del.from).len() {
                return Err(Refusal::new(Reason::Unsupported, "DELETE target"));
            }
        } else {
            let from = match &mut del.from {
                FromTable::WithFromKeyword(v) | FromTable::WithoutKeyword(v) => v,
            };
            for twj in from.iter_mut() {
                preds.extend(self.walk_twj(twj, &scope)?);
            }
            targets = if del.tables.is_empty() {
                // Single-table DELETE: the target is the FROM table.
                self.seen.iter().take(1).map(|t| ObjectName::from(vec![Ident::new(t.qual.clone())])).collect()
            } else {
                del.tables.clone()
            };
        }
        let tables = std::mem::take(&mut self.seen);
        let multi = del.using.is_some() || !del.tables.is_empty();
        for t in &targets {
            if multi {
                self.mark(t);
            }
            let q = last_ident(t).unwrap_or_default();
            let kind = tables.iter().find(|r| r.qual == q).and_then(|r| r.kind.clone());
            match kind {
                Some(TableKind::Tenant { .. } | TableKind::Derived { .. } | TableKind::Shared) => {}
                Some(TableKind::Root { .. }) => return Err(Refusal::new(Reason::RootInsertDelete, format!("`{t}`"))),
                Some(TableKind::Global) => return Err(Refusal::new(Reason::GlobalWrite, format!("`{t}`"))),
                Some(TableKind::Deny) => return Err(Refusal::new(Reason::DenyTable, format!("`{t}`"))),
                None => {
                    return Err(Refusal::new(Reason::Unsupported, format!("DELETE target `{t}` is not a table in FROM")));
                }
            }
        }
        if del.using.is_some() {
            // The FROM names are only targets; they were not walked.
            for t in from_tables(&del.from) {
                if let TableFactor::Table { name, .. } = &t.relation {
                    let n = name.clone();
                    self.mark(&n);
                }
            }
        }
        if !preds.is_empty() {
            self.changed = true;
            del.selection = and_all(del.selection.take(), preds);
        }
        self.visit_subqueries(del, &scope)
    }
}

fn from_tables(f: &FromTable) -> &Vec<TableWithJoins> {
    match f {
        FromTable::WithFromKeyword(v) | FromTable::WithoutKeyword(v) => v,
    }
}

fn assignment_columns(t: &AssignmentTarget) -> impl Iterator<Item = String> + '_ {
    let names: Vec<&ObjectName> = match t {
        AssignmentTarget::ColumnName(n) => vec![n],
        AssignmentTarget::Tuple(ns) => ns.iter().collect(),
    };
    names.into_iter().filter_map(last_ident)
}

fn column_is_sensitive(kind: Option<&TableKind>, col: &str) -> bool {
    match kind {
        Some(TableKind::Tenant { column }) => column.eq_ignore_ascii_case(col),
        Some(TableKind::Derived { foreign_key, .. }) => foreign_key.eq_ignore_ascii_case(col),
        Some(TableKind::Root { key, protected }) => {
            key.eq_ignore_ascii_case(col) || protected.iter().any(|p| p == col)
        }
        _ => false,
    }
}

fn add_to_on(c: &mut JoinConstraint, preds: Vec<Expr>) {
    if let JoinConstraint::On(e) = c {
        let existing = std::mem::replace(e, Expr::value(Value::Boolean(true)));
        if let Some(new) = and_all(Some(existing), preds) {
            *e = new;
        }
    }
}

/// `t AS a` → `(SELECT * FROM t AS a) AS a`, keeping the name visible outside.
fn wrap_in_derived(f: &mut TableFactor) -> R<()> {
    let TableFactor::Table { name, alias, .. } = f else {
        return Err(Refusal::new(
            Reason::Unsupported,
            "outer join with USING or NATURAL over a nested join",
        ));
    };
    let outer = match alias {
        Some(a) => a.name.clone(),
        None => match name.0.last() {
            Some(ObjectNamePart::Identifier(i)) => i.clone(),
            _ => return Err(Refusal::new(Reason::Unsupported, "table name")),
        },
    };
    let sql = format!("SELECT * FROM ({}) AS {outer}", format_args!("SELECT * FROM {f}"));
    let stmt = parse_statements(&sql)
        .map_err(|e| Refusal::new(Reason::Unsupported, format!("internal: {e}")))?;
    let Some(Statement::Query(q)) = stmt.into_iter().next() else {
        return Err(Refusal::new(Reason::Unsupported, "internal: wrap"));
    };
    let SetExpr::Select(sel) = *q.body else {
        return Err(Refusal::new(Reason::Unsupported, "internal: wrap"));
    };
    let Some(twj) = sel.from.into_iter().next() else {
        return Err(Refusal::new(Reason::Unsupported, "internal: wrap"));
    };
    *f = twj.relation;
    Ok(())
}
