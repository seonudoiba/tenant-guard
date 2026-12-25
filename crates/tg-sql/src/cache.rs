//! Plan cache: most application traffic repeats the same statement shapes with
//! different literals, so the analysis of a shape is done once and reused.
//!
//! # How a plan is made
//!
//! The *shape* of a statement is its text with every number and string literal
//! replaced by a slot. On a miss, the shape is analyzed with unique markers in
//! the slots (and a marker tenant id), and the rewritten SQL is cut at the
//! markers into a template. The real statement is analyzed too, and the plan is
//! kept only if the template, filled with the real literals and tenant, gives
//! exactly the real analysis.
//!
//! # Why that is safe
//!
//! A plan is shared between statements whose text differs only inside literals,
//! so it is only correct if no decision depended on a literal's value. The
//! rewriter records every place it reads a value (the tenant column checks, the
//! tenant token, `sql_mode`, strict mode); a shape where any of them fired is
//! marked uncacheable and is always analyzed in full. Statements the cache cannot
//! cut safely (executable comments, text that contains a marker) bypass it.

use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use moka::sync::Cache;
use sqlparser::dialect::MySqlDialect;
use sqlparser::tokenizer::{Token, Tokenizer};
use tg_policy::{Tenant, TenantId};

use crate::rewrite::{Analysis, Context, Outcome, analyze, analyze_tracked, mysql_escape};

/// Marker digits never appear in a statement the cache accepts.
const MARK: &str = "731942";
const NUM_MARK: &str = "7319427";
const TENANT_INT_MARK: i64 = 7_319_428_000_000_000;
const STR_MARK: &str = "_m7c1f";
const TENANT_STR_MARK: &str = "_m7c1fT_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LitKind {
    Number,
    Single,
    Double,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TenantShape {
    All,
    AllReadOnly,
    Int,
    Str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    shape: Arc<str>,
    tenant: TenantShape,
    strict: bool,
    mariadb: bool,
}

#[derive(Debug, Clone)]
enum Seg {
    Text(String),
    Literal(usize),
    Tenant,
}

#[derive(Debug, Clone)]
enum CachedOutcome {
    Pass,
    Refuse(crate::Refusal),
    Rewrite { template: Vec<Seg>, param_checks: Vec<usize> },
}

#[derive(Debug)]
enum Entry {
    /// A decision read a literal, or the template did not reproduce the real
    /// analysis: always analyze in full.
    Uncacheable,
    Plan { kind: crate::StatementKind, tables: Vec<String>, outcome: CachedOutcome },
}

/// What a lookup did, for metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheResult {
    Hit,
    Miss,
    /// The shape is known and must always be analyzed in full.
    Uncacheable,
    /// The statement cannot be cut into a shape safely.
    Bypass,
    /// The cache is disabled.
    Disabled,
}

#[derive(Debug, Default)]
pub struct CacheStats {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub uncacheable: AtomicU64,
    pub bypass: AtomicU64,
}

pub struct PlanCache {
    inner: Option<Cache<Key, Arc<Entry>>>,
    /// Shared with the cache that replaces this one on a config reload, so the
    /// counters keep counting.
    pub stats: Arc<CacheStats>,
}

impl PlanCache {
    /// A cache holding up to about `max_bytes` of shapes and templates; 0 disables it.
    pub fn new(max_bytes: u64) -> Self {
        Self::with_stats(max_bytes, Arc::default())
    }

    /// An empty cache that counts into `stats` (those of the cache it replaces).
    pub fn with_stats(max_bytes: u64, stats: Arc<CacheStats>) -> Self {
        let inner = (max_bytes > 0).then(|| {
            Cache::builder()
                .max_capacity(max_bytes)
                .weigher(|k: &Key, v: &Arc<Entry>| {
                    let v = match &**v {
                        Entry::Uncacheable => 16,
                        Entry::Plan { outcome: CachedOutcome::Rewrite { template, .. }, .. } => template
                            .iter()
                            .map(|s| match s {
                                Seg::Text(t) => t.len() + 24,
                                _ => 24,
                            })
                            .sum(),
                        Entry::Plan { .. } => 128,
                    };
                    u32::try_from(k.shape.len() + v + 64).unwrap_or(u32::MAX)
                })
                .build()
        });
        PlanCache { inner, stats }
    }

    pub fn entries(&self) -> u64 {
        self.inner.as_ref().map_or(0, |c| {
            c.run_pending_tasks();
            c.entry_count()
        })
    }

    /// Analyzes `sql`, reusing a cached plan for its shape when there is one.
    pub fn analyze(&self, sql: &str, ctx: &Context<'_>) -> (Analysis, CacheResult) {
        let Some(cache) = &self.inner else {
            return (analyze(sql, ctx), CacheResult::Disabled);
        };
        let Some(lits) = literal_spans(sql) else {
            self.stats.bypass.fetch_add(1, Ordering::Relaxed);
            return (analyze(sql, ctx), CacheResult::Bypass);
        };
        let tenant_shape = match ctx.tenant {
            Tenant::All => TenantShape::All,
            Tenant::AllReadOnly => TenantShape::AllReadOnly,
            Tenant::One(TenantId::Int(_)) => TenantShape::Int,
            Tenant::One(TenantId::Str(_)) => TenantShape::Str,
        };
        let key = Key { shape: shape(sql, &lits).into(), tenant: tenant_shape, strict: ctx.strict, mariadb: ctx.mariadb };

        if let Some(entry) = cache.get(&key) {
            return match &*entry {
                Entry::Uncacheable => {
                    self.stats.uncacheable.fetch_add(1, Ordering::Relaxed);
                    (analyze(sql, ctx), CacheResult::Uncacheable)
                }
                Entry::Plan { .. } => {
                    self.stats.hits.fetch_add(1, Ordering::Relaxed);
                    (instantiate(&entry, sql, &lits, ctx.tenant), CacheResult::Hit)
                }
            };
        }

        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        let (real, real_read) = analyze_tracked(sql, ctx);
        let entry = if real_read {
            Entry::Uncacheable
        } else {
            let marker_tenant = marker_tenant_of(ctx.tenant);
            let mctx = Context { tenant: &marker_tenant, ..*ctx };
            let (marked, marked_read) = analyze_tracked(&marker_sql(sql, &lits), &mctx);
            match (marked_read, plan_from(marked, &lits, &marker_tenant)) {
                (false, Some(plan)) if instantiate(&plan, sql, &lits, ctx.tenant) == real => plan,
                _ => Entry::Uncacheable,
            }
        };
        cache.insert(key, Arc::new(entry));
        (real, CacheResult::Miss)
    }
}

/// Byte ranges of the number and string literals, or `None` if the statement
/// cannot be cut safely.
fn literal_spans(sql: &str) -> Option<Vec<(Range<usize>, LitKind)>> {
    // Tokens inside `/*! ... */` carry the comment's position, not their own.
    if sql.contains("/*!") || sql.contains(MARK) || sql.contains(STR_MARK) {
        return None;
    }
    let tokens = Tokenizer::new(&MySqlDialect {}, sql).with_unescape(false).tokenize_with_location().ok()?;
    // Line starts as byte offsets; columns count characters from 1.
    let mut line_starts = vec![0usize];
    line_starts.extend(sql.match_indices('\n').map(|(i, _)| i + 1));
    let offset = |line: u64, col: u64| -> Option<usize> {
        let start = *line_starts.get(usize::try_from(line).ok()?.checked_sub(1)?)?;
        let col = usize::try_from(col).ok()?.checked_sub(1)?;
        let rest = &sql[start..];
        match rest.char_indices().nth(col) {
            Some((i, _)) => Some(start + i),
            None if rest.chars().count() == col => Some(sql.len()),
            None => None,
        }
    };
    let mut out = Vec::new();
    for t in tokens {
        let kind = match &t.token {
            Token::Number(..) => LitKind::Number,
            Token::SingleQuotedString(_) => LitKind::Single,
            Token::DoubleQuotedString(_) => LitKind::Double,
            _ => continue,
        };
        let r = offset(t.span.start.line, t.span.start.column)?..offset(t.span.end.line, t.span.end.column)?;
        let text = sql.get(r.clone())?;
        // Check that the span is the literal as written.
        let ok = match (&t.token, kind) {
            (Token::Number(n, long), _) => text == if *long { format!("{n}L") } else { n.clone() },
            (Token::SingleQuotedString(v), _) => text.len() == v.len() + 2 && text.starts_with('\'') && text.ends_with('\''),
            (Token::DoubleQuotedString(v), _) => text.len() == v.len() + 2 && text.starts_with('"') && text.ends_with('"'),
            _ => false,
        };
        if !ok {
            return None;
        }
        out.push((r, kind));
    }
    Some(out)
}

fn shape(sql: &str, lits: &[(Range<usize>, LitKind)]) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut at = 0;
    for (r, kind) in lits {
        out.push_str(&sql[at..r.start]);
        out.push_str(match kind {
            LitKind::Number => "\u{1}n",
            LitKind::Single => "\u{1}s",
            LitKind::Double => "\u{1}d",
        });
        at = r.end;
    }
    out.push_str(&sql[at..]);
    out
}

fn marker(i: usize, kind: LitKind) -> String {
    match kind {
        LitKind::Number => format!("{NUM_MARK}{i:09}"),
        LitKind::Single => format!("'{STR_MARK}L{i:09}__'"),
        LitKind::Double => format!("\"{STR_MARK}L{i:09}__\""),
    }
}

fn marker_sql(sql: &str, lits: &[(Range<usize>, LitKind)]) -> String {
    let mut out = String::with_capacity(sql.len() + lits.len() * 16);
    let mut at = 0;
    for (i, (r, kind)) in lits.iter().enumerate() {
        out.push_str(&sql[at..r.start]);
        out.push_str(&marker(i, *kind));
        at = r.end;
    }
    out.push_str(&sql[at..]);
    out
}

fn tenant_text(t: &Tenant) -> Option<String> {
    match t {
        Tenant::One(TenantId::Int(n)) => Some(n.to_string()),
        Tenant::One(TenantId::Str(s)) => Some(format!("'{}'", mysql_escape(s))),
        _ => None,
    }
}

/// Cuts the marker analysis into a plan. `None` if a marker is missing,
/// duplicated, or anything else looks off.
fn plan_from(a: Analysis, lits: &[(Range<usize>, LitKind)], marker_tenant: &Tenant) -> Option<Entry> {
    let n_lits = lits.len();
    let outcome = match a.outcome {
        Outcome::Pass => CachedOutcome::Pass,
        Outcome::Refuse(r) => CachedOutcome::Refuse(r),
        Outcome::Bind { .. } => return None,
        // Plans whose writes need a parent check read their literals, so they
        // never get here; refuse to cut one all the same.
        Outcome::Rewrite { parent_checks, .. } if !parent_checks.is_empty() => return None,
        Outcome::Rewrite { sql, param_checks, .. } => {
            let mut needles: Vec<(String, Seg)> =
                lits.iter().enumerate().map(|(i, (_, kind))| (marker(i, *kind), Seg::Literal(i))).collect();
            if let Some(t) = tenant_text(marker_tenant) {
                needles.push((t, Seg::Tenant));
            }
            let mut found: Vec<(usize, usize, Seg)> = Vec::new();
            for (needle, seg) in &needles {
                for (pos, m) in sql.match_indices(needle.as_str()) {
                    found.push((pos, m.len(), seg.clone()));
                }
            }
            found.sort_by_key(|f| f.0);
            let mut seen = vec![0u32; n_lits];
            let mut template = Vec::new();
            let mut at = 0;
            for (pos, len, seg) in found {
                if pos < at {
                    return None; // overlapping matches
                }
                if let Seg::Literal(i) = seg {
                    seen[i] += 1;
                }
                if pos > at {
                    template.push(Seg::Text(sql[at..pos].to_owned()));
                }
                template.push(seg);
                at = pos + len;
            }
            if at < sql.len() {
                template.push(Seg::Text(sql[at..].to_owned()));
            }
            // Every literal exactly once: a literal that was copied or dropped
            // means the rewrite may treat it specially.
            if seen.iter().any(|&n| n != 1) {
                return None;
            }
            // No stray marker text left (a marker the needles did not catch).
            if template.iter().any(|s| matches!(s, Seg::Text(t) if t.contains(MARK) || t.contains(STR_MARK))) {
                return None;
            }
            CachedOutcome::Rewrite { template, param_checks }
        }
    };
    Some(Entry::Plan { kind: a.kind, tables: a.tables, outcome })
}

fn marker_tenant_of(t: &Tenant) -> Tenant {
    match t {
        Tenant::One(TenantId::Int(_)) => Tenant::One(TenantId::Int(TENANT_INT_MARK)),
        Tenant::One(TenantId::Str(_)) => Tenant::One(TenantId::Str(TENANT_STR_MARK.to_owned())),
        other => other.clone(),
    }
}

fn instantiate(entry: &Entry, sql: &str, lits: &[(Range<usize>, LitKind)], tenant: &Tenant) -> Analysis {
    let Entry::Plan { kind, tables, outcome } = entry else {
        unreachable!("instantiate is only called with plans")
    };
    let outcome = match outcome {
        CachedOutcome::Pass => Outcome::Pass,
        CachedOutcome::Refuse(r) => Outcome::Refuse(r.clone()),
        CachedOutcome::Rewrite { template, param_checks } => {
            let tenant = tenant_text(tenant).unwrap_or_default();
            let mut out = String::with_capacity(sql.len() + 64);
            for seg in template {
                match seg {
                    Seg::Text(t) => out.push_str(t),
                    Seg::Literal(i) => out.push_str(&sql[lits[*i].0.clone()]),
                    Seg::Tenant => out.push_str(&tenant),
                }
            }
            Outcome::Rewrite { sql: out, param_checks: param_checks.clone(), parent_checks: vec![] }
        }
    };
    Analysis { kind: *kind, outcome, tables: tables.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tg_policy::Registry;

    fn registry() -> Registry {
        Registry::from_toml(
            r#"
            [tenancy]
            default_column = "tenant_id"
            databases = ["app"]
            [tables]
            tenant = ["orders", "customers"]
            global = ["countries"]
            [[tables.derived]]
            table = "order_lines"
            parent = "orders"
            foreign_key = "order_id"
            parent_key = "id"
            "#,
        )
        .unwrap()
    }

    fn check(cache: &PlanCache, sql: &str, tenant: &Tenant, strict: bool) -> CacheResult {
        let reg = registry();
        let ctx = Context { registry: &reg, tenant, strict, mariadb: false };
        let (a, r) = cache.analyze(sql, &ctx);
        assert_eq!(a, analyze(sql, &ctx), "cache result differs for {sql}");
        r
    }

    #[test]
    fn hits_give_the_same_result_as_a_full_analysis() {
        let c = PlanCache::new(1 << 20);
        let t7 = Tenant::One(TenantId::Int(7));
        let t9 = Tenant::One(TenantId::Int(9));
        assert_eq!(check(&c, "SELECT * FROM orders WHERE id = 5 AND note = 'a'", &t7, false), CacheResult::Miss);
        assert_eq!(check(&c, "SELECT * FROM orders WHERE id = 6 AND note = 'it''s \\' x'", &t9, false), CacheResult::Hit);
        assert_eq!(check(&c, "SELECT * FROM orders WHERE id = 1.5e3 AND note = \"dq\"", &t9, false), CacheResult::Miss);
        check(&c, "SELECT l.* FROM order_lines l JOIN countries c ON c.code = 'NG' WHERE l.qty > 3", &t7, false);
        assert_eq!(
            check(&c, "SELECT l.* FROM order_lines l JOIN countries c ON c.code = 'GH' WHERE l.qty > 30", &t9, false),
            CacheResult::Hit
        );
        check(&c, "UPDATE orders SET note = 'x' WHERE id = 3", &t7, false);
        assert_eq!(check(&c, "UPDATE orders SET note = 'y\\\\' WHERE id = 4", &t9, false), CacheResult::Hit);
        check(&c, "SELECT * FROM countries WHERE code = 'NG'", &Tenant::All, false);
        assert_eq!(check(&c, "SELECT * FROM countries WHERE code = 'GH'", &Tenant::All, false), CacheResult::Hit);
        // Refusals are cached too, when their message has no literal in it.
        check(&c, "SELECT * FROM secrets WHERE id = 1", &t7, false);
        assert_eq!(check(&c, "SELECT * FROM secrets WHERE id = 2", &t9, false), CacheResult::Hit);
    }

    #[test]
    fn decisions_on_literals_are_never_shared() {
        let c = PlanCache::new(1 << 20);
        let t7 = Tenant::One(TenantId::Int(7));
        // The tenant column's value decides between rewrite and refuse.
        check(&c, "INSERT INTO orders (tenant_id, note) VALUES (7, 'a')", &t7, false);
        assert_eq!(check(&c, "INSERT INTO orders (tenant_id, note) VALUES (8, 'a')", &t7, false), CacheResult::Uncacheable);
        // So does the value of sql_mode.
        check(&c, "SET sql_mode = 'TRADITIONAL'", &t7, false);
        assert_eq!(check(&c, "SET sql_mode = 'ANSI_QUOTES'", &t7, false), CacheResult::Uncacheable);
        // Strict mode reads tenant literals.
        check(&c, "SELECT * FROM orders WHERE tenant_id = 7", &t7, true);
        assert_eq!(check(&c, "SELECT * FROM orders WHERE tenant_id = 8", &t7, true), CacheResult::Uncacheable);
        // Binding reads the token.
        check(&c, "SET @__tenant = 'v1.a'", &t7, false);
        assert_eq!(check(&c, "SET @__tenant = 'v1.b'", &t7, false), CacheResult::Uncacheable);
    }

    #[test]
    fn per_tenant_sequences() {
        let reg = Registry::from_toml(
            "[tenancy]\ndatabases = [\"app\"]\n[tables]\ntenant = [\"orders\"]\ntenant_sequences = [\"inv_seq\"]",
        )
        .unwrap();
        let c = PlanCache::new(1 << 20);
        let check = |sql: &str, tenant: &Tenant| {
            let ctx = Context { registry: &reg, tenant, strict: false, mariadb: true };
            let (a, r) = c.analyze(sql, &ctx);
            assert_eq!(a, analyze(sql, &ctx), "cache result differs for {sql} as {tenant}");
            r
        };
        let int = |n| Tenant::One(TenantId::Int(n));
        // The tenant id in the name is cut out of the plan like the one in a filter.
        assert_eq!(check("INSERT INTO orders (id, note) VALUES (NEXTVAL(inv_seq), 'a')", &int(7)), CacheResult::Miss);
        assert_eq!(check("INSERT INTO orders (id, note) VALUES (NEXTVAL(inv_seq), 'b')", &int(9)), CacheResult::Hit);
        assert_eq!(check("INSERT INTO orders (id, note) VALUES (NEXTVAL(inv_seq), 'c')", &int(-3)), CacheResult::Hit);
        // String ids are checked by value, so they are not shared.
        let s = |v: &str| Tenant::One(TenantId::Str(v.into()));
        check("SELECT NEXTVAL(inv_seq)", &s("acme"));
        assert_eq!(check("SELECT NEXTVAL(inv_seq)", &s("o'brien")), CacheResult::Uncacheable);
        assert_eq!(check("SELECT NEXTVAL(inv_seq)", &s("beta")), CacheResult::Uncacheable);
    }

    #[test]
    fn string_tenants_and_bypass() {
        let c = PlanCache::new(1 << 20);
        let ta = Tenant::One(TenantId::Str("acme".into()));
        let tb = Tenant::One(TenantId::Str("o'brien\\".into()));
        check(&c, "SELECT * FROM orders WHERE id = 1", &ta, false);
        assert_eq!(check(&c, "SELECT * FROM orders WHERE id = 2", &tb, false), CacheResult::Hit);
        for odd in ["a\\'b", "''", "\\", "x\\\\'", "é'\\n"] {
            check(&c, "SELECT * FROM orders WHERE id = 3", &Tenant::One(TenantId::Str(odd.into())), false);
        }
        assert_eq!(check(&c, "SELECT 1 /*!80000 , 2 */", &ta, false), CacheResult::Bypass);
        assert_eq!(check(&c, "SELECT 7319427 FROM orders", &ta, false), CacheResult::Bypass);
        assert_eq!(check(&c, "SELECT 1\n, 'x\ny'\nFROM orders WHERE id = 'é'", &ta, false), CacheResult::Miss);
        assert_eq!(check(&c, "SELECT 2\n, 'z\nw'\nFROM orders WHERE id = 'ü'", &ta, false), CacheResult::Hit);
        assert_eq!(check(&PlanCache::new(0), "SELECT 1", &ta, false), CacheResult::Disabled);
    }
}
