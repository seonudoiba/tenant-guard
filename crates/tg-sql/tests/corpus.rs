//! The public SQL corpus (`corpus/` at the repository root): real statements, as
//! applications and ORMs send them, run through the rewriter.
//!
//! - Each file gets a snapshot (in `tests/corpus_snapshots/`) of what tenant 42's
//!   session does with every statement, so a change in behaviour is a diff.
//! - Outside `corpus/unparseable/`, every statement must parse.
//! - In `corpus/unparseable/`, every statement must still fail to parse: one that
//!   starts parsing (a parser upgrade) fails the test until it is moved.
//! - Every rewrite must parse again (as the proxy reads it).
//! - The plan cache must give exactly what a full analysis gives, also with every
//!   literal changed.

use std::path::{Path, PathBuf};

use sqlparser::dialect::MySqlDialect;
use sqlparser::tokenizer::{Token, Tokenizer};
use tg_policy::{Registry, Tenant, TenantId};
use tg_sql::{CacheResult, Context, Outcome, PlanCache, Reason, analyze};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

fn registry() -> Registry {
    let text = std::fs::read_to_string(corpus_dir().join("registry.toml")).expect("corpus/registry.toml");
    Registry::from_toml(&text).expect("corpus registry")
}

/// A corpus file: statements end with `;` at the end of a line; `-- ` lines
/// between statements are notes.
fn statements(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        if cur.is_empty() && (line.trim().is_empty() || line.trim_start().starts_with("-- ")) {
            continue;
        }
        if !cur.is_empty() {
            cur.push('\n');
        }
        cur.push_str(line);
        if let Some(stmt) = cur.trim_end().strip_suffix(';') {
            out.push(stmt.trim().to_owned());
            cur.clear();
        }
    }
    assert!(cur.trim().is_empty(), "statement without a closing `;`: {cur}");
    out
}

/// Every `(folder, file, statements)` in the corpus, sorted.
fn files() -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    for dir in std::fs::read_dir(corpus_dir()).expect("corpus/") {
        let dir = dir.expect("entry").path();
        if !dir.is_dir() {
            continue;
        }
        for f in std::fs::read_dir(&dir).expect("corpus folder") {
            let f = f.expect("entry").path();
            if f.extension().is_some_and(|e| e == "sql") {
                let name = |p: &Path| p.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_owned();
                let text = std::fs::read_to_string(&f).expect("corpus file");
                out.push((name(&dir), name(&f), statements(&text)));
            }
        }
    }
    out.sort();
    out
}

/// `REWRITE sql  -- check params [..]  -- check parents orders.id IN (17, ?1)`.
fn rewrite_text(sql: &str, param_checks: &[usize], parent_checks: &[tg_sql::ParentCheck]) -> String {
    let mut out = format!("REWRITE {sql}");
    if !param_checks.is_empty() {
        out.push_str(&format!("  -- check params {param_checks:?}"));
    }
    for c in parent_checks {
        let values: Vec<String> = c
            .values
            .iter()
            .map(|v| match v {
                tg_sql::KeyValue::Literal(s) => s.clone(),
                tg_sql::KeyValue::Param(i) => format!("?{}", i + 1),
            })
            .collect();
        out.push_str(&format!("  -- check parents {}.{} IN ({})", c.parent, c.parent_key, values.join(", ")));
    }
    out
}

fn describe(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Pass => "PASS".to_owned(),
        Outcome::Bind { token } => format!("BIND {token}"),
        Outcome::Rewrite { sql, param_checks, parent_checks } => rewrite_text(sql, param_checks, parent_checks),
        Outcome::Refuse(r) => format!("REFUSE {}: {}", r.reason.code(), r.detail),
    }
}

#[test]
fn corpus() {
    let reg = registry();
    let tenant = Tenant::One(TenantId::Int(42));
    let ctx = Context { registry: &reg, tenant: &tenant, strict: false, mariadb: false };
    let all = Tenant::All;
    let platform = Context { tenant: &all, ..ctx };
    let files = files();
    assert!(!files.is_empty(), "no corpus files found in {}", corpus_dir().display());
    let mut problems = Vec::new();
    let mut count = 0;
    for (dir, file, stmts) in &files {
        let mut snap = String::new();
        for sql in stmts {
            count += 1;
            let a = analyze(sql, &ctx);
            let unparseable = matches!(&a.outcome, Outcome::Refuse(r) if r.reason == Reason::Unparseable);
            if dir == "unparseable" && !unparseable {
                problems.push(format!("{dir}/{file}: now parses; move it to the folder for its kind:\n  {sql}"));
            }
            if dir != "unparseable" && unparseable {
                problems.push(format!("{dir}/{file}: does not parse; fix it or move it to unparseable/:\n  {sql}"));
            }
            if let Outcome::Rewrite { sql: rewritten, .. } = &a.outcome {
                // Through analyze, which reads the MySQL syntax the proxy puts
                // back into rewrites (LOCK IN SHARE MODE, UPDATE IGNORE).
                if let Outcome::Refuse(r) = analyze(rewritten, &platform).outcome {
                    problems.push(format!("{dir}/{file}: the rewrite does not parse ({}):\n  {rewritten}", r.detail));
                }
            }
            snap.push_str(&format!("{sql}\n  => {}\n\n", describe(&a.outcome)));
        }
        insta::with_settings!({ snapshot_path => "corpus_snapshots", prepend_module_to_snapshot => false, omit_expression => true }, {
            insta::assert_snapshot!(format!("{dir}__{file}"), snap);
        });
    }
    assert!(problems.is_empty(), "{} problem(s):\n{}", problems.len(), problems.join("\n"));
    eprintln!("{count} corpus statements in {} files", files.len());
}

/// The statement with every number and string literal changed.
fn mutate(sql: &str) -> String {
    let Ok(tokens) = Tokenizer::new(&MySqlDialect {}, sql).with_unescape(false).tokenize() else {
        return sql.to_owned();
    };
    tokens
        .iter()
        .map(|t| match t {
            Token::Number(n, false) => format!("{n}9"),
            Token::SingleQuotedString(v) => format!("'{v}q'"),
            Token::DoubleQuotedString(v) => format!("\"{v}q\""),
            t => t.to_string(),
        })
        .collect()
}

#[test]
fn plan_cache_agrees_on_the_corpus() {
    let reg = registry();
    let corpus: Vec<String> = files().into_iter().flat_map(|(_, _, s)| s).collect();
    let tenants = [
        Tenant::One(TenantId::Int(42)),
        Tenant::One(TenantId::Int(7)),
        Tenant::All,
        Tenant::AllReadOnly,
    ];
    let cache = PlanCache::new(64 << 20);
    let mut hits = 0;
    for strict in [false, true] {
        for tenant in &tenants {
            let ctx = Context { registry: &reg, tenant, strict, mariadb: false };
            for sql in &corpus {
                for s in [sql.clone(), mutate(sql), mutate(&mutate(sql))] {
                    let (got, how) = cache.analyze(&s, &ctx);
                    assert_eq!(got, analyze(&s, &ctx), "{how:?} for tenant {tenant}, strict {strict}:\n{s}");
                    hits += usize::from(how == CacheResult::Hit);
                }
            }
        }
    }
    assert!(hits > corpus.len(), "only {hits} hits");
}
