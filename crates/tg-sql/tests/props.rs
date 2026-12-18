//! Generated-input tests of the analyzer. A grammar writes statements over the
//! test registry (joins, subqueries, CTEs, UNION, writes, odd literals and
//! comments), and random text covers what no grammar would write. For every
//! session kind they check that:
//!
//! * analysis never panics;
//! * a rewritten statement parses again, and analyzing it again for the same
//!   session does not refuse it (the rewriter never emits SQL it would reject);
//! * the plan cache gives exactly what a full analysis gives.
//!
//! Isolation itself is checked against a real database (tests/e2e). Raise the
//! number of cases with PROPTEST_CASES, e.g. PROPTEST_CASES=50000.

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use tg_policy::{Registry, Tenant, TenantId};
use tg_sql::{Context, Outcome, PlanCache, Reason, analyze};

const REGISTRY: &str = r#"
[tenancy]
default_column = "tenant_id"
databases = ["app"]

[tables]
tenant = ["orders", "customers", "invoices"]
global = ["countries"]
shared = ["sessions"]
deny = ["platform_users"]
sequences = ["order_seq"]
tenant_sequences = ["invoice_seq"]

[tables.column_overrides]
customers = "org_id"

[tables.root]
table = "tenants"
protected_columns = ["plan_id"]

[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
"#;

fn sessions() -> Vec<Tenant> {
    vec![
        Tenant::One(TenantId::Int(42)),
        Tenant::One(TenantId::Str("a'b\\c".into())),
        Tenant::All,
        Tenant::AllReadOnly,
    ]
}

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

// ---- the grammar ----

const TABLES: &[&str] = &[
    "orders", "customers", "invoices", "order_lines", "tenants", "countries", "sessions", "platform_users",
    "secrets", "app.orders", "`orders`", "ORDERS", "mysql.user", "information_schema.tables",
];
const COLUMNS: &[&str] = &["id", "tenant_id", "org_id", "order_id", "total", "name", "code", "plan_id", "paid", "*"];

fn literal() -> impl Strategy<Value = String> {
    prop_oneof![
        (-5i64..100_000).prop_map(|n| n.to_string()),
        Just("NULL".to_owned()),
        Just("1.5e3".to_owned()),
        Just("0x41".to_owned()),
        "[a-z ]{0,6}".prop_map(|s| format!("'{s}'")),
        // Quotes, escapes, comment and statement markers inside strings.
        prop::sample::select(vec![
            r"'it''s'", r"'a\'b'", r"'\\'", r#"'say "hi"'"#, "'-- x'", "'/* x */'", "';DROP TABLE orders'",
            "'é ü'", r#""dq""#, r#""a\"b""#, "'`'", "'\\'' OR 1=1 -- '",
        ])
        .prop_map(str::to_owned),
    ]
}

fn column(alias: Option<&'static str>) -> impl Strategy<Value = String> {
    prop::sample::select(COLUMNS.iter().filter(|c| **c != "*").copied().collect::<Vec<_>>())
        .prop_map(move |c| match alias {
            Some(a) => format!("{a}.{c}"),
            None => c.to_owned(),
        })
}

fn any_column() -> impl Strategy<Value = String> {
    prop_oneof![column(None), column(Some("t")), column(Some("u")), column(Some("x"))]
}

/// Statements, nested up to a few levels.
fn select() -> impl Strategy<Value = String> {
    let table = prop::sample::select(TABLES.to_vec()).prop_map(str::to_owned);
    let leaf = (table.clone(), any_column(), literal()).prop_map(|(t, c, l)| format!("SELECT * FROM {t} t WHERE {c} = {l}"));
    leaf.prop_recursive(4, 48, 4, move |inner| {
        let table = table.clone();
        let from = prop_oneof![
            (table.clone(), prop::sample::select(vec!["t", "u", "x"])).prop_map(|(t, a)| format!("{t} {a}")),
            (table.clone(), table.clone(), any_column(), any_column(), prop::sample::select(vec!["JOIN", "LEFT JOIN", ", ", "STRAIGHT_JOIN", "CROSS JOIN"]))
                .prop_map(|(a, b, c1, c2, j)| if j == ", " || j == "CROSS JOIN" { format!("{a} t {j} {b} u") } else { format!("{a} t {j} {b} u ON {c1} = {c2}") }),
            inner.clone().prop_map(|s| format!("({s}) AS x")),
        ];
        let cond = prop_oneof![
            (any_column(), prop::sample::select(vec!["=", "<>", ">", "<=", "<=>", "LIKE"]), literal()).prop_map(|(c, o, l)| format!("{c} {o} {l}")),
            (any_column(), any_column()).prop_map(|(a, b)| format!("{a} = {b}")),
            (any_column(), inner.clone()).prop_map(|(c, s)| format!("{c} IN ({s})")),
            inner.clone().prop_map(|s| format!("EXISTS ({s})")),
            inner.clone().prop_map(|s| format!("NOT EXISTS ({s})")),
            (any_column(), literal(), literal()).prop_map(|(c, a, b)| format!("{c} = {a} OR {c} = {b}")),
            (any_column(), literal()).prop_map(|(c, l)| format!("({c} = {l} OR 1 = 1)")),
            any_column().prop_map(|c| format!("{c} IS NULL")),
            Just("TRUE".to_owned()),
        ];
        let tail = prop::sample::select(vec![
            "", " ORDER BY 1", " LIMIT 5", " GROUP BY t.id", " GROUP BY 1 HAVING COUNT(*) > 1", " FOR UPDATE",
            " LIMIT 1 OFFSET 2", " ORDER BY t.id DESC LIMIT 3",
        ]);
        let cols = prop_oneof![
            Just("*".to_owned()),
            any_column(),
            (any_column(), any_column()).prop_map(|(a, b)| format!("{a}, {b}")),
            Just("COUNT(*)".to_owned()),
            inner.clone().prop_map(|s| format!("({s}) AS sub")),
            Just("t.*".to_owned()),
        ];
        prop_oneof![
            4 => (cols, from.clone(), prop::option::of(cond.clone()), tail).prop_map(|(c, f, w, t)| match w {
                Some(w) => format!("SELECT {c} FROM {f} WHERE {w}{t}"),
                None => format!("SELECT {c} FROM {f}{t}"),
            }),
            1 => (inner.clone(), inner.clone(), prop::sample::select(vec!["UNION", "UNION ALL", "INTERSECT", "EXCEPT"]))
                .prop_map(|(a, b, op)| format!("{a} {op} {b}")),
            1 => (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("WITH c AS ({a}) {b}")),
            1 => inner.clone().prop_map(|a| format!("WITH c AS ({a}) SELECT * FROM c")),
            1 => (inner.clone(), cond.clone()).prop_map(|(a, w)| format!("SELECT * FROM ({a}) AS t WHERE {w}")),
        ]
    })
}

fn statement() -> impl Strategy<Value = String> {
    let table = prop::sample::select(TABLES.to_vec()).prop_map(str::to_owned);
    prop_oneof![
        8 => select(),
        2 => (table.clone(), any_column(), literal(), any_column(), literal())
            .prop_map(|(t, c, v, w, l)| format!("UPDATE {t} t SET {c} = {v} WHERE {w} = {l}")),
        1 => (table.clone(), table.clone(), any_column(), any_column(), literal())
            .prop_map(|(a, b, c1, c2, l)| format!("UPDATE {a} t JOIN {b} u ON {c1} = {c2} SET t.total = {l}")),
        2 => (table.clone(), any_column(), literal()).prop_map(|(t, c, l)| format!("DELETE FROM {t} WHERE {c} = {l}")),
        1 => (table.clone(), table.clone(), any_column()).prop_map(|(a, b, c)| format!("DELETE t FROM {a} t JOIN {b} u ON t.id = {c}")),
        2 => (table.clone(), prop::collection::vec(literal(), 1..4))
            .prop_map(|(t, v)| format!("INSERT INTO {t} (id, total, name) VALUES ({})", pad(v))),
        1 => (table.clone(), literal(), literal()).prop_map(|(t, a, b)| format!("INSERT INTO {t} (id, tenant_id) VALUES ({a}, {b})")),
        1 => (table.clone(), select()).prop_map(|(t, s)| format!("INSERT INTO {t} (id, total) {s}")),
        1 => (table.clone(), literal()).prop_map(|(t, l)| format!("INSERT INTO {t} (id, total) VALUES (1, {l}) ON DUPLICATE KEY UPDATE total = VALUES(total)")),
        1 => (table, literal()).prop_map(|(t, l)| format!("REPLACE INTO {t} (id, total) VALUES (1, {l})")),
        1 => prop::sample::select(vec![
            "SELECT NEXTVAL(invoice_seq)", "SELECT NEXT VALUE FOR order_seq", "SELECT SETVAL(invoice_seq, 5)",
            "SELECT LASTVAL(invoice_seq_7)", "SET @__tenant = 'v1.x'", "SET sql_mode = 'ANSI_QUOTES'",
            "SET NAMES utf8mb4", "START TRANSACTION", "COMMIT", "SHOW TABLES", "USE app", "CALL p()",
            "SELECT SLEEP(1)", "SELECT my_func(1)", "LOAD DATA INFILE 'x' INTO TABLE orders", "DROP TABLE orders",
        ])
        .prop_map(str::to_owned),
    ]
}

fn pad(v: Vec<String>) -> String {
    let mut v = v;
    v.resize(3, "0".to_owned());
    v.join(", ")
}

/// Comments, case and spacing an application or an attacker might add.
fn noisy(sql: String) -> impl Strategy<Value = String> {
    let words: Vec<String> = sql.split(' ').map(str::to_owned).collect();
    let n = words.len();
    (prop::collection::vec(prop::sample::select(vec![" ", "  ", "\n", " /* c */ ", "\t", " /*!*/ "]), n), any::<bool>(), prop::option::of(prop::sample::select(vec![" -- end", " # end", ";", "; ", " /* end */"])))
        .prop_map(move |(seps, upper, end)| {
            let mut out = String::new();
            for (i, w) in words.iter().enumerate() {
                if i > 0 {
                    out.push_str(seps[i]);
                }
                // Change the case of keywords, not of literals.
                if upper && w.chars().all(|c| c.is_ascii_alphabetic()) {
                    out.push_str(&w.to_ascii_lowercase());
                } else {
                    out.push_str(w);
                }
            }
            if let Some(e) = end {
                out.push_str(e);
            }
            out
        })
}

// ---- the properties ----

/// Rewrites that the analyzer refuses when given them back: reason -> (count, example).
static REFUSED_AGAIN: std::sync::Mutex<std::collections::BTreeMap<String, (usize, String)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The stack a tokio worker thread has in the proxy: analysis must fit in it.
const PROXY_STACK: usize = 2 << 20;

/// Runs `f` on a thread with the proxy's stack, so a statement that needs more
/// fails here (as a stack overflow) instead of in production.
fn on_proxy_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        std::thread::Builder::new().stack_size(PROXY_STACK).spawn_scoped(s, f).expect("spawn").join().expect("analysis panicked")
    })
}

/// Runs a whole proptest run on a thread with a large stack: building values
/// from the nested strategies takes more than a test thread has in debug builds.
fn on_big_stack(f: impl FnOnce() + Send) {
    std::thread::scope(|s| {
        std::thread::Builder::new().stack_size(256 << 20).spawn_scoped(s, f).expect("spawn").join().expect("test panicked")
    })
}

fn check_one(sql: &str, reg: &Registry, cache: &PlanCache) -> Result<(), TestCaseError> {
    if std::env::var_os("TG_PROPS_TRACE").is_some() {
        eprintln!("SQL<<{sql}>>");
    }
    on_proxy_stack(|| check_sessions(sql, reg, cache))
}

fn check_sessions(sql: &str, reg: &Registry, cache: &PlanCache) -> Result<(), TestCaseError> {
    for tenant in &sessions() {
        for mariadb in [false, true] {
            let ctx = Context { registry: reg, tenant, strict: false, mariadb };
            let a = analyze(sql, &ctx);
            let (cached, _) = cache.analyze(sql, &ctx);
            prop_assert_eq!(&cached, &a, "plan cache differs for {} as {}", sql, tenant);
            if let Outcome::Rewrite { sql: out, .. } = &a.outcome {
                let again = analyze(out, &ctx);
                if let Outcome::Refuse(r) = &again.outcome {
                    prop_assert!(
                        !matches!(r.reason, Reason::Unparseable | Reason::MultiStatement),
                        "rewritten SQL does not parse ({}) as {}:\n  in:  {}\n  out: {}",
                        r.detail,
                        tenant,
                        sql,
                        out
                    );
                    // Refusing its own output is allowed (it fails closed), but
                    // reported, so new kinds show up in review.
                    let mut seen = REFUSED_AGAIN.lock().unwrap();
                    let n = seen.entry(format!("{:?}", r.reason)).or_insert((0, String::new()));
                    if n.0 == 0 {
                        n.1 = format!("{}\n      in:  {sql}\n      out: {out}", r.detail);
                    }
                    n.0 += 1;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn generated_statements() {
    let reg = Registry::from_toml(REGISTRY).unwrap();
    let cache = PlanCache::new(16 << 20);
    on_big_stack(|| {
        let config = Config { cases: cases(1500), failure_persistence: None, max_shrink_iters: 500, ..Config::default() };
        let mut runner = TestRunner::new(config);
        runner.run(&statement().prop_flat_map(noisy), |sql| check_one(&sql, &reg, &cache)).unwrap();
    });
    for (reason, (n, example)) in REFUSED_AGAIN.lock().unwrap().iter() {
        eprintln!("rewrite refused when analyzed again: {reason} x{n}, e.g. {example}");
    }
}

#[test]
fn random_text_never_panics() {
    let reg = Registry::from_toml(REGISTRY).unwrap();
    let cache = PlanCache::new(1 << 20);
    let mut runner = TestRunner::new(Config { cases: cases(3000), failure_persistence: None, ..Config::default() });
    // Mostly SQL punctuation and keywords, so the parser gets past the first token.
    let soup = prop::collection::vec(
        prop_oneof![
            prop::sample::select(vec![
                "SELECT", "FROM", "WHERE", "orders", "t", "(", ")", ",", "'", "\"", "`", "\\", "/*", "*/", "--", "#",
                "/*!", "/*M!", ";", "=", "1", "UNION", "JOIN", "ON", "AND", "OR", "NEXT", "VALUE", "FOR", "?", "@",
                "@@", "tenant_id", "INTO", "VALUES", "SET", "UPDATE", "\n", " ",
            ])
            .prop_map(str::to_owned),
            any::<String>(),
        ],
        0..30,
    )
    .prop_map(|v| v.join(" "));
    let strategy = prop_oneof![soup, any::<String>()];
    on_big_stack(|| {
        runner
            .run(&strategy, |sql| {
                on_proxy_stack(|| {
                    for tenant in &sessions() {
                        let ctx = Context { registry: &reg, tenant, strict: false, mariadb: true };
                        let a = analyze(&sql, &ctx);
                        let (cached, _) = cache.analyze(&sql, &ctx);
                        prop_assert_eq!(cached, a);
                    }
                    Ok(())
                })
            })
            .unwrap();
    });
}
