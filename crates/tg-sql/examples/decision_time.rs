//! Time the decision for typical statements: a full analysis (parse, rewrite,
//! print) against a plan cache hit. Literals change on every call, as they do
//! in real traffic.
//!
//!     cargo run --release -p tg-sql --example decision_time

use std::time::Instant;

use tg_policy::{Registry, Tenant, TenantId};
use tg_sql::{CacheResult, Context, PlanCache, analyze};

const REGISTRY: &str = r#"
[tenancy]
default_column = "tenant_id"
databases = ["app"]
[tables]
tenant = ["orders", "customers", "invoices"]
global = ["countries"]
[tables.column_overrides]
customers = "org_id"
[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
"#;

/// `{}` is replaced with a different number on each call.
const CASES: &[(&str, &str)] = &[
    ("point select", "SELECT id, total FROM orders WHERE id = {}"),
    ("prepared select", "SELECT id, total FROM orders WHERE id = ?"),
    (
        "join + IN list",
        "SELECT o.id, c.name, o.total FROM orders o JOIN customers c ON c.id = o.customer_id \
         WHERE o.paid = 0 AND o.country IN ('NG', 'GH') AND o.total > {} ORDER BY o.id DESC LIMIT 20",
    ),
    ("derived table", "SELECT l.id, l.qty FROM order_lines l WHERE l.order_id = {} AND l.qty > 1"),
    (
        "subquery + aggregate",
        "SELECT c.id, (SELECT COUNT(*) FROM orders o WHERE o.customer_id = c.id AND o.total > {}) AS n \
         FROM customers c WHERE c.vip = 1",
    ),
    ("insert", "INSERT INTO invoices (order_id, amount) VALUES ({}, 19.99)"),
    ("update", "UPDATE orders SET paid = 1, total = total + {} WHERE id = 5"),
    ("global table", "SELECT name FROM countries WHERE code = 'N{}'"),
];

const N: usize = 20_000;

fn percentile(sorted: &[u64], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i] as f64 / 1000.0
}

fn main() {
    let reg = Registry::from_toml(REGISTRY).expect("registry");
    let tenant = Tenant::One(TenantId::Int(42));
    let ctx = Context { registry: &reg, tenant: &tenant, strict: false, mariadb: false };

    println!("{N} calls each, times in microseconds\n");
    println!("{:<22} {:>9} {:>9} {:>9} {:>9}  {:>7}", "statement", "full p50", "full p99", "hit p50", "hit p99", "speedup");
    for (name, template) in CASES {
        let sqls: Vec<String> = (0..1000).map(|i| template.replace("{}", &(i + 1).to_string())).collect();
        let cache = PlanCache::new(64 << 20);
        // Warm up, and fill the cache.
        for s in sqls.iter().take(200) {
            std::hint::black_box(analyze(s, &ctx));
            let (_, r) = cache.analyze(s, &ctx);
            std::hint::black_box(r);
        }
        let (_, how) = cache.analyze(&sqls[1], &ctx);
        assert_eq!(how, CacheResult::Hit, "{name} is not cached");

        let mut full = Vec::with_capacity(N);
        let mut hit = Vec::with_capacity(N);
        for i in 0..N {
            let s = &sqls[i % sqls.len()];
            let t = Instant::now();
            std::hint::black_box(analyze(s, &ctx));
            full.push(t.elapsed().as_nanos() as u64);
            let t = Instant::now();
            std::hint::black_box(cache.analyze(s, &ctx));
            hit.push(t.elapsed().as_nanos() as u64);
        }
        full.sort_unstable();
        hit.sort_unstable();
        println!(
            "{:<22} {:>9.1} {:>9.1} {:>9.1} {:>9.1}  {:>6.1}x",
            name,
            percentile(&full, 0.5),
            percentile(&full, 0.99),
            percentile(&hit, 0.5),
            percentile(&hit, 0.99),
            percentile(&full, 0.5) / percentile(&hit, 0.5),
        );
    }
}
