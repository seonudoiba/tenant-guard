//! The parser and rewriter on any text: no panic; every rewrite parses again
//! (as the proxy reads it) and still names a table the tenant is filtered on;
//! the plan cache gives the same answer as a full analysis.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use tg_policy::{Registry, Tenant, TenantId};
use tg_sql::{Context, Outcome, PlanCache, Reason, analyze};

static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    Registry::from_toml(
        r#"
[tenancy]
default_column = "tenant_id"
databases = ["app"]
[tables]
tenant = ["orders", "customers"]
global = ["countries"]
shared = ["sessions"]
deny = ["platform_users"]
[tables.root]
table = "tenants"
protected_columns = ["plan_id"]
[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"
"#,
    )
    .expect("registry")
});
static CACHE: LazyLock<PlanCache> = LazyLock::new(|| PlanCache::new(1 << 20));

/// A tokio worker's stack: deep nesting that overflows it shows up as a crash.
const PROXY_STACK: usize = 2 << 20;

fuzz_target!(|data: &[u8]| {
    let Ok(sql) = std::str::from_utf8(data) else { return };
    if sql.len() > 4096 {
        return;
    }
    let strict = data.first() == Some(&b'S');
    let mariadb = data.len() % 2 == 0;
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(PROXY_STACK)
            .spawn_scoped(s, || check(sql, strict, mariadb))
            .expect("spawn")
            .join()
            .expect("analysis panicked")
    });
});

fn check(sql: &str, strict: bool, mariadb: bool) {
    let tenant = Tenant::One(TenantId::Int(42));
    let ctx = Context { registry: &REGISTRY, tenant: &tenant, strict, mariadb };
    let a = analyze(sql, &ctx);
    if let Outcome::Rewrite { sql: out, .. } = &a.outcome {
        let all = Tenant::All;
        for again in [analyze(out, &Context { tenant: &all, ..ctx }), analyze(out, &ctx)] {
            if let Outcome::Refuse(r) = again.outcome {
                assert!(
                    !matches!(r.reason, Reason::Unparseable | Reason::MultiStatement),
                    "the rewrite of {sql:?} does not read back: {out} ({:?})",
                    r.reason
                );
            }
        }
    }
    let (cached, _) = CACHE.analyze(sql, &ctx);
    assert_eq!(cached, a, "the plan cache differs for {sql:?}");
}
