//! Snapshot tests of the rewriter. Each snapshot lists statements and what the
//! rewriter does with them, so a change in behaviour shows up as a reviewable diff.

use tg_policy::{Registry, Tenant, TenantId};
use tg_sql::{Context, Outcome, analyze};

const REGISTRY: &str = r#"
[tenancy]
default_column = "tenant_id"
databases = ["app"]

[tables]
tenant = ["orders", "customers", "invoices", "app.audit_events"]
global = ["countries", "plans"]
shared = ["sessions", "jobs"]
deny = ["platform_users"]
sequences = ["order_seq", "app.invoice_seq"]
tenant_sequences = ["counter_seq", "app.ticket_seq"]

[tables.column_overrides]
customers = "org_id"

[tables.root]
table = "tenants"
protected_columns = ["plan_id", "status"]

[[tables.derived]]
table = "order_lines"
parent = "orders"
foreign_key = "order_id"

[[tables.derived]]
table = "line_notes"
parent = "order_lines"
foreign_key = "line_id"
"#;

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

fn registry() -> Registry {
    Registry::from_toml(REGISTRY).expect("registry")
}

fn run_with(cases: &[&str], tenant: &Tenant, strict: bool) -> String {
    let reg = registry();
    let ctx = Context { registry: &reg, tenant, strict, mariadb: false };
    let mut out = String::new();
    for sql in cases {
        let a = analyze(sql, &ctx);
        let result = match a.outcome {
            Outcome::Pass => "PASS".to_owned(),
            Outcome::Bind { token } => format!("BIND {token}"),
            Outcome::Rewrite { sql, param_checks, parent_checks } => rewrite_text(&sql, &param_checks, &parent_checks),
            Outcome::Refuse(r) => format!("REFUSE {}: {}", r.reason.code(), r.detail),
        };
        out.push_str(&format!("{sql}\n  => {result}\n\n"));
    }
    out
}

fn run(cases: &[&str]) -> String {
    run_with(cases, &Tenant::One(TenantId::Int(42)), false)
}

#[test]
fn select_basic() {
    insta::assert_snapshot!(run(&[
        "SELECT * FROM invoices WHERE status = 'unpaid'",
        "SELECT * FROM orders",
        "SELECT * FROM orders o WHERE o.id = 7 OR o.id = 8",
        "SELECT * FROM app.orders",
        "SELECT * FROM `Orders` AS `O`",
        "SELECT name FROM customers",
        "SELECT 1",
        "SELECT 1 FROM DUAL",
        "SELECT @@version",
        "SELECT * FROM countries",
        "SELECT * FROM sessions WHERE id = 'abc'",
        "SELECT * FROM tenants",
        "SELECT * FROM orders WHERE total > 10 ORDER BY id LIMIT 5",
    ]));
}

#[test]
fn select_joins() {
    insta::assert_snapshot!(run(&[
        "SELECT * FROM orders o JOIN customers c ON c.id = o.customer_id",
        "SELECT * FROM orders o, customers c WHERE c.id = o.customer_id",
        "SELECT * FROM orders o LEFT JOIN customers c ON c.id = o.customer_id",
        "SELECT * FROM orders o RIGHT JOIN customers c ON c.id = o.customer_id",
        "SELECT * FROM orders o LEFT JOIN customers c USING (customer_id)",
        "SELECT * FROM orders o JOIN countries k ON k.code = o.country",
        "SELECT * FROM orders o LEFT JOIN (customers c JOIN invoices i ON i.customer_id = c.id) ON c.id = o.customer_id",
        "SELECT * FROM orders o NATURAL JOIN customers",
        "SELECT * FROM orders a LEFT JOIN orders b ON b.parent_id = a.id LEFT JOIN orders c ON c.parent_id = b.id",
    ]));
}

#[test]
fn select_nested() {
    insta::assert_snapshot!(run(&[
        "SELECT * FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE vip = 1)",
        "SELECT * FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id)",
        "SELECT (SELECT COUNT(*) FROM orders) AS n",
        "SELECT * FROM (SELECT * FROM orders) AS t",
        "WITH recent AS (SELECT * FROM orders WHERE created > '2026-01-01') SELECT * FROM recent",
        "WITH a AS (SELECT * FROM orders), b AS (SELECT * FROM a) SELECT * FROM b",
        "WITH RECURSIVE tree AS (SELECT id, parent_id FROM orders WHERE parent_id IS NULL UNION ALL SELECT o.id, o.parent_id FROM orders o JOIN tree t ON o.parent_id = t.id) SELECT * FROM tree",
        "WITH orders AS (SELECT 1) SELECT * FROM orders",
        "SELECT id FROM orders UNION SELECT id FROM invoices",
        "SELECT * FROM orders ORDER BY (SELECT MAX(id) FROM invoices)",
    ]));
}

#[test]
fn select_derived_tables() {
    insta::assert_snapshot!(run(&[
        "SELECT * FROM order_lines WHERE qty > 1",
        "SELECT * FROM line_notes n",
        "SELECT * FROM orders o JOIN order_lines l ON l.order_id = o.id",
    ]));
}

#[test]
fn refusals() {
    insta::assert_snapshot!(run(&[
        "SELECT * FROM platform_users",
        "SELECT * FROM orders o JOIN platform_users p ON p.id = o.user_id",
        "SELECT * FROM unknown_table",
        "SELECT * FROM other_db.orders",
        "SELECT * FROM information_schema.tables",
        "SELECT * FROM orders; SELECT * FROM invoices",
        "SELEC * FROM orders",
        "DROP TABLE orders",
        "TRUNCATE orders",
        "CREATE TABLE x (id INT)",
        "GRANT ALL ON *.* TO 'x'",
        "CALL do_things()",
        "SET GLOBAL max_connections = 10",
        "SELECT * FROM orders INTO OUTFILE '/tmp/x'",
        "USE other_db",
        "LOCK TABLES orders WRITE",
        "SELECT my_func(1)",
        "SELECT app.leak() FROM orders",
        "SELECT LOAD_FILE('/etc/passwd')",
        "SELECT COUNT(*), CONCAT(name, '!'), DATE_FORMAT(NOW(), '%Y') FROM customers",
    ]));
}

#[test]
fn insert() {
    insta::assert_snapshot!(run(&[
        "INSERT INTO customers (name) VALUES ('Ada')",
        "INSERT INTO orders (id, total) VALUES (1, 10), (2, 20)",
        "INSERT INTO orders (id, tenant_id) VALUES (1, 42)",
        "INSERT INTO orders (id, tenant_id) VALUES (1, 9)",
        "INSERT INTO orders (id, tenant_id) VALUES (?, ?)",
        "INSERT INTO orders VALUES (1, 42)",
        "INSERT INTO orders SET id = 1, total = 5",
        "INSERT INTO orders SET id = 1, tenant_id = 9",
        "INSERT INTO orders (id, total) SELECT id, total FROM invoices",
        "INSERT INTO orders (id, tenant_id) SELECT id, tenant_id FROM invoices",
        "INSERT INTO orders (id, total) VALUES (7, 0) ON DUPLICATE KEY UPDATE total = total + 1",
        "INSERT INTO orders (id, total) VALUES (7, 0) ON DUPLICATE KEY UPDATE tenant_id = 9",
        "REPLACE INTO orders (id, total) VALUES (7, 0)",
        "INSERT INTO sessions (id, payload) VALUES ('s1', 'x')",
        "INSERT INTO countries (code) VALUES ('NG')",
        "INSERT INTO tenants (name) VALUES ('evil')",
        "INSERT INTO order_lines (order_id, qty) VALUES (7, 1)",
        "INSERT INTO platform_users (name) VALUES ('x')",
    ]));
}

#[test]
fn update_and_delete() {
    insta::assert_snapshot!(run(&[
        "UPDATE orders SET paid = 1 WHERE id = 7",
        "UPDATE orders SET paid = 1",
        "UPDATE orders SET tenant_id = 9 WHERE id = 7",
        "UPDATE orders SET tenant_id = 42 WHERE id = 7",
        "UPDATE orders o JOIN customers c ON c.id = o.customer_id SET o.paid = 1 WHERE c.vip = 1",
        "UPDATE orders o JOIN countries k ON k.code = o.country SET k.name = 'x'",
        "UPDATE orders o JOIN customers c ON c.id = o.customer_id SET paid = 1",
        "UPDATE tenants SET name = 'New name'",
        "UPDATE tenants SET plan_id = 1",
        "UPDATE countries SET name = 'x'",
        "UPDATE order_lines SET qty = 2 WHERE id = 3",
        "UPDATE order_lines SET order_id = 99 WHERE id = 3",
        "UPDATE orders SET total = (SELECT SUM(amount) FROM invoices WHERE invoices.order_id = orders.id)",
        "DELETE FROM orders WHERE id = ?",
        "DELETE FROM orders",
        "DELETE o FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.vip = 0",
        "DELETE FROM o USING orders o JOIN customers c ON c.id = o.customer_id",
        "DELETE FROM tenants WHERE id = 42",
        "DELETE FROM countries",
        "DELETE FROM sessions WHERE id = 'x'",
        "DELETE FROM order_lines WHERE qty = 0",
    ]));
}

#[test]
fn session_statements() {
    insta::assert_snapshot!(run(&[
        "SET @__tenant = 'v1.abc.def'",
        "SET @__TENANT = 'v1.abc.def'",
        "SET @__tenant = CONCAT('a', 'b')",
        "SET @a = 1, @__tenant = 'x'",
        "SET NAMES utf8mb4",
        "SET autocommit = 1",
        "SET SESSION sql_mode = 'STRICT_ALL_TABLES'",
        "SET @n = (SELECT COUNT(*) FROM orders)",
        "START TRANSACTION",
        "COMMIT",
        "ROLLBACK",
        "SHOW VARIABLES LIKE 'max_allowed_packet'",
        "USE app",
        // SET TRANSACTION: sqlparser drops the scope, so it is read from the tokens.
        "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET LOCAL TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
        "set session transaction read only",
        "SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET /* scope */ GLOBAL TRANSACTION READ WRITE",
        "SET /*!GLOBAL*/ TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET @@GLOBAL.transaction_isolation = 'READ-COMMITTED'",
    ]));
}

#[test]
fn platform_sessions() {
    let cases = [
        "SELECT * FROM orders",
        "SELECT * FROM platform_users",
        "UPDATE orders SET paid = 1",
        "DROP TABLE orders",
        // A stored function can write, so *:ro allows only built-in functions.
        "SELECT COUNT(*), MAX(total), NOW() FROM orders",
        "SELECT report_total(id) FROM orders",
        "SELECT app.leak() FROM orders",
        "SELECT * FROM orders WHERE id IN (SELECT archive_row(id) FROM invoices)",
        "SELECT LOAD_FILE('/etc/passwd')",
        // Changing the server's default isolation is a write; this session's is not.
        "SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
    ];
    let mut out = String::from("## *\n\n");
    out.push_str(&run_with(&cases, &Tenant::All, false));
    out.push_str("## *:ro\n\n");
    out.push_str(&run_with(&cases, &Tenant::AllReadOnly, false));
    insta::assert_snapshot!(out);
}

#[test]
fn strict_mode() {
    insta::assert_snapshot!(run_with(
        &[
            "SELECT * FROM orders WHERE tenant_id = 9",
            "SELECT * FROM orders WHERE tenant_id IN (42, 9)",
            "SELECT * FROM orders WHERE tenant_id = 42",
            "SELECT * FROM customers WHERE org_id = '9'",
        ],
        &Tenant::One(TenantId::Int(42)),
        true,
    ));
}

#[test]
fn string_tenant_ids() {
    let reg = REGISTRY.replace("databases = [\"app\"]", "databases = [\"app\"]\nid_type = \"string\"");
    let reg = Registry::from_toml(&reg).expect("registry");
    let tenant = Tenant::One(TenantId::Str("acme'; DROP TABLE x; --".into()));
    let ctx = Context { registry: &reg, tenant: &tenant, strict: false, mariadb: false };
    let a = analyze("SELECT * FROM orders", &ctx);
    insta::assert_debug_snapshot!(a.outcome);
}

#[test]
fn string_escapes_survive_rewriting() {
    // A value ending in a backslash must stay escaped, or MySQL would read the
    // closing quote as part of the string and the rest of the statement
    // (including the tenant predicate) could be pulled into a comment.
    insta::assert_snapshot!(run(&[
        r"SELECT * FROM orders WHERE a = 'x\\' OR b = ') OR 1=1 -- '",
        r"SELECT * FROM orders WHERE a = 'it''s' AND b = 'x\'y' AND c = 'tab\tnl\n'",
        r#"SELECT * FROM orders WHERE a = "dq\\n" AND b = 'é'"#,
        r"INSERT INTO customers (name) VALUES ('back\\slash')",
        "SELECT 1 /*! , (SELECT email FROM platform_users) */",
        "SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM orders",
        "SET sql_mode = 'NO_BACKSLASH_ESCAPES'",
        "SET SESSION sql_mode = 'ANSI'",
        "SET @@sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES')",
        "SET sql_mode = 'STRICT_TRANS_TABLES,NO_ZERO_DATE'",
        "SET @@session.sql_mode = 'ansi_quotes'",
        "SET sql_mode = 'ORACLE'",
        "SET sql_mode = 'STRICT_ALL_TABLES, mssql'",
        "SET SESSION sql_mode = 'POSTGRESQL'",
        "SET sql_mode = 'DB2'",
        "SET sql_mode = 'MAXDB'",
        "SET sql_mode = ORACLE",
        "SET sql_mode = DEFAULT",
        "SET sql_mode = @saved",
        "SET NAMES utf8mb4, sql_mode = 'TRADITIONAL'",
        "SET NAMES utf8mb4, sql_mode = 'TRADITIONAL,NO_BACKSLASH_ESCAPES'",
        // Expressions are allowed: the proxy reads @@SESSION.sql_mode back after
        // they run. Numbers (a bit mask) and placeholders are not.
        "SET  @@SESSION.sql_mode = CONCAT(REPLACE(REPLACE(REPLACE(@@sql_mode, 'STRICT_TRANS_TABLES', ''), 'STRICT_ALL_TABLES', ''), 'TRADITIONAL', ''), ',NO_AUTO_VALUE_ON_ZERO'),  @@SESSION.sql_auto_is_null = 0, @@SESSION.wait_timeout = 2147483",
        "SET sql_mode = 4",
        "SET sql_mode = ?",
        "SET GLOBAL sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES')",
    ]));
}

/// Every statement in the snapshot corpus, then the same statement with every
/// literal changed: the plan cache must always give exactly what a full analysis
/// gives, whether it hits or not.
#[test]
fn plan_cache_agrees_with_full_analysis() {
    use sqlparser::dialect::MySqlDialect;
    use sqlparser::tokenizer::{Token, Tokenizer};
    use tg_sql::{CacheResult, PlanCache};

    let mut corpus = Vec::new();
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/snapshots")).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        let body = text.splitn(3, "---\n").nth(2).unwrap_or_default();
        let mut sql = String::new();
        for line in body.lines() {
            if line.starts_with("  => ") {
                corpus.push(std::mem::take(&mut sql));
            } else if !line.is_empty() || !sql.is_empty() {
                if !sql.is_empty() {
                    sql.push('\n');
                }
                sql.push_str(line);
            }
        }
    }
    assert!(corpus.len() > 100, "corpus too small: {}", corpus.len());

    let mutate = |sql: &str| -> String {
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
    };

    let reg = registry();
    let tenants = [
        Tenant::One(TenantId::Int(42)),
        Tenant::One(TenantId::Int(7)),
        Tenant::One(TenantId::Str("acme".into())),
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
    eprintln!("{} statements, {hits} hits, {} entries", corpus.len(), cache.entries());
}

#[test]
fn tenant_sequences() {
    let reg = registry();
    let cases = [
        "SELECT NEXTVAL(counter_seq)",
        "SELECT NEXT VALUE FOR app.counter_seq, PREVIOUS VALUE FOR Counter_Seq",
        "SELECT NEXTVAL(app.ticket_seq), NEXTVAL(order_seq)",
        "SELECT SETVAL(counter_seq, 100), SETVAL(counter_seq, 5, 1, 0)",
        "INSERT INTO orders (id, total) VALUES (NEXT VALUE FOR counter_seq, 5)",
        "SELECT NEXTVAL(ticket_seq)",
        "SELECT NEXTVAL(counter_seq_7)",
        "SELECT NEXTVAL(`counter_seq_42`)",
        "SELECT NEXTVAL(mysql.counter_seq)",
        "SELECT NEXTVAL(counter_seq, 2)",
        "SELECT * FROM counter_seq",
    ];
    let mut out = String::new();
    for (label, tenant, mariadb) in [
        ("tenant 42, MariaDB", Tenant::One(TenantId::Int(42)), true),
        ("tenant -7, MariaDB", Tenant::One(TenantId::Int(-7)), true),
        ("tenant acme-1, MariaDB", Tenant::One(TenantId::Str("acme-1".into())), true),
        ("tenant o_brien, MariaDB", Tenant::One(TenantId::Str("o_brien".into())), true),
        ("tenant 42, MySQL", Tenant::One(TenantId::Int(42)), false),
        ("*:ro, MariaDB", Tenant::AllReadOnly, true),
        ("*, MariaDB", Tenant::All, true),
    ] {
        out.push_str(&format!("## {label}\n\n"));
        let ctx = Context { registry: &reg, tenant: &tenant, strict: false, mariadb };
        for sql in cases {
            let a = analyze(sql, &ctx);
            let result = match a.outcome {
                Outcome::Pass => "PASS".to_owned(),
                Outcome::Rewrite { sql, .. } => format!("REWRITE {sql}"),
                Outcome::Refuse(r) => format!("REFUSE {}: {}", r.reason.code(), r.detail),
                Outcome::Bind { .. } => "BIND".to_owned(),
            };
            out.push_str(&format!("{sql}\n  => {result}  [tables: {}]\n\n", a.tables.join(", ")));
        }
    }
    // A long string id does not fit in a name.
    let long = Tenant::One(TenantId::Str("x".repeat(60)));
    let ctx = Context { registry: &reg, tenant: &long, strict: false, mariadb: true };
    match analyze("SELECT NEXTVAL(counter_seq)", &ctx).outcome {
        Outcome::Refuse(r) => out.push_str(&format!("## 60-character id\n\n  => REFUSE {}: {}\n", r.reason.code(), r.detail)),
        o => panic!("{o:?}"),
    }
    insta::assert_snapshot!(out);
}

#[test]
fn tenant_sequences_in_the_registry() {
    let base = "[tenancy]\ndatabases = [\"app\"]\n[tables]\n";
    let reg = |t: &str| Registry::from_toml(&format!("{base}{t}"));
    let r = reg("tenant_sequences = [\"app.s1\", \"s2\"]").unwrap();
    assert!(r.is_tenant_sequence(Some("APP"), "S1") && !r.is_tenant_sequence(None, "s1"));
    assert!(r.is_tenant_sequence(None, "s2") && r.is_tenant_sequence(Some("app"), "s2"));
    assert!(!r.is_tenant_sequence(Some("mysql"), "s2") && !r.is_sequence(None, "s2"));
    let err = |t: &str| reg(t).unwrap_err().to_string();
    // A shared sequence may not look like a tenant's own.
    assert!(err("tenant_sequences = [\"inv\"]\nsequences = [\"inv_7\"]").contains("named like a tenant's own"));
    assert!(err("tenant_sequences = [\"app.inv\"]\nsequences = [\"inv_-7\"]").contains("named like a tenant's own"));
    assert!(reg("tenant_sequences = [\"inv\"]\nsequences = [\"inv_all\", \"inv\"]").is_err());
    reg("tenant_sequences = [\"inv\"]\nsequences = [\"inv_all\", \"invx_7\"]").unwrap();
    let text = "[tenancy]\nid_type = \"string\"\ndatabases = [\"app\"]\n[tables]\ntenant_sequences = [\"inv\"]\nsequences = [\"inv_all\"]";
    assert!(Registry::from_toml(text).unwrap_err().to_string().contains("named like a tenant's own"));
    // Names that cannot take a suffix.
    assert!(err("tenant_sequences = [\"in-v\"]").contains("only letters"));
    assert!(err(&format!("tenant_sequences = [\"{}\"]", "s".repeat(44))).contains("longer than 64"));
    reg(&format!("tenant_sequences = [\"{}\"]", "s".repeat(43))).unwrap();
    assert!(err("tenant_sequences = [\"s\", \"S\"]").contains("more than once"));
    assert!(err("tenant_sequences = [\"other.s\"]").contains("not listed in `databases`"));
}

#[test]
fn show_tables() {
    insta::assert_snapshot!(run(&[
        "SHOW TABLES",
        "SHOW FULL TABLES",
        "SHOW TABLES LIKE 'ord%'",
        "SHOW TABLES FROM app",
        "SHOW TABLES IN `app` LIKE 'o%'",
        "SHOW TABLES FROM mysql",
        "SHOW TABLES FROM information_schema",
        "SHOW TABLES WHERE Tables_in_app IN (SELECT name FROM customers)",
        "SHOW TABLES WHERE Tables_in_app = 'orders'",
        "SHOW VARIABLES WHERE Value IN (SELECT name FROM customers)",
        "SHOW COLUMNS FROM orders",
        "SHOW CREATE TABLE orders",
        "SHOW DATABASES",
    ]));
}

#[test]
fn lexical_sql_modes() {
    use tg_sql::lexical_sql_mode;
    // What MariaDB reports after SET sql_mode = 'ORACLE'.
    let oracle = "PIPES_AS_CONCAT,ANSI_QUOTES,IGNORE_SPACE,ORACLE,NO_KEY_OPTIONS,NO_TABLE_OPTIONS,NO_FIELD_OPTIONS";
    assert_eq!(lexical_sql_mode(oracle), Some("ANSI_QUOTES"));
    assert_eq!(lexical_sql_mode("STRICT_TRANS_TABLES,NO_BACKSLASH_ESCAPES"), Some("NO_BACKSLASH_ESCAPES"));
    assert_eq!(lexical_sql_mode("mssql"), Some("MSSQL"));
    // MySQL 8 and MariaDB defaults are fine, and so is PIPES_AS_CONCAT (an
    // operator, not a change in where tokens end).
    assert_eq!(lexical_sql_mode("ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"), None);
    assert_eq!(lexical_sql_mode("STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION"), None);
    assert_eq!(lexical_sql_mode("PIPES_AS_CONCAT"), None);
    assert_eq!(lexical_sql_mode(""), None);
}

#[test]
fn sequences() {
    let reg = registry();
    let cases = [
        "SELECT NEXTVAL(order_seq)",
        "SELECT LASTVAL(order_seq)",
        "SELECT NEXTVAL(app.invoice_seq), nextval(ORDER_SEQ)",
        "SELECT NEXT VALUE FOR order_seq",
        "SELECT PREVIOUS VALUE FOR app.order_seq",
        "INSERT INTO orders (id, total) VALUES (NEXT VALUE FOR order_seq, 5)",
        "UPDATE orders SET id = NEXTVAL(order_seq) WHERE id = 1",
        "SELECT NEXTVAL(other_seq)",
        "SELECT NEXTVAL(invoice_seq)",
        "SELECT NEXTVAL(mysql.order_seq)",
        "SELECT NEXTVAL('order_seq')",
        "SELECT NEXTVAL(order_seq, 2)",
        "SELECT NEXTVAL((SELECT 1))",
        "SELECT SETVAL(order_seq, 1000)",
        "SELECT `NEXTVAL`(order_seq)",
        "SELECT * FROM order_seq",
        "SELECT 'NEXT VALUE FOR order_seq'",
    ];
    let mut out = String::new();
    for (label, tenant, mariadb) in [
        ("tenant 42, MariaDB", Tenant::One(TenantId::Int(42)), true),
        ("tenant 42, MySQL", Tenant::One(TenantId::Int(42)), false),
        ("*:ro, MariaDB", Tenant::AllReadOnly, true),
        ("*, MariaDB", Tenant::All, true),
    ] {
        out.push_str(&format!("## {label}\n\n"));
        let ctx = Context { registry: &reg, tenant: &tenant, strict: false, mariadb };
        for sql in cases {
            let a = analyze(sql, &ctx);
            let result = match a.outcome {
                Outcome::Pass => "PASS".to_owned(),
                Outcome::Rewrite { sql, .. } => format!("REWRITE {sql}"),
                Outcome::Refuse(r) => format!("REFUSE {}: {}", r.reason.code(), r.detail),
                Outcome::Bind { .. } => "BIND".to_owned(),
            };
            out.push_str(&format!("{sql}\n  => {result}  [tables: {}]\n\n", a.tables.join(", ")));
        }
    }
    insta::assert_snapshot!(out);
}

#[test]
fn mysql_only_syntax() {
    insta::assert_snapshot!(run(&[
        // Modifiers go back after the verb (and after an optimizer hint).
        "UPDATE IGNORE orders SET status = 'x' WHERE id = 1",
        "UPDATE LOW_PRIORITY IGNORE orders SET status = 'x'",
        "UPDATE /*+ NO_ICP(orders) */ LOW_PRIORITY orders SET status = 'x'",
        "DELETE LOW_PRIORITY QUICK IGNORE FROM orders WHERE id = 1",
        "DELETE IGNORE o FROM orders o JOIN customers c ON c.id = o.customer_id",
        "UPDATE IGNORE platform_users SET email = 'x'",
        "UPDATE IGNORE tenants SET plan_id = 1",
        // Comma-separated tables become CROSS JOIN; every table is filtered.
        "UPDATE orders o, customers c SET o.status = c.name WHERE c.id = o.customer_id",
        "UPDATE orders o, platform_users p SET o.status = p.email",
        "UPDATE orders, countries SET orders.status = countries.name",
        // LOCK IN SHARE MODE goes back at the end.
        "SELECT * FROM orders WHERE id = 1 LOCK IN SHARE MODE",
        "SELECT * FROM orders WHERE id IN (SELECT order_id FROM order_lines) LOCK IN SHARE MODE;",
        "SELECT * FROM platform_users LOCK IN SHARE MODE",
        "SELECT 'LOCK IN SHARE MODE' FROM orders",
    ]));
}

#[test]
fn show_and_schema_reads() {
    insta::assert_snapshot!(run(&[
        // This session's own diagnostics.
        "SHOW WARNINGS",
        "show warnings limit 5",
        "SHOW WARNINGS LIMIT 2, 5",
        "SHOW COUNT(*) WARNINGS",
        "SHOW ERRORS",
        "SHOW WARNINGS LIMIT (SELECT 1)",
        "SHOW WARNINGS WHERE Level = 'Note'",
        "SHOW PROCESSLIST",
        "SHOW FULL PROCESSLIST",
        "SHOW ENGINE INNODB STATUS",
        "SHOW GRANTS",
        "SHOW BINLOG EVENTS",
        "SHOW STATUS LIKE 'Threads%'",
        // A registry table's columns, keys and definition.
        "SHOW FULL FIELDS FROM orders",
        "SHOW FULL COLUMNS FROM `orders` FROM app LIKE 'id%'",
        "SHOW COLUMNS FROM app.order_lines WHERE Field = 'qty'",
        "SHOW COLUMNS FROM orders WHERE Field IN (SELECT status FROM orders WHERE tenant_id = 7)",
        "SHOW COLUMNS FROM orders WHERE leak(Field)",
        "SHOW COLUMNS FROM platform_users",
        "SHOW COLUMNS FROM other_db.orders",
        "SHOW COLUMNS FROM mysql.user",
        "SHOW COLUMNS FROM unknown_table",
        "SHOW INDEX FROM orders",
        "SHOW KEYS FROM `orders` FROM app",
        "SHOW INDEXES IN app.orders",
        "SHOW EXTENDED INDEX FROM orders",
        "SHOW INDEX FROM platform_users",
        "SHOW INDEX FROM orders WHERE Key_name = 'PRIMARY'",
        "SHOW INDEX FROM orders FROM other_db",
        "SHOW CREATE TABLE orders",
        "SHOW CREATE TABLE app.countries",
        "SHOW CREATE TABLE platform_users",
        "SHOW CREATE VIEW orders",
        "SHOW CREATE PROCEDURE p",
        // SHOW TABLES WHERE without a subquery.
        "SHOW FULL TABLES WHERE table_type = 'BASE TABLE'",
        "SHOW TABLES WHERE Tables_in_app IN (SELECT status FROM orders)",
        "SHOW TABLES WHERE EXISTS (SELECT 1 FROM orders WHERE total > 100)",
        // information_schema views of the schema, unfiltered; nothing else there.
        "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()",
        "SELECT column_name FROM information_schema.statistics WHERE index_name = 'PRIMARY' AND table_schema = database() AND table_name = 'orders'",
        "SELECT table_name FROM (SELECT * FROM information_schema.tables WHERE table_schema = database()) _subquery WHERE _subquery.table_type = 'BASE TABLE' AND _subquery.table_name = 'orders'",
        "SELECT t.TABLE_NAME, o.id FROM information_schema.TABLES t JOIN orders o ON o.status = t.TABLE_NAME",
        "SELECT * FROM information_schema.PROCESSLIST",
        "SELECT * FROM information_schema.innodb_trx",
        "SELECT * FROM information_schema.column_statistics",
        "SELECT * FROM performance_schema.events_statements_history",
        "SELECT * FROM mysql.user",
        "UPDATE information_schema.tables SET table_comment = 'x'",
        "DELETE FROM information_schema.tables",
    ]));
}

#[test]
fn derived_writes() {
    insta::assert_snapshot!(run(&[
        // The foreign key must point to a parent row of the tenant: checked
        // on the backend before the write is sent.
        "INSERT INTO order_lines (order_id, qty) VALUES (7, 1)",
        "INSERT INTO order_lines (order_id, qty) VALUES (7, 1), (8, 2), ('9', 3)",
        "INSERT INTO order_lines (order_id, qty) VALUES (?, ?), (?, 1)",
        "INSERT INTO order_lines SET order_id = 7, qty = 1",
        "INSERT IGNORE INTO order_lines (order_id, qty) VALUES (7, 1)",
        "INSERT INTO line_notes (line_id, body) VALUES (5, 'x')",
        "UPDATE order_lines SET order_id = 99 WHERE id = 3",
        "UPDATE order_lines SET order_id = ?, qty = ? WHERE id = ?",
        "UPDATE order_lines l JOIN orders o ON o.id = l.order_id SET l.order_id = 5 WHERE o.total > 0",
        // What cannot be checked is refused.
        "INSERT INTO order_lines (qty) VALUES (1)",
        "INSERT INTO order_lines VALUES (1, 7, 1)",
        "INSERT INTO order_lines (order_id, qty) VALUES (NULL, 1)",
        "INSERT INTO order_lines (order_id, qty) VALUES (7 + 1, 1)",
        "INSERT INTO order_lines (order_id, qty) VALUES ((SELECT id FROM orders LIMIT 1), 1)",
        "INSERT INTO order_lines (order_id, qty) SELECT id, 1 FROM orders",
        "INSERT INTO order_lines (order_id, qty) VALUES (7, 1) ON DUPLICATE KEY UPDATE qty = 2",
        "REPLACE INTO order_lines (order_id, qty) VALUES (7, 1)",
        "UPDATE order_lines SET order_id = NULL WHERE id = 3",
        "UPDATE order_lines SET order_id = order_id + 1",
        "UPDATE order_lines l JOIN orders o ON o.id = l.order_id SET l.order_id = o.id",
    ]));
}

#[test]
fn parent_check_queries() {
    let reg = registry();
    let tenant = Tenant::One(TenantId::Int(42));
    let ctx = Context { registry: &reg, tenant: &tenant, strict: false, mariadb: false };
    let mut out = String::new();
    for (parent, key, values) in [
        ("orders", "id", vec!["7"]),
        ("orders", "id", vec!["7", "'8'", "9"]),
        // A parent that is itself derived is filtered through its own parent.
        ("order_lines", "id", vec!["5"]),
        ("app.audit_events", "id", vec!["1"]),
    ] {
        let values: Vec<String> = values.into_iter().map(String::from).collect();
        let sql = tg_sql::parent_check_sql(&ctx, parent, key, &values);
        out.push_str(&format!("{parent}.{key} IN ({})\n  => {sql:?}\n\n", values.join(", ")));
    }
    insta::assert_snapshot!(out);
}
