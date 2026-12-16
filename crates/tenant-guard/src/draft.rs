//! `tenant-guard registry draft`: read `information_schema` and print a draft
//! registry.

use std::path::Path;

use anyhow::{Context as _, bail};
use tg_policy::draft::{ForeignKey, SchemaFacts, TableInfo, classify, render};
use tg_protocol::PacketStream;
use tg_protocol::client::{Row, query, quote};
use tg_protocol::consts::{UTF8MB4_GENERAL_CI, cap};
use tg_protocol::handshake::{BackendLogin, connect_backend};
use tg_protocol::tls::{BackendTls, Stream};
use tokio::net::TcpStream;

pub struct DraftArgs {
    pub addr: String,
    pub user: String,
    pub password: String,
    pub databases: Vec<String>,
    pub column: String,
    pub out: Option<std::path::PathBuf>,
    pub force: bool,
    pub tls: BackendTls,
}

/// The most tenants the draft reads to list missing per-tenant sequences.
const MAX_TENANTS: usize = 100_000;

fn text(row: &Row, i: usize) -> String {
    row.get(i).cloned().flatten().unwrap_or_default()
}

pub async fn run(a: DraftArgs) -> anyhow::Result<()> {
    if a.databases.is_empty() {
        bail!("name at least one database with --database (or [tenancy] databases in the config)");
    }
    if let Some(out) = &a.out {
        if out.exists() && !a.force {
            bail!("{} exists; use --force to overwrite it", out.display());
        }
    }
    let stream = TcpStream::connect(&a.addr).await.with_context(|| format!("connecting to {}", a.addr))?;
    let mut io = PacketStream::new(Stream::Plain(stream), 64 << 20);
    let login = BackendLogin {
        user: &a.user,
        password: &a.password,
        database: None,
        capabilities: cap::OFFERED,
        charset: UTF8MB4_GENERAL_CI,
        attrs: vec![("_client_name".into(), "tenant-guard-draft".into())],
        tls: Some(&a.tls),
    };
    let info = connect_backend(&mut io, &login).await.context("logging in")?;
    let caps = info.capabilities;
    let schemas = a.databases.iter().map(|d| quote(d)).collect::<Vec<_>>().join(", ");

    let tables = query(
        &mut io,
        caps,
        &format!(
            "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA IN ({schemas}) ORDER BY TABLE_SCHEMA, TABLE_NAME"
        ),
    )
    .await
    .context("reading information_schema.TABLES")?;
    if tables.is_empty() {
        bail!("no tables found in {schemas}; check the names and that {} can see them", a.user);
    }
    let columns = query(
        &mut io,
        caps,
        &format!(
            "SELECT TABLE_SCHEMA, TABLE_NAME, DATA_TYPE FROM information_schema.COLUMNS \
             WHERE TABLE_SCHEMA IN ({schemas}) AND COLUMN_NAME = {}",
            quote(&a.column)
        ),
    )
    .await
    .context("reading information_schema.COLUMNS")?;
    let fks = query(
        &mut io,
        caps,
        &format!(
            "SELECT TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, \
             REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE \
             WHERE TABLE_SCHEMA IN ({schemas}) AND REFERENCED_TABLE_NAME IS NOT NULL \
             ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION"
        ),
    )
    .await
    .context("reading information_schema.KEY_COLUMN_USAGE")?;

    let facts = SchemaFacts {
        tables: tables
            .iter()
            .filter(|r| text(r, 2) != "SEQUENCE")
            .map(|r| TableInfo { schema: text(r, 0), name: text(r, 1), is_view: text(r, 2) == "VIEW" })
            .collect(),
        // MariaDB lists sequences in information_schema.TABLES as TABLE_TYPE SEQUENCE.
        sequences: tables.iter().filter(|r| text(r, 2) == "SEQUENCE").map(|r| (text(r, 0), text(r, 1))).collect(),
        tenant_columns: columns.iter().map(|r| (text(r, 0), text(r, 1), text(r, 2))).collect(),
        foreign_keys: fks
            .iter()
            .map(|r| ForeignKey {
                schema: text(r, 0),
                table: text(r, 1),
                constraint: text(r, 2),
                column: text(r, 3),
                ref_schema: text(r, 4),
                ref_table: text(r, 5),
                ref_column: text(r, 6),
            })
            .collect(),
    };
    let mut draft = classify(&facts, &a.column, &a.databases);
    // To list the tenants that have no sequence of a per-tenant family yet.
    if let (false, Some((schema, table, key))) = (draft.tenant_sequences.is_empty(), &draft.root_source) {
        let ident = |s: &str| format!("`{}`", s.replace('`', "``"));
        let rows = query(
            &mut io,
            caps,
            &format!(
                "SELECT {} FROM {}.{} LIMIT {}",
                ident(key),
                ident(schema),
                ident(table),
                MAX_TENANTS + 1
            ),
        )
        .await
        .with_context(|| format!("reading tenant ids from {schema}.{table}"))?;
        if rows.len() <= MAX_TENANTS {
            let mut ids: Vec<String> = rows.iter().map(|r| text(r, 0)).collect();
            tg_policy::draft::sort_ids(&mut ids);
            draft.note_tenants(&ids);
        } else {
            eprintln!("{schema}.{table} has over {MAX_TENANTS} rows; not listing missing per-tenant sequences");
        }
    }
    let _ = io.write_flush(0, &[tg_protocol::consts::com::QUIT]).await;
    let source = format!("{} ({})", a.addr, a.databases.join(", "));
    let out = render(&draft, &source);

    match &a.out {
        Some(path) => {
            std::fs::write(path, &out).with_context(|| format!("writing {}", path.display()))?;
            eprintln!(
                "wrote {}: {} tenant, {} derived, {} unclassified table(s){}",
                path.display(),
                draft.tenant.len() + draft.views_as_tenant.len(),
                draft.derived.len(),
                draft.unclassified.len(),
                if draft.root.is_some() { ", root found" } else { ", no root found" }
            );
        }
        None => print!("{out}"),
    }
    Ok(())
}

/// Reads a password from a file (trimmed).
pub fn read_password_file(p: &Path) -> anyhow::Result<String> {
    let raw = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    Ok(raw.trim().to_owned())
}
