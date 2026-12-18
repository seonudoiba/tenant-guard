//! `tenant-guard registry draft`: read `information_schema` and print a draft
//! registry. Also the schema reading shared with `registry check`.

use std::path::Path;

use anyhow::{Context as _, bail};
use tg_policy::draft::{ForeignKey, SchemaFacts, TableInfo, classify, render};
use tg_protocol::PacketStream;
use tg_protocol::client::{Row, query, quote};
use tg_protocol::consts::{UTF8MB4_GENERAL_CI, cap};
use tg_protocol::handshake::{BackendLogin, connect_backend};
use tg_protocol::tls::{BackendTls, Stream};
use tokio::net::TcpStream;

/// How to log in to the database server.
pub struct Login {
    pub addr: String,
    pub user: String,
    pub password: String,
    pub tls: BackendTls,
}

pub struct DraftArgs {
    pub login: Login,
    pub databases: Vec<String>,
    pub column: String,
    pub out: Option<std::path::PathBuf>,
    pub force: bool,
}

/// The most tenants read to list missing per-tenant sequences.
const MAX_TENANTS: usize = 100_000;

fn text(row: &Row, i: usize) -> String {
    row.get(i).cloned().flatten().unwrap_or_default()
}

fn ident(s: &str) -> String {
    format!("`{}`", s.replace('`', "``"))
}

/// A connection to the database server, for reading `information_schema`.
pub struct Conn {
    io: PacketStream<Stream<TcpStream>>,
    caps: u32,
    user: String,
}

impl Conn {
    pub async fn open(login: &Login, client_name: &str) -> anyhow::Result<Self> {
        let stream = TcpStream::connect(&login.addr).await.with_context(|| format!("connecting to {}", login.addr))?;
        let mut io = PacketStream::new(Stream::Plain(stream), 64 << 20);
        let backend_login = BackendLogin {
            user: &login.user,
            password: &login.password,
            database: None,
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            attrs: vec![("_client_name".into(), client_name.into())],
            tls: Some(&login.tls),
        };
        let info = connect_backend(&mut io, &backend_login).await.context("logging in")?;
        Ok(Conn { io, caps: info.capabilities, user: login.user.clone() })
    }

    async fn rows(&mut self, sql: &str, what: &str) -> anyhow::Result<Vec<Row>> {
        query(&mut self.io, self.caps, sql).await.with_context(|| format!("reading {what}"))
    }

    /// Tables, views, sequences, columns and foreign keys of `databases`.
    /// `column` is the tenant column, for `tenant_columns`.
    pub async fn schema(&mut self, databases: &[String], column: &str) -> anyhow::Result<SchemaFacts> {
        let schemas = databases.iter().map(|d| quote(d)).collect::<Vec<_>>().join(", ");
        let tables = self
            .rows(
                &format!(
                    "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES \
                     WHERE TABLE_SCHEMA IN ({schemas}) ORDER BY TABLE_SCHEMA, TABLE_NAME"
                ),
                "information_schema.TABLES",
            )
            .await?;
        if tables.is_empty() {
            bail!("no tables found in {schemas}; check the names and that {} can see them", self.user);
        }
        let columns = self
            .rows(
                &format!(
                    "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS \
                     WHERE TABLE_SCHEMA IN ({schemas}) ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION"
                ),
                "information_schema.COLUMNS",
            )
            .await?;
        let fks = self
            .rows(
                &format!(
                    "SELECT TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, \
                     REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE \
                     WHERE TABLE_SCHEMA IN ({schemas}) AND REFERENCED_TABLE_NAME IS NOT NULL \
                     ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION"
                ),
                "information_schema.KEY_COLUMN_USAGE",
            )
            .await?;
        // MariaDB lists sequences in information_schema.TABLES as TABLE_TYPE SEQUENCE;
        // they also have columns there, which are not table columns.
        let sequences: Vec<(String, String)> =
            tables.iter().filter(|r| text(r, 2) == "SEQUENCE").map(|r| (text(r, 0), text(r, 1))).collect();
        let is_sequence = |s: &str, t: &str| sequences.iter().any(|(a, b)| a == s && b == t);
        let columns: Vec<(String, String, String, String)> = columns
            .iter()
            .map(|r| (text(r, 0), text(r, 1), text(r, 2), text(r, 3)))
            .filter(|(s, t, _, _)| !is_sequence(s, t))
            .collect();
        Ok(SchemaFacts {
            tables: tables
                .iter()
                .filter(|r| text(r, 2) != "SEQUENCE")
                .map(|r| TableInfo { schema: text(r, 0), name: text(r, 1), is_view: text(r, 2) == "VIEW" })
                .collect(),
            tenant_columns: columns
                .iter()
                .filter(|(_, _, c, _)| c.eq_ignore_ascii_case(column))
                .map(|(s, t, _, ty)| (s.clone(), t.clone(), ty.clone()))
                .collect(),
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
            sequences,
            columns,
        })
    }

    /// The keys of the tenants table, sorted; `None` if it has more than
    /// [`MAX_TENANTS`] rows.
    pub async fn tenant_ids(&mut self, schema: &str, table: &str, key: &str) -> anyhow::Result<Option<Vec<String>>> {
        let sql = format!("SELECT {} FROM {}.{} LIMIT {}", ident(key), ident(schema), ident(table), MAX_TENANTS + 1);
        let rows = self.rows(&sql, &format!("tenant ids from {schema}.{table}")).await?;
        if rows.len() > MAX_TENANTS {
            eprintln!("{schema}.{table} has over {MAX_TENANTS} rows; not listing tenants without a per-tenant sequence");
            return Ok(None);
        }
        let mut ids: Vec<String> = rows.iter().map(|r| text(r, 0)).collect();
        tg_policy::draft::sort_ids(&mut ids);
        Ok(Some(ids))
    }

    pub async fn quit(mut self) {
        let _ = self.io.write_flush(0, &[tg_protocol::consts::com::QUIT]).await;
    }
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
    let mut conn = Conn::open(&a.login, "tenant-guard-draft").await?;
    let facts = conn.schema(&a.databases, &a.column).await?;
    let mut draft = classify(&facts, &a.column, &a.databases);
    // To list the tenants that have no sequence of a per-tenant family yet.
    if let (false, Some((schema, table, key))) = (draft.tenant_sequences.is_empty(), &draft.root_source) {
        if let Some(ids) = conn.tenant_ids(schema, table, key).await? {
            draft.note_tenants(&ids);
        }
    }
    conn.quit().await;
    let source = format!("{} ({})", a.login.addr, a.databases.join(", "));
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
