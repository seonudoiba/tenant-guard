//! tenant-guard: row-level tenant isolation for MySQL and MariaDB.

mod admin;
mod check;
mod config;
mod draft;
mod reload;
mod report;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use clap::{Args, Parser, Subcommand};
use tg_observe::AuditLog;
use tg_policy::{Tenant, TenantId, registry::IdType, token};
use tg_proxy::{PoolConfig, ProxyConfig, Shared};
use tokio::net::TcpListener;
use tracing::info;

use crate::config::Config;

#[derive(Parser)]
#[command(name = "tenant-guard", version, about = "Row-level tenant isolation proxy for MySQL")]
struct Cli {
    /// Path to tenant-guard.toml
    #[arg(short, long, global = true, env = "TENANT_GUARD_CONFIG", default_value = "tenant-guard.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy.
    Run,
    /// Load and validate the configuration, then exit.
    CheckConfig,
    /// Ask the running proxy to reload its configuration (through the admin
    /// endpoint; SIGHUP does the same on Unix).
    Reload,
    /// Check that the running proxy answers on its admin endpoint (GET
    /// /healthz); exits non-zero if not. For container health checks.
    Health {
        /// Check readiness instead (GET /readyz): the database answers too.
        #[arg(long)]
        ready: bool,
    },
    /// Signed tenant tokens.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// The table registry.
    Registry {
        #[command(subcommand)]
        command: RegistryCommand,
    },
    /// Audit-log tools.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Print the password hashes for a [[frontend.users]] entry. Reads the
    /// password from standard input, so it stays out of shell history.
    HashPassword {
        /// Print SHA256(SHA256(password)) instead of MySQL's salted hash. Every
        /// login then takes the fast path, but the stored hash has no salt.
        #[arg(long)]
        unsalted: bool,
    },
}

/// How `registry` commands log in to the database server.
#[derive(Args)]
struct LoginArgs {
    /// Server address, e.g. 127.0.0.1:3306.
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    user: Option<String>,
    /// File holding the password.
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// Environment variable holding the password.
    #[arg(long)]
    password_env: Option<String>,
}

#[derive(Subcommand)]
enum RegistryCommand {
    /// Read information_schema and write a draft registry for review.
    ///
    /// Without --host/--user it connects with the [backend] settings of the
    /// config file. The password comes from --password-file, --password-env, or
    /// the config's backend password.
    Draft {
        #[command(flatten)]
        login: LoginArgs,
        /// Database to guard (repeat for several). Defaults to [tenancy] databases.
        #[arg(long = "database")]
        databases: Vec<String>,
        /// The tenant column. Defaults to [tenancy] default_column, then tenant_id.
        #[arg(long)]
        column: Option<String>,
        /// Write to this file instead of standard output.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite --out if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Compare the config's registry with the live schema and report drift.
    ///
    /// Errors are mismatches that break isolation, such as a global or shared
    /// table that has the tenant column; the command then exits with status 1,
    /// so it can run in CI. Logs in like `registry draft`.
    Check {
        #[command(flatten)]
        login: LoginArgs,
        /// Fail on warnings too (stale entries, views read without a filter, ...).
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Summarize audit logs: decisions, refusals grouped by reason and
    /// statement, and the statements that would be rewritten.
    ///
    /// Each refusal group has a stable id. List the ids you have looked at in
    /// an explained file (one id per line, then a note); with --check the
    /// command exits 1 while any refusal group is not in it. Needs no config.
    Report {
        /// Audit log files (JSON lines). Reads standard input without any, or for `-`.
        files: Vec<PathBuf>,
        /// File of refusal group ids that have been looked at.
        #[arg(long)]
        explained: Option<PathBuf>,
        /// How many would-rewrite shapes to list.
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Exit 1 if a refusal group is not in the explained file.
        #[arg(long)]
        check: bool,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Sign a token (for tests, cron jobs and scripts).
    Sign {
        /// Tenant id, `*` (all tenants) or `*:ro` (all tenants, read only).
        #[arg(long)]
        tenant: String,
        /// Who acts, written to the audit log (e.g. `admin:17`).
        #[arg(long)]
        actor: Option<String>,
        /// Lifetime in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
    /// Verify a token and print what it binds.
    Verify { token: String },
}

fn base_dir(config: &Path) -> PathBuf {
    config.parent().map(Path::to_owned).unwrap_or_default()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        // Colours only on a terminal, not in the journal or `docker logs`.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    let cli = Cli::parse();
    let base = base_dir(&cli.config);
    if let Command::Registry { command } = cli.command {
        return registry(command, &cli.config, &base).await;
    }
    if let Command::Audit { command: AuditCommand::Report { files, explained, top, check } } = cli.command {
        return report::run(&report::Options { files, explained, top, check });
    }
    if let Command::HashPassword { unsalted } = cli.command {
        return hash_password(unsalted);
    }
    let cfg = Config::load(&cli.config)?;

    match cli.command {
        Command::CheckConfig => {
            let reg = cfg.registry()?;
            cfg.keys(&base)?;
            reload::policy(&cfg, &base, None)?;
            cfg.backend_password(&base)?;
            let client_tls = cfg.client_tls(&base)?;
            cfg.backend_tls(&base)?;
            let tls = match &client_tls {
                Some(t) if t.required => "required",
                Some(_) => "optional",
                None => "off",
            };
            println!(
                "configuration OK (mode: {}, id type: {:?}, client TLS: {tls}, backend TLS: {:?})",
                cfg.modes(&reg)?.describe(), reg.id_type, cfg.backend.tls.mode
            );
            Ok(())
        }
        Command::Token { command } => {
            let keys = cfg.keys(&base)?;
            let id_type = cfg.registry()?.id_type;
            match command {
                TokenCommand::Sign { tenant, actor, ttl } => {
                    let t = match tenant.as_str() {
                        "*" => Tenant::All,
                        "*:ro" => Tenant::AllReadOnly,
                        s => match id_type {
                            IdType::Int => Tenant::One(TenantId::Int(s.parse().context("tenant id must be an integer")?)),
                            IdType::String => Tenant::One(TenantId::Str(s.to_owned())),
                        },
                    };
                    println!("{}", token::sign(&keys, &t, actor.as_deref(), now() + ttl, None)?);
                    Ok(())
                }
                TokenCommand::Verify { token: t } => {
                    let b = token::verify(&keys, &t, id_type, now())?;
                    println!("tenant: {}\nactor: {}\nexpires: {}", b.tenant, b.actor.as_deref().unwrap_or("-"), b.expiry);
                    Ok(())
                }
            }
        }
        Command::Run => run(cfg, &cli.config, &base).await,
        Command::Reload => reload::request(&cfg).await,
        Command::Health { ready } => {
            let path = if ready { "/readyz" } else { "/healthz" };
            println!("{}", admin::call(&cfg.listen.admin_addr, "GET", path).await?);
            Ok(())
        }
        Command::Registry { .. } | Command::HashPassword { .. } | Command::Audit { .. } => unreachable!("handled above"),
    }
}

fn hash_password(unsalted: bool) -> anyhow::Result<()> {
    use std::io::{BufRead, IsTerminal};
    if std::io::stdin().is_terminal() {
        eprint!("password (input is shown; pipe it in to hide it): ");
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).context("reading the password")?;
    let password = line.strip_suffix('\n').unwrap_or(&line);
    let password = password.strip_suffix('\r').unwrap_or(password);
    if password.is_empty() {
        bail!("empty password");
    }
    let sha2 = if unsalted {
        tg_protocol::auth::caching_sha2_hash(password)
    } else {
        // Our salts are printable, so the stored form fits in a TOML string.
        String::from_utf8(tg_protocol::auth::SaltedSha2::new(password).to_bytes())?
    };
    println!("caching_sha2_hash = \"{sha2}\"");
    println!("password_hash = \"{}\"   # mysql_native_password, for clients without caching_sha2", tg_protocol::auth::native_hash(password));
    Ok(())
}

/// The login for `registry` commands: the options, else the config's [backend].
fn login(a: LoginArgs, cfg: Option<&Config>, base: &Path) -> anyhow::Result<draft::Login> {
    let addr = a.host.or_else(|| cfg.map(|c| c.backend.addr.clone())).context("give --host or a config file with [backend]")?;
    let user = a.user.or_else(|| cfg.map(|c| c.backend.user.clone())).context("give --user or a config file with [backend]")?;
    let password = if let Some(p) = &a.password_file {
        draft::read_password_file(p)?
    } else if let Some(var) = &a.password_env {
        std::env::var(var).with_context(|| format!("environment variable {var}"))?
    } else if let Some(c) = cfg {
        c.backend_password(base)?
    } else {
        bail!("give --password-file or --password-env");
    };
    let default_tls = config::BackendTlsConfig::default();
    let tls_cfg = cfg.map_or(&default_tls, |c| &c.backend.tls);
    let tls = config::backend_tls_from(tls_cfg, &addr, base)?;
    Ok(draft::Login { addr, user, password, tls })
}

async fn registry(command: RegistryCommand, config: &Path, base: &Path) -> anyhow::Result<()> {
    match command {
        RegistryCommand::Draft { login: l, databases, column, out, force } => {
            // The config is optional here: the draft is often written before it exists.
            let cfg = if config.exists() { Some(Config::load(config)?) } else { None };
            let login = login(l, cfg.as_ref(), base)?;
            let databases = if databases.is_empty() {
                cfg.as_ref().map(|c| c.tenancy.databases.clone()).unwrap_or_default()
            } else {
                databases
            };
            let column = column
                .or_else(|| cfg.as_ref().map(|c| c.tenancy.default_column.clone()))
                .unwrap_or_else(|| "tenant_id".to_owned());
            draft::run(draft::DraftArgs { login, databases, column, out, force }).await
        }
        RegistryCommand::Check { login: l, strict } => {
            let cfg = Config::load(config)?;
            let reg = cfg.registry()?;
            let login = login(l, Some(&cfg), base)?;
            if !check::run(&reg, &login, strict).await? {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

async fn run(cfg: Config, path: &Path, base: &Path) -> anyhow::Result<()> {
    let policy = reload::policy(&cfg, base, None)?;
    let backend_password = cfg.backend_password(base)?;
    let audit = match cfg.audit.path.as_str() {
        "-" => AuditLog::stdout(cfg.audit.log_passes).context("starting the audit writer")?,
        p => AuditLog::file(&base.join(p), cfg.audit.log_passes).with_context(|| format!("opening audit log {p}"))?,
    };
    if cfg.limits.max_packet_mb == 0 {
        bail!("limits.max_packet_mb must be at least 1");
    }
    let proxy_cfg = ProxyConfig {
        backend_addr: cfg.backend.addr.clone(),
        backend_user: cfg.backend.user.clone(),
        backend_password,
        default_database: cfg.backend.database.clone(),
        max_packet: cfg.limits.max_packet_mb << 20,
        plan_cache_bytes: cfg.limits.plan_cache_mb << 20,
        backend_tls: cfg.backend_tls(base)?,
        pool: PoolConfig {
            max_idle: cfg.backend.pool_max_idle,
            idle_timeout: std::time::Duration::from_secs(cfg.backend.pool_idle_seconds.max(1)),
        },
    };
    let shared = Arc::new(Shared::new(proxy_cfg, policy, audit).await?);
    shared.spawn_pool_reaper();
    let reloader = Arc::new(reload::Reloader::new(path, base, &cfg, shared.clone()));
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hup = signal(SignalKind::hangup()).context("installing the SIGHUP handler")?;
        let reloader = reloader.clone();
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                // Logged and counted inside.
                let _ = reloader.reload();
            }
        });
    }

    let tcp_addr = cfg.listen.tcp_addr();
    let socket = cfg.listen.unix_socket(base)?;
    let listener = match &tcp_addr {
        Some(a) => Some(TcpListener::bind(a).await.with_context(|| format!("binding {a}"))?),
        None => None,
    };
    #[cfg(unix)]
    let socket = match socket {
        Some((path, mode)) => Some(
            tg_proxy::UnixSocket::bind(&path, mode).with_context(|| format!("binding socket {}", path.display()))?,
        ),
        None => None,
    };
    #[cfg(not(unix))]
    let _ = socket; // unix_socket() refused a socket here
    let admin = TcpListener::bind(&cfg.listen.admin_addr)
        .await
        .with_context(|| format!("binding {}", cfg.listen.admin_addr))?;
    #[cfg(unix)]
    let socket_path = socket.as_ref().map(|s| s.path().display().to_string());
    #[cfg(not(unix))]
    let socket_path: Option<String> = None;
    info!(
        listen = tcp_addr.as_deref().unwrap_or("-"),
        socket = socket_path.as_deref().unwrap_or("-"),
        admin = %cfg.listen.admin_addr,
        mode = %cfg.modes(&cfg.registry()?)?.describe(),
        "tenant-guard started"
    );

    tokio::spawn(admin::serve(admin, shared.clone(), reloader));
    let tcp = async {
        match listener {
            Some(l) => tg_proxy::serve(l, shared.clone()).await.context("TCP listener failed"),
            None => std::future::pending().await,
        }
    };
    #[cfg(unix)]
    let unix = async {
        match &socket {
            Some(s) => tg_proxy::serve_unix(s, shared.clone()).await.context("socket listener failed"),
            None => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let unix = std::future::pending::<anyhow::Result<()>>();
    let result = tokio::select! {
        r = tcp => r,
        r = unix => r,
        () = shutdown_signal() => {
            info!("shutting down");
            Ok(())
        }
    };
    shared.audit.flush();
    // Dropping the socket removes its file.
    #[cfg(unix)]
    drop(socket);
    result
}

/// Ctrl-C, or SIGTERM (what systemd and Docker send) on Unix systems.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
