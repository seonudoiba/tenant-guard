//! The running proxy: accepts application connections, binds them to a tenant,
//! runs every statement through the rewriter and relays results.

mod conn;
mod session;

pub use conn::Conn;
#[cfg(unix)]
pub use conn::UnixSocket;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU32, Ordering};

use tg_observe::{AuditLog, Counters};
use tg_policy::{Mode, Registry, TokenKeys};
use tg_protocol::PacketStream;
use tg_protocol::auth::{CACHING_SHA2, NATIVE, ServerRsaKey};
use tg_protocol::handshake::{ClientTls, Credentials, ServerHandshake, UserStore};
use tg_protocol::tls::{BackendTls, Stream};
use tg_sql::PlanCache;
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

/// Everything a session needs, shared by all connections.
pub struct ProxyConfig {
    pub backend_addr: String,
    pub backend_user: String,
    pub backend_password: String,
    /// Database used when the client does not name one.
    pub default_database: Option<String>,
    pub mode: Mode,
    pub registry: Registry,
    pub keys: TokenKeys,
    pub users: Users,
    /// Logins pinned to a tenant (user-mapping binding), by login name.
    pub pinned: HashMap<String, tg_policy::Binding>,
    pub max_packet: usize,
    /// Plan cache size in bytes; 0 disables the cache.
    pub plan_cache_bytes: u64,
    /// TLS for application connections.
    pub client_tls: Option<ClientTls>,
    /// TLS to the database.
    pub backend_tls: BackendTls,
}

/// Frontend users, their password hashes, and the caching_sha2_password cache.
#[derive(Debug, Default)]
pub struct Users {
    users: HashMap<String, Credentials>,
    /// SHA256(SHA256(pw)) for salted users after a full authentication, so later
    /// logins take the fast path. Cleared when the process restarts.
    cache: Mutex<HashMap<String, [u8; 32]>>,
    rsa: Option<ServerRsaKey>,
}

impl Users {
    pub fn new(users: HashMap<String, Credentials>, rsa: Option<ServerRsaKey>) -> Self {
        Users { users, cache: Mutex::default(), rsa }
    }
}

impl UserStore for Users {
    fn credentials(&self, user: &str) -> Option<Credentials> {
        self.users.get(user).cloned()
    }

    /// caching_sha2_password once any user has a hash for it, as MySQL 8 does;
    /// users with only a native hash are switched to it.
    fn greeting_plugin(&self) -> &'static str {
        if self.users.values().any(|c| c.caching_sha2.is_some()) { CACHING_SHA2 } else { NATIVE }
    }

    fn cached_digest(&self, user: &str) -> Option<[u8; 32]> {
        self.cache.lock().ok()?.get(user).copied()
    }

    fn remember_digest(&self, user: &str, digest: [u8; 32]) {
        // Only for configured users, so the cache cannot grow past them.
        if self.users.contains_key(user) {
            if let Ok(mut c) = self.cache.lock() {
                c.insert(user.to_owned(), digest);
            }
        }
    }

    fn rsa_key(&self) -> Option<&ServerRsaKey> {
        self.rsa.as_ref()
    }
}

pub struct Shared {
    pub cfg: ProxyConfig,
    pub audit: AuditLog,
    pub counters: Counters,
    pub plan_cache: PlanCache,
    next_conn: AtomicU32,
    /// From the backend's greeting, read at startup.
    backend_caps: u32,
    server_version: String,
}

impl Shared {
    /// Connects to the backend once to learn its version and capabilities.
    pub async fn new(cfg: ProxyConfig, audit: AuditLog) -> Result<Self, ProxyError> {
        let stream = TcpStream::connect(&cfg.backend_addr)
            .await
            .map_err(|source| ProxyError::Backend { addr: cfg.backend_addr.clone(), source })?;
        let mut io = PacketStream::new(Stream::Plain(stream), cfg.max_packet);
        let greeting = io.read().await?;
        let hs = ServerHandshake::parse(&greeting.payload)?;
        info!(
            backend = %cfg.backend_addr,
            version = %hs.server_version,
            backend_offers_tls = hs.capabilities & tg_protocol::consts::cap::SSL != 0,
            backend_tls = ?cfg.backend_tls.mode,
            client_tls = cfg.client_tls.as_ref().map_or("off", |t| if t.required { "required" } else { "optional" }),
            "backend reachable"
        );
        let plan_cache = PlanCache::new(cfg.plan_cache_bytes);
        Ok(Shared {
            plan_cache,
            server_version: format!("{}-tenant-guard", hs.server_version),
            backend_caps: hs.capabilities,
            cfg,
            audit,
            counters: Counters::default(),
            next_conn: AtomicU32::new(1),
        })
    }
}

impl Shared {
    /// Prometheus text for `/metrics`.
    pub fn metrics(&self) -> String {
        let s = &self.plan_cache.stats;
        let g = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
        let mut out = self.counters.prometheus();
        out.push_str(&format!(
            "# HELP tg_plan_cache_lookups_total Plan cache lookups by result.\n# TYPE tg_plan_cache_lookups_total counter\n\
             tg_plan_cache_lookups_total{{result=\"hit\"}} {}\n\
             tg_plan_cache_lookups_total{{result=\"miss\"}} {}\n\
             tg_plan_cache_lookups_total{{result=\"uncacheable\"}} {}\n\
             tg_plan_cache_lookups_total{{result=\"bypass\"}} {}\n\
             # HELP tg_plan_cache_entries Statement shapes in the plan cache.\n# TYPE tg_plan_cache_entries gauge\n\
             tg_plan_cache_entries {}\n",
            g(&s.hits),
            g(&s.misses),
            g(&s.uncacheable),
            g(&s.bypass),
            self.plan_cache.entries()
        ));
        out
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("backend {addr}: {source}")]
    Backend { addr: String, source: std::io::Error },
    #[error(transparent)]
    Protocol(#[from] tg_protocol::ProtocolError),
    #[error("the backend session has NO_BACKSLASH_ESCAPES in sql_mode; tenant-guard cannot parse SQL safely")]
    NoBackslashEscapes,
    #[error("the backend session's sql_mode has {0}, which changes how SQL is read; tenant-guard cannot parse SQL safely")]
    LexicalSqlMode(&'static str),
}

/// Accepts TCP connections until the listener fails.
pub async fn serve(listener: TcpListener, shared: Arc<Shared>) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        spawn_session(Conn::Tcp(stream), peer.to_string(), &shared);
    }
}

/// Accepts connections on a Unix socket until it fails. They count as a secure
/// transport, as in MySQL: TLS is not required and passwords may come in clear.
#[cfg(unix)]
pub async fn serve_unix(socket: &UnixSocket, shared: Arc<Shared>) -> std::io::Result<()> {
    let peer = format!("unix:{}", socket.path().display());
    loop {
        let stream = socket.accept().await?;
        spawn_session(Conn::Unix(stream), peer.clone(), &shared);
    }
}

fn spawn_session(conn: Conn, peer: String, shared: &Arc<Shared>) {
    let shared = shared.clone();
    let conn_id = shared.next_conn.fetch_add(1, Ordering::Relaxed);
    tokio::spawn(async move {
        Counters::inc(&shared.counters.connections_total);
        Counters::inc(&shared.counters.connections_active);
        if let Err(e) = session::run(conn, conn_id, &shared).await {
            warn!(conn = conn_id, %peer, error = %e, "session ended with an error");
        }
        Counters::dec(&shared.counters.connections_active);
    });
}
