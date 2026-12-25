//! The running proxy: accepts application connections, binds them to a tenant,
//! runs every statement through the rewriter and relays results.

mod conn;
mod pool;
mod session;

pub use conn::Conn;
pub use pool::PoolConfig;

#[cfg(unix)]
pub use conn::UnixSocket;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use tg_observe::{AuditLog, Counters};
use tg_policy::{Modes, Registry, TokenKeys};
use tg_protocol::PacketStream;
use tg_protocol::auth::{CACHING_SHA2, NATIVE, ServerRsaKey};
use tg_protocol::handshake::{ClientTls, Credentials, ServerHandshake, UserStore};
use tg_protocol::tls::{BackendTls, Stream};
use tg_sql::PlanCache;
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

/// Settings fixed for the life of the process.
pub struct ProxyConfig {
    pub backend_addr: String,
    pub backend_user: String,
    pub backend_password: String,
    /// Database used when the client does not name one.
    pub default_database: Option<String>,
    pub max_packet: usize,
    /// Plan cache size in bytes; 0 disables the cache.
    pub plan_cache_bytes: u64,
    /// TLS to the database.
    pub backend_tls: BackendTls,
    /// Idle backend connections kept for reuse.
    pub pool: PoolConfig,
}

/// When a token's expiry is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExpiryMode {
    /// When it binds; the session then keeps its tenant until it closes or binds again.
    #[default]
    AtBind,
    /// Also before every statement: once the token expires, statements are
    /// refused until the session binds again.
    PerStatement,
}

/// Settings a config reload replaces.
pub struct Policy {
    /// The mode of each database (a default and overrides).
    pub modes: Modes,
    pub registry: Registry,
    pub keys: TokenKeys,
    pub users: Users,
    /// Logins pinned to a tenant (user-mapping binding), by login name.
    pub pinned: HashMap<String, tg_policy::Binding>,
    /// TLS for application connections.
    pub client_tls: Option<ClientTls>,
    pub expiry_mode: ExpiryMode,
    /// Actors expected to bind `*` or `*:ro` (`job:*` matches a prefix). Any
    /// other actor still binds, and is counted and logged. Empty: no check.
    pub platform_actors: Vec<String>,
}

/// Whether `actor` is one of the `[policy] platform_actors` (always, if none are set).
pub fn expected_platform_actor(patterns: &[String], actor: Option<&str>) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let Some(actor) = actor else { return false };
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => actor.starts_with(prefix),
        None => p == actor,
    })
}

/// One generation of the policy, with the plan cache built under it. A session
/// takes one for each command, so a reload never mixes two configs in one
/// decision, and plans made under an old registry are never reused.
pub struct Live {
    pub policy: Policy,
    pub plan_cache: PlanCache,
    /// 1 at startup, then one more for each reload.
    pub generation: u64,
}

/// Frontend users, their password hashes, and the caching_sha2_password cache.
#[derive(Debug, Default)]
pub struct Users {
    users: HashMap<String, Credentials>,
    /// SHA256(SHA256(pw)) for salted users after a full authentication, so later
    /// logins take the fast path. Cleared when the process restarts.
    cache: Mutex<HashMap<String, [u8; 32]>>,
    rsa: Option<Arc<ServerRsaKey>>,
}

impl Users {
    pub fn new(users: HashMap<String, Credentials>, rsa: Option<Arc<ServerRsaKey>>) -> Self {
        Users { users, cache: Mutex::default(), rsa }
    }

    /// The RSA key, kept across reloads (clients may have pinned its public half).
    pub fn rsa(&self) -> Option<Arc<ServerRsaKey>> {
        self.rsa.clone()
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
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
        self.rsa.as_deref()
    }
}

pub struct Shared {
    pub cfg: ProxyConfig,
    pub audit: AuditLog,
    pub counters: Counters,
    live: RwLock<Arc<Live>>,
    reloads_ok: AtomicU64,
    reloads_failed: AtomicU64,
    next_conn: AtomicU32,
    pool: pool::Pool,
    /// From the backend's greeting, read at startup.
    backend_caps: u32,
    server_version: String,
}

impl Shared {
    /// Connects to the backend once to learn its version and capabilities.
    pub async fn new(cfg: ProxyConfig, policy: Policy, audit: AuditLog) -> Result<Self, ProxyError> {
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
            client_tls = policy.client_tls.as_ref().map_or("off", |t| if t.required { "required" } else { "optional" }),
            "backend reachable"
        );
        let plan_cache = PlanCache::new(cfg.plan_cache_bytes);
        Ok(Shared {
            pool: pool::Pool::new(cfg.pool),
            live: RwLock::new(Arc::new(Live { policy, plan_cache, generation: 1 })),
            reloads_ok: AtomicU64::new(0),
            reloads_failed: AtomicU64::new(0),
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
    /// The current policy generation.
    pub fn live(&self) -> Arc<Live> {
        // A poisoned lock still holds a whole Arc: swapping one in cannot panic halfway.
        self.live.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Puts `policy` in force for every command from now on, with an empty plan
    /// cache. Sessions keep their binding; prepared statements are prepared
    /// again on their next execution. Returns the new generation.
    pub fn reload(&self, policy: Policy) -> u64 {
        let mut live = self.live.write().unwrap_or_else(|e| e.into_inner());
        let stats = live.plan_cache.stats.clone();
        let generation = live.generation + 1;
        let plan_cache = PlanCache::with_stats(self.cfg.plan_cache_bytes, stats);
        *live = Arc::new(Live { policy, plan_cache, generation });
        self.reloads_ok.fetch_add(1, Ordering::Relaxed);
        generation
    }

    /// Counts a reload that was refused (the new config did not load).
    pub fn reload_failed(&self) {
        self.reloads_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Prometheus text for `/metrics`.
    pub fn metrics(&self) -> String {
        let live = self.live();
        let s = &live.plan_cache.stats;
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
            live.plan_cache.entries()
        ));
        out.push_str(&format!(
            "# HELP tg_config_reloads_total Config reloads, by result.\n# TYPE tg_config_reloads_total counter\n\
             tg_config_reloads_total{{result=\"ok\"}} {}\n\
             tg_config_reloads_total{{result=\"failed\"}} {}\n\
             # HELP tg_config_generation The config in force: 1 at startup, one more per reload.\n# TYPE tg_config_generation gauge\n\
             tg_config_generation {}\n",
            g(&self.reloads_ok),
            g(&self.reloads_failed),
            live.generation
        ));
        out.push_str(&self.pool.prometheus());
        out
    }

    /// Closes idle backend connections as they pass the pool's idle timeout.
    /// Runs until the process ends; start it once.
    pub fn spawn_pool_reaper(self: &Arc<Self>) {
        if !self.pool.enabled() {
            return;
        }
        let shared = Arc::downgrade(self);
        let every = (self.pool.idle_timeout() / 4).max(std::time::Duration::from_secs(1));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                let Some(shared) = shared.upgrade() else { return };
                for b in shared.pool.take_expired() {
                    pool::close(b).await;
                }
            }
        });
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

#[cfg(test)]
mod platform_actor_tests {
    use super::expected_platform_actor;

    #[test]
    fn patterns() {
        let p = vec!["job:*".to_owned(), "migrate".to_owned()];
        assert!(expected_platform_actor(&p, Some("job:nightly")));
        assert!(expected_platform_actor(&p, Some("migrate")));
        assert!(!expected_platform_actor(&p, Some("migrate:2")));
        assert!(!expected_platform_actor(&p, Some("admin:17")));
        assert!(!expected_platform_actor(&p, None));
        // No list: nothing to compare with.
        assert!(expected_platform_actor(&[], Some("admin:17")));
        assert!(expected_platform_actor(&[], None));
    }
}
