//! The running proxy: accepts application connections, binds them to a tenant,
//! runs every statement through the rewriter and relays results.

mod session;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tg_observe::{AuditLog, Counters};
use tg_policy::{Mode, Registry, TokenKeys};
use tg_protocol::PacketStream;
use tg_protocol::handshake::{ServerHandshake, UserStore};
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
    pub max_packet: usize,
}

/// Frontend users: name → `mysql_native_password` hash (`*HEX`).
#[derive(Debug, Clone, Default)]
pub struct Users(pub HashMap<String, String>);

impl UserStore for Users {
    fn native_hash(&self, user: &str) -> Option<String> {
        self.0.get(user).cloned()
    }
}

pub struct Shared {
    pub cfg: ProxyConfig,
    pub audit: AuditLog,
    pub counters: Counters,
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
        let mut io = PacketStream::new(stream, cfg.max_packet);
        let greeting = io.read().await?;
        let hs = ServerHandshake::parse(&greeting.payload)?;
        info!(backend = %cfg.backend_addr, version = %hs.server_version, "backend reachable");
        Ok(Shared {
            server_version: format!("{}-tenant-guard", hs.server_version),
            backend_caps: hs.capabilities,
            cfg,
            audit,
            counters: Counters::default(),
            next_conn: AtomicU32::new(1),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("backend {addr}: {source}")]
    Backend { addr: String, source: std::io::Error },
    #[error(transparent)]
    Protocol(#[from] tg_protocol::ProtocolError),
}

/// Accepts connections until the listener fails.
pub async fn serve(listener: TcpListener, shared: Arc<Shared>) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        let conn_id = shared.next_conn.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            Counters::inc(&shared.counters.connections_total);
            Counters::inc(&shared.counters.connections_active);
            if let Err(e) = session::run(stream, conn_id, &shared).await {
                warn!(conn = conn_id, %peer, error = %e, "session ended with an error");
            }
            Counters::dec(&shared.counters.connections_active);
        });
    }
}
