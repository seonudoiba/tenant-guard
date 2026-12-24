//! Idle backend connections, kept so that a new client session can skip the TCP,
//! TLS and login round trips.
//!
//! A backend connection still belongs to one client session for that session's
//! whole life (transactions, variables and prepared statements live on it). Only
//! when a client leaves cleanly, between commands, does its session reset the
//! connection (`COM_RESET_CONNECTION`: rolls back, drops temporary tables and
//! prepared statements, clears variables and locks), check that the reset left
//! it as a fresh login would be, and hand it here. Anything unexpected closes the
//! connection instead.
//!
//! A connection is reused only by a session that would have logged in the same
//! way: same capability flags (they fix packet formats and, for `FOUND_ROWS`,
//! results), same character set, same current database.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tg_protocol::PacketStream;
use tg_protocol::consts::{cap, com};
use tg_protocol::handshake::BackendInfo;
use tg_protocol::tls::Stream;

use crate::Conn;

pub(crate) type Io = PacketStream<Stream<Conn>>;

/// What a backend login depends on, so what a reused connection must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Key {
    /// The client's capabilities as sent to the backend, without the flags that
    /// only shape the login itself.
    pub caps: u32,
    pub charset: u8,
    pub database: Option<String>,
}

impl Key {
    pub fn new(caps: u32, charset: u8, database: Option<String>) -> Self {
        Key { caps: caps & !(cap::SSL | cap::CONNECT_WITH_DB), charset, database }
    }
}

/// An open, logged-in backend connection.
pub(crate) struct Backend {
    pub io: Io,
    pub info: BackendInfo,
    pub key: Key,
    /// `@@character_set_client`, `@@character_set_results` and
    /// `@@collation_connection` right after login; a reset must restore them.
    pub charset_vars: Vec<Option<String>>,
}

struct Idle {
    backend: Backend,
    since: Instant,
}

/// Pool settings.
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    /// Most idle connections kept; 0 turns the pool off.
    pub max_idle: usize,
    /// An idle connection older than this is closed, well before the server's
    /// `wait_timeout` would close it.
    pub idle_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        PoolConfig { max_idle: 16, idle_timeout: Duration::from_secs(60) }
    }
}

#[derive(Debug, Default)]
pub(crate) struct PoolStats {
    /// Backend connections opened (a login).
    pub opened: AtomicU64,
    /// Sessions that took a pooled connection.
    pub reused: AtomicU64,
    /// Connections given back after a successful reset.
    pub returned: AtomicU64,
    /// Connections closed instead of pooled or reused, by reason.
    pub closed_reset_failed: AtomicU64,
    /// An idle connection that no longer answered, or that the server's
    /// global sql_mode would no longer let log in.
    pub closed_unusable: AtomicU64,
    pub closed_expired: AtomicU64,
    pub closed_full: AtomicU64,
}

pub(crate) struct Pool {
    cfg: PoolConfig,
    idle: Mutex<VecDeque<Idle>>,
    pub stats: PoolStats,
}

impl Pool {
    pub fn new(cfg: PoolConfig) -> Self {
        Pool { cfg, idle: Mutex::default(), stats: PoolStats::default() }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.max_idle > 0
    }

    pub fn idle_timeout(&self) -> Duration {
        self.cfg.idle_timeout
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Idle>> {
        self.idle.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The most recently returned idle connection for `key`, if any. Expired
    /// connections found on the way go into `expired`, for the caller to close.
    pub fn take(&self, key: &Key, expired: &mut Vec<Backend>) -> Option<Backend> {
        let mut idle = self.lock();
        self.expire(&mut idle, expired);
        let i = idle.iter().rposition(|c| c.backend.key == *key)?;
        idle.remove(i).map(|c| c.backend)
    }

    /// Keeps a reset connection. Returns the connections to close: expired ones
    /// and, if the pool is full, the one idle longest.
    pub fn put(&self, backend: Backend) -> Vec<Backend> {
        let mut out = Vec::new();
        if !self.enabled() {
            out.push(backend);
            return out;
        }
        let mut idle = self.lock();
        self.expire(&mut idle, &mut out);
        if idle.len() >= self.cfg.max_idle {
            if let Some(c) = idle.pop_front() {
                self.stats.closed_full.fetch_add(1, Ordering::Relaxed);
                out.push(c.backend);
            }
        }
        idle.push_back(Idle { backend, since: Instant::now() });
        self.stats.returned.fetch_add(1, Ordering::Relaxed);
        out
    }

    /// Removes the connections idle past the timeout (for the reaper).
    pub fn take_expired(&self) -> Vec<Backend> {
        let mut out = Vec::new();
        self.expire(&mut self.lock(), &mut out);
        out
    }

    fn expire(&self, idle: &mut VecDeque<Idle>, out: &mut Vec<Backend>) {
        // Oldest first, so the expired ones are at the front.
        while idle.front().is_some_and(|c| c.since.elapsed() >= self.cfg.idle_timeout) {
            if let Some(c) = idle.pop_front() {
                self.stats.closed_expired.fetch_add(1, Ordering::Relaxed);
                out.push(c.backend);
            }
        }
    }

    pub fn idle_count(&self) -> usize {
        self.lock().len()
    }

    /// Prometheus text.
    pub fn prometheus(&self) -> String {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let s = &self.stats;
        format!(
            "# HELP tg_backend_connections_opened_total Backend connections opened (logins).\n\
             # TYPE tg_backend_connections_opened_total counter\n\
             tg_backend_connections_opened_total {}\n\
             # HELP tg_backend_pool_reused_total Client sessions that took an idle backend connection from the pool.\n\
             # TYPE tg_backend_pool_reused_total counter\n\
             tg_backend_pool_reused_total {}\n\
             # HELP tg_backend_pool_returned_total Backend connections reset and returned to the pool.\n\
             # TYPE tg_backend_pool_returned_total counter\n\
             tg_backend_pool_returned_total {}\n\
             # HELP tg_backend_pool_closed_total Backend connections closed instead of pooled or reused, by reason.\n\
             # TYPE tg_backend_pool_closed_total counter\n\
             tg_backend_pool_closed_total{{reason=\"reset_failed\"}} {}\n\
             tg_backend_pool_closed_total{{reason=\"unusable\"}} {}\n\
             tg_backend_pool_closed_total{{reason=\"expired\"}} {}\n\
             tg_backend_pool_closed_total{{reason=\"full\"}} {}\n\
             # HELP tg_backend_pool_idle Idle backend connections in the pool.\n\
             # TYPE tg_backend_pool_idle gauge\n\
             tg_backend_pool_idle {}\n",
            g(&s.opened),
            g(&s.reused),
            g(&s.returned),
            g(&s.closed_reset_failed),
            g(&s.closed_unusable),
            g(&s.closed_expired),
            g(&s.closed_full),
            self.idle_count(),
        )
    }
}

/// Ends a backend connection politely, so the server does not count it as aborted.
pub(crate) async fn close(mut b: Backend) {
    let _ = b.io.write_flush(0, &[com::QUIT]).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ignores_login_only_flags() {
        let a = Key::new(cap::PROTOCOL_41 | cap::SSL | cap::CONNECT_WITH_DB, 45, Some("app".into()));
        let b = Key::new(cap::PROTOCOL_41, 45, Some("app".into()));
        assert_eq!(a, b);
        assert_ne!(a, Key::new(cap::PROTOCOL_41 | cap::FOUND_ROWS, 45, Some("app".into())));
        assert_ne!(a, Key::new(cap::PROTOCOL_41, 33, Some("app".into())));
        assert_ne!(a, Key::new(cap::PROTOCOL_41, 45, None));
    }

    /// A backend over a loopback connection nobody reads.
    async fn backend(key: &Key, listener: &tokio::net::TcpListener, id: u32) -> Backend {
        let addr = listener.local_addr().expect("addr");
        let (stream, _) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        Backend {
            io: PacketStream::new(Stream::Plain(Conn::Tcp(stream.expect("connect"))), 1 << 20),
            info: BackendInfo { server_version: "8.4".into(), connection_id: id, capabilities: 0, status: 0, tls: false },
            key: key.clone(),
            charset_vars: Vec::new(),
        }
    }

    fn key(db: &str) -> Key {
        Key::new(cap::PROTOCOL_41, 45, Some(db.into()))
    }

    #[tokio::test]
    async fn takes_the_newest_matching_connection() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let pool = Pool::new(PoolConfig { max_idle: 4, idle_timeout: Duration::from_secs(60) });
        let (a, b) = (key("a"), key("b"));
        assert!(pool.put(backend(&a, &l, 1).await).is_empty());
        assert!(pool.put(backend(&b, &l, 2).await).is_empty());
        assert!(pool.put(backend(&a, &l, 3).await).is_empty());
        let mut expired = Vec::new();
        assert_eq!(pool.take(&a, &mut expired).map(|b| b.info.connection_id), Some(3));
        assert_eq!(pool.take(&a, &mut expired).map(|b| b.info.connection_id), Some(1));
        assert!(pool.take(&a, &mut expired).is_none());
        assert!(pool.take(&key("c"), &mut expired).is_none());
        assert_eq!(pool.idle_count(), 1);
        assert!(expired.is_empty());
    }

    #[tokio::test]
    async fn full_pool_gives_back_the_oldest() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let pool = Pool::new(PoolConfig { max_idle: 2, idle_timeout: Duration::from_secs(60) });
        let k = key("a");
        for id in 1..=2 {
            assert!(pool.put(backend(&k, &l, id).await).is_empty());
        }
        let out = pool.put(backend(&k, &l, 3).await);
        assert_eq!(out.iter().map(|b| b.info.connection_id).collect::<Vec<_>>(), [1]);
        assert_eq!(pool.idle_count(), 2);
        assert_eq!(pool.stats.closed_full.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn expired_connections_are_never_handed_out() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let pool = Pool::new(PoolConfig { max_idle: 4, idle_timeout: Duration::from_millis(20) });
        let k = key("a");
        assert!(pool.put(backend(&k, &l, 1).await).is_empty());
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut expired = Vec::new();
        assert!(pool.take(&k, &mut expired).is_none());
        assert_eq!(expired.len(), 1);
        assert!(pool.put(backend(&k, &l, 2).await).is_empty());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(pool.take_expired().len(), 1);
        assert_eq!(pool.idle_count(), 0);
    }

    #[tokio::test]
    async fn off_when_max_idle_is_zero() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let pool = Pool::new(PoolConfig { max_idle: 0, idle_timeout: Duration::from_secs(60) });
        assert!(!pool.enabled());
        assert_eq!(pool.put(backend(&key("a"), &l, 1).await).len(), 1);
        assert_eq!(pool.idle_count(), 0);
    }
}
