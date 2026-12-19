//! Config reload: SIGHUP, `POST /reload` on the admin endpoint, or
//! `tenant-guard reload`.
//!
//! The registry, the modes, token keys, frontend users (and their pinned
//! tenants) and the client TLS certificate are replaced. Settings that cannot
//! change in a running process (listen addresses, the backend, audit, limits)
//! keep their startup values, with a warning. A config that does not load is
//! refused whole, and the proxy keeps the one it has.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, bail};
use tg_protocol::auth::ServerRsaKey;
use tg_proxy::{Policy, Shared, Users};
use tracing::{info, warn};

use crate::config::Config;

/// Builds the reloadable part of the config. The RSA key for full
/// authentication is kept from `previous` unless the config names a key file:
/// a generated key must not change under clients that pinned it.
pub fn policy(cfg: &Config, base: &Path, previous: Option<Arc<ServerRsaKey>>) -> anyhow::Result<Policy> {
    let users = cfg.users()?;
    let rsa = match (&cfg.frontend.rsa_private_key, previous) {
        (None, Some(old)) => Some(old),
        _ => cfg.rsa_key(base, &users)?.map(Arc::new),
    };
    let registry = cfg.registry()?;
    Ok(Policy {
        modes: cfg.modes(&registry)?,
        registry,
        keys: cfg.keys(base)?,
        pinned: cfg.pinned_users()?,
        users: Users::new(users, rsa),
        client_tls: cfg.client_tls(base)?,
    })
}

/// Settings a reload cannot change, by name, as text to compare.
fn restart_only(cfg: &Config, base: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("listen.addr", format!("{:?}", cfg.listen.tcp_addr())),
        ("listen.socket", format!("{:?} {:o}", cfg.listen.socket.as_ref().map(|p| base.join(p)), cfg.listen.socket_mode)),
        ("listen.admin_addr", cfg.listen.admin_addr.clone()),
        ("backend", format!("{:?}", cfg.backend)),
        ("frontend.rsa_private_key", format!("{:?}", cfg.frontend.rsa_private_key)),
        ("audit", format!("{:?}", cfg.audit)),
        ("limits", format!("{:?}", cfg.limits)),
    ]
}

pub struct Reloader {
    path: PathBuf,
    base: PathBuf,
    shared: Arc<Shared>,
    startup: Vec<(&'static str, String)>,
    /// One reload at a time.
    lock: Mutex<()>,
}

impl Reloader {
    pub fn new(path: &Path, base: &Path, cfg: &Config, shared: Arc<Shared>) -> Self {
        Reloader {
            path: path.to_owned(),
            base: base.to_owned(),
            shared,
            startup: restart_only(cfg, base),
            lock: Mutex::new(()),
        }
    }

    /// Reads the config again and puts it in force. Returns a summary for the
    /// caller; failures are logged and counted, and change nothing.
    pub fn reload(&self) -> anyhow::Result<String> {
        let _one = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        match self.try_reload() {
            Ok(msg) => {
                info!("{msg}");
                Ok(msg)
            }
            Err(e) => {
                self.shared.reload_failed();
                warn!(error = format!("{e:#}"), "config reload refused; the running config is unchanged");
                Err(e)
            }
        }
    }

    fn try_reload(&self) -> anyhow::Result<String> {
        let cfg = Config::load(&self.path)?;
        let live = self.shared.live();
        let old = &live.policy;
        let new = policy(&cfg, &self.base, old.users.rsa()).context("loading the new config")?;
        if new.registry.id_type != old.registry.id_type {
            // Bound sessions hold ids of the old type.
            bail!(
                "tenancy.id_type changed from {:?} to {:?}; that needs a restart",
                old.registry.id_type,
                new.registry.id_type
            );
        }
        let ignored: Vec<&str> = restart_only(&cfg, &self.base)
            .into_iter()
            .zip(&self.startup)
            .filter(|((_, now), (_, then))| now != then)
            .map(|((name, _), _)| name)
            .collect();
        let summary = format!(
            "mode {}, {} tables, {} users ({} pinned), client TLS {}",
            new.modes.describe(),
            new.registry.entries().len(),
            new.users.len(),
            new.pinned.len(),
            match &new.client_tls {
                Some(t) if t.required => "required",
                Some(_) => "optional",
                None => "off",
            }
        );
        let generation = self.shared.reload(new);
        let mut msg = format!("config reloaded (generation {generation}): {summary}");
        if !ignored.is_empty() {
            let names = ignored.join(", ");
            warn!(settings = %names, "changed settings need a restart and were not applied");
            msg.push_str(&format!("; not applied until a restart: {names}"));
        }
        Ok(msg)
    }
}

/// `tenant-guard reload`: asks a running proxy to reload, through its admin
/// endpoint.
pub async fn request(cfg: &Config) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let addr = local_addr(&cfg.listen.admin_addr);
    let mut s = tokio::net::TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connecting to the admin endpoint at {addr}; is the proxy running?"))?;
    s.write_all(b"POST /reload HTTP/1.0\r\nContent-Length: 0\r\n\r\n").await?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).await?;
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let ok = head.starts_with("HTTP/1.1 200");
    let body = body.trim_end();
    if !ok {
        bail!("{}", if body.is_empty() { head } else { body });
    }
    println!("{body}");
    Ok(())
}

/// An address to reach a listener bound to `addr` from this host.
fn local_addr(addr: &str) -> String {
    if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = addr.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        addr.to_owned()
    }
}
