//! `tenant-guard.toml`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::Deserialize;
use tg_policy::registry::{RegistryConfig, TablesConfig, TenancyConfig};
use tg_policy::{Mode, Registry, TokenKeys};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub listen: Listen,
    pub backend: Backend,
    #[serde(default)]
    pub frontend: Frontend,
    pub token: Token,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub audit: Audit,
    #[serde(default)]
    pub limits: Limits,
    pub tenancy: TenancyConfig,
    #[serde(default)]
    pub tables: TablesConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    #[serde(default = "default_listen")]
    pub addr: String,
    #[serde(default = "default_admin")]
    pub admin_addr: String,
}

impl Default for Listen {
    fn default() -> Self {
        Listen { addr: default_listen(), admin_addr: default_admin() }
    }
}

fn default_listen() -> String {
    "127.0.0.1:3307".into()
}
fn default_admin() -> String {
    "127.0.0.1:9307".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    #[serde(default = "default_backend")]
    pub addr: String,
    pub user: String,
    /// Path to a file holding the password (preferred).
    pub password_file: Option<PathBuf>,
    /// Name of an environment variable holding the password.
    pub password_env: Option<String>,
    pub database: Option<String>,
}

fn default_backend() -> String {
    "127.0.0.1:3306".into()
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Frontend {
    #[serde(default)]
    pub users: Vec<FrontendUser>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontendUser {
    pub name: String,
    /// `mysql_native_password` hash: `*` and 40 hex digits.
    pub password_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub secret_file: PathBuf,
    pub previous_secret_file: Option<PathBuf>,
    pub platform_secret_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub mode: Mode,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    /// File path, or `-` for standard output.
    #[serde(default = "default_audit")]
    pub path: String,
    #[serde(default)]
    pub log_passes: bool,
}

impl Default for Audit {
    fn default() -> Self {
        Audit { path: default_audit(), log_passes: false }
    }
}

fn default_audit() -> String {
    "-".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_max_packet")]
    pub max_packet_mb: usize,
    /// Memory for the plan cache, in MiB; 0 turns it off.
    #[serde(default = "default_plan_cache")]
    pub plan_cache_mb: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_packet_mb: default_max_packet(), plan_cache_mb: default_plan_cache() }
    }
}

fn default_plan_cache() -> u64 {
    64
}

fn default_max_packet() -> usize {
    64
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        Ok(cfg)
    }

    pub fn registry(&self) -> anyhow::Result<Registry> {
        let rc = RegistryConfig { tenancy: self.tenancy.clone(), tables: self.tables.clone() };
        Ok(Registry::from_config(&rc)?)
    }

    pub fn keys(&self, base: &Path) -> anyhow::Result<TokenKeys> {
        let read = |p: &Path| -> anyhow::Result<Vec<u8>> {
            let p = resolve(base, p);
            let raw = std::fs::read(&p).with_context(|| format!("reading key {}", p.display()))?;
            let key = trim_ascii(&raw).to_vec();
            if key.len() < 32 {
                bail!("key {} is shorter than 32 bytes", p.display());
            }
            Ok(key)
        };
        Ok(TokenKeys {
            current: read(&self.token.secret_file)?,
            previous: self.token.previous_secret_file.as_deref().map(read).transpose()?,
            platform: self.token.platform_secret_file.as_deref().map(read).transpose()?,
        })
    }

    pub fn backend_password(&self, base: &Path) -> anyhow::Result<String> {
        if let Some(p) = &self.backend.password_file {
            let p = resolve(base, p);
            let raw = std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?;
            return Ok(String::from_utf8(trim_ascii(&raw).to_vec())?);
        }
        if let Some(var) = &self.backend.password_env {
            return std::env::var(var).with_context(|| format!("environment variable {var}"));
        }
        bail!("set backend.password_file or backend.password_env")
    }

    pub fn users(&self) -> anyhow::Result<HashMap<String, String>> {
        let mut m = HashMap::new();
        for u in &self.frontend.users {
            let h = u.password_hash.trim();
            if h.len() != 41 || !h.starts_with('*') || !h[1..].chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("frontend user `{}`: password_hash must be `*` and 40 hex digits", u.name);
            }
            if m.insert(u.name.clone(), h.to_ascii_uppercase()).is_some() {
                bail!("frontend user `{}` is listed twice", u.name);
            }
        }
        if m.is_empty() {
            bail!("no [frontend] users configured");
        }
        Ok(m)
    }
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() { p.to_owned() } else { base.join(p) }
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(start, |e| e + 1);
    &b[start..end]
}
