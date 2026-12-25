//! `tenant-guard.toml`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::Deserialize;
use tg_policy::registry::{RegistryConfig, TablesConfig, TenancyConfig};
use tg_policy::{Binding, Mode, Modes, Registry, TokenKeys, token};
use tg_protocol::auth::{SaltedSha2, ServerRsaKey, parse_caching_sha2_hash};
use tg_protocol::handshake::{ClientTls, Credentials, Sha2Secret};
use tg_protocol::tls::{BackendTls, BackendTlsMode, BackendTlsOptions, TlsAcceptor, backend_tls, server_config};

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
    /// TCP address for applications. Default 127.0.0.1:3307, or none when
    /// `socket` is set.
    pub addr: Option<String>,
    /// Unix socket for applications on the same host (Unix systems only).
    pub socket: Option<PathBuf>,
    /// Permissions of the socket file, in octal (TOML 0o660).
    #[serde(default = "default_socket_mode")]
    pub socket_mode: u32,
    #[serde(default = "default_admin")]
    pub admin_addr: String,
    /// TLS for application connections. Without it, clients connect in plain text.
    pub tls: Option<ListenTls>,
}

impl Default for Listen {
    fn default() -> Self {
        Listen {
            addr: None,
            socket: None,
            socket_mode: default_socket_mode(),
            admin_addr: default_admin(),
            tls: None,
        }
    }
}

impl Listen {
    /// The TCP address to listen on, if any.
    pub fn tcp_addr(&self) -> Option<String> {
        match (&self.addr, &self.socket) {
            (Some(a), _) => Some(a.clone()),
            (None, None) => Some(default_listen()),
            (None, Some(_)) => None,
        }
    }

    /// The socket path (relative to the config file) and its mode, checked.
    pub fn unix_socket(&self, base: &Path) -> anyhow::Result<Option<(PathBuf, u32)>> {
        let Some(p) = &self.socket else { return Ok(None) };
        if cfg!(not(unix)) {
            bail!("listen.socket needs a Unix system; use listen.addr here");
        }
        if self.socket_mode > 0o777 {
            bail!("listen.socket_mode {} is not a permission mode: write it in octal, like 0o660", self.socket_mode);
        }
        if self.socket_mode & 0o200 == 0 {
            // connect() needs write permission on the socket.
            bail!("listen.socket_mode {:#o} does not let even the owner connect (it needs 0o200)", self.socket_mode);
        }
        let path = resolve(base, p);
        // Linux allows 107 bytes in sun_path; macOS 103.
        if path.as_os_str().len() > 103 {
            bail!("listen.socket path {} is too long for a Unix socket (at most 103 bytes)", path.display());
        }
        Ok(Some((path, self.socket_mode)))
    }
}

fn default_socket_mode() -> u32 {
    0o660
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenTls {
    /// PEM certificate chain the proxy shows to clients.
    pub cert: PathBuf,
    /// PEM private key for `cert`.
    pub key: PathBuf,
    /// Refuse clients that do not switch to TLS (MySQL's require_secure_transport).
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    Disabled,
    #[default]
    Preferred,
    Required,
    VerifyCa,
    VerifyIdentity,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BackendTlsConfig {
    /// As MySQL's --ssl-mode: disabled, preferred (default), required, verify_ca,
    /// verify_identity.
    #[serde(default)]
    pub mode: TlsMode,
    /// PEM CA certificate(s) the server's certificate must chain to.
    pub ca: Option<PathBuf>,
    /// Client certificate and key, for servers that require one.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Name checked by verify_identity. Default: the host part of backend.addr.
    pub server_name: Option<String>,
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
    /// Most idle backend connections kept for reuse; 0 turns the pool off.
    #[serde(default = "default_pool_max_idle")]
    pub pool_max_idle: usize,
    /// Seconds an idle backend connection is kept before it is closed.
    #[serde(default = "default_pool_idle_seconds")]
    pub pool_idle_seconds: u64,
    #[serde(default)]
    pub tls: BackendTlsConfig,
}

fn default_backend() -> String {
    "127.0.0.1:3306".into()
}

fn default_pool_max_idle() -> usize {
    16
}

fn default_pool_idle_seconds() -> u64 {
    60
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Frontend {
    #[serde(default)]
    pub users: Vec<FrontendUser>,
    /// PEM RSA private key for caching_sha2_password full authentication without
    /// TLS. If unset and a user has a salted hash, a key is generated at startup
    /// (clients that pin the server's public key then need the new one).
    pub rsa_private_key: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontendUser {
    pub name: String,
    /// `mysql_native_password` hash: `*` and 40 hex digits.
    pub password_hash: Option<String>,
    /// `caching_sha2_password` hash: MySQL's salted form (`$A$005$...`, or the
    /// hex of `mysql.user.authentication_string`), or SHA256(SHA256(password)) as
    /// 64 hex digits.
    pub caching_sha2_hash: Option<String>,
    /// Pins every session of this login to one tenant (user-mapping binding): an
    /// id, or `"*"` / `"*:ro"` for a platform login. A token for another tenant
    /// is then refused.
    pub tenant: Option<toml::Value>,
    /// Actor written to the audit log for the pinned sessions. Default: the
    /// login name.
    pub actor: Option<String>,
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
    /// The mode of every database not listed in `databases`.
    #[serde(default)]
    pub mode: Mode,
    /// A mode for one guarded database, overriding `mode` for it.
    #[serde(default)]
    pub databases: BTreeMap<String, Mode>,
    /// When token expiry is checked: `at_bind` (default) or `per_statement`.
    #[serde(default)]
    pub expiry_mode: ExpiryMode,
    /// Actors expected to bind `*` or `*:ro`; `job:*` matches a prefix. Any
    /// other actor is counted in `tg_platform_unexpected_actor_total`.
    #[serde(default)]
    pub platform_actors: Vec<String>,
}

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryMode {
    #[default]
    AtBind,
    PerStatement,
}

impl From<ExpiryMode> for tg_proxy::ExpiryMode {
    fn from(m: ExpiryMode) -> Self {
        match m {
            ExpiryMode::AtBind => tg_proxy::ExpiryMode::AtBind,
            ExpiryMode::PerStatement => tg_proxy::ExpiryMode::PerStatement,
        }
    }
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

    /// The modes, checked against the registry: an override must name a
    /// guarded database, once.
    pub fn modes(&self, registry: &Registry) -> anyhow::Result<Modes> {
        let mut seen = std::collections::HashSet::new();
        for db in self.policy.databases.keys() {
            if !registry.guards_schema(db) {
                bail!(
                    "[policy.databases] names `{db}`, which is not a guarded database (guarded: {})",
                    registry.databases().join(", ")
                );
            }
            if !seen.insert(db.trim().to_ascii_lowercase()) {
                bail!("[policy.databases] names `{db}` twice");
            }
        }
        Ok(Modes::new(self.policy.mode, self.policy.databases.iter().map(|(db, m)| (db.as_str(), *m))))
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

    pub fn users(&self) -> anyhow::Result<HashMap<String, Credentials>> {
        let mut m = HashMap::new();
        for u in &self.frontend.users {
            let native = match u.password_hash.as_deref().map(str::trim) {
                Some(h) if h.len() != 41 || !h.starts_with('*') || !h[1..].chars().all(|c| c.is_ascii_hexdigit()) => {
                    bail!("frontend user `{}`: password_hash must be `*` and 40 hex digits", u.name);
                }
                h => h.map(str::to_ascii_uppercase),
            };
            let caching_sha2 = match u.caching_sha2_hash.as_deref() {
                Some(h) => Some(parse_sha2_secret(h).with_context(|| format!("frontend user `{}`", u.name))?),
                None => None,
            };
            if native.is_none() && caching_sha2.is_none() {
                bail!(
                    "frontend user `{}`: set caching_sha2_hash, password_hash or both \
                     (`tenant-guard hash-password` prints them)",
                    u.name
                );
            }
            if m.insert(u.name.clone(), Credentials { native, caching_sha2 }).is_some() {
                bail!("frontend user `{}` is listed twice", u.name);
            }
        }
        if m.is_empty() {
            bail!("no [frontend] users configured");
        }
        Ok(m)
    }

    /// Logins pinned to a tenant (`tenant` in `[[frontend.users]]`).
    pub fn pinned_users(&self) -> anyhow::Result<HashMap<String, Binding>> {
        let id_type = self.tenancy.id_type;
        let mut m = HashMap::new();
        for u in &self.frontend.users {
            let Some(v) = &u.tenant else {
                if u.actor.is_some() {
                    bail!("frontend user `{}`: actor needs tenant", u.name);
                }
                continue;
            };
            let text = match v {
                toml::Value::Integer(n) => n.to_string(),
                toml::Value::String(s) => s.clone(),
                _ => bail!("frontend user `{}`: tenant must be an id, \"*\" or \"*:ro\"", u.name),
            };
            let tenant = token::parse_tenant(&text, id_type).map_err(|_| {
                anyhow::anyhow!("frontend user `{}`: tenant `{text}` is not a valid {id_type:?} tenant id", u.name)
            })?;
            let actor = u.actor.clone().unwrap_or_else(|| u.name.clone());
            m.insert(u.name.clone(), Binding { tenant, actor: Some(actor), expiry: u64::MAX });
        }
        Ok(m)
    }
}

/// A `caching_sha2_hash` value: `$A$...` as stored by MySQL, the hex of it
/// (`SELECT HEX(authentication_string)`, with or without `0x`), or 64 hex digits
/// of SHA256(SHA256(password)).
fn parse_sha2_secret(value: &str) -> anyhow::Result<Sha2Secret> {
    let v = value.trim();
    if v.starts_with("$A$") {
        return Ok(Sha2Secret::Salted(SaltedSha2::parse(v.as_bytes())?));
    }
    let hex = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(v);
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) || hex.len() % 2 != 0 {
        bail!("caching_sha2_hash must be $A$..., its hex form, or 64 hex digits");
    }
    if hex.len() == 64 {
        return Ok(Sha2Secret::Digest(parse_caching_sha2_hash(&hex.to_ascii_lowercase())?));
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<_, _>>()?;
    Ok(Sha2Secret::Salted(SaltedSha2::parse(&bytes)?))
}

impl Config {
    /// The key for caching_sha2_password full authentication without TLS: the
    /// configured one, or a new one if some user has a salted hash.
    pub fn rsa_key(&self, base: &Path, users: &HashMap<String, Credentials>) -> anyhow::Result<Option<ServerRsaKey>> {
        if let Some(p) = &self.frontend.rsa_private_key {
            let p = resolve(base, p);
            let pem = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            return Ok(Some(ServerRsaKey::from_pem(&pem).with_context(|| p.display().to_string())?));
        }
        if users.values().any(|c| matches!(c.caching_sha2, Some(Sha2Secret::Salted(_)))) {
            return Ok(Some(ServerRsaKey::generate()?));
        }
        Ok(None)
    }

    /// TLS for application connections, if `[listen.tls]` is set.
    pub fn client_tls(&self, base: &Path) -> anyhow::Result<Option<ClientTls>> {
        let Some(t) = &self.listen.tls else { return Ok(None) };
        let cfg = server_config(&resolve(base, &t.cert), &resolve(base, &t.key)).context("loading [listen.tls]")?;
        Ok(Some(ClientTls { acceptor: TlsAcceptor::from(cfg), required: t.required }))
    }

    /// TLS for the backend connection, from `[backend.tls]`.
    pub fn backend_tls(&self, base: &Path) -> anyhow::Result<BackendTls> {
        backend_tls_from(&self.backend.tls, &self.backend.addr, base)
    }
}

/// Backend TLS settings for `addr`; also used by `registry draft --host`.
pub fn backend_tls_from(t: &BackendTlsConfig, addr: &str, base: &Path) -> anyhow::Result<BackendTls> {
    let mode = match t.mode {
        TlsMode::Disabled => BackendTlsMode::Disabled,
        TlsMode::Preferred => BackendTlsMode::Preferred,
        TlsMode::Required => BackendTlsMode::Required,
        TlsMode::VerifyCa => BackendTlsMode::VerifyCa,
        TlsMode::VerifyIdentity => BackendTlsMode::VerifyIdentity,
    };
    let ca = t.ca.as_deref().map(|p| resolve(base, p));
    let client_cert = match (&t.cert, &t.key) {
        (Some(c), Some(k)) => Some((resolve(base, c), resolve(base, k))),
        (None, None) => None,
        _ => bail!("[backend.tls] cert and key go together"),
    };
    let host = t.server_name.clone().unwrap_or_else(|| host_of(addr));
    backend_tls(&BackendTlsOptions {
        mode,
        ca: ca.as_deref(),
        client_cert: client_cert.as_ref().map(|(c, k)| (c.as_path(), k.as_path())),
        server_name: &host,
    })
    .context("loading [backend.tls]")
}

/// `db.internal:3306` → `db.internal`, `[::1]:3306` → `::1`.
fn host_of(addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_owned();
    }
    match addr.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => h.to_owned(),
        _ => addr.to_owned(),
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

#[cfg(test)]
mod tests {
    use tg_policy::{Tenant, TenantId};

    use super::*;

    #[test]
    fn frontend_user_hashes() {
        let load = |users: &str| -> anyhow::Result<HashMap<String, Credentials>> {
            let cfg: Config = toml::from_str(&format!(
                "[backend]\nuser = \"tg\"\n[token]\nsecret_file = \"t\"\n[tenancy]\ndefault_column = \"tenant_id\"\ndatabases = [\"app\"]\n{users}"
            ))?;
            cfg.users()
        };
        let sha2 = tg_protocol::auth::caching_sha2_hash("pw");
        let native = tg_protocol::auth::native_hash("pw");
        let m = load(&format!("[[frontend.users]]\nname = \"a\"\ncaching_sha2_hash = \"{}\"", sha2.to_uppercase())).unwrap();
        assert!(m["a"].caching_sha2.is_some() && m["a"].native.is_none());
        let m = load(&format!("[[frontend.users]]\nname = \"a\"\npassword_hash = \"{native}\"\ncaching_sha2_hash = \"{sha2}\"")).unwrap();
        assert!(m["a"].caching_sha2.is_some() && m["a"].native.is_some());
        assert!(load("[[frontend.users]]\nname = \"a\"").is_err(), "a user needs a hash");
        // MySQL's salted form, as printed by hash-password and as HEX() from mysql.user.
        let salted = String::from_utf8(SaltedSha2::new("pw").to_bytes()).unwrap();
        let m = load(&format!("[[frontend.users]]\nname = \"a\"\ncaching_sha2_hash = \"{salted}\"")).unwrap();
        assert!(matches!(&m["a"].caching_sha2, Some(Sha2Secret::Salted(h)) if h.verify(b"pw")));
        let mysql_hex = "0x244124303035240C416701730263286E17451B271278265532181F633046594632357330746D34426A3738687736756532655A542E6D66534269486D675A6137794874774D42";
        let m = load(&format!("[[frontend.users]]\nname = \"a\"\ncaching_sha2_hash = \"{mysql_hex}\"")).unwrap();
        assert!(matches!(&m["a"].caching_sha2, Some(Sha2Secret::Salted(h)) if h.verify(b"probe-pw")));
        assert!(load("[[frontend.users]]\nname = \"a\"\ncaching_sha2_hash = \"$A$005$short\"").is_err());
        assert!(load("[[frontend.users]]\nname = \"a\"\ncaching_sha2_hash = \"abc\"").is_err());
        assert!(load("[[frontend.users]]\nname = \"a\"\npassword_hash = \"*12\"").is_err());
    }

    #[test]
    fn expiry_mode_and_platform_actors() {
        let load = |policy: &str| -> Result<Config, toml::de::Error> {
            toml::from_str(&format!(
                "[backend]\nuser = \"tg\"\n[token]\nsecret_file = \"t\"\n[tenancy]\ndefault_column = \"tenant_id\"\ndatabases = [\"shop\"]\n{policy}"
            ))
        };
        let c = load("").unwrap();
        assert_eq!(c.policy.expiry_mode, ExpiryMode::AtBind);
        assert!(c.policy.platform_actors.is_empty());
        let c = load("[policy]\nexpiry_mode = \"per_statement\"\nplatform_actors = [\"job:*\", \"migrate\"]").unwrap();
        assert_eq!(c.policy.expiry_mode, ExpiryMode::PerStatement);
        assert_eq!(c.policy.platform_actors, ["job:*", "migrate"]);
        assert!(load("[policy]\nexpiry_mode = \"always\"").is_err());
    }

    #[test]
    fn per_database_modes() {
        let load = |policy: &str| -> anyhow::Result<Modes> {
            let cfg: Config = toml::from_str(&format!(
                "[backend]\nuser = \"tg\"\n[token]\nsecret_file = \"t\"\n[tenancy]\ndefault_column = \"tenant_id\"\ndatabases = [\"shop\", \"crm\"]\n{policy}"
            ))?;
            cfg.modes(&cfg.registry()?)
        };
        // No [policy]: observe everywhere.
        assert_eq!(load("").unwrap(), Modes::uniform(Mode::Observe));
        let m = load("[policy]\nmode = \"enforce\"\n[policy.databases]\ncrm = \"observe\"\nShop = \"strict\"").unwrap();
        assert_eq!(m.for_db(Some("crm")), Mode::Observe);
        assert_eq!(m.for_db(Some("shop")), Mode::Strict);
        assert_eq!(m.for_db(None), Mode::Enforce);
        assert_eq!(m.describe(), "enforce (crm: observe, shop: strict)");
        // Only guarded databases, each once; modes by name.
        let e = load("[policy.databases]\nshpo = \"enforce\"").unwrap_err().to_string();
        assert!(e.contains("`shpo`") && e.contains("crm, shop"), "{e}");
        assert!(load("[policy.databases]\nshop = \"enforce\"\nSHOP = \"observe\"").is_err());
        assert!(load("[policy.databases]\nshop = \"on\"").is_err());
    }

    #[test]
    fn pinned_users() {
        let load = |id_type: &str, users: &str| -> anyhow::Result<HashMap<String, Binding>> {
            let cfg: Config = toml::from_str(&format!(
                "[backend]\nuser = \"tg\"\n[token]\nsecret_file = \"t\"\n[tenancy]\nid_type = \"{id_type}\"\ndatabases = [\"app\"]\n{users}"
            ))?;
            cfg.pinned_users()
        };
        let user = |extra: &str| format!("[[frontend.users]]\nname = \"svc\"\npassword_hash = \"*{}\"\n{extra}\n", "0".repeat(40));
        // Not pinned.
        assert!(load("int", &user("")).unwrap().is_empty());
        // An integer id, with the login name as the default actor.
        let m = load("int", &user("tenant = 42")).unwrap();
        assert_eq!(m["svc"].tenant, Tenant::One(TenantId::Int(42)));
        assert_eq!(m["svc"].actor.as_deref(), Some("svc"));
        // A string written for an int id is read the same way.
        assert_eq!(load("int", &user("tenant = \"42\"")).unwrap()["svc"].tenant, Tenant::One(TenantId::Int(42)));
        let m = load("string", &user("tenant = \"acme\"\nactor = \"service:acme\"")).unwrap();
        assert_eq!(m["svc"].tenant, Tenant::One(TenantId::Str("acme".into())));
        assert_eq!(m["svc"].actor.as_deref(), Some("service:acme"));
        // Platform logins.
        assert_eq!(load("int", &user("tenant = \"*:ro\"")).unwrap()["svc"].tenant, Tenant::AllReadOnly);
        // Errors.
        assert!(load("int", &user("tenant = \"acme\"")).is_err(), "not an int id");
        assert!(load("string", &user("tenant = \"\"")).is_err(), "empty id");
        assert!(load("int", &user("tenant = 1.5")).is_err());
        assert!(load("int", &user("actor = \"x\"")).is_err(), "actor without tenant");
    }

    #[test]
    fn host_names_for_tls() {
        assert_eq!(host_of("db.internal:3306"), "db.internal");
        assert_eq!(host_of("127.0.0.1:3306"), "127.0.0.1");
        assert_eq!(host_of("[::1]:3306"), "::1");
        assert_eq!(host_of("db.internal"), "db.internal");
    }

    #[test]
    fn tls_sections_parse() {
        let cfg: Config = toml::from_str(
            r#"
            [listen.tls]
            cert = "c.pem"
            key = "k.pem"
            required = true
            [backend]
            user = "tg"
            [backend.tls]
            mode = "verify_identity"
            ca = "ca.pem"
            [token]
            secret_file = "t.key"
            [tenancy]
            default_column = "tenant_id"
            databases = ["app"]
            "#,
        )
        .expect("parse");
        assert!(cfg.listen.tls.as_ref().is_some_and(|t| t.required));
        assert!(matches!(cfg.backend.tls.mode, TlsMode::VerifyIdentity));
        // verify modes need a CA.
        let no_ca = BackendTlsConfig { mode: TlsMode::VerifyCa, ..Default::default() };
        assert!(backend_tls_from(&no_ca, "db:3306", Path::new(".")).is_err());
        // The default is preferred, with no certificate check.
        let d = backend_tls_from(&BackendTlsConfig::default(), "db:3306", Path::new(".")).expect("default");
        assert_eq!(d.mode, BackendTlsMode::Preferred);
    }

    #[test]
    fn listen_on_tcp_a_socket_or_both() {
        let listen = |body: &str| -> Listen { toml::from_str(body).expect("parse") };
        let base = Path::new("/etc/tenant-guard");
        // No section: TCP on the default address only.
        let l = Listen::default();
        assert_eq!(l.tcp_addr().as_deref(), Some("127.0.0.1:3307"));
        assert!(l.unix_socket(base).unwrap().is_none());
        // A socket alone turns TCP off; with addr too, both listen.
        let only = listen("socket = \"run/tg.sock\"");
        assert_eq!(only.tcp_addr(), None);
        let both = listen("socket = \"/run/tg.sock\"\naddr = \"0.0.0.0:3307\"\nsocket_mode = 0o666");
        assert_eq!(both.tcp_addr().as_deref(), Some("0.0.0.0:3307"));
        assert_eq!(both.socket_mode, 0o666);
        if cfg!(unix) {
            // Relative to the config file; the mode defaults to 0o660.
            let (path, mode) = only.unix_socket(base).unwrap().unwrap();
            assert_eq!(path, base.join("run/tg.sock"));
            assert_eq!(mode, 0o660);
            // 660 written in decimal is not a mode.
            assert!(listen("socket = \"/run/tg.sock\"\nsocket_mode = 660").unix_socket(base).is_err());
            // Nobody could connect.
            assert!(listen("socket = \"/run/tg.sock\"\nsocket_mode = 0o444").unix_socket(base).is_err());
            let long = format!("socket = \"/{}\"", "d".repeat(120));
            assert!(listen(&long).unix_socket(base).is_err());
        } else {
            assert!(only.unix_socket(base).is_err(), "a socket needs a Unix system");
        }
    }
}
