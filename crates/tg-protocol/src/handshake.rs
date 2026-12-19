//! Connection phase on both sides.
//!
//! * [`accept_client`]: the proxy acts as a server and authenticates the
//!   application with `caching_sha2_password` or `mysql_native_password`.
//! * [`connect_backend`]: the proxy acts as a client and logs in to MySQL with its
//!   own credentials (`mysql_native_password` or `caching_sha2_password`).
//!
//! Both sides can switch to TLS after the server greeting (SSLRequest).

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::auth::{self, CACHING_SHA2, NATIVE};
use crate::buf::{Reader, put_lenenc_bytes, put_nul_str};
use crate::consts::{UTF8MB4_GENERAL_CI, cap, status};
use crate::packet::PacketStream;
use crate::response::{err_packet, ok_packet, parse_err};
use crate::tls::{BackendTls, Stream, TlsAcceptor, TlsConnector};
use crate::{ProtocolError, Result};

/// Length of an SSLRequest: capabilities, max packet, charset, 23 zero bytes.
const SSL_REQUEST_LEN: usize = 32;

/// Whether a client's first packet is an SSLRequest rather than a full response.
pub fn is_ssl_request(payload: &[u8]) -> bool {
    payload.len() == SSL_REQUEST_LEN
        && payload.get(..4).is_some_and(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) & cap::SSL != 0)
}

fn ssl_request(capabilities: u32, max_packet: u32, charset: u8) -> Vec<u8> {
    let mut b = BytesMut::with_capacity(SSL_REQUEST_LEN);
    b.put_u32_le(capabilities);
    b.put_u32_le(max_packet);
    b.put_u8(charset);
    b.put_slice(&[0u8; 23]);
    b.to_vec()
}

/// HandshakeV10, sent by the server.
#[derive(Debug, Clone)]
pub struct ServerHandshake {
    pub server_version: String,
    pub connection_id: u32,
    pub nonce: Vec<u8>,
    pub capabilities: u32,
    pub charset: u8,
    pub status: u16,
    pub auth_plugin: String,
}

impl ServerHandshake {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = BytesMut::with_capacity(128);
        b.put_u8(10);
        put_nul_str(&mut b, self.server_version.as_bytes());
        b.put_u32_le(self.connection_id);
        b.put_slice(&self.nonce[..8]);
        b.put_u8(0);
        b.put_u16_le(self.capabilities as u16);
        b.put_u8(self.charset);
        b.put_u16_le(self.status);
        b.put_u16_le((self.capabilities >> 16) as u16);
        b.put_u8((self.nonce.len() + 1) as u8);
        b.put_slice(&[0u8; 10]);
        b.put_slice(&self.nonce[8..]);
        b.put_u8(0);
        put_nul_str(&mut b, self.auth_plugin.as_bytes());
        b.to_vec()
    }

    pub fn parse(payload: &[u8]) -> Result<Self> {
        if payload.first() == Some(&0xff) {
            return Err(parse_err(payload)?.into());
        }
        let mut r = Reader::new(payload);
        if r.u8()? != 10 {
            return Err(ProtocolError::Unsupported("handshake protocol version".into()));
        }
        let server_version = r.nul_string()?;
        let connection_id = r.u32()?;
        let mut nonce = r.bytes(8)?.to_vec();
        r.skip(1)?;
        let cap_lo = r.u16()? as u32;
        let charset = r.u8()?;
        let status = r.u16()?;
        let cap_hi = r.u16()? as u32;
        let capabilities = cap_lo | (cap_hi << 16);
        let auth_len = r.u8()? as usize;
        r.skip(10)?;
        if capabilities & cap::SECURE_CONNECTION != 0 {
            let n = auth_len.saturating_sub(8).max(13) - 1;
            nonce.extend_from_slice(r.bytes(n)?);
            r.skip(1)?;
        }
        let auth_plugin = if capabilities & cap::PLUGIN_AUTH != 0 && !r.is_empty() {
            let rest = r.rest();
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).into_owned()
        } else {
            NATIVE.to_owned()
        };
        Ok(ServerHandshake { server_version, connection_id, nonce, capabilities, charset, status, auth_plugin })
    }
}

/// HandshakeResponse41, sent by the client.
#[derive(Debug, Clone, Default)]
pub struct ClientHandshake {
    pub capabilities: u32,
    pub max_packet: u32,
    pub charset: u8,
    pub username: String,
    pub auth_response: Vec<u8>,
    pub database: Option<String>,
    pub auth_plugin: Option<String>,
    /// Connection attributes as key/value pairs.
    pub attrs: Vec<(String, String)>,
}

impl ClientHandshake {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let capabilities = r.u32()?;
        if capabilities & cap::PROTOCOL_41 == 0 {
            return Err(ProtocolError::Unsupported("clients older than protocol 4.1".into()));
        }
        let max_packet = r.u32()?;
        let charset = r.u8()?;
        r.skip(23)?;
        if r.is_empty() {
            // An SSLRequest: the client wants TLS before sending its credentials.
            return Err(ProtocolError::Unsupported("TLS is not enabled on this proxy".into()));
        }
        let username = r.nul_string()?;
        let auth_response = if capabilities & cap::PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
            r.lenenc_bytes()?.to_vec()
        } else if capabilities & cap::SECURE_CONNECTION != 0 {
            let n = r.u8()? as usize;
            r.bytes(n)?.to_vec()
        } else {
            r.nul_bytes()?.to_vec()
        };
        let database = if capabilities & cap::CONNECT_WITH_DB != 0 && !r.is_empty() {
            Some(r.nul_string()?).filter(|d| !d.is_empty())
        } else {
            None
        };
        let auth_plugin = if capabilities & cap::PLUGIN_AUTH != 0 && !r.is_empty() {
            Some(r.nul_string()?)
        } else {
            None
        };
        let mut attrs = Vec::new();
        if capabilities & cap::CONNECT_ATTRS != 0 && !r.is_empty() {
            let block = r.lenenc_bytes()?;
            let mut a = Reader::new(block);
            while !a.is_empty() {
                let k = String::from_utf8_lossy(a.lenenc_bytes()?).into_owned();
                let v = String::from_utf8_lossy(a.lenenc_bytes()?).into_owned();
                attrs.push((k, v));
            }
        }
        Ok(ClientHandshake { capabilities, max_packet, charset, username, auth_response, database, auth_plugin, attrs })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = BytesMut::with_capacity(128);
        b.put_u32_le(self.capabilities);
        b.put_u32_le(self.max_packet);
        b.put_u8(self.charset);
        b.put_slice(&[0u8; 23]);
        put_nul_str(&mut b, self.username.as_bytes());
        if self.capabilities & cap::PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
            put_lenenc_bytes(&mut b, &self.auth_response);
        } else {
            b.put_u8(self.auth_response.len() as u8);
            b.put_slice(&self.auth_response);
        }
        if self.capabilities & cap::CONNECT_WITH_DB != 0 {
            put_nul_str(&mut b, self.database.as_deref().unwrap_or("").as_bytes());
        }
        if self.capabilities & cap::PLUGIN_AUTH != 0 {
            put_nul_str(&mut b, self.auth_plugin.as_deref().unwrap_or(NATIVE).as_bytes());
        }
        if self.capabilities & cap::CONNECT_ATTRS != 0 {
            let mut attrs = BytesMut::new();
            for (k, v) in &self.attrs {
                put_lenenc_bytes(&mut attrs, k.as_bytes());
                put_lenenc_bytes(&mut attrs, v.as_bytes());
            }
            put_lenenc_bytes(&mut b, &attrs);
        }
        b.to_vec()
    }
}

/// A frontend user's stored password hashes; at least one is set.
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    /// `mysql_native_password`: `*` and 40 hex digits.
    pub native: Option<String>,
    pub caching_sha2: Option<Sha2Secret>,
}

/// A stored `caching_sha2_password` secret.
#[derive(Debug, Clone)]
pub enum Sha2Secret {
    /// `SHA256(SHA256(pw))`: every login takes the fast path.
    Digest([u8; 32]),
    /// MySQL's salted form: the first login after a start needs full
    /// authentication (the password over TLS, or RSA-encrypted); after that the
    /// digest is cached in memory and logins take the fast path.
    Salted(auth::SaltedSha2),
}

impl Credentials {
    fn supports(&self, plugin: &str) -> bool {
        match plugin {
            NATIVE => self.native.is_some(),
            CACHING_SHA2 => self.caching_sha2.is_some(),
            _ => false,
        }
    }

    /// The plugin to switch a client to: caching_sha2 when the user has it.
    fn preferred(&self) -> &'static str {
        if self.caching_sha2.is_some() { CACHING_SHA2 } else { NATIVE }
    }
}

/// The proxy's own users.
pub trait UserStore {
    fn credentials(&self, user: &str) -> Option<Credentials>;

    /// The plugin named in the greeting, before the user name is known.
    fn greeting_plugin(&self) -> &'static str {
        NATIVE
    }

    /// `SHA256(SHA256(pw))` remembered from an earlier full authentication.
    fn cached_digest(&self, _user: &str) -> Option<[u8; 32]> {
        None
    }

    /// Remembers `SHA256(SHA256(pw))` after a successful full authentication.
    fn remember_digest(&self, _user: &str, _digest: [u8; 32]) {}

    /// Key for full authentication without TLS. Without one, such clients must
    /// use TLS.
    fn rsa_key(&self) -> Option<&auth::ServerRsaKey> {
        None
    }
}

/// The result of a successful client handshake.
#[derive(Debug, Clone)]
pub struct AcceptedClient {
    pub handshake: ClientHandshake,
    /// Capabilities in effect for this connection.
    pub capabilities: u32,
    /// Sequence id for the next packet the proxy sends (the OK is not sent yet).
    pub next_seq: u8,
    /// The client switched to TLS.
    pub tls: bool,
    pub login: LoginMethod,
}

/// How a client proved its password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    Native,
    /// caching_sha2_password fast path (scramble).
    Sha2Fast,
    /// caching_sha2_password full authentication over TLS.
    Sha2FullTls,
    /// caching_sha2_password full authentication with the RSA key.
    Sha2FullRsa,
    /// caching_sha2_password full authentication over a Unix socket (the
    /// password comes in clear, as over TLS).
    Sha2FullSocket,
}

impl LoginMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            LoginMethod::Native => "native",
            LoginMethod::Sha2Fast => "sha2_fast",
            LoginMethod::Sha2FullTls => "sha2_full_tls",
            LoginMethod::Sha2FullRsa => "sha2_full_rsa",
            LoginMethod::Sha2FullSocket => "sha2_full_socket",
        }
    }
}

/// TLS for clients of the proxy.
#[derive(Clone)]
pub struct ClientTls {
    pub acceptor: TlsAcceptor,
    /// Refuse clients that do not switch to TLS.
    pub required: bool,
}

/// Runs the server side of the handshake. On success the caller must send the
/// final OK (or an ERR if the backend is unreachable) with `next_seq`.
pub async fn accept_client<S, U>(
    io: &mut PacketStream<Stream<S>>,
    users: &U,
    connection_id: u32,
    server_version: &str,
    offered: u32,
    tls: Option<&ClientTls>,
) -> Result<AcceptedClient>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: UserStore + ?Sized,
{
    let nonce = auth::random_nonce();
    let greeting: &'static str = users.greeting_plugin();
    let hs = ServerHandshake {
        server_version: server_version.to_owned(),
        connection_id,
        nonce: nonce.to_vec(),
        capabilities: (offered & !cap::STRIPPED) | if tls.is_some() { cap::SSL } else { 0 },
        charset: UTF8MB4_GENERAL_CI,
        status: status::AUTOCOMMIT,
        auth_plugin: greeting.to_owned(),
    };
    io.write_flush(0, &hs.encode()).await?;

    let mut p = io.read().await?;
    if is_ssl_request(&p.payload) {
        if let Some(t) = tls {
            io.accept_tls(&t.acceptor).await?;
            p = io.read().await?;
        }
    }
    // A Unix socket is a secure transport, as in MySQL's require_secure_transport.
    if tls.is_some_and(|t| t.required) && !io.is_secure() {
        // ER_SECURE_TRANSPORT_REQUIRED, as MySQL with require_secure_transport.
        let msg = "Connections using insecure transport are prohibited (tenant-guard requires TLS)";
        io.write_flush(p.seq.wrapping_add(1), &err_packet(3159, "HY000", msg)).await?;
        return Err(ProtocolError::Auth("client did not use TLS".into()));
    }
    let client = match ClientHandshake::parse(&p.payload) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("tenant-guard: {e}");
            io.write_flush(p.seq.wrapping_add(1), &err_packet(1043, "08S01", &msg)).await?;
            return Err(e);
        }
    };
    let capabilities = client.capabilities & hs.capabilities;
    let mut seq = p.seq.wrapping_add(1);
    let mut response = client.auth_response.clone();
    // Without PLUGIN_AUTH a client can only answer with a native scramble.
    let plugin_auth = client.capabilities & cap::PLUGIN_AUTH != 0;
    let mut plugin: &str = match client.auth_plugin.as_deref() {
        _ if !plugin_auth => NATIVE,
        Some(p) => p,
        None => greeting,
    };
    let creds = users.credentials(&client.username);

    if !creds.as_ref().is_some_and(|c| c.supports(plugin)) && plugin_auth {
        // The client used a plugin this user has no hash for: switch it to one
        // the user has (for an unknown user, the greeting's, to reveal nothing).
        let target = creds.as_ref().map_or(greeting, Credentials::preferred);
        let mut b = BytesMut::new();
        b.put_u8(0xfe);
        put_nul_str(&mut b, target.as_bytes());
        put_nul_str(&mut b, &nonce);
        io.write_flush(seq, &b).await?;
        let p = io.read().await?;
        response = p.payload;
        seq = p.seq.wrapping_add(1);
        plugin = target;
    }

    let mut method = LoginMethod::Native;
    let ok = match plugin {
        NATIVE => match &creds {
            Some(Credentials { native: Some(hash), .. }) => auth::native_verify(hash, &nonce, &response)?,
            _ => false,
        },
        CACHING_SHA2 => {
            let secret = creds.as_ref().and_then(|c| c.caching_sha2.as_ref());
            let digest = match secret {
                Some(Sha2Secret::Digest(d)) => Some(*d),
                Some(Sha2Secret::Salted(_)) => users.cached_digest(&client.username),
                None => None,
            };
            if digest.is_some_and(|d| auth::caching_sha2_verify(&d, &nonce, &response)) {
                // AuthMoreData "fast auth success"; the OK follows.
                seq = io.write_flush(seq, &[0x01, 0x03]).await?;
                method = LoginMethod::Sha2Fast;
                true
            } else {
                method = if io.is_tls() {
                    LoginMethod::Sha2FullTls
                } else if io.is_local() {
                    LoginMethod::Sha2FullSocket
                } else {
                    LoginMethod::Sha2FullRsa
                };
                // As MySQL: anything else (a cold cache, a wrong password, an
                // unknown user) goes to full authentication, so the answer
                // never tells which users exist.
                let (password, next) = full_auth(io, users, &nonce, seq).await?;
                seq = next;
                let ok = match (secret, &password) {
                    (Some(Sha2Secret::Digest(d)), Some(pw)) => auth::sha2_digest(pw) == *d,
                    (Some(Sha2Secret::Salted(h)), Some(pw)) => h.verify(pw),
                    _ => false,
                };
                if let (true, Some(pw)) = (ok, &password) {
                    users.remember_digest(&client.username, auth::sha2_digest(pw));
                }
                ok
            }
        }
        _ => false,
    };
    if !ok {
        let msg = format!("Access denied for user '{}' (tenant-guard)", client.username);
        io.write_flush(seq, &err_packet(1045, "28000", &msg)).await?;
        return Err(ProtocolError::Auth(format!("bad credentials for `{}`", client.username)));
    }
    Ok(AcceptedClient {
        handshake: client,
        capabilities: capabilities & !cap::SSL,
        next_seq: seq,
        tls: io.is_tls(),
        login: method,
    })
}

/// `caching_sha2_password` full authentication, server side: ask for the
/// password, which comes in clear over TLS or a Unix socket, or encrypted with
/// our RSA key (sent first if the client asks for it). Returns the password, if one was read, and
/// the next sequence id.
async fn full_auth<S, U>(
    io: &mut PacketStream<Stream<S>>,
    users: &U,
    nonce: &[u8],
    seq: u8,
) -> Result<(Option<Vec<u8>>, u8)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: UserStore + ?Sized,
{
    io.write_flush(seq, &[0x01, 0x04]).await?;
    let mut p = io.read().await?;
    if io.is_secure() {
        let mut pw = p.payload;
        if pw.last() == Some(&0) {
            pw.pop();
        }
        return Ok((Some(pw), p.seq.wrapping_add(1)));
    }
    let Some(key) = users.rsa_key() else {
        return Ok((None, p.seq.wrapping_add(1)));
    };
    if p.payload == [0x02] {
        // The client asks for the public key.
        let mut b = Vec::with_capacity(key.public_pem().len() + 1);
        b.push(0x01);
        b.extend_from_slice(key.public_pem().as_bytes());
        io.write_flush(p.seq.wrapping_add(1), &b).await?;
        p = io.read().await?;
    }
    Ok((key.decrypt_password(&p.payload, nonce), p.seq.wrapping_add(1)))
}

/// Sends the OK that ends a successful client handshake.
pub async fn finish_accept<S: AsyncRead + AsyncWrite + Unpin>(io: &mut PacketStream<S>, seq: u8) -> Result<()> {
    io.write_flush(seq, &ok_packet(0, 0, status::AUTOCOMMIT, 0)).await?;
    Ok(())
}

/// Options for logging in to the backend.
#[derive(Debug, Clone)]
pub struct BackendLogin<'a> {
    pub user: &'a str,
    pub password: &'a str,
    pub database: Option<&'a str>,
    /// Capabilities wanted (intersected with the server's).
    pub capabilities: u32,
    pub charset: u8,
    pub attrs: Vec<(String, String)>,
    pub tls: Option<&'a BackendTls>,
}

#[derive(Debug, Clone)]
pub struct BackendInfo {
    pub server_version: String,
    pub connection_id: u32,
    pub capabilities: u32,
    pub status: u16,
    pub tls: bool,
}

/// Runs the client side of the handshake against MySQL.
pub async fn connect_backend<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut PacketStream<Stream<S>>,
    login: &BackendLogin<'_>,
) -> Result<BackendInfo> {
    let p = io.read().await?;
    let hs = ServerHandshake::parse(&p.payload)?;
    let mut capabilities = (login.capabilities | cap::PROTOCOL_41 | cap::SECURE_CONNECTION | cap::PLUGIN_AUTH)
        & hs.capabilities
        & !cap::STRIPPED;
    if login.database.is_some() {
        capabilities |= cap::CONNECT_WITH_DB & hs.capabilities;
    } else {
        capabilities &= !cap::CONNECT_WITH_DB;
    }
    let mut seq = p.seq.wrapping_add(1);
    if let Some((t, config)) = login.tls.and_then(|t| t.config.as_ref().map(|c| (t, c))) {
        if hs.capabilities & cap::SSL != 0 {
            capabilities |= cap::SSL;
            seq = io.write_flush(seq, &ssl_request(capabilities, 1 << 30, login.charset)).await?;
            io.connect_tls(&TlsConnector::from(config.clone()), t.server_name.clone()).await?;
        } else if t.mode.required() {
            return Err(ProtocolError::Unsupported(
                "the backend does not offer TLS, and [backend.tls] mode requires it".into(),
            ));
        }
    }
    let tls = io.is_tls();
    let secure = io.is_secure();
    let mut plugin = hs.auth_plugin.clone();
    let mut nonce = hs.nonce.clone();
    let scramble = |plugin: &str, nonce: &[u8]| -> Result<Vec<u8>> {
        match plugin {
            NATIVE => Ok(auth::native_scramble(login.password.as_bytes(), nonce)),
            CACHING_SHA2 => Ok(auth::caching_sha2_scramble(login.password.as_bytes(), nonce)),
            other => Err(ProtocolError::Unsupported(format!("backend auth plugin `{other}`"))),
        }
    };
    let response = ClientHandshake {
        capabilities,
        max_packet: 1 << 30,
        charset: login.charset,
        username: login.user.to_owned(),
        auth_response: scramble(&plugin, &nonce)?,
        database: login.database.map(str::to_owned),
        auth_plugin: Some(plugin.clone()),
        attrs: login.attrs.clone(),
    };
    io.write_flush(seq, &response.encode()).await?;

    loop {
        let p = io.read().await?;
        let seq = p.seq.wrapping_add(1);
        match p.first() {
            Some(0x00) => {
                let status = crate::response::status_of(&p).unwrap_or(status::AUTOCOMMIT);
                return Ok(BackendInfo {
                    server_version: hs.server_version,
                    connection_id: hs.connection_id,
                    capabilities: capabilities & !cap::SSL,
                    status,
                    tls,
                });
            }
            Some(0xff) => return Err(parse_err(&p.payload)?.into()),
            Some(0xfe) => {
                // AuthSwitchRequest
                let mut r = Reader::new(&p.payload[1..]);
                plugin = r.nul_string()?;
                let rest = r.rest();
                nonce = rest.strip_suffix(&[0]).unwrap_or(rest).to_vec();
                io.write_flush(seq, &scramble(&plugin, &nonce)?).await?;
            }
            Some(0x01) if plugin == CACHING_SHA2 => match p.payload.get(1) {
                Some(3) => {} // fast auth succeeded; OK follows
                Some(4) if secure => {
                    // Full auth over TLS or a Unix socket: the password itself,
                    // as MySQL clients do.
                    let mut pw = login.password.as_bytes().to_vec();
                    pw.push(0);
                    io.write_flush(seq, &pw).await?;
                }
                Some(4) => {
                    // Full auth without TLS: ask for the server's RSA key, then
                    // send the encrypted password.
                    io.write_flush(seq, &[0x02]).await?;
                    let key = io.read().await?;
                    let seq = key.seq.wrapping_add(1);
                    if key.is_err() {
                        return Err(parse_err(&key.payload)?.into());
                    }
                    if key.first() != Some(0x01) {
                        return Err(ProtocolError::Auth("expected the server's public key".into()));
                    }
                    let pem = String::from_utf8_lossy(&key.payload[1..]).into_owned();
                    let enc = auth::caching_sha2_rsa(login.password.as_bytes(), &nonce, &pem)?;
                    io.write_flush(seq, &enc).await?;
                }
                _ => return Err(ProtocolError::Malformed("caching_sha2 auth state")),
            },
            _ => return Err(ProtocolError::Malformed("unexpected packet during backend auth")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Users;
    impl UserStore for Users {
        fn credentials(&self, user: &str) -> Option<Credentials> {
            (user == "app").then(|| Credentials { native: Some(auth::native_hash("pw")), caching_sha2: None })
        }
    }

    /// `both` has both hashes, `old` only native, `new` only a caching_sha2
    /// digest, `salted` MySQL's salted caching_sha2 form. All use "pw".
    struct Mixed {
        greeting: &'static str,
        rsa: Option<&'static auth::ServerRsaKey>,
        cache: std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>,
        remembered: std::sync::atomic::AtomicUsize,
    }

    fn rsa() -> &'static auth::ServerRsaKey {
        static KEY: std::sync::OnceLock<auth::ServerRsaKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| auth::ServerRsaKey::generate().unwrap())
    }

    fn salted() -> &'static auth::SaltedSha2 {
        static H: std::sync::OnceLock<auth::SaltedSha2> = std::sync::OnceLock::new();
        H.get_or_init(|| auth::SaltedSha2::new("pw"))
    }

    impl Mixed {
        fn new(greeting: &'static str, rsa: Option<&'static auth::ServerRsaKey>) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Mixed { greeting, rsa, cache: Default::default(), remembered: Default::default() })
        }
        fn remembered(&self) -> usize {
            self.remembered.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl UserStore for Mixed {
        fn credentials(&self, user: &str) -> Option<Credentials> {
            let digest = || Some(Sha2Secret::Digest(auth::sha2_digest(b"pw")));
            match user {
                "both" => Some(Credentials { native: Some(auth::native_hash("pw")), caching_sha2: digest() }),
                "old" => Some(Credentials { native: Some(auth::native_hash("pw")), caching_sha2: None }),
                "new" => Some(Credentials { native: None, caching_sha2: digest() }),
                "salted" => Some(Credentials { native: None, caching_sha2: Some(Sha2Secret::Salted(salted().clone())) }),
                _ => None,
            }
        }
        fn greeting_plugin(&self) -> &'static str {
            self.greeting
        }
        fn cached_digest(&self, user: &str) -> Option<[u8; 32]> {
            self.cache.lock().unwrap().get(user).copied()
        }
        fn remember_digest(&self, user: &str, digest: [u8; 32]) {
            self.remembered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.cache.lock().unwrap().insert(user.to_owned(), digest);
        }
        fn rsa_key(&self) -> Option<&auth::ServerRsaKey> {
            self.rsa
        }
    }

    async fn login_with(
        store: std::sync::Arc<Mixed>,
        user: &'static str,
        password: &'static str,
    ) -> Result<()> {
        login_over(store, user, password, false).await.map(|_| ())
    }

    /// Logs in over an in-memory pipe; `local` marks both ends as a Unix socket.
    async fn login_over(
        store: std::sync::Arc<Mixed>,
        user: &'static str,
        password: &'static str,
        local: bool,
    ) -> Result<AcceptedClient> {
        let (a, b) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut io = PacketStream::new(Stream::Plain(a), 1 << 20);
            io.set_local(local);
            let acc = accept_client(&mut io, &*store, 1, "8.4.0", cap::OFFERED, None).await?;
            finish_accept(&mut io, acc.next_seq).await?;
            Ok(acc)
        });
        let mut io = PacketStream::new(Stream::Plain(b), 1 << 20);
        io.set_local(local);
        let login = BackendLogin {
            user,
            password,
            database: None,
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            attrs: vec![],
            tls: None,
        };
        let r = connect_backend(&mut io, &login).await.map(|_| ());
        drop(io);
        let s = server.await.expect("server task");
        assert_eq!(r.is_ok(), s.is_ok(), "client and server disagree: {r:?} / {s:?}");
        r.and(s)
    }

    #[tokio::test]
    async fn full_auth_over_a_unix_socket_sends_the_password_in_clear() {
        // No RSA key and no TLS: only a local connection can carry the password.
        let store = Mixed::new(CACHING_SHA2, None);
        assert!(denied(login_over(store.clone(), "salted", "wrong", true).await.map(|_| ())));
        let acc = login_over(store.clone(), "salted", "pw", true).await.unwrap();
        assert_eq!(acc.login, LoginMethod::Sha2FullSocket);
        assert!(!acc.tls);
        assert_eq!(store.remembered(), 1);
        assert_eq!(login_over(store.clone(), "salted", "pw", true).await.unwrap().login, LoginMethod::Sha2Fast);
        // The same store over TCP without TLS still cannot do full authentication.
        let cold = Mixed::new(CACHING_SHA2, None);
        assert!(denied(login_over(cold, "salted", "pw", false).await.map(|_| ())));
    }

    async fn login_as(greeting: &'static str, user: &'static str, password: &'static str) -> Result<()> {
        login_with(Mixed::new(greeting, Some(rsa())), user, password).await
    }

    fn denied(r: Result<()>) -> bool {
        matches!(r, Err(ProtocolError::Server { code: 1045, .. }))
    }

    #[tokio::test]
    async fn salted_full_auth_then_fast_path() {
        let store = Mixed::new(CACHING_SHA2, Some(rsa()));
        // Wrong password: full authentication, refused, nothing cached.
        assert!(denied(login_with(store.clone(), "salted", "wrong").await));
        assert_eq!(store.remembered(), 0);
        // First good login: full authentication with the RSA key, then cached.
        login_with(store.clone(), "salted", "pw").await.unwrap();
        assert_eq!(store.remembered(), 1);
        // Later logins take the fast path: nothing new is remembered.
        login_with(store.clone(), "salted", "pw").await.unwrap();
        login_with(store.clone(), "salted", "pw").await.unwrap();
        assert_eq!(store.remembered(), 1);
        // A wrong password with a warm cache still fails.
        assert!(denied(login_with(store.clone(), "salted", "wrong").await));
        // A native greeting switches the client to caching_sha2 and still works.
        login_with(Mixed::new(NATIVE, Some(rsa())), "salted", "pw").await.unwrap();
    }

    #[tokio::test]
    async fn salted_without_tls_needs_an_rsa_key() {
        let store = Mixed::new(CACHING_SHA2, None);
        assert!(denied(login_with(store.clone(), "salted", "pw").await));
        assert_eq!(store.remembered(), 0);
        // A digest user does not need full authentication at all.
        login_with(store, "new", "pw").await.unwrap();
    }

    #[tokio::test]
    async fn both_plugins_and_switching() {
        for greeting in [CACHING_SHA2, NATIVE] {
            for user in ["both", "old", "new", "salted"] {
                login_as(greeting, user, "pw").await.unwrap_or_else(|e| panic!("{user} with {greeting}: {e}"));
                match login_as(greeting, user, "wrong").await {
                    Err(ProtocolError::Server { code: 1045, .. }) => {}
                    other => panic!("{user} with {greeting} and a wrong password: {other:?}"),
                }
            }
            assert!(login_as(greeting, "nobody", "pw").await.is_err());
        }
    }

    #[test]
    fn server_handshake_round_trip() {
        let hs = ServerHandshake {
            server_version: "8.4.0-tenant-guard".into(),
            connection_id: 7,
            nonce: auth::random_nonce().to_vec(),
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            status: 2,
            auth_plugin: NATIVE.into(),
        };
        let back = ServerHandshake::parse(&hs.encode()).unwrap();
        assert_eq!(back.nonce, hs.nonce);
        assert_eq!(back.capabilities, hs.capabilities);
        assert_eq!(back.auth_plugin, NATIVE);
        assert_eq!(back.connection_id, 7);
    }

    #[test]
    fn client_handshake_round_trip() {
        let c = ClientHandshake {
            capabilities: cap::OFFERED | cap::CONNECT_WITH_DB,
            max_packet: 1 << 24,
            charset: UTF8MB4_GENERAL_CI,
            username: "app".into(),
            auth_response: vec![1; 20],
            database: Some("app".into()),
            auth_plugin: Some(NATIVE.into()),
            attrs: vec![("_client_name".into(), "test".into())],
        };
        let back = ClientHandshake::parse(&c.encode()).unwrap();
        assert_eq!(back.username, "app");
        assert_eq!(back.database.as_deref(), Some("app"));
        assert_eq!(back.auth_response, vec![1; 20]);
        assert_eq!(back.attrs, c.attrs);
    }

    /// Full login: our client side against our server side.
    #[tokio::test]
    async fn login_against_ourselves() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut io = PacketStream::new(Stream::Plain(a), 1 << 20);
            let acc = accept_client(&mut io, &Users, 1, "8.4.0", cap::OFFERED, None).await?;
            finish_accept(&mut io, acc.next_seq).await?;
            Ok::<_, ProtocolError>(acc)
        });
        let mut io = PacketStream::new(Stream::Plain(b), 1 << 20);
        let login = BackendLogin {
            user: "app",
            password: "pw",
            database: Some("app"),
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            attrs: vec![],
            tls: None,
        };
        let info = connect_backend(&mut io, &login).await.unwrap();
        assert_eq!(info.capabilities & cap::MULTI_STATEMENTS, 0);
        let acc = server.await.unwrap().unwrap();
        assert_eq!(acc.handshake.database.as_deref(), Some("app"));
    }

    #[tokio::test]
    async fn wrong_password_is_refused() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut io = PacketStream::new(Stream::Plain(a), 1 << 20);
            accept_client(&mut io, &Users, 1, "8.4.0", cap::OFFERED, None).await.map(|_| ())
        });
        let mut io = PacketStream::new(Stream::Plain(b), 1 << 20);
        let login = BackendLogin {
            user: "app",
            password: "nope",
            database: None,
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            attrs: vec![],
            tls: None,
        };
        match connect_backend(&mut io, &login).await {
            Err(ProtocolError::Server { code: 1045, .. }) => {}
            other => panic!("expected access denied, got {other:?}"),
        }
        assert!(server.await.unwrap().is_err());
    }

    mod tls {
        use super::*;
        use crate::tls::{BackendTlsMode, BackendTlsOptions, backend_tls, server_config};

        struct Certs {
            dir: std::path::PathBuf,
        }

        impl Certs {
            /// A self-signed certificate for `localhost`.
            fn new(tag: &str) -> Self {
                let dir = std::env::temp_dir().join(format!("tg-tls-{tag}-{}", std::process::id()));
                std::fs::create_dir_all(&dir).unwrap();
                let c = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                std::fs::write(dir.join("cert.pem"), c.cert.pem()).unwrap();
                std::fs::write(dir.join("key.pem"), c.signing_key.serialize_pem()).unwrap();
                Certs { dir }
            }
            fn cert(&self) -> std::path::PathBuf {
                self.dir.join("cert.pem")
            }
            fn key(&self) -> std::path::PathBuf {
                self.dir.join("key.pem")
            }
        }

        impl Drop for Certs {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        fn login<'a>(tls: Option<&'a BackendTls>) -> BackendLogin<'a> {
            BackendLogin {
                user: "app",
                password: "pw",
                database: None,
                capabilities: cap::OFFERED,
                charset: UTF8MB4_GENERAL_CI,
                attrs: vec![],
                tls,
            }
        }

        /// Runs our server side (with `server_tls`) against our client side (with `client_tls`).
        async fn run(server_tls: Option<ClientTls>, client_tls: Option<BackendTls>) -> (Result<BackendInfo>, Result<AcceptedClient>) {
            let (a, b) = tokio::io::duplex(1 << 16);
            let server = tokio::spawn(async move {
                let mut io = PacketStream::new(Stream::Plain(a), 1 << 20);
                let acc = accept_client(&mut io, &Users, 1, "8.4.0", cap::OFFERED, server_tls.as_ref()).await?;
                finish_accept(&mut io, acc.next_seq).await?;
                // Prove the connection still carries packets after login.
                let p = io.read().await?;
                io.write_flush(p.seq.wrapping_add(1), &p.payload).await?;
                Ok::<_, ProtocolError>(acc)
            });
            let mut io = PacketStream::new(Stream::Plain(b), 1 << 20);
            let info = match connect_backend(&mut io, &login(client_tls.as_ref())).await {
                Ok(info) => {
                    io.write_flush(0, b"echo").await.unwrap();
                    assert_eq!(io.read().await.unwrap().payload, b"echo");
                    Ok(info)
                }
                Err(e) => Err(e),
            };
            // Close our end, so a server still waiting for a packet sees EOF.
            drop(io);
            (info, server.await.unwrap())
        }

        fn acceptor(c: &Certs, required: bool) -> ClientTls {
            ClientTls { acceptor: TlsAcceptor::from(server_config(&c.cert(), &c.key()).unwrap()), required }
        }

        fn connector(c: &Certs, mode: BackendTlsMode, name: &str) -> BackendTls {
            let ca = c.cert();
            backend_tls(&BackendTlsOptions { mode, ca: Some(&ca), client_cert: None, server_name: name }).unwrap()
        }

        #[tokio::test]
        async fn salted_full_auth_over_tls_needs_no_rsa_key() {
            let c = Certs::new("salted");
            let store = Mixed::new(CACHING_SHA2, None);
            for (password, ok) in [("wrong", false), ("pw", true), ("pw", true)] {
                let (a, b) = tokio::io::duplex(1 << 16);
                let server_store = store.clone();
                let tls = acceptor(&c, true);
                let server = tokio::spawn(async move {
                    let mut io = PacketStream::new(Stream::Plain(a), 1 << 20);
                    let acc = accept_client(&mut io, &*server_store, 1, "8.4.0", cap::OFFERED, Some(&tls)).await?;
                    finish_accept(&mut io, acc.next_seq).await
                });
                let mut io = PacketStream::new(Stream::Plain(b), 1 << 20);
                let backend = connector(&c, BackendTlsMode::VerifyIdentity, "localhost");
                let login = BackendLogin { user: "salted", password, ..login(Some(&backend)) };
                let r = connect_backend(&mut io, &login).await;
                drop(io);
                let s = server.await.unwrap();
                assert_eq!(r.is_ok(), ok, "{password}: {r:?}");
                assert_eq!(s.is_ok(), ok);
            }
            // One full authentication (the first good login); the second was fast.
            assert_eq!(store.remembered(), 1);
        }

        #[tokio::test]
        async fn login_over_verified_tls() {
            let c = Certs::new("ok");
            let (info, acc) = run(Some(acceptor(&c, true)), Some(connector(&c, BackendTlsMode::VerifyIdentity, "localhost"))).await;
            assert!(info.unwrap().tls);
            let acc = acc.unwrap();
            assert!(acc.tls);
            assert_eq!(acc.capabilities & cap::SSL, 0, "SSL must not leak into the relayed capabilities");
        }

        #[tokio::test]
        async fn host_name_is_checked_only_by_verify_identity() {
            let c = Certs::new("name");
            let (info, _) = run(Some(acceptor(&c, false)), Some(connector(&c, BackendTlsMode::VerifyIdentity, "db.example"))).await;
            assert!(info.is_err(), "wrong host name must fail verify_identity");
            let (info, _) = run(Some(acceptor(&c, false)), Some(connector(&c, BackendTlsMode::VerifyCa, "db.example"))).await;
            assert!(info.unwrap().tls);
        }

        #[tokio::test]
        async fn unknown_ca_is_refused() {
            let server = Certs::new("srv");
            let other = Certs::new("other");
            let (info, _) = run(Some(acceptor(&server, false)), Some(connector(&other, BackendTlsMode::VerifyCa, "localhost"))).await;
            assert!(info.is_err());
            // Without a CA, `required` encrypts but trusts any certificate.
            let any = backend_tls(&BackendTlsOptions {
                mode: BackendTlsMode::Required,
                ca: None,
                client_cert: None,
                server_name: "localhost",
            })
            .unwrap();
            let (info, _) = run(Some(acceptor(&server, false)), Some(any)).await;
            assert!(info.unwrap().tls);
        }

        #[tokio::test]
        async fn plain_client_is_refused_when_tls_is_required() {
            let c = Certs::new("req");
            let (info, acc) = run(Some(acceptor(&c, true)), None).await;
            match info {
                Err(ProtocolError::Server { code: 3159, .. }) => {}
                other => panic!("expected 3159, got {other:?}"),
            }
            assert!(acc.is_err());
            // Optional TLS: a plain client still logs in.
            let (info, acc) = run(Some(acceptor(&c, false)), None).await;
            assert!(!info.unwrap().tls);
            assert!(!acc.unwrap().tls);
        }

        #[tokio::test]
        async fn a_unix_socket_counts_as_secure_transport() {
            let c = Certs::new("sock");
            let tls = acceptor(&c, true);
            let (a, b) = tokio::io::duplex(1 << 16);
            let server = tokio::spawn(async move {
                let mut io = PacketStream::new(Stream::Plain(a), 1 << 20);
                io.set_local(true);
                let acc = accept_client(&mut io, &Users, 1, "8.4.0", cap::OFFERED, Some(&tls)).await?;
                finish_accept(&mut io, acc.next_seq).await?;
                Ok::<_, ProtocolError>(acc)
            });
            let mut io = PacketStream::new(Stream::Plain(b), 1 << 20);
            let info = connect_backend(&mut io, &login(None)).await;
            drop(io);
            assert!(!info.unwrap().tls, "a plain local client logs in although TLS is required");
            assert!(!server.await.unwrap().unwrap().tls);
        }

        #[tokio::test]
        async fn backend_without_tls() {
            let c = Certs::new("none");
            let (info, _) = run(None, Some(connector(&c, BackendTlsMode::VerifyCa, "localhost"))).await;
            assert!(matches!(info, Err(ProtocolError::Unsupported(_))), "{info:?}");
            let preferred = connector(&c, BackendTlsMode::Preferred, "localhost");
            let (info, _) = run(None, Some(preferred)).await;
            assert!(!info.unwrap().tls, "preferred falls back to plain");
        }
    }
}
