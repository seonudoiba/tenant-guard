//! Connection phase on both sides.
//!
//! * [`accept_client`]: the proxy acts as a server and authenticates the
//!   application with `mysql_native_password`.
//! * [`connect_backend`]: the proxy acts as a client and logs in to MySQL with its
//!   own credentials (`mysql_native_password` or `caching_sha2_password`).

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::auth::{self, CACHING_SHA2, NATIVE};
use crate::buf::{Reader, put_lenenc_bytes, put_nul_str};
use crate::consts::{UTF8MB4_GENERAL_CI, cap, status};
use crate::packet::PacketStream;
use crate::response::{err_packet, ok_packet, parse_err};
use crate::{ProtocolError, Result};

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

/// Checks a client's credentials. Returns the user's stored native hash.
pub trait UserStore {
    fn native_hash(&self, user: &str) -> Option<String>;
}

/// The result of a successful client handshake.
#[derive(Debug, Clone)]
pub struct AcceptedClient {
    pub handshake: ClientHandshake,
    /// Capabilities in effect for this connection.
    pub capabilities: u32,
    /// Sequence id for the next packet the proxy sends (the OK is not sent yet).
    pub next_seq: u8,
}

/// Runs the server side of the handshake. On success the caller must send the
/// final OK (or an ERR if the backend is unreachable) with `next_seq`.
pub async fn accept_client<S, U>(
    io: &mut PacketStream<S>,
    users: &U,
    connection_id: u32,
    server_version: &str,
    offered: u32,
) -> Result<AcceptedClient>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: UserStore + ?Sized,
{
    let nonce = auth::random_nonce();
    let hs = ServerHandshake {
        server_version: server_version.to_owned(),
        connection_id,
        nonce: nonce.to_vec(),
        capabilities: offered & !cap::STRIPPED,
        charset: UTF8MB4_GENERAL_CI,
        status: status::AUTOCOMMIT,
        auth_plugin: NATIVE.to_owned(),
    };
    io.write_flush(0, &hs.encode()).await?;

    let p = io.read().await?;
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

    if client.auth_plugin.as_deref().is_some_and(|p| p != NATIVE) {
        // Ask the client to switch to mysql_native_password with our nonce.
        let mut b = BytesMut::new();
        b.put_u8(0xfe);
        put_nul_str(&mut b, NATIVE.as_bytes());
        put_nul_str(&mut b, &nonce);
        io.write_flush(seq, &b).await?;
        let p = io.read().await?;
        response = p.payload;
        seq = p.seq.wrapping_add(1);
    }

    let ok = match users.native_hash(&client.username) {
        Some(hash) => auth::native_verify(&hash, &nonce, &response)?,
        None => false,
    };
    if !ok {
        let msg = format!("Access denied for user '{}' (tenant-guard)", client.username);
        io.write_flush(seq, &err_packet(1045, "28000", &msg)).await?;
        return Err(ProtocolError::Auth(format!("bad credentials for `{}`", client.username)));
    }
    Ok(AcceptedClient { handshake: client, capabilities, next_seq: seq })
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
}

#[derive(Debug, Clone)]
pub struct BackendInfo {
    pub server_version: String,
    pub connection_id: u32,
    pub capabilities: u32,
    pub status: u16,
}

/// Runs the client side of the handshake against MySQL.
pub async fn connect_backend<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut PacketStream<S>,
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
    io.write_flush(p.seq.wrapping_add(1), &response.encode()).await?;

    loop {
        let p = io.read().await?;
        let seq = p.seq.wrapping_add(1);
        match p.first() {
            Some(0x00) => {
                let status = crate::response::status_of(&p).unwrap_or(status::AUTOCOMMIT);
                return Ok(BackendInfo {
                    server_version: hs.server_version,
                    connection_id: hs.connection_id,
                    capabilities,
                    status,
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
                Some(4) => {
                    // Full auth: ask for the server's RSA key, then send the
                    // encrypted password.
                    io.write_flush(seq, &[0x02]).await?;
                    let key = io.read().await?;
                    let seq = key.seq.wrapping_add(1);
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
        fn native_hash(&self, user: &str) -> Option<String> {
            (user == "app").then(|| auth::native_hash("pw"))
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
            let mut io = PacketStream::new(a, 1 << 20);
            let acc = accept_client(&mut io, &Users, 1, "8.4.0", cap::OFFERED).await?;
            finish_accept(&mut io, acc.next_seq).await?;
            Ok::<_, ProtocolError>(acc)
        });
        let mut io = PacketStream::new(b, 1 << 20);
        let login = BackendLogin {
            user: "app",
            password: "pw",
            database: Some("app"),
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            attrs: vec![],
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
            let mut io = PacketStream::new(a, 1 << 20);
            accept_client(&mut io, &Users, 1, "8.4.0", cap::OFFERED).await.map(|_| ())
        });
        let mut io = PacketStream::new(b, 1 << 20);
        let login = BackendLogin {
            user: "app",
            password: "nope",
            database: None,
            capabilities: cap::OFFERED,
            charset: UTF8MB4_GENERAL_CI,
            attrs: vec![],
        };
        match connect_backend(&mut io, &login).await {
            Err(ProtocolError::Server { code: 1045, .. }) => {}
            other => panic!("expected access denied, got {other:?}"),
        }
        assert!(server.await.unwrap().is_err());
    }
}
