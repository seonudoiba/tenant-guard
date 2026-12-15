//! MySQL client/server wire protocol, the parts tenant-guard needs on both sides:
//! packet framing, handshakes, authentication, OK/ERR packets, result-set
//! boundaries and prepared-statement parameters.

pub mod auth;
pub mod buf;
pub mod client;
pub mod consts;
pub mod handshake;
pub mod packet;
pub mod response;
pub mod stmt;
pub mod tls;

pub use packet::{Packet, PacketStream};

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed packet: {0}")]
    Malformed(&'static str),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("server error {code} ({state}): {message}")]
    Server { code: u16, state: String, message: String },
    #[error("authentication failed: {0}")]
    Auth(String),
}

pub type Result<T> = std::result::Result<T, ProtocolError>;
