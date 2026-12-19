//! Packet framing: 3-byte little-endian length, 1-byte sequence id, payload.
//! Payloads of 16 MiB - 1 or more are split over several packets; they are joined
//! on read and split again on write.

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};

use crate::consts::MAX_PACKET;
use crate::tls::{Rewind, Stream, TlsAcceptor, TlsConnector};
use crate::{ProtocolError, Result};

/// One logical packet (possibly joined from several physical ones).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Sequence id of the last physical packet.
    pub seq: u8,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn first(&self) -> Option<u8> {
        self.payload.first().copied()
    }

    pub fn is_err(&self) -> bool {
        self.first() == Some(0xff)
    }

    pub fn is_ok(&self) -> bool {
        self.first() == Some(0x00)
    }

    /// EOF packet, or an OK packet used as a terminator when DEPRECATE_EOF is set.
    pub fn is_eof(&self) -> bool {
        self.first() == Some(0xfe) && self.payload.len() < MAX_PACKET
    }
}

/// A buffered packet connection.
pub struct PacketStream<S> {
    // Not a BufStream: upgrading to TLS needs the bytes already read ahead.
    io: BufReader<BufWriter<S>>,
    max_payload: usize,
    /// The peer is on this host (a Unix socket): a secure transport, as MySQL
    /// treats one.
    local: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PacketStream<S> {
    pub fn new(stream: S, max_payload: usize) -> Self {
        PacketStream { io: BufReader::new(BufWriter::new(stream)), max_payload, local: false }
    }

    /// Marks the connection as local (a Unix socket), which MySQL counts as a
    /// secure transport: passwords may come in clear and TLS is not required.
    pub fn set_local(&mut self, local: bool) {
        self.local = local;
    }

    pub fn is_local(&self) -> bool {
        self.local
    }

    pub fn get_ref(&self) -> &S {
        self.io.get_ref().get_ref()
    }

    pub async fn read(&mut self) -> Result<Packet> {
        let mut payload = Vec::new();
        loop {
            let mut header = [0u8; 4];
            self.io.read_exact(&mut header).await?;
            let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
            let seq = header[3];
            if payload.len() + len > self.max_payload {
                return Err(ProtocolError::Malformed("packet larger than max_payload"));
            }
            let start = payload.len();
            payload.resize(start + len, 0);
            self.io.read_exact(&mut payload[start..]).await?;
            if len < MAX_PACKET {
                return Ok(Packet { seq, payload });
            }
        }
    }

    /// Writes a payload with sequence id `seq` (without flushing) and returns the
    /// next sequence id.
    pub async fn write(&mut self, mut seq: u8, payload: &[u8]) -> Result<u8> {
        let mut rest = payload;
        loop {
            let n = rest.len().min(MAX_PACKET);
            let len = (n as u32).to_le_bytes();
            self.io.write_all(&[len[0], len[1], len[2], seq]).await?;
            self.io.write_all(&rest[..n]).await?;
            seq = seq.wrapping_add(1);
            rest = &rest[n..];
            if n < MAX_PACKET {
                return Ok(seq);
            }
        }
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.io.flush().await?;
        Ok(())
    }

    pub async fn write_flush(&mut self, seq: u8, payload: &[u8]) -> Result<u8> {
        let next = self.write(seq, payload).await?;
        self.flush().await?;
        Ok(next)
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.io.shutdown().await?;
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> PacketStream<Stream<S>> {
    pub fn is_tls(&self) -> bool {
        self.get_ref().is_tls()
    }

    /// TLS, or a local socket: a password may cross it in clear.
    pub fn is_secure(&self) -> bool {
        self.is_tls() || self.local
    }

    /// Takes the plain socket out, with any bytes already read past the last
    /// packet (the start of the peer's TLS handshake).
    async fn take_plain(&mut self) -> Result<(S, Vec<u8>)> {
        self.io.flush().await?;
        let ahead = self.io.buffer().to_vec();
        let old = std::mem::replace(&mut self.io, BufReader::new(BufWriter::new(Stream::Upgrading)));
        match old.into_inner().into_inner() {
            Stream::Plain(s) => Ok((s, ahead)),
            _ => Err(ProtocolError::Malformed("TLS requested twice")),
        }
    }

    /// Server side: run the TLS handshake after the client's SSLRequest.
    pub async fn accept_tls(&mut self, acceptor: &TlsAcceptor) -> Result<()> {
        let (s, ahead) = self.take_plain().await?;
        let tls = acceptor.accept(Rewind::new(s, ahead)).await?;
        self.io = BufReader::new(BufWriter::new(Stream::Server(Box::new(tls))));
        Ok(())
    }

    /// Client side: run the TLS handshake after sending the SSLRequest.
    pub async fn connect_tls(&mut self, connector: &TlsConnector, name: ServerName<'static>) -> Result<()> {
        let (s, ahead) = self.take_plain().await?;
        let tls = connector.connect(name, Rewind::new(s, ahead)).await?;
        self.io = BufReader::new(BufWriter::new(Stream::Client(Box::new(tls))));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip_small_and_split() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut w = PacketStream::new(a, 64 << 20);
        let mut r = PacketStream::new(b, 64 << 20);
        let big = vec![7u8; MAX_PACKET + 10];
        let writer = tokio::spawn(async move {
            w.write(0, b"hello").await.unwrap();
            let next = w.write(1, &big).await.unwrap();
            assert_eq!(next, 3);
            w.write(next, &[]).await.unwrap();
            w.flush().await.unwrap();
        });
        let p = r.read().await.unwrap();
        assert_eq!((p.seq, p.payload.as_slice()), (0, &b"hello"[..]));
        let p = r.read().await.unwrap();
        assert_eq!((p.seq, p.payload.len()), (2, MAX_PACKET + 10));
        let p = r.read().await.unwrap();
        assert_eq!((p.seq, p.payload.len()), (3, 0));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized() {
        let (a, b) = tokio::io::duplex(1024);
        let mut w = PacketStream::new(a, 1024);
        let mut r = PacketStream::new(b, 10);
        tokio::spawn(async move {
            w.write_flush(0, &[0u8; 100]).await.unwrap();
        });
        assert!(r.read().await.is_err());
    }
}
