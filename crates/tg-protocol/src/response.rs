//! OK / ERR / EOF packets and result-set boundaries.

use bytes::{BufMut, BytesMut};

use crate::buf::{Reader, put_lenenc_int};
use crate::consts::cap;
use crate::packet::Packet;
use crate::{ProtocolError, Result};

pub fn ok_packet(affected: u64, last_insert_id: u64, status: u16, warnings: u16) -> Vec<u8> {
    let mut b = BytesMut::with_capacity(16);
    b.put_u8(0x00);
    put_lenenc_int(&mut b, affected);
    put_lenenc_int(&mut b, last_insert_id);
    b.put_u16_le(status);
    b.put_u16_le(warnings);
    b.to_vec()
}

pub fn err_packet(code: u16, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut b = BytesMut::with_capacity(16 + message.len());
    b.put_u8(0xff);
    b.put_u16_le(code);
    b.put_u8(b'#');
    let mut state = [b'H', b'Y', b'0', b'0', b'0'];
    for (i, c) in sqlstate.bytes().take(5).enumerate() {
        state[i] = c;
    }
    b.put_slice(&state);
    b.put_slice(message.as_bytes());
    b.to_vec()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrInfo {
    pub code: u16,
    pub state: String,
    pub message: String,
}

pub fn parse_err(payload: &[u8]) -> Result<ErrInfo> {
    let mut r = Reader::new(payload);
    if r.u8()? != 0xff {
        return Err(ProtocolError::Malformed("not an ERR packet"));
    }
    let code = r.u16()?;
    let mut state = String::new();
    let rest = r.rest();
    let msg = if rest.first() == Some(&b'#') && rest.len() >= 6 {
        state = String::from_utf8_lossy(&rest[1..6]).into_owned();
        &rest[6..]
    } else {
        rest
    };
    Ok(ErrInfo { code, state, message: String::from_utf8_lossy(msg).into_owned() })
}

impl From<ErrInfo> for ProtocolError {
    fn from(e: ErrInfo) -> Self {
        ProtocolError::Server { code: e.code, state: e.state, message: e.message }
    }
}

/// Server status flags from an OK packet or EOF/terminator packet.
pub fn status_of(p: &Packet) -> Option<u16> {
    let mut r = Reader::new(&p.payload);
    match r.u8().ok()? {
        0x00 => {
            r.lenenc_int().ok()?;
            r.lenenc_int().ok()?;
            r.u16().ok()
        }
        0xfe if p.payload.len() <= 5 => {
            // Classic EOF: header, warnings, status.
            r.u16().ok()?;
            r.u16().ok()
        }
        0xfe => {
            // OK packet with 0xFE header (DEPRECATE_EOF terminator).
            r.lenenc_int().ok()?;
            r.lenenc_int().ok()?;
            r.u16().ok()
        }
        _ => None,
    }
}

/// What the first packet of a COM_QUERY / COM_STMT_EXECUTE response is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstPacket {
    Ok,
    Err,
    LocalInfile,
    /// A result set with this many columns follows.
    ResultSet(u64),
}

pub fn classify_first(p: &Packet) -> Result<FirstPacket> {
    match p.first() {
        Some(0x00) => Ok(FirstPacket::Ok),
        Some(0xff) => Ok(FirstPacket::Err),
        Some(0xfb) => Ok(FirstPacket::LocalInfile),
        Some(_) => {
            let n = Reader::new(&p.payload)
                .lenenc_int()?
                .ok_or(ProtocolError::Malformed("column count"))?;
            Ok(FirstPacket::ResultSet(n))
        }
        None => Err(ProtocolError::Malformed("empty response")),
    }
}

/// Whether EOF packets follow column definitions for these capabilities.
pub fn uses_eof(caps: u32) -> bool {
    caps & cap::DEPRECATE_EOF == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_and_err_round_trip() {
        let ok = Packet { seq: 1, payload: ok_packet(3, 9, 0x0003, 0) };
        assert!(ok.is_ok());
        assert_eq!(status_of(&ok), Some(0x0003));

        let e = err_packet(1142, "42000", "tenant-guard: deny_table `x`");
        let info = parse_err(&e).unwrap();
        assert_eq!(info.code, 1142);
        assert_eq!(info.state, "42000");
        assert_eq!(info.message, "tenant-guard: deny_table `x`");
    }

    #[test]
    fn eof_status() {
        let eof = Packet { seq: 5, payload: vec![0xfe, 0, 0, 0x22, 0x00] };
        assert!(eof.is_eof());
        assert_eq!(status_of(&eof), Some(0x0022));
    }
}
