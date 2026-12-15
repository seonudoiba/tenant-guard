//! Reading and writing protocol primitives (fixed ints, length-encoded ints and
//! strings, NUL-terminated strings).

use bytes::{BufMut, BytesMut};

use crate::{ProtocolError, Result};

/// A cursor over a packet payload. Every read is bounds-checked.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let r = &self.data[self.pos..];
        self.pos = self.data.len();
        r
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(ProtocolError::Malformed("unexpected end of packet"));
        }
        let r = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(r)
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Result<u32> {
        let b = self.bytes(3)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], 0]))
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    /// Length-encoded integer. `None` for the NULL marker (0xFB).
    pub fn lenenc_int(&mut self) -> Result<Option<u64>> {
        match self.u8()? {
            n @ 0..=0xfa => Ok(Some(n as u64)),
            0xfb => Ok(None),
            0xfc => Ok(Some(self.u16()? as u64)),
            0xfd => Ok(Some(self.u24()? as u64)),
            0xfe => Ok(Some(self.u64()?)),
            0xff => Err(ProtocolError::Malformed("0xff is not a length-encoded integer")),
        }
    }

    pub fn lenenc_bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.lenenc_int()?.ok_or(ProtocolError::Malformed("NULL length"))?;
        let n = usize::try_from(n).map_err(|_| ProtocolError::Malformed("length too large"))?;
        self.bytes(n)
    }

    pub fn nul_bytes(&mut self) -> Result<&'a [u8]> {
        let rest = &self.data[self.pos..];
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(ProtocolError::Malformed("missing NUL terminator"))?;
        self.pos += end + 1;
        Ok(&rest[..end])
    }

    pub fn nul_string(&mut self) -> Result<String> {
        Ok(String::from_utf8_lossy(self.nul_bytes()?).into_owned())
    }
}

pub fn put_lenenc_int(buf: &mut BytesMut, n: u64) {
    match n {
        0..=0xfa => buf.put_u8(n as u8),
        0xfb..=0xffff => {
            buf.put_u8(0xfc);
            buf.put_u16_le(n as u16);
        }
        0x1_0000..=0xff_ffff => {
            buf.put_u8(0xfd);
            buf.put_uint_le(n, 3);
        }
        _ => {
            buf.put_u8(0xfe);
            buf.put_u64_le(n);
        }
    }
}

pub fn put_lenenc_bytes(buf: &mut BytesMut, b: &[u8]) {
    put_lenenc_int(buf, b.len() as u64);
    buf.put_slice(b);
}

pub fn put_nul_str(buf: &mut BytesMut, s: &[u8]) {
    buf.put_slice(s);
    buf.put_u8(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenenc_round_trip() {
        for n in [0u64, 250, 251, 0xffff, 0x10000, 0xff_ffff, 0x100_0000, u64::MAX] {
            let mut b = BytesMut::new();
            put_lenenc_int(&mut b, n);
            assert_eq!(Reader::new(&b).lenenc_int().unwrap(), Some(n), "{n}");
        }
    }

    #[test]
    fn short_reads_are_errors() {
        assert!(Reader::new(&[0xfc, 1]).lenenc_int().is_err());
        assert!(Reader::new(&[]).u8().is_err());
        assert!(Reader::new(b"abc").nul_bytes().is_err());
        assert!(Reader::new(&[5, 1, 2]).lenenc_bytes().is_err());
    }
}
