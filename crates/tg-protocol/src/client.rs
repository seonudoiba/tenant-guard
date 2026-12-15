//! A minimal text-protocol client, for the proxy's own queries to the backend
//! (such as reading `information_schema` for `registry draft`).

use tokio::io::{AsyncRead, AsyncWrite};

use crate::buf::Reader;
use crate::consts::com;
use crate::packet::PacketStream;
use crate::response::{FirstPacket, classify_first, parse_err, uses_eof};
use crate::{ProtocolError, Result};

/// One row of a text result set; `None` is SQL NULL.
pub type Row = Vec<Option<String>>;

/// Runs one statement and returns its rows (empty for statements without a
/// result set). `caps` are the capabilities negotiated with the server.
pub async fn query<S: AsyncRead + AsyncWrite + Unpin>(io: &mut PacketStream<S>, caps: u32, sql: &str) -> Result<Vec<Row>> {
    let mut payload = Vec::with_capacity(sql.len() + 1);
    payload.push(com::QUERY);
    payload.extend_from_slice(sql.as_bytes());
    io.write_flush(0, &payload).await?;

    let first = io.read().await?;
    let columns = match classify_first(&first)? {
        FirstPacket::Ok => return Ok(Vec::new()),
        FirstPacket::Err => return Err(parse_err(&first.payload)?.into()),
        FirstPacket::LocalInfile => return Err(ProtocolError::Unsupported("LOCAL INFILE".into())),
        FirstPacket::ResultSet(n) => usize::try_from(n).map_err(|_| ProtocolError::Malformed("column count"))?,
    };
    for _ in 0..columns + usize::from(uses_eof(caps)) {
        io.read().await?;
    }
    let mut rows = Vec::new();
    loop {
        let p = io.read().await?;
        if p.is_err() {
            return Err(parse_err(&p.payload)?.into());
        }
        if p.is_eof() {
            return Ok(rows);
        }
        rows.push(parse_text_row(&p.payload, columns)?);
    }
}

pub fn parse_text_row(payload: &[u8], columns: usize) -> Result<Row> {
    let mut r = Reader::new(payload);
    let mut row = Vec::with_capacity(columns);
    for _ in 0..columns {
        if r.peek() == Some(0xfb) {
            r.skip(1)?;
            row.push(None);
        } else {
            row.push(Some(String::from_utf8_lossy(r.lenenc_bytes()?).into_owned()));
        }
    }
    Ok(row)
}

/// Quotes a string literal for MySQL (backslash and quote escaping).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\'' => out.push_str("''"),
            '\\' => out.push_str("\\\\"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_rows_with_nulls() {
        let payload = [3, b'a', b'b', b'c', 0xfb, 0];
        assert_eq!(
            parse_text_row(&payload, 3).unwrap(),
            vec![Some("abc".into()), None, Some(String::new())]
        );
        assert!(parse_text_row(&[5, b'a'], 1).is_err());
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("it's"), "'it''s'");
        assert_eq!(quote(r"a\b"), r"'a\\b'");
    }
}
