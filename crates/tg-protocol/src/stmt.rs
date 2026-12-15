//! Prepared statements: the PREPARE_OK header and the parameters of
//! COM_STMT_EXECUTE.

use crate::buf::Reader;
use crate::{ProtocolError, Result};

/// Header of a COM_STMT_PREPARE OK response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrepareOk {
    pub statement_id: u32,
    pub num_columns: u16,
    pub num_params: u16,
}

pub fn parse_prepare_ok(payload: &[u8]) -> Result<PrepareOk> {
    let mut r = Reader::new(payload);
    if r.u8()? != 0 {
        return Err(ProtocolError::Malformed("not a PREPARE_OK"));
    }
    let statement_id = r.u32()?;
    let num_columns = r.u16()?;
    let num_params = r.u16()?;
    Ok(PrepareOk { statement_id, num_columns, num_params })
}

/// Replaces the statement id at offset `at` of a payload.
pub fn set_statement_id(payload: &mut [u8], at: usize, id: u32) -> Result<()> {
    let slot = payload
        .get_mut(at..at + 4)
        .ok_or(ProtocolError::Malformed("short statement packet"))?;
    slot.copy_from_slice(&id.to_le_bytes());
    Ok(())
}

pub fn statement_id(payload: &[u8], at: usize) -> Result<u32> {
    let mut r = Reader::new(payload.get(at..).ok_or(ProtocolError::Malformed("short packet"))?);
    r.u32()
}

/// Offset of the `new_params_bound` byte in COM_STMT_EXECUTE.
fn bound_flag_offset(num_params: usize) -> usize {
    1 + 4 + 1 + 4 + num_params.div_ceil(8)
}

/// The raw parameter types (2 bytes each) if this execute packet sends them.
pub fn execute_types(payload: &[u8], num_params: usize) -> Result<Option<Vec<u8>>> {
    if num_params == 0 {
        return Ok(None);
    }
    let at = bound_flag_offset(num_params);
    match payload.get(at) {
        Some(1) => payload
            .get(at + 1..at + 1 + 2 * num_params)
            .map(|t| Some(t.to_vec()))
            .ok_or(ProtocolError::Malformed("short parameter types")),
        Some(_) => Ok(None),
        None => Err(ProtocolError::Malformed("short COM_STMT_EXECUTE")),
    }
}

/// Makes an execute packet carry `types`, for a statement the backend has not
/// seen types for yet (after it was prepared again).
pub fn with_types(payload: &[u8], num_params: usize, types: &[u8]) -> Result<Vec<u8>> {
    if num_params == 0 || types.len() != 2 * num_params {
        return Err(ProtocolError::Malformed("parameter types do not match"));
    }
    let at = bound_flag_offset(num_params);
    match payload.get(at) {
        Some(1) => Ok(payload.to_vec()),
        Some(_) => {
            let mut out = Vec::with_capacity(payload.len() + types.len());
            out.extend_from_slice(&payload[..at]);
            out.push(1);
            out.extend_from_slice(types);
            out.extend_from_slice(&payload[at + 1..]);
            Ok(out)
        }
        None => Err(ProtocolError::Malformed("short COM_STMT_EXECUTE")),
    }
}

/// A bound parameter value, as far as tenant checks need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamValue {
    Null,
    Int(i64),
    UInt(u64),
    Bytes(Vec<u8>),
    /// A type whose value is irrelevant for tenant checks (dates, floats, ...).
    Other,
}

// Column types (enum_field_types).
const T_DECIMAL: u8 = 0x00;
const T_TINY: u8 = 0x01;
const T_SHORT: u8 = 0x02;
const T_LONG: u8 = 0x03;
const T_FLOAT: u8 = 0x04;
const T_DOUBLE: u8 = 0x05;
const T_NULL: u8 = 0x06;
const T_TIMESTAMP: u8 = 0x07;
const T_LONGLONG: u8 = 0x08;
const T_INT24: u8 = 0x09;
const T_DATE: u8 = 0x0a;
const T_TIME: u8 = 0x0b;
const T_DATETIME: u8 = 0x0c;
const T_YEAR: u8 = 0x0d;

/// Decodes the parameters of COM_STMT_EXECUTE.
///
/// `types` holds the types bound by an earlier execute (they are only sent when
/// `new_params_bound` is set); it is updated in place. `long_data` marks
/// parameters that were sent with COM_STMT_SEND_LONG_DATA.
pub fn parse_execute_params(
    payload: &[u8],
    num_params: usize,
    types: &mut Vec<(u8, bool)>,
    long_data: &[bool],
) -> Result<Vec<ParamValue>> {
    let mut r = Reader::new(payload);
    r.skip(1 + 4)?; // command, statement id
    let flags = r.u8()?;
    if flags != 0 {
        return Err(ProtocolError::Unsupported("cursors in COM_STMT_EXECUTE".into()));
    }
    r.skip(4)?; // iteration count
    if num_params == 0 {
        return Ok(vec![]);
    }
    let bitmap = r.bytes(num_params.div_ceil(8))?.to_vec();
    let new_bound = r.u8()?;
    if new_bound == 1 {
        types.clear();
        for _ in 0..num_params {
            let t = r.u8()?;
            let flags = r.u8()?;
            types.push((t, flags & 0x80 != 0));
        }
    }
    if types.len() != num_params {
        return Err(ProtocolError::Malformed("parameter types were never sent"));
    }
    let mut out = Vec::with_capacity(num_params);
    for (i, &(t, unsigned)) in types.iter().enumerate() {
        if bitmap[i / 8] & (1 << (i % 8)) != 0 {
            out.push(ParamValue::Null);
            continue;
        }
        if long_data.get(i).copied().unwrap_or(false) {
            out.push(ParamValue::Other);
            continue;
        }
        let v = match t {
            T_TINY => {
                let b = r.u8()?;
                if unsigned { ParamValue::UInt(b as u64) } else { ParamValue::Int(b as i8 as i64) }
            }
            T_SHORT | T_YEAR => {
                let v = r.u16()?;
                if unsigned { ParamValue::UInt(v as u64) } else { ParamValue::Int(v as i16 as i64) }
            }
            T_LONG | T_INT24 => {
                let v = r.u32()?;
                if unsigned { ParamValue::UInt(v as u64) } else { ParamValue::Int(v as i32 as i64) }
            }
            T_LONGLONG => {
                let v = r.u64()?;
                if unsigned { ParamValue::UInt(v) } else { ParamValue::Int(v as i64) }
            }
            T_FLOAT => {
                r.skip(4)?;
                ParamValue::Other
            }
            T_DOUBLE => {
                r.skip(8)?;
                ParamValue::Other
            }
            T_NULL => ParamValue::Null,
            T_DATE | T_DATETIME | T_TIMESTAMP | T_TIME => {
                let n = r.u8()? as usize;
                r.skip(n)?;
                ParamValue::Other
            }
            T_DECIMAL | 0x0f..=0xff => ParamValue::Bytes(r.lenenc_bytes()?.to_vec()),
            _ => return Err(ProtocolError::Unsupported(format!("parameter type {t:#x}"))),
        };
        out.push(v);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_int_and_string_params() {
        // COM_STMT_EXECUTE, id 1, no cursor, iteration 1, 2 params
        let mut p = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0];
        p.push(0b0000_0000); // null bitmap
        p.push(1); // new params bound
        p.extend_from_slice(&[T_LONGLONG, 0, 0xfd, 0]); // bigint, varstring
        p.extend_from_slice(&42i64.to_le_bytes());
        p.extend_from_slice(&[3, b'a', b'b', b'c']);
        let mut types = vec![];
        let v = parse_execute_params(&p, 2, &mut types, &[]).unwrap();
        assert_eq!(v, vec![ParamValue::Int(42), ParamValue::Bytes(b"abc".to_vec())]);

        // A later execute reuses the bound types.
        let mut p2 = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0b10, 0];
        p2.extend_from_slice(&7i64.to_le_bytes());
        let v = parse_execute_params(&p2, 2, &mut types, &[]).unwrap();
        assert_eq!(v, vec![ParamValue::Int(7), ParamValue::Null]);
    }

    #[test]
    fn types_are_added_when_missing() {
        let first = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, T_LONGLONG, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let types = execute_types(&first, 1).unwrap().unwrap();
        assert_eq!(types, vec![T_LONGLONG, 0]);
        let later = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(execute_types(&later, 1).unwrap(), None);
        let fixed = with_types(&later, 1, &types).unwrap();
        let mut t = vec![];
        assert_eq!(parse_execute_params(&fixed, 1, &mut t, &[]).unwrap(), vec![ParamValue::Int(2)]);
    }

    #[test]
    fn truncated_is_an_error() {
        let p = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, T_LONGLONG, 0, 1, 2];
        assert!(parse_execute_params(&p, 1, &mut vec![], &[]).is_err());
    }
}
