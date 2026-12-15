//! Authentication plugins.

use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::{ProtocolError, Result};

pub const NATIVE: &str = "mysql_native_password";
pub const CACHING_SHA2: &str = "caching_sha2_password";

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The nonce sent in the handshake is 20 bytes; some servers append a NUL.
fn nonce20(nonce: &[u8]) -> &[u8] {
    if nonce.len() > 20 { &nonce[..20] } else { nonce }
}

/// `mysql_native_password` client response:
/// `SHA1(pw) XOR SHA1(nonce + SHA1(SHA1(pw)))`.
pub fn native_scramble(password: &[u8], nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = sha1(&[password]);
    let stage2 = sha1(&[&stage1]);
    let mix = sha1(&[nonce20(nonce), &stage2]);
    stage1.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect()
}

/// The stored form of a native password: `SHA1(SHA1(pw))`, as MySQL writes it
/// (`*` followed by 40 upper-case hex digits).
pub fn native_hash(password: &str) -> String {
    let stage2 = sha1(&[&sha1(&[password.as_bytes()])]);
    let hex: String = stage2.iter().map(|b| format!("{b:02X}")).collect();
    format!("*{hex}")
}

fn parse_native_hash(hash: &str) -> Result<[u8; 20]> {
    let hex = hash.strip_prefix('*').unwrap_or(hash);
    if hex.len() != 40 {
        return Err(ProtocolError::Auth("password hash must be * and 40 hex digits".into()));
    }
    let mut out = [0u8; 20];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| ProtocolError::Auth("password hash is not hex".into()))?;
    }
    Ok(out)
}

/// Server side check of a native response against a stored hash.
pub fn native_verify(stored_hash: &str, nonce: &[u8], response: &[u8]) -> Result<bool> {
    let stage2 = parse_native_hash(stored_hash)?;
    if response.len() != 20 {
        return Ok(false);
    }
    let mix = sha1(&[nonce20(nonce), &stage2]);
    let stage1: Vec<u8> = response.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect();
    let candidate = sha1(&[&stage1]);
    // Constant-time comparison.
    let diff = candidate.iter().zip(stage2.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    Ok(diff == 0)
}

/// `caching_sha2_password` fast-path client response:
/// `SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + nonce)`.
pub fn caching_sha2_scramble(password: &[u8], nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let p1 = sha256(&[password]);
    let p2 = sha256(&[&p1]);
    let p3 = sha256(&[&p2, nonce20(nonce)]);
    p1.iter().zip(p3.iter()).map(|(a, b)| a ^ b).collect()
}

/// The stored form of a `caching_sha2_password` password for the proxy's own
/// users: `SHA256(SHA256(pw))`, 64 lower-case hex digits. It checks the fast-path
/// scramble without the password ever crossing the network, as MySQL does with
/// its in-memory cache.
pub fn caching_sha2_hash(password: &str) -> String {
    sha256(&[&sha256(&[password.as_bytes()])]).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_caching_sha2_hash(hash: &str) -> Result<[u8; 32]> {
    let bad = || ProtocolError::Auth("caching_sha2 hash must be 64 hex digits".into());
    if hash.len() != 64 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hash.get(i * 2..i * 2 + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// Server side check of a `caching_sha2_password` fast-path response against
/// `SHA256(SHA256(pw))`: undo the XOR with `SHA256(stored + nonce)` and hash.
pub fn caching_sha2_verify(stored: &[u8; 32], nonce: &[u8], response: &[u8]) -> bool {
    if response.len() != 32 {
        return false;
    }
    let mix = sha256(&[stored, nonce20(nonce)]);
    let p1: Vec<u8> = response.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect();
    let candidate = sha256(&[&p1]);
    candidate.iter().zip(stored.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// `caching_sha2_password` full authentication without TLS: the password plus a
/// NUL, XORed with the nonce, encrypted with the server's RSA public key (OAEP).
pub fn caching_sha2_rsa(password: &[u8], nonce: &[u8], public_key_pem: &str) -> Result<Vec<u8>> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::{Oaep, RsaPublicKey};

    let key = RsaPublicKey::from_public_key_pem(public_key_pem.trim())
        .or_else(|_| {
            use rsa::pkcs1::DecodeRsaPublicKey;
            RsaPublicKey::from_pkcs1_pem(public_key_pem.trim())
        })
        .map_err(|e| ProtocolError::Auth(format!("bad server public key: {e}")))?;
    let nonce = nonce20(nonce);
    let mut plain: Vec<u8> = password.to_vec();
    plain.push(0);
    for (i, b) in plain.iter_mut().enumerate() {
        *b ^= nonce[i % nonce.len()];
    }
    let mut rng = rsa::rand_core::OsRng;
    key.encrypt(&mut rng, Oaep::new::<sha1_010::Sha1>(), &plain)
        .map_err(|e| ProtocolError::Auth(format!("rsa: {e}")))
}

pub fn random_nonce() -> [u8; 20] {
    let mut n = [0u8; 20];
    // Printable bytes, no NUL: some clients treat the nonce as a C string.
    getrandom::fill(&mut n).expect("OS random source");
    for b in &mut n {
        *b = 0x21 + (*b % 0x5e);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caching_sha2_round_trip() {
        let nonce = random_nonce();
        let stored = parse_caching_sha2_hash(&caching_sha2_hash("secret")).unwrap();
        assert!(caching_sha2_verify(&stored, &nonce, &caching_sha2_scramble(b"secret", &nonce)));
        assert!(!caching_sha2_verify(&stored, &nonce, &caching_sha2_scramble(b"Secret", &nonce)));
        assert!(!caching_sha2_verify(&stored, &random_nonce(), &caching_sha2_scramble(b"secret", &nonce)));
        assert!(!caching_sha2_verify(&stored, &nonce, &[]));
        // A nonce with the trailing NUL some servers send gives the same result.
        let mut n21 = nonce.to_vec();
        n21.push(0);
        assert!(caching_sha2_verify(&stored, &n21, &caching_sha2_scramble(b"secret", &nonce)));
        // Known value: SHA256(SHA256("secret")).
        assert_eq!(caching_sha2_hash("secret"), "3881219d087dd9c634373fd33dfa33a2cb6bfc6c520b64b8bb60ef2ceb534ae7");
        assert!(parse_caching_sha2_hash("zz").is_err());
    }

    #[test]
    fn native_round_trip() {
        let nonce = random_nonce();
        let hash = native_hash("secret");
        let resp = native_scramble(b"secret", &nonce);
        assert!(native_verify(&hash, &nonce, &resp).unwrap());
        let wrong = native_scramble(b"Secret", &nonce);
        assert!(!native_verify(&hash, &nonce, &wrong).unwrap());
    }

    #[test]
    fn native_hash_matches_mysql() {
        // SELECT PASSWORD('password') on MySQL 5.7
        assert_eq!(native_hash("password"), "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19");
    }
}
