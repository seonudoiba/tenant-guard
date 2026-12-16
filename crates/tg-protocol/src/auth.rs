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

/// SHA-256-crypt (Ulrich Drepper's algorithm, as `$5$` in crypt(3)), the
/// digest MySQL stores for `caching_sha2_password`. Returns the 43-character
/// encoded digest. MySQL uses salts of 20 bytes, longer than crypt(3)'s 16.
pub fn sha256_crypt(password: &[u8], salt: &[u8], rounds: u32) -> String {
    // Digest B: password, salt, password.
    let b = sha256(&[password, salt, password]);
    // Digest A: password, salt, then B repeated for the password's length, then
    // B or the password for each bit of the length.
    let mut ha = Sha256::new();
    ha.update(password);
    ha.update(salt);
    let mut n = password.len();
    while n > 32 {
        ha.update(b);
        n -= 32;
    }
    ha.update(&b[..n]);
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 { ha.update(b) } else { ha.update(password) }
        bits >>= 1;
    }
    let mut a: [u8; 32] = ha.finalize().into();
    // P: a digest of the password repeated, cut to its length.
    let mut hp = Sha256::new();
    for _ in 0..password.len() {
        hp.update(password);
    }
    let dp: [u8; 32] = hp.finalize().into();
    let p: Vec<u8> = dp.iter().cycle().take(password.len()).copied().collect();
    // S: a digest of the salt repeated 16 + A[0] times, cut to its length.
    let mut hs = Sha256::new();
    for _ in 0..16 + usize::from(a[0]) {
        hs.update(salt);
    }
    let ds: [u8; 32] = hs.finalize().into();
    let s: Vec<u8> = ds.iter().cycle().take(salt.len()).copied().collect();
    for i in 0..rounds {
        let mut c = Sha256::new();
        if i % 2 == 1 { c.update(&p) } else { c.update(a) }
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        if i % 2 == 1 { c.update(a) } else { c.update(&p) }
        a = c.finalize().into();
    }
    const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::with_capacity(43);
    let mut b64 = |b2: u8, b1: u8, b0: u8, n: usize| {
        let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
        for _ in 0..n {
            out.push(ITOA64[(w & 0x3f) as usize] as char);
            w >>= 6;
        }
    };
    for i in 0..10 {
        // The byte order of the encoding: (0,10,20), (21,1,11), (12,22,2), ...
        let (x, y, z) = match i % 3 {
            0 => (i, i + 10, i + 20),
            1 => (i + 20, i, i + 10),
            _ => (i + 10, i + 20, i),
        };
        b64(a[x], a[y], a[z], 4);
    }
    b64(0, a[31], a[30], 3);
    out
}

/// A `caching_sha2_password` hash as MySQL stores it in `mysql.user`:
/// `$A$` + rounds / 1000 as 3 hex digits + a 20-byte salt + the SHA-256-crypt digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltedSha2 {
    pub rounds: u32,
    pub salt: Vec<u8>,
    pub digest: String,
}

const SALT_LEN: usize = 20;

impl SaltedSha2 {
    /// Parses the stored bytes (70 for the default salt length).
    pub fn parse(stored: &[u8]) -> Result<Self> {
        let bad = |why: &str| ProtocolError::Auth(format!("caching_sha2 hash: {why}"));
        let rest = stored.strip_prefix(b"$A$").ok_or_else(|| bad("must start with $A$"))?;
        let (count, rest) = rest.split_at_checked(3).ok_or_else(|| bad("too short"))?;
        let count = std::str::from_utf8(count).ok().and_then(|c| u32::from_str_radix(c, 16).ok());
        let rounds = count.filter(|&c| c > 0).ok_or_else(|| bad("bad iteration count"))? * 1000;
        let rest = rest.strip_prefix(b"$").ok_or_else(|| bad("missing $ after the iteration count"))?;
        let (salt, digest) = rest.split_at_checked(SALT_LEN).ok_or_else(|| bad("too short"))?;
        let digest = std::str::from_utf8(digest).map_err(|_| bad("digest is not text"))?;
        if digest.len() != 43 {
            return Err(bad("digest must be 43 characters"));
        }
        Ok(SaltedSha2 { rounds, salt: salt.to_vec(), digest: digest.to_owned() })
    }

    /// A new hash with a random printable salt and MySQL's default 5000 rounds.
    pub fn new(password: &str) -> Self {
        const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).expect("OS random source");
        let salt: Vec<u8> = salt.iter().map(|b| ALPHABET[usize::from(b % 64)]).collect();
        let digest = sha256_crypt(password.as_bytes(), &salt, 5000);
        SaltedSha2 { rounds: 5000, salt, digest }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = format!("$A${:03X}$", self.rounds / 1000).into_bytes();
        v.extend_from_slice(&self.salt);
        v.extend_from_slice(self.digest.as_bytes());
        v
    }

    pub fn verify(&self, password: &[u8]) -> bool {
        let got = sha256_crypt(password, &self.salt, self.rounds);
        got.len() == self.digest.len()
            && got.bytes().zip(self.digest.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

/// SHA256(SHA256(pw)): what a correct fast-path scramble is checked against.
pub fn sha2_digest(password: &[u8]) -> [u8; 32] {
    sha256(&[&sha256(&[password])])
}

/// The proxy's RSA key for `caching_sha2_password` full authentication without
/// TLS: clients encrypt the password with the public key.
pub struct ServerRsaKey {
    private: rsa::RsaPrivateKey,
    public_pem: String,
}

impl std::fmt::Debug for ServerRsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerRsaKey(..)")
    }
}

impl ServerRsaKey {
    /// A new 2048-bit key (what MySQL generates).
    pub fn generate() -> Result<Self> {
        let mut rng = rsa::rand_core::OsRng;
        let private = rsa::RsaPrivateKey::new(&mut rng, 2048).map_err(|e| ProtocolError::Auth(format!("rsa: {e}")))?;
        Self::from_private(private)
    }

    /// A PEM private key (PKCS#8 `BEGIN PRIVATE KEY` or PKCS#1 `BEGIN RSA PRIVATE KEY`).
    pub fn from_pem(pem: &str) -> Result<Self> {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::pkcs8::DecodePrivateKey;
        let private = rsa::RsaPrivateKey::from_pkcs8_pem(pem.trim())
            .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(pem.trim()))
            .map_err(|e| ProtocolError::Auth(format!("bad RSA private key: {e}")))?;
        Self::from_private(private)
    }

    fn from_private(private: rsa::RsaPrivateKey) -> Result<Self> {
        use rsa::pkcs8::{EncodePublicKey, LineEnding};
        let public_pem = private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| ProtocolError::Auth(format!("rsa: {e}")))?;
        Ok(ServerRsaKey { private, public_pem })
    }

    pub fn public_pem(&self) -> &str {
        &self.public_pem
    }

    /// Undoes [`caching_sha2_rsa`]: decrypt, XOR with the nonce, drop the NUL.
    pub fn decrypt_password(&self, encrypted: &[u8], nonce: &[u8]) -> Option<Vec<u8>> {
        let mut plain = self.private.decrypt(rsa::Oaep::new::<sha1_010::Sha1>(), encrypted).ok()?;
        let nonce = nonce20(nonce);
        for (i, b) in plain.iter_mut().enumerate() {
            *b ^= nonce[i % nonce.len()];
        }
        match plain.pop() {
            Some(0) => Some(plain),
            _ => None,
        }
    }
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
    fn sha256_crypt_matches_openssl() {
        // `openssl passwd -5 -salt <salt> <password>`
        assert_eq!(sha256_crypt(b"Hello world!", b"saltstring", 5000), "5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5");
        assert_eq!(sha256_crypt(b"a", b"short", 5000), "26OgkZnNPH/fhIJiNDSUG8GpRVc3tG42gPClFWxDDA2");
        // A password longer than 64 bytes exercises the repeated blocks.
        assert_eq!(sha256_crypt(&[b'x'; 70], b"abcdefghijklmnop", 5000), "9Hb3FAWHMjTRmtGxp5A6xgyNw0NwnVFXs5ShXabRso2");
    }

    #[test]
    fn mysql_stored_hash() {
        // HEX(authentication_string) from MySQL 8.0 for a user created with
        // IDENTIFIED WITH caching_sha2_password BY 'probe-pw'. The salt has
        // control bytes, as MySQL's salts do.
        let hex = "244124303035240C416701730263286E17451B271278265532181F633046594632357330746D34426A3738687736756532655A542E6D66534269486D675A6137794874774D42";
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let h = SaltedSha2::parse(&bytes).unwrap();
        assert_eq!(h.rounds, 5000);
        assert_eq!(h.salt.len(), 20);
        assert!(h.verify(b"probe-pw"));
        assert!(!h.verify(b"probe-pW"));
        assert_eq!(h.to_bytes(), bytes);
        // Our own hashes round-trip and are printable.
        let ours = SaltedSha2::new("secret");
        let again = SaltedSha2::parse(&ours.to_bytes()).unwrap();
        assert!(again.verify(b"secret") && !again.verify(b"secreT"));
        assert!(ours.to_bytes().iter().all(|b| b.is_ascii_graphic()));
        assert!(SaltedSha2::parse(b"$A$005$tooshort").is_err());
        assert!(SaltedSha2::parse(b"$5$005$01234567890123456789aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
    }

    #[test]
    fn rsa_password_round_trip() {
        let key = ServerRsaKey::generate().unwrap();
        let nonce = random_nonce();
        let enc = caching_sha2_rsa(b"secret", &nonce, key.public_pem()).unwrap();
        assert_eq!(key.decrypt_password(&enc, &nonce).as_deref(), Some(&b"secret"[..]));
        assert_eq!(key.decrypt_password(&enc, &random_nonce()), None, "wrong nonce leaves no NUL at the end");
        assert_eq!(key.decrypt_password(b"garbage", &nonce), None);
    }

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
