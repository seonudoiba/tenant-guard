//! Signed tenant tokens, format `v1`.
//!
//! ```text
//! v1.<tenant>.<actor>.<expiry>.<nonce>.<mac>
//! ```
//!
//! `tenant`, `actor` and `nonce` are base64url without padding, `expiry` is Unix
//! seconds in decimal, and `mac` is base64url HMAC-SHA256 over everything before the
//! last dot. The tenant is a tenant id, `*` (all tenants) or `*:ro` (all tenants,
//! read only). Platform tenants must be signed with the platform key when one is
//! configured.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::registry::IdType;
use crate::tenant::{Tenant, TenantId};

type HmacSha256 = Hmac<Sha256>;

const VERSION: &str = "v1";
const NONCE_LEN: usize = 12;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported token version")]
    Version,
    #[error("bad signature")]
    Signature,
    #[error("token expired")]
    Expired,
    #[error("tenant id is not valid for the configured id type")]
    BadTenantId,
    #[error("platform tokens need the platform key")]
    PlatformKeyRequired,
    #[error("no signing key for this kind of token")]
    NoKey,
}

/// The keys the proxy accepts.
#[derive(Clone)]
pub struct TokenKeys {
    pub current: Vec<u8>,
    /// Accepted during key rotation.
    pub previous: Option<Vec<u8>>,
    /// When set, `*` and `*:ro` verify only against this key.
    pub platform: Option<Vec<u8>>,
}

impl std::fmt::Debug for TokenKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenKeys { .. }")
    }
}

/// What a verified token binds the session to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub tenant: Tenant,
    pub actor: Option<String>,
    pub expiry: u64,
}

fn mac_of(key: &[u8], payload: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    mac
}

fn tenant_text(t: &Tenant) -> String {
    t.to_string()
}

/// Reads a tenant as written in a token or the config: an id, `*` or `*:ro`.
pub fn parse_tenant(text: &str, id_type: IdType) -> Result<Tenant, TokenError> {
    match text {
        "*" => Ok(Tenant::All),
        "*:ro" => Ok(Tenant::AllReadOnly),
        _ => match id_type {
            IdType::Int => text
                .parse::<i64>()
                .map(|n| Tenant::One(TenantId::Int(n)))
                .map_err(|_| TokenError::BadTenantId),
            IdType::String if !text.is_empty() => Ok(Tenant::One(TenantId::Str(text.to_owned()))),
            IdType::String => Err(TokenError::BadTenantId),
        },
    }
}

/// Creates a token. Used by the CLI, tests and as the reference for client signers.
pub fn sign(
    keys: &TokenKeys,
    tenant: &Tenant,
    actor: Option<&str>,
    expiry: u64,
    nonce: Option<[u8; NONCE_LEN]>,
) -> Result<String, TokenError> {
    let key = if tenant.is_platform() {
        keys.platform.as_ref().unwrap_or(&keys.current)
    } else {
        &keys.current
    };
    if key.is_empty() {
        return Err(TokenError::NoKey);
    }
    let nonce = match nonce {
        Some(n) => n,
        None => {
            let mut n = [0u8; NONCE_LEN];
            getrandom::fill(&mut n).map_err(|_| TokenError::NoKey)?;
            n
        }
    };
    let payload = format!(
        "{VERSION}.{}.{}.{expiry}.{}",
        B64.encode(tenant_text(tenant)),
        B64.encode(actor.unwrap_or("")),
        B64.encode(nonce),
    );
    let tag = mac_of(key, &payload).finalize().into_bytes();
    Ok(format!("{payload}.{}", B64.encode(tag)))
}

/// Verifies a token and returns what it binds. `now` is Unix seconds.
pub fn verify(keys: &TokenKeys, token: &str, id_type: IdType, now: u64) -> Result<Binding, TokenError> {
    let (payload, tag_b64) = token.rsplit_once('.').ok_or(TokenError::Malformed)?;
    let parts: Vec<&str> = payload.split('.').collect();
    let [version, tenant_b64, actor_b64, expiry, nonce_b64] = parts[..] else {
        return Err(TokenError::Malformed);
    };
    if version != VERSION {
        return Err(TokenError::Version);
    }
    let tag = B64.decode(tag_b64).map_err(|_| TokenError::Malformed)?;
    let decode = |s: &str| -> Result<String, TokenError> {
        let bytes = B64.decode(s).map_err(|_| TokenError::Malformed)?;
        String::from_utf8(bytes).map_err(|_| TokenError::Malformed)
    };
    B64.decode(nonce_b64).map_err(|_| TokenError::Malformed)?;
    let tenant_text = decode(tenant_b64)?;
    let actor = decode(actor_b64)?;
    let expiry: u64 = expiry.parse().map_err(|_| TokenError::Malformed)?;

    // Decide which keys may have signed it before trusting any field.
    let platform = tenant_text == "*" || tenant_text == "*:ro";
    let candidates: Vec<&Vec<u8>> = match (platform, &keys.platform) {
        (true, Some(pk)) => vec![pk],
        _ => [Some(&keys.current), keys.previous.as_ref()].into_iter().flatten().collect(),
    };
    let ok = candidates
        .iter()
        .filter(|k| !k.is_empty())
        .any(|k| mac_of(k, payload).verify_slice(&tag).is_ok());
    if !ok {
        // A platform token signed with the ordinary key gets a precise error.
        if platform
            && keys.platform.is_some()
            && mac_of(&keys.current, payload).verify_slice(&tag).is_ok()
        {
            return Err(TokenError::PlatformKeyRequired);
        }
        return Err(TokenError::Signature);
    }
    if now >= expiry {
        return Err(TokenError::Expired);
    }
    let tenant = parse_tenant(&tenant_text, id_type)?;
    Ok(Binding {
        tenant,
        actor: (!actor.is_empty()).then_some(actor),
        expiry,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> TokenKeys {
        TokenKeys {
            current: b"current-key".to_vec(),
            previous: Some(b"old-key".to_vec()),
            platform: Some(b"platform-key".to_vec()),
        }
    }

    #[test]
    fn round_trip() {
        let k = keys();
        let t = sign(&k, &Tenant::One(TenantId::Int(42)), Some("admin:17"), 1000, None).unwrap();
        let b = verify(&k, &t, IdType::Int, 999).unwrap();
        assert_eq!(b.tenant, Tenant::One(TenantId::Int(42)));
        assert_eq!(b.actor.as_deref(), Some("admin:17"));
    }

    #[test]
    fn string_ids_may_contain_dots() {
        let k = keys();
        let id = Tenant::One(TenantId::Str("acme.eu".into()));
        let t = sign(&k, &id, None, 1000, None).unwrap();
        assert_eq!(verify(&k, &t, IdType::String, 1).unwrap().tenant, id);
    }

    #[test]
    fn expired_and_tampered() {
        let k = keys();
        let t = sign(&k, &Tenant::One(TenantId::Int(1)), None, 1000, None).unwrap();
        assert_eq!(verify(&k, &t, IdType::Int, 1000).unwrap_err(), TokenError::Expired);

        let forged = t.replacen(&B64.encode("1"), &B64.encode("2"), 1);
        assert_eq!(verify(&k, &forged, IdType::Int, 1).unwrap_err(), TokenError::Signature);
        assert_eq!(verify(&k, "v1.x", IdType::Int, 1).unwrap_err(), TokenError::Malformed);
        assert_eq!(verify(&k, "", IdType::Int, 1).unwrap_err(), TokenError::Malformed);
    }

    #[test]
    fn previous_key_still_accepted() {
        let old = TokenKeys { current: b"old-key".to_vec(), previous: None, platform: None };
        let t = sign(&old, &Tenant::One(TenantId::Int(5)), None, 1000, None).unwrap();
        assert!(verify(&keys(), &t, IdType::Int, 1).is_ok());
    }

    #[test]
    fn platform_tokens_need_platform_key() {
        let k = keys();
        let ordinary = TokenKeys { platform: None, ..k.clone() };
        let t = sign(&ordinary, &Tenant::All, None, 1000, None).unwrap();
        assert_eq!(verify(&k, &t, IdType::Int, 1).unwrap_err(), TokenError::PlatformKeyRequired);

        let t = sign(&k, &Tenant::AllReadOnly, Some("job:report"), 1000, None).unwrap();
        assert_eq!(verify(&k, &t, IdType::Int, 1).unwrap().tenant, Tenant::AllReadOnly);
    }

    #[test]
    fn int_ids_reject_text() {
        let k = keys();
        let t = sign(&k, &Tenant::One(TenantId::Str("abc".into())), None, 1000, None).unwrap();
        assert_eq!(verify(&k, &t, IdType::Int, 1).unwrap_err(), TokenError::BadTenantId);
    }
}
