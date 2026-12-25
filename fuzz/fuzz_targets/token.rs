//! Token verification on any text: no panic, and nothing but a token signed
//! with the key verifies.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tg_policy::TokenKeys;
use tg_policy::registry::IdType;
use tg_policy::token::verify;

fuzz_target!(|data: &[u8]| {
    let Ok(token) = std::str::from_utf8(data) else { return };
    let keys = TokenKeys { current: b"fuzz-key-0123456789abcdef0123456789".to_vec(), previous: None, platform: None };
    for id_type in [IdType::Int, IdType::String] {
        // A random string cannot carry a valid HMAC; 2^-256 aside, this is never Ok.
        assert!(verify(&keys, token, id_type, 1_800_000_000).is_err(), "an unsigned token verified: {token:?}");
    }
});
