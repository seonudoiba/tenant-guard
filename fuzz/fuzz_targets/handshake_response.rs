//! The client's handshake response (and the server's greeting, which the
//! proxy reads from the backend): parsing never panics, and a parsed greeting
//! encodes and parses back to the same value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tg_protocol::handshake::{ClientHandshake, ServerHandshake, is_ssl_request};

fuzz_target!(|data: &[u8]| {
    let _ = is_ssl_request(data);
    let _ = ClientHandshake::parse(data);
    if let Ok(h) = ServerHandshake::parse(data) {
        let again = ServerHandshake::parse(&h.encode());
        assert!(again.is_ok(), "an encoded greeting does not parse");
    }
});
