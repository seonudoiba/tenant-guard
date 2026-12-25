//! Packet framing and the payload parsers that read what a client or a backend
//! sends after the handshake: none may panic, whatever the bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tg_protocol::{Packet, PacketStream, client, response, stmt};

fuzz_target!(|data: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
    rt.block_on(async {
        let io = tokio::io::join(data, tokio::io::sink());
        let mut s = PacketStream::new(io, 1 << 20);
        while let Ok(p) = s.read().await {
            payload(&p);
        }
    });
    // The bytes as one payload, too: the parsers see more than framed input.
    payload(&Packet { seq: 0, payload: data.to_vec() });
});

fn payload(p: &Packet) {
    let d = &p.payload;
    let _ = response::classify_first(p);
    let _ = response::status_of(p);
    let _ = response::parse_err(d);
    let n = usize::from(d.first().copied().unwrap_or(0) % 32);
    let _ = client::parse_text_row(d, n);
    let _ = stmt::parse_prepare_ok(d);
    let _ = stmt::statement_id(d, 1);
    let _ = stmt::execute_types(d, n);
    let _ = stmt::with_types(d, n, &vec![0u8; 2 * n]);
    let mut types = Vec::new();
    let long_data = vec![false; n];
    let _ = stmt::parse_execute_params(d, n, &mut types, &long_data);
}
