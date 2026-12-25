//! Admin endpoint over plain HTTP/1.1: `GET /healthz` (the proxy runs),
//! `GET /readyz` (and the database answers), `GET /metrics`, and `POST /reload`
//! (re-read the config file; see reload.rs). Also the client
//! side, for `tenant-guard reload` and `tenant-guard health`.

use std::sync::Arc;

use tg_proxy::Shared;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::reload::Reloader;

pub async fn serve(listener: TcpListener, shared: Arc<Shared>, reloader: Arc<Reloader>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else { continue };
        let shared = shared.clone();
        let reloader = reloader.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = match stream.read(&mut buf).await {
                Ok(n) => n,
                Err(_) => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut words = req.split_whitespace();
            let method = words.next().unwrap_or("");
            let path = words.next().unwrap_or("/");
            let (status, ctype, body) = match (method, path) {
                ("GET", "/healthz") => ("200 OK", "text/plain", "ok\n".to_owned()),
                ("GET", "/readyz") => match backend_ready(&shared.cfg.backend_addr).await {
                    Ok(()) => ("200 OK", "text/plain", "ready\n".to_owned()),
                    Err(e) => ("503 Service Unavailable", "text/plain", format!("not ready: {e}\n")),
                },
                ("GET", "/metrics") => ("200 OK", "text/plain; version=0.0.4", shared.metrics()),
                // Reading files is quick, but keep it off the async workers.
                ("POST", "/reload") => match tokio::task::spawn_blocking(move || reloader.reload()).await {
                    Ok(Ok(msg)) => ("200 OK", "text/plain", format!("{msg}\n")),
                    Ok(Err(e)) => ("500 Internal Server Error", "text/plain", format!("reload refused: {e:#}\n")),
                    Err(_) => ("500 Internal Server Error", "text/plain", "reload failed\n".to_owned()),
                },
                (_, "/reload") => ("405 Method Not Allowed", "text/plain", "use POST\n".to_owned()),
                _ => ("404 Not Found", "text/plain", "not found\n".to_owned()),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

/// Whether the database accepts connections: it answers a TCP connection with a
/// MySQL greeting, not an error packet (such as "too many connections" or a
/// blocked host). Doesn't log in, so it costs the database almost nothing.
async fn backend_ready(addr: &str) -> Result<(), String> {
    let check = async {
        let mut s = tokio::net::TcpStream::connect(addr).await.map_err(|e| format!("database unreachable: {e}"))?;
        // Packet header (3 bytes length, 1 byte sequence), then the first byte:
        // 10 for a protocol 10 greeting, 0xff for an error.
        let mut head = [0u8; 5];
        s.read_exact(&mut head).await.map_err(|e| format!("database closed the connection: {e}"))?;
        match head[4] {
            10 => Ok(()),
            0xff => {
                let len = usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
                let mut rest = vec![0u8; len.saturating_sub(1).min(512)];
                let _ = s.read_exact(&mut rest).await;
                // Error code (2 bytes), then the message.
                let msg = rest.get(2..).map(String::from_utf8_lossy).unwrap_or_default();
                Err(format!("database refused the connection: {}", msg.trim_start_matches('#')))
            }
            b => Err(format!("unexpected greeting from the database (first byte {b:#04x})")),
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), check)
        .await
        .map_err(|_| "database did not answer within 3 s".to_owned())?
}

/// Sends one request to a running proxy's admin endpoint (bound to `addr`) and
/// returns the body of a 200 reply; any other reply is an error with its body.
pub async fn call(addr: &str, method: &str, path: &str) -> anyhow::Result<String> {
    use anyhow::{Context as _, bail};
    let addr = local_addr(addr);
    let mut s = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow::anyhow!("timed out"))
        .and_then(|r| r.map_err(Into::into))
        .with_context(|| format!("connecting to the admin endpoint at {addr}; is the proxy running?"))?;
    s.write_all(format!("{method} {path} HTTP/1.0\r\nContent-Length: 0\r\n\r\n").as_bytes()).await?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).await?;
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let body = body.trim_end();
    if !head.starts_with("HTTP/1.1 200") {
        bail!("{}", if body.is_empty() { head } else { body });
    }
    Ok(body.to_owned())
}

/// An address to reach a listener bound to `addr` from this host.
fn local_addr(addr: &str) -> String {
    if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = addr.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        addr.to_owned()
    }
}
