//! Audit log (JSON lines) and counters.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// One audit line. Field names are part of the public audit schema (version 1).
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent<'a> {
    pub v: u8,
    /// Milliseconds since the Unix epoch.
    pub ts_ms: u128,
    pub conn: u32,
    pub tenant: Option<String>,
    pub actor: Option<&'a str>,
    pub mode: &'a str,
    /// pass, rewrite, refuse, would_rewrite, would_refuse, bind, bind_failed
    pub decision: &'a str,
    pub kind: &'a str,
    pub command: &'a str,
    pub tables: &'a [String],
    pub reason: Option<&'a str>,
    pub detail: Option<&'a str>,
    pub sql_original: Option<&'a str>,
    pub sql_rewritten: Option<&'a str>,
    pub latency_us: u64,
}

pub fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

enum Sink {
    Stdout,
    File(BufWriter<File>),
    Null,
}

pub struct AuditLog {
    sink: Mutex<Sink>,
    log_passes: bool,
}

impl AuditLog {
    pub fn stdout(log_passes: bool) -> Self {
        AuditLog { sink: Mutex::new(Sink::Stdout), log_passes }
    }

    pub fn null() -> Self {
        AuditLog { sink: Mutex::new(Sink::Null), log_passes: false }
    }

    pub fn file(path: &Path, log_passes: bool) -> io::Result<Self> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(AuditLog { sink: Mutex::new(Sink::File(BufWriter::new(f))), log_passes })
    }

    /// Whether plain passes (nothing rewritten or refused) are logged.
    pub fn logs_passes(&self) -> bool {
        self.log_passes
    }

    pub fn write(&self, event: &AuditEvent<'_>) {
        let Ok(mut line) = serde_json::to_vec(event) else { return };
        line.push(b'\n');
        let Ok(mut sink) = self.sink.lock() else { return };
        let _ = match &mut *sink {
            Sink::Stdout => io::stdout().lock().write_all(&line),
            Sink::File(f) => f.write_all(&line).and_then(|_| f.flush()),
            Sink::Null => Ok(()),
        };
    }
}

/// Process-wide counters, exported in Prometheus text format.
#[derive(Default)]
pub struct Counters {
    pub connections_total: AtomicU64,
    pub connections_active: AtomicU64,
    pub statements_pass: AtomicU64,
    pub statements_rewrite: AtomicU64,
    pub statements_refuse: AtomicU64,
    pub statements_would_rewrite: AtomicU64,
    pub statements_would_refuse: AtomicU64,
    pub parse_errors: AtomicU64,
    pub bind_failures: AtomicU64,
    pub backend_errors: AtomicU64,
    pub platform_statements: AtomicU64,
}

impl Counters {
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec(c: &AtomicU64) {
        c.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn prometheus(&self) -> String {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let mut s = String::new();
        let mut line = |name: &str, kind: &str, help: &str, body: String| {
            s.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{body}"));
        };
        line("tg_connections_total", "counter", "Client connections accepted.", format!("tg_connections_total {}\n", g(&self.connections_total)));
        line("tg_connections_active", "gauge", "Client connections open.", format!("tg_connections_active {}\n", g(&self.connections_active)));
        line(
            "tg_statements_total",
            "counter",
            "Statements by decision.",
            format!(
                "tg_statements_total{{decision=\"pass\"}} {}\ntg_statements_total{{decision=\"rewrite\"}} {}\ntg_statements_total{{decision=\"refuse\"}} {}\ntg_statements_total{{decision=\"would_rewrite\"}} {}\ntg_statements_total{{decision=\"would_refuse\"}} {}\n",
                g(&self.statements_pass),
                g(&self.statements_rewrite),
                g(&self.statements_refuse),
                g(&self.statements_would_rewrite),
                g(&self.statements_would_refuse),
            ),
        );
        line("tg_parse_errors_total", "counter", "Statements the parser could not read.", format!("tg_parse_errors_total {}\n", g(&self.parse_errors)));
        line("tg_bind_failures_total", "counter", "Rejected tenant tokens.", format!("tg_bind_failures_total {}\n", g(&self.bind_failures)));
        line("tg_backend_errors_total", "counter", "Backend connection failures.", format!("tg_backend_errors_total {}\n", g(&self.backend_errors)));
        line("tg_platform_statements_total", "counter", "Statements in platform (*, *:ro) sessions.", format!("tg_platform_statements_total {}\n", g(&self.platform_statements)));
        s
    }
}
