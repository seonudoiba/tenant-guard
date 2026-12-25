//! Audit log (JSON lines) and counters.

use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::{SyncSender, sync_channel};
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

/// Lines are handed to a writer thread, so a statement never waits for the disk.
/// The writer flushes whenever it has caught up, so lines reach the file within
/// milliseconds. The queue is bounded: if the disk falls behind, sessions wait
/// rather than lose lines.
enum Msg {
    Line(Vec<u8>),
    /// Write everything queued so far, then answer.
    Flush(SyncSender<()>),
}

pub struct AuditLog {
    tx: Option<SyncSender<Msg>>,
    log_passes: bool,
}

const QUEUE: usize = 16 * 1024;

impl AuditLog {
    pub fn stdout(log_passes: bool) -> io::Result<Self> {
        Self::spawn(Box::new(io::stdout()), log_passes)
    }

    pub fn null() -> Self {
        AuditLog { tx: None, log_passes: false }
    }

    pub fn file(path: &Path, log_passes: bool) -> io::Result<Self> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Self::spawn(Box::new(f), log_passes)
    }

    fn spawn(out: Box<dyn Write + Send>, log_passes: bool) -> io::Result<Self> {
        let (tx, rx) = sync_channel::<Msg>(QUEUE);
        std::thread::Builder::new()
            .name("tg-audit".into())
            .spawn(move || {
                let mut out = BufWriter::with_capacity(256 * 1024, out);
                let mut waiting = Vec::new();
                while let Ok(first) = rx.recv() {
                    let mut msg = Some(first);
                    while let Some(m) = msg.take().or_else(|| rx.try_recv().ok()) {
                        match m {
                            Msg::Line(line) => {
                                let _ = out.write_all(&line);
                            }
                            Msg::Flush(ack) => waiting.push(ack),
                        }
                    }
                    let _ = out.flush();
                    for ack in waiting.drain(..) {
                        let _ = ack.send(());
                    }
                }
                let _ = out.flush();
            })
            .map(|_| AuditLog { tx: Some(tx), log_passes })
    }

    /// Whether plain passes (nothing rewritten or refused) are logged.
    pub fn logs_passes(&self) -> bool {
        self.log_passes
    }

    pub fn write(&self, event: &AuditEvent<'_>) {
        let Some(tx) = &self.tx else { return };
        let Ok(mut line) = serde_json::to_vec(event) else { return };
        line.push(b'\n');
        let _ = tx.send(Msg::Line(line));
    }

    /// Waits until every line written so far is on disk (for shutdown).
    pub fn flush(&self) {
        let Some(tx) = &self.tx else { return };
        let (ack, done) = sync_channel(1);
        if tx.send(Msg::Flush(ack)).is_ok() {
            let _ = done.recv();
        }
    }
}

/// Process-wide counters, exported in Prometheus text format.
#[derive(Default)]
pub struct Counters {
    pub connections_total: AtomicU64,
    pub connections_active: AtomicU64,
    /// Client connections that switched to TLS.
    pub connections_tls: AtomicU64,
    /// Successful logins by method, in LOGIN_LABELS order.
    pub logins: [AtomicU64; LOGIN_LABELS.len()],
    pub statements_pass: AtomicU64,
    pub statements_rewrite: AtomicU64,
    pub statements_refuse: AtomicU64,
    pub statements_would_rewrite: AtomicU64,
    pub statements_would_refuse: AtomicU64,
    pub parse_errors: AtomicU64,
    pub bind_failures: AtomicU64,
    pub backend_errors: AtomicU64,
    pub platform_statements: AtomicU64,
    /// `*` / `*:ro` binds by an actor not in `[policy] platform_actors`.
    pub platform_unexpected_actor: AtomicU64,
    /// Time from receiving a statement to forwarding (or refusing) it, by plan
    /// cache result: parsing, rewriting, policy and the audit line.
    pub decision_time: [Histogram; DECISION_LABELS.len()],
}

/// Login methods, the label of `tg_logins_total`.
pub const LOGIN_LABELS: [&str; 5] = ["native", "sha2_fast", "sha2_full_tls", "sha2_full_rsa", "sha2_full_socket"];

/// Plan cache results, the label of `tg_decision_seconds`.
pub const DECISION_LABELS: [&str; 5] = ["hit", "miss", "uncacheable", "bypass", "disabled"];

/// Bucket upper bounds in microseconds.
const BOUNDS_US: [u64; 14] = [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000];

/// A fixed-bucket histogram of durations.
#[derive(Debug, Default)]
pub struct Histogram {
    buckets: [AtomicU64; BOUNDS_US.len()],
    count: AtomicU64,
    sum_us: AtomicU64,
}

impl Histogram {
    pub fn observe_us(&self, us: u64) {
        if let Some(i) = BOUNDS_US.iter().position(|&b| us <= b) {
            self.buckets[i].fetch_add(1, Ordering::Relaxed);
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
    }

    fn prometheus(&self, name: &str, labels: &str, out: &mut String) {
        let mut cumulative = 0;
        for (b, c) in BOUNDS_US.iter().zip(&self.buckets) {
            cumulative += c.load(Ordering::Relaxed);
            let le = *b as f64 / 1e6;
            out.push_str(&format!("{name}_bucket{{{labels},le=\"{le}\"}} {cumulative}\n"));
        }
        let count = self.count.load(Ordering::Relaxed);
        out.push_str(&format!("{name}_bucket{{{labels},le=\"+Inf\"}} {count}\n"));
        out.push_str(&format!("{name}_sum{{{labels}}} {}\n", self.sum_us.load(Ordering::Relaxed) as f64 / 1e6));
        out.push_str(&format!("{name}_count{{{labels}}} {count}\n"));
    }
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
        line("tg_connections_tls_total", "counter", "Client connections that used TLS.", format!("tg_connections_tls_total {}\n", g(&self.connections_tls)));
        let body: String = LOGIN_LABELS
            .iter()
            .zip(&self.logins)
            .map(|(l, c)| format!("tg_logins_total{{method=\"{l}\"}} {}\n", g(c)))
            .collect();
        line("tg_logins_total", "counter", "Successful client logins by method.", body);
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
        line("tg_platform_unexpected_actor_total", "counter", "Platform (*, *:ro) binds by an actor not in [policy] platform_actors.", format!("tg_platform_unexpected_actor_total {}\n", g(&self.platform_unexpected_actor)));
        let mut body = String::new();
        for (label, h) in DECISION_LABELS.iter().zip(&self.decision_time) {
            h.prometheus("tg_decision_seconds", &format!("cache=\"{label}\""), &mut body);
        }
        line("tg_decision_seconds", "histogram", "Time tenant-guard adds before forwarding a statement, by plan cache result.", body);
        s
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn lines_reach_the_file_in_order() {
        let path = std::env::temp_dir().join(format!("tg-audit-test-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let log = AuditLog::file(&path, false).expect("open");
        let tables = vec!["orders".to_owned()];
        for conn in 0..2000 {
            log.write(&AuditEvent {
                v: 1,
                ts_ms: 0,
                conn,
                tenant: None,
                actor: None,
                mode: "enforce",
                decision: "rewrite",
                kind: "select",
                command: "query",
                tables: &tables,
                reason: None,
                detail: None,
                sql_original: Some("SELECT 1"),
                sql_rewritten: None,
                latency_us: 1,
            });
        }
        log.flush();
        let text = std::fs::read_to_string(&path).expect("read");
        let conns: Vec<u32> = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("json")["conn"].as_u64().expect("conn") as u32)
            .collect();
        assert_eq!(conns, (0..2000).collect::<Vec<_>>());
        let _ = std::fs::remove_file(&path);
    }
}
