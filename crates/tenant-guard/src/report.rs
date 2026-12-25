//! `tenant-guard audit report`: summarizes audit logs, mainly to decide when a
//! database can move from observe to enforce mode.
//!
//! Refusals (`refuse`, `would_refuse`, `bind_failed`) are grouped by reason and
//! statement fingerprint. Each group has a stable id, the same in every run and
//! on every machine, so a team can list the ids it has looked at in an
//! "explained" file. `--check` fails while a refusal group is not explained.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::Deserialize;

#[derive(Deserialize, Default)]
#[serde(default)]
struct Event {
    ts_ms: u64,
    tenant: Option<String>,
    decision: String,
    reason: Option<String>,
    detail: Option<String>,
    sql_original: Option<String>,
}

pub struct Options {
    pub files: Vec<PathBuf>,
    pub explained: Option<PathBuf>,
    pub top: usize,
    pub check: bool,
}

#[derive(Default)]
struct Group {
    reason: String,
    fingerprint: String,
    sample: String,
    detail: Option<String>,
    by_decision: BTreeMap<String, u64>,
    count: u64,
    tenants: HashSet<String>,
    first_ms: u64,
    last_ms: u64,
}

impl Group {
    fn add(&mut self, e: &Event) {
        self.count += 1;
        *self.by_decision.entry(e.decision.clone()).or_default() += 1;
        if let Some(t) = &e.tenant {
            // Enough to tell "one tenant" from "many"; bounded for huge logs.
            if self.tenants.len() < 10_000 {
                self.tenants.insert(t.clone());
            }
        }
        if self.first_ms == 0 || e.ts_ms < self.first_ms {
            self.first_ms = e.ts_ms;
        }
        self.last_ms = self.last_ms.max(e.ts_ms);
    }
}

#[derive(Default)]
struct Totals {
    lines: u64,
    skipped: u64,
    by_decision: BTreeMap<String, u64>,
    first_ms: u64,
    last_ms: u64,
}

/// A 12-hex-digit id for a group: FNV-1a over the reason and fingerprint.
/// Stable across runs, Rust versions and platforms (unlike `DefaultHasher`).
pub fn group_id(reason: &str, fingerprint: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in reason.bytes().chain([0]).chain(fingerprint.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:012x}", h >> 16)
}

/// Reads an explained file: one group id per line, then anything (a note).
/// Blank lines and lines starting with `#` are ignored.
fn read_explained(path: &Path) -> anyhow::Result<HashSet<String>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_ascii_lowercase)
        .collect())
}

fn is_refusal(decision: &str) -> bool {
    matches!(decision, "refuse" | "would_refuse" | "bind_failed")
}

fn read_into(
    reader: impl BufRead,
    totals: &mut Totals,
    refusals: &mut HashMap<String, Group>,
    rewrites: &mut HashMap<String, Group>,
) -> anyhow::Result<()> {
    for line in reader.lines() {
        let line = line.context("reading the audit log")?;
        if line.trim().is_empty() {
            continue;
        }
        totals.lines += 1;
        let Ok(e) = serde_json::from_str::<Event>(&line) else {
            totals.skipped += 1;
            continue;
        };
        if e.decision.is_empty() {
            totals.skipped += 1;
            continue;
        }
        *totals.by_decision.entry(e.decision.clone()).or_default() += 1;
        if e.ts_ms > 0 && (totals.first_ms == 0 || e.ts_ms < totals.first_ms) {
            totals.first_ms = e.ts_ms;
        }
        totals.last_ms = totals.last_ms.max(e.ts_ms);

        let target = if is_refusal(&e.decision) {
            &mut *refusals
        } else if e.decision == "would_rewrite" {
            &mut *rewrites
        } else {
            continue;
        };
        let reason = e.reason.clone().unwrap_or_default();
        let fp = match &e.sql_original {
            Some(sql) => tg_sql::fingerprint(sql),
            // A failed binding has no SQL; group it by how it was bound.
            None => format!("({})", e.detail.as_deref().unwrap_or(&e.decision)),
        };
        let id = group_id(&reason, &fp);
        let g = target.entry(id).or_insert_with(|| Group {
            reason: reason.clone(),
            sample: e.sql_original.clone().unwrap_or_default(),
            detail: e.detail.clone(),
            fingerprint: fp,
            ..Group::default()
        });
        g.add(&e);
    }
    Ok(())
}

/// `YYYY-MM-DD HH:MM` in UTC.
fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

fn sorted(groups: HashMap<String, Group>) -> Vec<(String, Group)> {
    let mut v: Vec<_> = groups.into_iter().collect();
    v.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
    v
}

pub fn run(opts: &Options) -> anyhow::Result<()> {
    let explained = match &opts.explained {
        Some(p) => read_explained(p)?,
        None => HashSet::new(),
    };
    let mut totals = Totals::default();
    let mut refusals = HashMap::new();
    let mut rewrites = HashMap::new();
    let stdin = [PathBuf::from("-")];
    let files: &[PathBuf] = if opts.files.is_empty() { &stdin } else { &opts.files };
    for f in files {
        if f.as_os_str() == "-" {
            read_into(std::io::stdin().lock(), &mut totals, &mut refusals, &mut rewrites)?;
        } else {
            let file = std::fs::File::open(f).with_context(|| format!("opening {}", f.display()))?;
            read_into(BufReader::new(file), &mut totals, &mut refusals, &mut rewrites)
                .with_context(|| format!("in {}", f.display()))?;
        }
    }

    let refusals = sorted(refusals);
    let rewrites = sorted(rewrites);
    let unexplained = refusals.iter().filter(|(id, _)| !explained.contains(id)).count();
    print!("{}", render(&totals, &refusals, &rewrites, &explained, opts.top));

    if opts.check && unexplained > 0 {
        bail!("{unexplained} refusal group(s) not in the explained file");
    }
    Ok(())
}

fn render(
    totals: &Totals,
    refusals: &[(String, Group)],
    rewrites: &[(String, Group)],
    explained: &HashSet<String>,
    top: usize,
) -> String {
    let mut o = String::new();
    let span = if totals.first_ms > 0 {
        format!(", {} to {} UTC", utc(totals.first_ms), utc(totals.last_ms))
    } else {
        String::new()
    };
    let _ = writeln!(o, "{} events{span}", totals.lines - totals.skipped);
    if totals.skipped > 0 {
        let _ = writeln!(o, "skipped {} lines that are not audit events", totals.skipped);
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "Decisions");
    for (d, n) in &totals.by_decision {
        let _ = writeln!(o, "  {d:<14} {n:>10}");
    }

    let unexplained = refusals.iter().filter(|(id, _)| !explained.contains(id)).count();
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "Refusals: {} group(s), {} explained, {} not explained",
        refusals.len(),
        refusals.len() - unexplained,
        unexplained
    );
    for (id, g) in refusals {
        let mark = if explained.contains(id) { "explained" } else { "NOT EXPLAINED" };
        let decisions: Vec<String> = g.by_decision.iter().map(|(d, n)| format!("{d} {n}")).collect();
        let _ = writeln!(o);
        let _ = writeln!(o, "  {id}  {}  {mark}", if g.reason.is_empty() { "-" } else { &g.reason });
        let _ = writeln!(o, "    {}", decisions.join(", "));
        let _ = writeln!(
            o,
            "    {} tenant(s), {} to {} UTC",
            g.tenants.len(),
            utc(g.first_ms),
            utc(g.last_ms)
        );
        if let Some(d) = &g.detail {
            let _ = writeln!(o, "    detail:    {}", clip(d, 200));
        }
        let _ = writeln!(o, "    statement: {}", clip(&g.fingerprint, 300));
        if !g.sample.is_empty() && g.sample != g.fingerprint {
            let _ = writeln!(o, "    example:   {}", clip(&g.sample.split_whitespace().collect::<Vec<_>>().join(" "), 300));
        }
    }

    if !rewrites.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(
            o,
            "Would rewrite: {} statement shape(s){}",
            rewrites.len(),
            if rewrites.len() > top { format!(", top {top}") } else { String::new() }
        );
        let _ = writeln!(o, "  Each is a query that has no tenant filter of its own today.");
        for (id, g) in rewrites.iter().take(top) {
            let _ = writeln!(o, "  {id} {:>10}  {}", g.count, clip(&g.fingerprint, 200));
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = r#"{"v":1,"ts_ms":1797789230373,"conn":1,"tenant":"1","actor":null,"mode":"observe","decision":"would_refuse","kind":"select","command":"query","tables":["platform_users"],"reason":"deny_table","detail":"`platform_users`","sql_original":"SELECT * FROM platform_users WHERE id = 1","sql_rewritten":null,"latency_us":21}
{"v":1,"ts_ms":1797789230999,"conn":2,"tenant":"2","actor":null,"mode":"enforce","decision":"refuse","kind":"select","command":"query","tables":["platform_users"],"reason":"deny_table","detail":"`platform_users`","sql_original":"SELECT *\n FROM platform_users WHERE id = 7","sql_rewritten":null,"latency_us":21}
{"v":1,"ts_ms":1797789231000,"conn":2,"tenant":"2","actor":null,"mode":"observe","decision":"would_rewrite","kind":"select","command":"query","tables":["orders"],"reason":null,"detail":null,"sql_original":"SELECT * FROM orders","sql_rewritten":"SELECT * FROM orders WHERE tenant_id = 2","latency_us":30}
{"v":1,"ts_ms":1797789231001,"conn":3,"tenant":null,"actor":null,"mode":"enforce","decision":"bind_failed","kind":"other","command":"connect","tables":[],"reason":"bad_token","detail":"connection_attribute","sql_original":null,"sql_rewritten":null,"latency_us":5}
not json
"#;

    fn load() -> (Totals, Vec<(String, Group)>, Vec<(String, Group)>) {
        let (mut t, mut r, mut w) = (Totals::default(), HashMap::new(), HashMap::new());
        read_into(LOG.as_bytes(), &mut t, &mut r, &mut w).expect("reads");
        (t, sorted(r), sorted(w))
    }

    #[test]
    fn groups_by_reason_and_shape() {
        let (t, r, w) = load();
        assert_eq!(t.lines, 5);
        assert_eq!(t.skipped, 1);
        assert_eq!(r.len(), 2);
        let (id, g) = &r[0];
        assert_eq!(g.count, 2);
        assert_eq!(g.tenants.len(), 2);
        assert_eq!(g.fingerprint, "SELECT * FROM platform_users WHERE id = ?");
        assert_eq!(id, &group_id("deny_table", "SELECT * FROM platform_users WHERE id = ?"));
        assert_eq!(r[1].1.fingerprint, "(connection_attribute)");
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn ids_are_stable() {
        // Changing this breaks every explained file in use: don't.
        assert_eq!(group_id("deny_table", "SELECT * FROM t"), "cb3a5fee4173");
        assert_eq!(group_id("", "").len(), 12);
        assert_ne!(group_id("a", "b"), group_id("ab", ""));
    }

    #[test]
    fn explained_groups() {
        let (t, r, w) = load();
        let first = r[0].0.clone();
        let explained: HashSet<String> = [first.clone()].into();
        let out = render(&t, &r, &w, &explained, 20);
        assert!(out.contains("2 group(s), 1 explained, 1 not explained"), "{out}");
        assert!(out.contains(&format!("{first}  deny_table  explained")), "{out}");
        assert!(out.contains("2026-12-20 17:53"), "{out}");
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00");
        assert_eq!(utc(1_797_789_230_373), "2026-12-20 17:53");
    }
}
