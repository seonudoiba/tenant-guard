//! MySQL syntax the parser cannot read, turned into forms it can, and back.
//!
//! - `UPDATE [LOW_PRIORITY] [IGNORE]` and `DELETE [LOW_PRIORITY] [QUICK] [IGNORE]`:
//!   the modifiers are taken out before parsing and put back after the verb of a
//!   rewritten statement. They change locking and error handling, never which
//!   rows a statement reads or writes.
//! - `UPDATE a, b SET ...`: the commas between the tables become `CROSS JOIN`,
//!   which MySQL reads the same way (a comma join is an inner join without a
//!   condition). The rewritten statement keeps `CROSS JOIN`.
//! - A trailing `LOCK IN SHARE MODE` is taken out and put back at the end of a
//!   rewritten statement. It is not turned into `FOR SHARE`, which MariaDB does
//!   not accept.
//!
//! Works on tokens, so text in strings and comments is left alone. A statement
//! passed through unchanged is sent as the client wrote it.

use sqlparser::dialect::MySqlDialect;
use sqlparser::tokenizer::{Token, TokenWithSpan, Tokenizer};

use crate::sequence::LineOffsets;

/// What [`normalize`] took out, to put back into a rewritten statement.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Restore {
    /// Modifiers that follow the verb, as written in upper case: `LOW_PRIORITY IGNORE`.
    modifiers: Vec<&'static str>,
    lock_in_share_mode: bool,
}

impl Restore {
    /// Puts the modifiers back into a rewritten statement.
    pub(crate) fn apply(&self, sql: String) -> String {
        let mut sql = sql;
        if !self.modifiers.is_empty() {
            // The rewrite starts with the verb, then any optimizer hint, which
            // MySQL reads only straight after the verb.
            let verb_end = sql.find(' ').unwrap_or(sql.len());
            let mut at = verb_end;
            let rest = &sql[at..];
            let trimmed = rest.trim_start();
            if trimmed.starts_with("/*+") {
                if let Some(end) = trimmed.find("*/") {
                    at += rest.len() - trimmed.len() + end + 2;
                }
            }
            sql.insert_str(at, &format!(" {}", self.modifiers.join(" ")));
        }
        if self.lock_in_share_mode {
            sql.push_str(" LOCK IN SHARE MODE");
        }
        sql
    }
}

const UPDATE_MODIFIERS: &[&str] = &["LOW_PRIORITY", "IGNORE"];
const DELETE_MODIFIERS: &[&str] = &["LOW_PRIORITY", "QUICK", "IGNORE"];

/// The statement in a form the parser reads, and what to put back, or `None`
/// if there is nothing to change (or the text does not tokenize; parsing then fails).
pub(crate) fn normalize(sql: &str) -> Option<(String, Restore)> {
    let tokens = Tokenizer::new(&MySqlDialect {}, sql).with_unescape(false).tokenize_with_location().ok()?;
    // The tokens that are not whitespace or comments, by index into `tokens`.
    let sig: Vec<usize> =
        (0..tokens.len()).filter(|&i| !matches!(tokens[i].token, Token::Whitespace(_) | Token::EOF)).collect();
    let word = |i: usize| match &tokens[i].token {
        Token::Word(w) if w.quote_style.is_none() => Some(w.value.to_ascii_uppercase()),
        _ => None,
    };
    let first = word(*sig.first()?)?;

    let mut restore = Restore::default();
    // Byte ranges to replace, and with what.
    let mut edits: Vec<(usize, usize, &'static str)> = Vec::new();
    let offsets = LineOffsets::new(sql);
    let range = |t: &TokenWithSpan| Some((offsets.byte(sql, t.span.start)?, offsets.byte(sql, t.span.end)?));

    match first.as_str() {
        "UPDATE" | "DELETE" => {
            let allowed = if first == "UPDATE" { UPDATE_MODIFIERS } else { DELETE_MODIFIERS };
            // The modifiers come in a fixed order, each at most once.
            let mut k = 1;
            let mut next_allowed = 0;
            while let Some(&i) = sig.get(k) {
                let Some(w) = word(i) else { break };
                let Some(pos) = allowed[next_allowed..].iter().position(|m| *m == w) else { break };
                let m = allowed[next_allowed + pos];
                restore.modifiers.push(m);
                next_allowed += pos + 1;
                let (s, e) = range(&tokens[i])?;
                edits.push((s, e, ""));
                k += 1;
            }
            if first == "UPDATE" {
                // Commas between the tables, before SET, outside parentheses.
                let mut depth = 0i32;
                for &i in &sig[k..] {
                    match &tokens[i].token {
                        Token::LParen => depth += 1,
                        Token::RParen => depth -= 1,
                        Token::Comma if depth == 0 => {
                            let (s, e) = range(&tokens[i])?;
                            edits.push((s, e, " CROSS JOIN "));
                        }
                        Token::Word(_) if depth == 0 && word(i).as_deref() == Some("SET") => break,
                        _ => {}
                    }
                }
            }
        }
        "SELECT" | "WITH" => {
            let mut end = sig.len();
            if matches!(sig.last().map(|&i| &tokens[i].token), Some(Token::SemiColon)) {
                end -= 1;
            }
            let tail = end.checked_sub(4).map(|s| &sig[s..end]);
            if let Some(tail) = tail {
                let words: Vec<_> = tail.iter().map(|&i| word(i)).collect();
                if words.iter().map(|w| w.as_deref()).eq([Some("LOCK"), Some("IN"), Some("SHARE"), Some("MODE")]) {
                    let (s, _) = range(&tokens[tail[0]])?;
                    let (_, e) = range(&tokens[tail[3]])?;
                    edits.push((s, e, ""));
                    restore.lock_in_share_mode = true;
                }
            }
        }
        _ => {}
    }
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|e| e.0);
    let mut out = String::with_capacity(sql.len() + 16);
    let mut at = 0;
    for (s, e, with) in edits {
        out.push_str(&sql[at..s]);
        out.push_str(with);
        at = e;
    }
    out.push_str(&sql[at..]);
    Some((out, restore))
}

#[cfg(test)]
mod tests {
    use super::normalize;

    fn n(sql: &str) -> String {
        normalize(sql).map_or_else(|| sql.to_owned(), |(s, _)| s)
    }

    #[test]
    fn forms() {
        assert_eq!(n("UPDATE IGNORE t SET a = 1"), "UPDATE  t SET a = 1");
        assert_eq!(n("update low_priority ignore t set a = 1"), "update   t set a = 1");
        assert_eq!(n("UPDATE /*+ NO_ICP(t) */ IGNORE t SET a = 1"), "UPDATE /*+ NO_ICP(t) */  t SET a = 1");
        assert_eq!(n("DELETE LOW_PRIORITY QUICK IGNORE FROM t"), "DELETE    FROM t");
        assert_eq!(n("UPDATE a, b SET a.x = b.x, a.y = 1"), "UPDATE a CROSS JOIN  b SET a.x = b.x, a.y = 1");
        assert_eq!(n("UPDATE a USE INDEX (i, j), b SET x = 1"), "UPDATE a USE INDEX (i, j) CROSS JOIN  b SET x = 1");
        assert_eq!(n("SELECT * FROM t WHERE id = 1 LOCK IN SHARE MODE"), "SELECT * FROM t WHERE id = 1 ");
        assert_eq!(n("select 1 lock in share mode;"), "select 1 ;");
    }

    #[test]
    fn left_alone() {
        for sql in [
            "UPDATE t SET a = 1, b = 2",
            "UPDATE `ignore` SET a = 1",
            "UPDATE t SET a = 'IGNORE, x'",
            "UPDATE IGNORE_LOG SET a = 1",
            "SELECT 'LOCK IN SHARE MODE'",
            "SELECT * FROM t FOR SHARE",
            "INSERT IGNORE INTO t VALUES (1)",
            "DELETE FROM t WHERE a IN (1, 2)",
        ] {
            assert_eq!(normalize(sql), None, "{sql}");
        }
    }

    #[test]
    fn modifiers_out_of_order_are_not_taken() {
        // IGNORE LOW_PRIORITY is not MySQL; only IGNORE is taken, the parser fails on the rest.
        assert_eq!(n("UPDATE IGNORE LOW_PRIORITY t SET a = 1"), "UPDATE  LOW_PRIORITY t SET a = 1");
    }

    #[test]
    fn restore() {
        let r = |sql: &str, out: &str| normalize(sql).unwrap().1.apply(out.to_owned());
        assert_eq!(r("UPDATE LOW_PRIORITY IGNORE t SET a = 1", "UPDATE t SET a = 1 WHERE t.tenant_id = 1"),
                   "UPDATE LOW_PRIORITY IGNORE t SET a = 1 WHERE t.tenant_id = 1");
        assert_eq!(r("UPDATE /*+ NO_ICP(t) */ IGNORE t SET a = 1", "UPDATE /*+ NO_ICP(t) */ t SET a = 1"),
                   "UPDATE /*+ NO_ICP(t) */ IGNORE t SET a = 1");
        assert_eq!(r("DELETE QUICK FROM t", "DELETE FROM t WHERE t.tenant_id = 1"),
                   "DELETE QUICK FROM t WHERE t.tenant_id = 1");
        assert_eq!(r("SELECT * FROM t LOCK IN SHARE MODE", "SELECT * FROM t WHERE t.tenant_id = 1"),
                   "SELECT * FROM t WHERE t.tenant_id = 1 LOCK IN SHARE MODE");
    }
}
