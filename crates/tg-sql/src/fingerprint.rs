//! Statement fingerprints, for grouping statements in reports.

use sqlparser::dialect::MySqlDialect;
use sqlparser::tokenizer::{Token, Tokenizer};

/// A statement with its literals replaced by `?`, runs of `?, ?` written `?+`,
/// comments dropped and whitespace collapsed: statements that differ only in
/// their values get the same text. For grouping statements in reports, not for
/// deciding anything. Text the tokenizer rejects is only whitespace-collapsed.
pub fn fingerprint(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut space = false;
    let tokens = Tokenizer::new(&MySqlDialect {}, sql).with_unescape(false).tokenize();
    let Ok(tokens) = tokens else {
        return sql.split_whitespace().collect::<Vec<_>>().join(" ");
    };
    for t in &tokens {
        let text = match t {
            Token::Whitespace(_) => {
                space = !out.is_empty();
                continue;
            }
            Token::Number(..)
            | Token::SingleQuotedString(_)
            | Token::DoubleQuotedString(_)
            | Token::SingleQuotedByteStringLiteral(_)
            | Token::DoubleQuotedByteStringLiteral(_)
            | Token::NationalStringLiteral(_)
            | Token::HexStringLiteral(_)
            | Token::EscapedStringLiteral(_)
            | Token::UnicodeStringLiteral(_) => "?".to_owned(),
            _ => t.to_string(),
        };
        // `?, ?` and `?+, ?` become `?+`.
        if text == "?" && (out.ends_with("?,") || out.ends_with("?+,")) {
            out.truncate(out.trim_end_matches(',').trim_end_matches('+').len());
            out.push('+');
            space = false;
            continue;
        }
        if space && !out.is_empty() {
            out.push(' ');
        }
        space = false;
        out.push_str(&text);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::fingerprint;

    #[test]
    fn literals_and_lists() {
        assert_eq!(
            fingerprint("SELECT *  FROM t\n WHERE id = 42 AND name = 'x' -- c\n AND k IN (1, 2,3)"),
            "SELECT * FROM t WHERE id = ? AND name = ? AND k IN (?+)"
        );
        assert_eq!(fingerprint("INSERT INTO t VALUES (1, 'a'), (2, 'b')"), "INSERT INTO t VALUES (?+), (?+)");
        // The MySQL tokenizer reads the inside of an executable comment as SQL.
        assert_eq!(fingerprint("SELECT /*!40001 SQL_NO_CACHE */ x"), "SELECT SQL_NO_CACHE x");
        assert_eq!(fingerprint("SELECT f(?)"), "SELECT f(?)");
        assert_eq!(fingerprint("SELECT 'unterminated"), "SELECT 'unterminated");
    }
}
