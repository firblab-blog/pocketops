//! A strict, bounded parser for the Prometheus text exposition format
//! (version 0.0.4), as served on `/metrics` endpoints such as Uptime Kuma's.
//!
//! The input is untrusted. Every line is checked against the grammar, even
//! for metric families the caller doesn't keep, so a garbled or hostile
//! response is an error rather than a partial read. Sizes are capped before
//! anything is stored, and errors carry only a line number, never content.

use std::fmt;

/// Bounds on what one response may contain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most lines read (comments included).
    pub max_lines: usize,
    /// Longest line, in bytes.
    pub max_line: usize,
    /// Most samples kept (after filtering).
    pub max_kept: usize,
    /// Most labels on one sample.
    pub max_labels: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_lines: 100_000,
            max_line: 8 * 1024,
            max_kept: 20_000,
            max_labels: 32,
        }
    }
}

/// One sample: metric name, labels in the order sent, and value.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    /// Metric name.
    pub name: String,
    /// Label pairs, unescaped.
    pub labels: Vec<(String, String)>,
    /// Value (may be NaN or infinite; callers range-check).
    pub value: f64,
}

impl Sample {
    /// The value of label `key`, if present (the first one if repeated).
    #[must_use]
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Why the text was rejected. Never contains response content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Line `line` (1-based) does not follow the format.
    Syntax {
        /// Line number.
        line: usize,
    },
    /// More lines, kept samples or labels than [`Limits`] allow, or a line
    /// longer than allowed.
    TooLarge,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line } => write!(f, "malformed metrics on line {line}"),
            Self::TooLarge => f.write_str("metrics response exceeds the limits"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Parse `text`, keeping samples whose metric name satisfies `keep`.
///
/// # Errors
/// [`ParseError::Syntax`] for the first malformed line,
/// [`ParseError::TooLarge`] when a limit is exceeded.
pub fn parse(
    text: &str,
    limits: Limits,
    keep: impl Fn(&str) -> bool,
) -> Result<Vec<Sample>, ParseError> {
    let mut out = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if index >= limits.max_lines || line.len() > limits.max_line {
            return Err(ParseError::TooLarge);
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        let number = index + 1;
        let syntax = || ParseError::Syntax { line: number };
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut p = Cursor::new(trimmed);
        let name = p.name().ok_or_else(syntax)?;
        let wanted = keep(name);
        let mut labels = Vec::new();
        if p.eat('{') {
            labels = p.labels(limits.max_labels).map_err(|e| match e {
                LabelError::Syntax => syntax(),
                LabelError::TooMany => ParseError::TooLarge,
            })?;
        }
        if !p.blanks() {
            return Err(syntax());
        }
        let value = p.value().ok_or_else(syntax)?;
        // Optional timestamp (integer milliseconds), then end of line.
        if p.blanks() && !p.at_end() {
            p.timestamp().ok_or_else(syntax)?;
            p.blanks();
        }
        if !p.at_end() {
            return Err(syntax());
        }
        if wanted {
            if out.len() >= limits.max_kept {
                return Err(ParseError::TooLarge);
            }
            out.push(Sample {
                name: name.to_owned(),
                labels,
                value,
            });
        }
    }
    Ok(out)
}

/// A Prometheus sample value: decimal or exponent form, `NaN`, `+Inf`,
/// `-Inf` (Go float syntax, as Prometheus writes it in text and in JSON
/// query results). Rust's own float parser also takes words like
/// `infinity`, so the characters are checked first.
#[must_use]
pub fn parse_value(t: &str) -> Option<f64> {
    match t {
        "NaN" => Some(f64::NAN),
        "+Inf" | "Inf" => Some(f64::INFINITY),
        "-Inf" => Some(f64::NEG_INFINITY),
        _ if !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
            && t.bytes().any(|b| b.is_ascii_digit()) =>
        {
            t.parse().ok()
        }
        _ => None,
    }
}

enum LabelError {
    Syntax,
    TooMany,
}

struct Cursor<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(s: &'a str) -> Self {
        Self { s, pos: 0 }
    }

    fn peek(&self) -> Option<char> {
        self.s[self.pos..].chars().next()
    }

    fn at_end(&self) -> bool {
        self.pos >= self.s.len()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += c.len_utf8();
            true
        } else {
            false
        }
    }

    /// Skip spaces and tabs; true if any were skipped.
    fn blanks(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
        self.pos > start
    }

    /// `[a-zA-Z_:][a-zA-Z0-9_:]*` (labels use the same set without `:`,
    /// which [`Cursor::labels`] checks).
    fn name(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let first = self.peek()?;
        if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
            return None;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == ':') {
            self.pos += 1;
        }
        Some(&self.s[start..self.pos])
    }

    /// After `{`: `name="value"` pairs separated by commas, optional
    /// trailing comma, then `}`.
    fn labels(&mut self, max: usize) -> Result<Vec<(String, String)>, LabelError> {
        let mut out = Vec::new();
        loop {
            self.blanks();
            if self.eat('}') {
                return Ok(out);
            }
            let key = self.name().ok_or(LabelError::Syntax)?;
            if key.contains(':') {
                return Err(LabelError::Syntax);
            }
            self.blanks();
            if !self.eat('=') {
                return Err(LabelError::Syntax);
            }
            self.blanks();
            let value = self.quoted().ok_or(LabelError::Syntax)?;
            if out.len() >= max {
                return Err(LabelError::TooMany);
            }
            out.push((key.to_owned(), value));
            self.blanks();
            if self.eat(',') {
                continue;
            }
            self.blanks();
            if self.eat('}') {
                return Ok(out);
            }
            return Err(LabelError::Syntax);
        }
    }

    /// A double-quoted label value with `\\`, `\"` and `\n` escapes.
    fn quoted(&mut self) -> Option<String> {
        if !self.eat('"') {
            return None;
        }
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += c.len_utf8();
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.pos += e.len_utf8();
                    out.push(match e {
                        '\\' => '\\',
                        '"' => '"',
                        'n' => '\n',
                        _ => return None,
                    });
                }
                _ => out.push(c),
            }
        }
    }

    fn token(&mut self) -> &'a str {
        let start = self.pos;
        while matches!(self.peek(), Some(c) if !c.is_whitespace()) {
            self.pos += self.peek().map_or(1, char::len_utf8);
        }
        &self.s[start..self.pos]
    }

    fn value(&mut self) -> Option<f64> {
        parse_value(self.token())
    }

    fn timestamp(&mut self) -> Option<i64> {
        self.token().parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Result<Vec<Sample>, ParseError> {
        parse(text, Limits::default(), |_| true)
    }

    #[test]
    fn parses_names_labels_escapes_values_and_timestamps() {
        let text = "# HELP up Up\n# TYPE up gauge\n\
            up 1\n\
            m{a=\"x\",b=\"q\\\"uo\\\\te\\nnl\",} 0.25 1700000000000\n\
            \tm2{ a = \"\" } -Inf\n\
            m3 NaN\r\n\n";
        let s = all(text).unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!((s[0].name.as_str(), s[0].value), ("up", 1.0));
        assert_eq!(s[1].label("b"), Some("q\"uo\\te\nnl"));
        assert_eq!(s[1].value, 0.25);
        assert_eq!(s[2].label("a"), Some(""));
        assert!(s[2].value.is_infinite() && s[2].value < 0.0);
        assert!(s[3].value.is_nan());
    }

    #[test]
    fn keeps_only_wanted_families_but_checks_every_line() {
        let text = "a 1\nb 2\n";
        let kept = parse(text, Limits::default(), |n| n == "b").unwrap();
        assert_eq!(kept.len(), 1);
        // A broken line in a family we don't keep is still an error.
        assert_eq!(
            parse("a{x=1} 1\nb 2\n", Limits::default(), |n| n == "b"),
            Err(ParseError::Syntax { line: 1 })
        );
    }

    #[test]
    fn malformed_lines_are_rejected_with_their_number_only() {
        for (text, line) in [
            ("ok 1\n9bad 1", 2),
            ("m{a=\"x\" 1", 1),
            ("m{a=\"\\t\"} 1", 1),
            ("m{a:b=\"x\"} 1", 1),
            ("m 1 2 3", 1),
            ("m infinity", 1),
            ("m 0x10", 1),
            ("m", 1),
            ("m{} ", 1),
            ("m{a=\"unterminated} 1", 1),
        ] {
            assert_eq!(all(text), Err(ParseError::Syntax { line }), "{text:?}");
        }
        let shown = ParseError::Syntax { line: 3 }.to_string();
        assert_eq!(shown, "malformed metrics on line 3");
    }

    #[test]
    fn limits_are_enforced() {
        let tight = Limits {
            max_lines: 2,
            max_line: 20,
            max_kept: 1,
            max_labels: 1,
        };
        let keep = |_: &str| true;
        assert_eq!(
            parse("a 1\nb 1\nc 1", tight, keep),
            Err(ParseError::TooLarge)
        );
        assert_eq!(
            parse(&"a".repeat(30), tight, keep),
            Err(ParseError::TooLarge)
        );
        assert_eq!(parse("a 1\nb 1", tight, keep), Err(ParseError::TooLarge));
        assert_eq!(
            parse("a{x=\"1\",y=\"2\"} 1", tight, keep),
            Err(ParseError::TooLarge)
        );
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_text_never_panics_and_respects_limits(text in "\\PC{0,400}") {
                let limits = Limits { max_lines: 50, max_line: 200, max_kept: 10, max_labels: 4 };
                if let Ok(samples) = parse(&text, limits, |_| true) {
                    prop_assert!(samples.len() <= 10);
                    prop_assert!(samples.iter().all(|s| s.labels.len() <= 4));
                }
            }

            #[test]
            fn well_formed_samples_round_trip(
                name in "[a-zA-Z_][a-zA-Z0-9_]{0,20}",
                labels in prop::collection::vec(("[a-z_][a-z0-9_]{0,10}", "\\PC{0,20}"), 0..5),
                value in -1e9f64..1e9,
            ) {
                let escape = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
                let body: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{}\"", escape(v))).collect();
                let text = format!("{name}{{{}}} {value}\n", body.join(","));
                let got = all(&text).unwrap();
                prop_assert_eq!(got.len(), 1);
                prop_assert_eq!(&got[0].labels, &labels);
                // Shortest round-trip formatting: the parsed bits are identical.
                prop_assert_eq!(got[0].value.to_bits(), value.to_bits());
            }
        }
    }
}
