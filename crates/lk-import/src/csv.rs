//! A strict CSV reader (RFC 4180, with LF line endings accepted) whose
//! fields live in buffers wiped when dropped: an export holds every
//! password in clear, and nothing of it may linger in memory longer than
//! the import.

use thiserror::Error;
use zeroize::Zeroizing;

/// Most fields in one record.
pub const MAX_FIELDS: usize = 256;
/// Longest field (bytes); longer values are refused by the vault anyway.
pub const MAX_FIELD_BYTES: usize = 1024 * 1024;

/// One record and the line it starts on (1-based).
pub struct Record {
    /// First line of the record in the file.
    pub line: usize,
    /// Fields, in order.
    pub fields: Vec<Zeroizing<String>>,
}

impl core::fmt::Debug for Record {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Record(line {}, {} fields)",
            self.line,
            self.fields.len()
        )
    }
}

/// Why a file is not acceptable CSV (positions only, never content).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CsvError {
    /// A quote inside an unquoted field.
    #[error("line {0}: unexpected quote")]
    UnexpectedQuote(usize),
    /// Text after the closing quote of a field.
    #[error("line {0}: text after a closing quote")]
    TextAfterQuote(usize),
    /// The file ends inside a quoted field.
    #[error("line {0}: quoted field never closed")]
    UnterminatedQuote(usize),
    /// Too many fields in one record.
    #[error("line {0}: too many fields")]
    TooManyFields(usize),
    /// A field exceeds [`MAX_FIELD_BYTES`].
    #[error("line {0}: field too long")]
    FieldTooLong(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// At the start of a field.
    Start,
    /// Inside an unquoted field.
    Unquoted,
    /// Inside a quoted field.
    Quoted,
    /// Just read a quote inside a quoted field (end, or first of `""`).
    QuoteInQuoted,
}

struct Reader {
    records: Vec<Record>,
    fields: Vec<Zeroizing<String>>,
    field: Zeroizing<String>,
    record_line: usize,
}

impl Reader {
    fn push_char(&mut self, c: char, line: usize) -> Result<(), CsvError> {
        let needed = self.field.len().saturating_add(c.len_utf8());
        if needed > MAX_FIELD_BYTES {
            return Err(CsvError::FieldTooLong(line));
        }
        if needed > self.field.capacity() {
            // Grown by hand: a reallocation would release the old buffer,
            // which holds part of the value, without wiping it.
            let capacity = needed
                .max(self.field.capacity().saturating_mul(2))
                .clamp(32, MAX_FIELD_BYTES);
            let mut grown = Zeroizing::new(String::with_capacity(capacity));
            grown.push_str(&self.field);
            self.field = grown;
        }
        self.field.push(c);
        Ok(())
    }

    fn end_field(&mut self) -> Result<(), CsvError> {
        if self.fields.len() >= MAX_FIELDS {
            return Err(CsvError::TooManyFields(self.record_line));
        }
        let field = core::mem::replace(&mut self.field, Zeroizing::new(String::new()));
        self.fields.push(field);
        Ok(())
    }

    fn end_record(&mut self, next_line: usize) -> Result<(), CsvError> {
        self.end_field()?;
        let fields = core::mem::take(&mut self.fields);
        // A blank line is a record with one empty field: skip it.
        let blank = fields.iter().all(|f| f.is_empty());
        if !blank {
            self.records.push(Record {
                line: self.record_line,
                fields,
            });
        }
        self.record_line = next_line;
        Ok(())
    }
}

/// Reads every record of `text` (a byte-order mark must already be
/// removed). Blank lines are skipped.
///
/// # Errors
/// [`CsvError`] with the line where the problem is.
pub fn read(text: &str) -> Result<Vec<Record>, CsvError> {
    let mut r = Reader {
        records: Vec::new(),
        fields: Vec::new(),
        field: Zeroizing::new(String::new()),
        record_line: 1,
    };
    let mut state = State::Start;
    let mut line = 1_usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // CRLF counts as one line ending; a lone CR is an ordinary
        // character inside quotes and a line ending outside them.
        let newline = c == '\n' || (c == '\r' && chars.peek() != Some(&'\n'));
        if c == '\r' && chars.peek() == Some(&'\n') && state != State::Quoted {
            continue;
        }
        match state {
            State::Start | State::Unquoted => {
                if c == '"' && state == State::Start {
                    state = State::Quoted;
                } else if c == '"' {
                    return Err(CsvError::UnexpectedQuote(line));
                } else if c == ',' {
                    r.end_field()?;
                    state = State::Start;
                } else if newline {
                    line = line.saturating_add(1);
                    r.end_record(line)?;
                    state = State::Start;
                } else {
                    r.push_char(c, line)?;
                    state = State::Unquoted;
                }
            }
            State::Quoted => {
                if c == '"' {
                    state = State::QuoteInQuoted;
                } else {
                    if c == '\n' {
                        line = line.saturating_add(1);
                    }
                    r.push_char(c, line)?;
                }
            }
            State::QuoteInQuoted => {
                if c == '"' {
                    r.push_char('"', line)?;
                    state = State::Quoted;
                } else if c == ',' {
                    r.end_field()?;
                    state = State::Start;
                } else if newline {
                    line = line.saturating_add(1);
                    r.end_record(line)?;
                    state = State::Start;
                } else {
                    return Err(CsvError::TextAfterQuote(line));
                }
            }
        }
    }
    match state {
        State::Quoted => return Err(CsvError::UnterminatedQuote(r.record_line)),
        // A final record without a line ending.
        State::Unquoted | State::QuoteInQuoted => r.end_record(line)?,
        State::Start => {
            if !r.fields.is_empty() {
                r.end_record(line)?;
            }
        }
    }
    Ok(r.records)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn values(text: &str) -> Vec<(usize, Vec<String>)> {
        read(text)
            .unwrap()
            .into_iter()
            .map(|r| {
                (
                    r.line,
                    r.fields.iter().map(|f| f.as_str().to_owned()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn records_quotes_and_line_endings() {
        let text = "name,note\r\nA,\"line 1\r\nline 2, with \"\"quotes\"\"\"\r\n\r\nB,\nC,\"\"\n";
        assert_eq!(
            values(text),
            vec![
                (1, vec!["name".into(), "note".into()]),
                (
                    2,
                    vec!["A".into(), "line 1\r\nline 2, with \"quotes\"".into()]
                ),
                (5, vec!["B".into(), String::new()]),
                (6, vec!["C".into(), String::new()]),
            ]
        );
        // No final line ending; LF only; trailing empty field.
        assert_eq!(
            values("a,b\nc,"),
            vec![
                (1, vec!["a".into(), "b".into()]),
                (2, vec!["c".into(), String::new()])
            ]
        );
        assert_eq!(values("\"x\""), vec![(1, vec!["x".into()])]);
        assert!(values("").is_empty());
        assert!(values("\n\n,\n").is_empty());
        // Unicode is kept as is.
        assert_eq!(
            values("é,日本\n")[0].1,
            vec!["é".to_owned(), "日本".to_owned()]
        );
    }

    #[test]
    fn malformed_input_is_refused_with_its_line() {
        assert_eq!(
            read("a,b\nc\"d,e").unwrap_err(),
            CsvError::UnexpectedQuote(2)
        );
        assert_eq!(read("a\n\"b\"c").unwrap_err(), CsvError::TextAfterQuote(2));
        assert_eq!(
            read("a\nb,\"never\nclosed").unwrap_err(),
            CsvError::UnterminatedQuote(2)
        );
        let many = vec!["x"; MAX_FIELDS + 1].join(",");
        assert_eq!(read(&many).unwrap_err(), CsvError::TooManyFields(1));
        let long = "y".repeat(MAX_FIELD_BYTES + 1);
        assert_eq!(read(&long).unwrap_err(), CsvError::FieldTooLong(1));
    }

    #[test]
    fn debug_shows_no_content() {
        let records = read("secret-value\n").unwrap();
        let text = format!("{:?}", records[0]);
        assert!(!text.contains("secret"));
    }
}
