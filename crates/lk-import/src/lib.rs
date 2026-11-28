//! Importers (spec IMP-1, ADR-0012). An export file is read in memory
//! (never copied to disk), parsed into vault items that are validated like
//! any other, and every problem is reported by row and field, never with
//! the values themselves. Encryption happens when the caller saves the
//! items (`lk-client`).
//!
//! Supported: NordPass CSV exports ([`nordpass`]); the column mapping is
//! to be confirmed against a real export with fake data (AUDIT D-2).

#![forbid(unsafe_code)]

pub mod csv;
pub mod nordpass;

use lk_vault::{ItemData, VaultError};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Largest accepted export file.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Most entries in one export.
pub const MAX_ENTRIES: usize = 50_000;

/// Where the export comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// NordPass CSV export.
    NordPass,
}

/// What happened to a field or a row. Warnings leave the entry imported;
/// errors skip it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum IssueKind {
    /// Warning: a value that the field does not accept (malformed URL,
    /// card number, date, country…) was kept in a custom field instead.
    KeptAsCustomField {
        /// The original field.
        field: &'static str,
    },
    /// Information: a folder row (folders come from the entries).
    FolderRow,
    /// Error: the row has more fields than the header.
    ColumnCount,
    /// Error: the entry type is not one this importer knows.
    UnknownType,
    /// Error: nothing to import in the row.
    EmptyEntry,
    /// Error: a field is not acceptable even as a custom field (too long).
    InvalidEntry {
        /// The field.
        field: &'static str,
    },
}

impl IssueKind {
    /// Whether the entry is skipped.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(
            self,
            Self::ColumnCount | Self::UnknownType | Self::EmptyEntry | Self::InvalidEntry { .. }
        )
    }
}

/// An issue and the line of the file where its entry starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Issue {
    /// Line of the file (1-based).
    pub line: usize,
    /// What happened.
    #[serde(flatten)]
    pub kind: IssueKind,
}

/// An entry ready to be saved.
#[derive(Clone)]
pub struct Candidate {
    /// Line of the file where the entry starts.
    pub line: usize,
    /// The item (validated).
    pub item: ItemData,
}

impl core::fmt::Debug for Candidate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Candidate(line {})", self.line)
    }
}

/// The result of reading an export.
#[derive(Debug)]
pub struct Parsed {
    /// Format of the export.
    pub source: Source,
    /// Entries to import, in file order.
    pub candidates: Vec<Candidate>,
    /// Warnings and errors, in file order.
    pub issues: Vec<Issue>,
    /// Header columns this importer does not use (names only).
    pub ignored_columns: Vec<String>,
}

/// Why a file cannot be imported at all.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ImportError {
    /// The file exceeds [`MAX_FILE_BYTES`].
    #[error("the file is too large")]
    TooLarge,
    /// The file is not UTF-8 text.
    #[error("the file is not UTF-8 text")]
    NotText,
    /// The file is not valid CSV.
    #[error(transparent)]
    Csv(#[from] csv::CsvError),
    /// The file has no header or no entry.
    #[error("the file contains no entry")]
    Empty,
    /// Required columns are missing (this is not an export of that format).
    #[error("missing columns: {}", .0.join(", "))]
    MissingColumns(Vec<&'static str>),
    /// More than [`MAX_ENTRIES`] entries.
    #[error("too many entries")]
    TooManyEntries,
}

/// Reads an export. `now` (Unix seconds) becomes the creation time of the
/// items.
///
/// # Errors
/// [`ImportError`] when the file as a whole is not acceptable; problems
/// with single entries are reported in [`Parsed::issues`].
pub fn parse(source: Source, bytes: &[u8], now: u64) -> Result<Parsed, ImportError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| ImportError::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    match source {
        Source::NordPass => nordpass::parse(text, now),
    }
}

/// Reads a file into a buffer wiped when dropped, allocated once at the
/// file's size so that no intermediate copy is left behind (and nothing is
/// written to disk).
///
/// # Errors
/// I/O errors; a file larger than [`MAX_FILE_BYTES`], or one that changes
/// while it is read, is reported as `InvalidData`.
pub fn read_file(path: &std::path::Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    use std::io::{Error, ErrorKind, Read};
    let mut file = std::fs::File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    if len > MAX_FILE_BYTES {
        return Err(Error::new(ErrorKind::InvalidData, ImportError::TooLarge));
    }
    // One spare byte detects a file that grew since its size was read.
    let mut buf = Zeroizing::new(vec![0_u8; len.saturating_add(1)]);
    let mut filled = 0_usize;
    while let Some(rest) = buf.get_mut(filled..) {
        if rest.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "the file changed while it was read",
            ));
        }
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

pub(crate) fn field_of(error: &VaultError) -> &'static str {
    match error {
        VaultError::Invalid { field, .. } => field,
        VaultError::Totp(_) => "totp",
        _ => "entry",
    }
}
