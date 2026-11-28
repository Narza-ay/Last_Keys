//! The CSV reader never panics and reads back what a CSV writer produces.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use lk_import::csv::read;
use lk_import::{Source, parse};
use proptest::prelude::*;

fn quote(field: &str) -> String {
    format!("\"{}\"", field.replace('"', "\"\""))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse(Source::NordPass, &bytes, 0);
        if let Ok(text) = core::str::from_utf8(&bytes) {
            let _ = read(text);
        }
    }

    #[test]
    fn written_records_read_back(
        records in proptest::collection::vec(
            proptest::collection::vec("[ -~é\n\r\",]{0,20}", 1..6),
            1..8,
        ),
        crlf in any::<bool>(),
    ) {
        let eol = if crlf { "\r\n" } else { "\n" };
        let text: String = records
            .iter()
            .map(|r| r.iter().map(|f| quote(f)).collect::<Vec<_>>().join(","))
            .collect::<Vec<_>>()
            .join(eol);
        let read_back = read(&text).unwrap();
        // Records whose fields are all empty are blank lines: skipped.
        let expected: Vec<&Vec<String>> =
            records.iter().filter(|r| r.iter().any(|f| !f.is_empty())).collect();
        prop_assert_eq!(read_back.len(), expected.len());
        for (got, want) in read_back.iter().zip(expected) {
            let got: Vec<&str> = got.fields.iter().map(|f| f.as_str()).collect();
            let want: Vec<&str> = want.iter().map(String::as_str).collect();
            prop_assert_eq!(got, want);
        }
    }
}
