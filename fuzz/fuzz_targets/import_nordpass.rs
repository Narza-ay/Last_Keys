//! The NordPass importer never panics, whatever the file contains, and
//! every entry it accepts passes the vault's validation.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = lk_import::parse(lk_import::Source::NordPass, data, 0) {
        for candidate in &parsed.candidates {
            assert!(candidate.item.validate().is_ok());
        }
    }
});
