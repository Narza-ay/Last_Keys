# ADR-0012: Importing from other password managers (NordPass first)

* Status: Accepted (the NordPass column mapping stays provisional until it is
  checked against the owner's fake-data export, AUDIT D-2)
* Date: 2026-11-28

## Context
Milestone M6 completes the MVP with an import from NordPass (decision 12,
spec IMP-1): "official exports, parsing, validation, preview, duplicate
detection, categories preserved, failures reported, immediate encryption,
no persistent plaintext temporary files". Bitwarden, 1Password and generic
CSV come later and must reuse the same pipeline.

An export holds every password in clear. NordPass does not publish its CSV
schema; public third-party migration guides disagree on some column names.

## Decision

### Pipeline
```
file ─► read in memory (Rust) ─► parse (lk-import) ─► preview (lk-client) ─► user confirms ─► encrypt and save ─► report
```
1. **`lk-import`** (new crate, portable, no I/O except `read_file`):
   * `read_file` reads the export into a single buffer allocated at the
     file's size and wiped when dropped; nothing is written to disk (no
     temporary file, no copy). Files over 16 MiB are refused before they
     are read; a file that changes while it is read is refused.
   * A strict CSV reader (RFC 4180; LF line endings accepted; a UTF-8
     byte-order mark is skipped): quoted fields, doubled quotes, line breaks
     inside quotes. A stray quote, text after a closing quote or an
     unterminated quote rejects the file with the line number, never its
     content. At most 256 fields of 1 MiB per record. Field buffers are
     wiped when dropped and grown by hand (a reallocation would release
     the old buffer, which holds part of a value, without wiping it).
   * Per-format mapping into the vault's item model (`ItemData`), validated
     by the vault's own rules. Problems are reported per line as codes
     (`kept_as_custom_field`, `folder_row`, `column_count`, `unknown_type`,
     `empty_entry`, `invalid_entry`) with at most a field name: no value
     ever appears in an issue, an error or a log.
   * At most 50 000 entries per file.
2. **`lk-client`**: `import_preview` compares each entry with the vault and
   with the earlier entries of the file; `import_items` saves the entries
   the user accepted, each encrypted at once like any other item, and
   returns a report. The preview carries titles, usernames, card last
   digits, folders, statuses and line numbers, no secret value.
3. **Interfaces**: the CLI (`lk import nordpass <file> [--dry-run]
   [--include-similar]`) and the desktop application (Import screen).

### NordPass mapping (provisional)
Columns are found by name in the header (case ignored; spaces and dashes
read as underscores), with the
variants seen in public guides accepted as aliases (`folder`/`group`,
`url`/`website`, `note`/`notes`…). Unknown columns are listed by name in the
preview, never imported silently. The type of each row comes from a `type`
column when present (`password`, `note`, `credit_card`, `identity`,
`folder`…), otherwise from the columns it fills. A value the vault refuses
in its field (malformed URL, card number, expiry date, country, TOTP
secret) is kept in a custom field of the same entry (hidden for secrets)
and reported: nothing is dropped silently. Folders are kept as the items'
folders; folder rows are reported. The mapping lives in one module
(`crates/lk-import/src/nordpass.rs`) so that the owner's fake-data export
(AUDIT D-2) can correct it without touching the rest. **No compatibility
with NordPass exports is claimed until that check has passed.**

### Duplicates
* **Duplicate**: same content as an item of the vault or an earlier entry of
  the file, ignoring times, favorite flag and password history (SHA-256 of
  the normalized JSON, computed by streaming the serialization into the
  hash). Duplicates are **never** imported, so importing the same file
  twice adds nothing the second time.
* **Similar**: same site host and username (logins), same card number
  (cards), same title and e-mail (identities) or same title (notes), with
  different content. Skipped by default; imported as separate items when the
  user asks. Nothing is ever merged or overwritten.

### Desktop file access
The web view keeps no file-system access (ADR-0010). The file is chosen in
the native dialog opened **by Rust** (`tauri-plugin-dialog`, pinned; its
JavaScript commands are not granted to the window, so the plugin's
`window.alert`/`window.confirm` replacements are inert and unused). The
path never reaches the interface: Rust reads the file, keeps the parsed
entries until the user confirms or cancels, and drops them on lock. The
interface can ask Rust to delete **the file chosen in the dialog**, never
a path it supplies; the report says that deletion may not erase the data
on SSDs or in backups. For automated tests only, `LK_DESKTOP_IMPORT_FILE`
names the file to read instead of showing the dialog, which WebDriver
cannot drive.

## Consequences
* An export never leaves the device and is never sent to a server
  (decision 12); imported items synchronize encrypted like any other.
* Secrets of the export exist in clear only in Rust memory, in wiped
  buffers, between the file read and the encryption of each item.
* The NordPass column names may change without notice; unknown columns and
  unexpected values are visible in the preview rather than lost.
* Later importers add one mapping module and a `Source` value; preview,
  duplicates, report, CLI and desktop screens are shared.

## Alternatives considered
* **A general-purpose CSV crate** (`csv`): mature, but its record buffers are
  not wiped; a 200-line strict reader with wiped buffers is fuzzed instead
  (`fuzz/fuzz_targets/import_nordpass.rs`).
* **Reading the file in the web view** (HTML file input): the plaintext would
  live in the JavaScript heap, outside Rust's control; rejected.
* **Merging similar entries into existing items**: risks overwriting a
  newer password with an older one; rejected for the MVP (separate items on
  request, the user deletes what they do not need).
* **Overwriting duplicates or importing everything**: either loses data or
  multiplies entries on every re-import; rejected.
