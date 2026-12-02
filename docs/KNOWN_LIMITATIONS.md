# Known limitations

Maintained continuously (spec §19). Each entry links to its analysis in
[AUDIT.md](AUDIT.md). "Current" limitations exist in the code today;
"platform/design" limitations are permanent consequences of a platform or of
the security model.

## Current (M6)

| Limitation | Planned resolution |
|------------|--------------------|
| Desktop app: tested end to end on Linux only; Windows and macOS builds come from CI and have not been run on physical machines. | Platform test campaign before v0.1 |
| Desktop app: no lock on system sleep or session lock (inactivity timeout and exit only); no biometric unlock or hardware key storage. | System hooks before v0.1 (V-A4); M7 |
| Desktop app: the master password is typed in the web view and briefly exists as a JavaScript string; revealed secrets live in the web view until hidden (30 s) or locked. | Inherent to a web-view UI (ADR-0010); mitigated by keeping everything else in Rust |
| Desktop app: registration on a server, master-password change and recovery-key replacement still wait for the server while holding the vault (other actions wait, up to the network timeout); synchronization, the device list and revocation no longer do. A synchronization interrupted by a lock keeps its copy of the server authentication key until its current request ends (at most the 60 s network timeout). | Rare, explicit operations; to revisit with the account settings work |
| Desktop app: no attachments (M12), no single-instance enforcement, installers unsigned and no automatic updates; the AppImage tooling downloaded by the Tauri CLI is not pinned. | M12; release pipeline (Phase 8) |
| **NordPass import: the column mapping is provisional.** NordPass does not publish its CSV schema; the mapping follows public third-party guides and has not been checked against a real NordPass export. No compatibility with NordPass exports is claimed yet. Unknown columns and unexpected values are shown in the preview, not lost. | Owner's export with fake entries of every type (AUDIT D-2), then correction of `crates/lk-import/src/nordpass.rs` and a fixture test |
| Import: NordPass only (no Bitwarden, 1Password or generic CSV yet); similar entries are imported as separate items (never merged); the export's creation dates, password history and attachments are not imported; an identity's single name field is split at the last space. | Later importers (spec IMP-1); merge assistant later |
| Import: deleting the export from the application removes the file but cannot guarantee that its content is erased from an SSD, a backup or a synchronized folder (the report says so). | Platform limitation |
| Browser extension: works only with the desktop application running and unlocked on the same computer (no standalone mode). | M13 (standalone mode with WebAssembly, ADR-0011) |
| Browser extension: driven end to end automatically on Linux with Chromium only. The Firefox build is covered by unit tests and manifest checks but not loaded in Firefox by a test; Brave and Chrome on Windows/macOS are not tested; native host registration on Windows (registry, through `reg.exe`) and macOS has never run. The browser's prompt for access to every site cannot be automated (the end-to-end test grants it at installation). | Manual matrix ([TESTING.md](TESTING.md)) and platform campaign before v0.1 |
| Browser extension: browsers installed as Flatpak or Snap packages cannot start native messaging hosts outside their sandbox. | Platform limitation; documented in the settings page |
| Browser extension: no suggestions inside form fields and no in-page save bar (every decision is in the popup, with a toolbar badge); logins only (no cards or identities); one-time codes filled only into recognised one-time-code fields. | Later milestones |
| Browser extension: IDs (Chromium development key `bblheiicocdmmkjnhdeehaedddgcfhok`, Firefox `browser-extension@lastkeys.app`) are provisional; not published on the Chrome Web Store or AMO. | Owner decision before publication (AUDIT decision 12) |
| Browser bridge: the pairing key is kept in the browser profile (non-extractable WebCrypto key in IndexedDB) and in the desktop data directory (`bridge.json`, mode `0600` on Unix); malware running as the user can read both (T7). The named pipe on Windows keeps the default security descriptor (mutual authentication still applies). | Out of scope (T7); platform key stores in M7 |
| A portable data directory (`LK_DESKTOP_DATA_DIR`) works with the extension only if the browser runs with the same variable. | Documented |
| Server: no e-mail verification at registration (registering reveals whether an e-mail is already taken), no WebSocket notifications (clients synchronize on demand), no account deletion, plain (non-TLS) connection to PostgreSQL (intended for the internal Docker network only). | Before v0.1 (notifications, account deletion), before the official cloud (e-mail verification) |
| Self-hosting: `linux/amd64` image only, built locally (no published or signed image); upgrade from a previous release untested (there is none yet). | arm64 and published images before v0.1; upgrade test with the first release |
| After a server restore, every device must run `lk sync --reset`; versions written after the backup come back as conflict copies and deletions made after the backup reappear (nothing is lost). | Finer resynchronization (ADR-0008, "Restore") |
| After a push whose response was lost, editing the same item again before the next synchronization keeps the newer edit as a conflict copy of the device's own earlier version (nothing is lost, ADR-0008 amendment of 2026-12-02). | Send the identifiers of folded changes (later protocol revision) |
| Revoking a device does not rotate vault keys (a revoked device keeps the keys it held; the server refuses it). | M7 |
| The `lk` CLI is English-only, notes are entered on a single line, and every command asks for the master password (no session caching). | Use the desktop app for FR/EN and sessions |
| Store crash-safety is tested by killing the process (V-S2), not by cutting the power; durability after a power cut relies on SQLite (`synchronous = FULL`, WAL) and on the disk honouring flushes. | Power-cut testing needs hardware; not planned |
| Argon2id default parameters measured only on a server vCPU (≈ 147 ms); not yet on mobile or in WebAssembly. | KDF campaign (V-C8): needs the physical devices and the WASM harness (M13) |
| WebAssembly build is compile-checked in CI but not executed in a browser (the M5 extension does no cryptography, ADR-0011). | M13 (`lk-wasm` for the web application and the standalone extension mode) |
| Device-identity and private-key storage use a caller-supplied wrapping key; platform key-store adapters (hardware protection) do not exist yet. | Phase 5 / M7 |
| Pairing verification between a new device and a trusted device (out-of-band code) is not designed yet. | Phase 5 / M7 |
| Windows and macOS: the Rust core is tested by the CI matrix (GitHub-hosted runners) only, not on physical user machines. | Platform test campaign before v0.1 |
| Strength estimation exists only for generated secrets (exact entropy); passwords chosen by users (including the master password) are not yet scored, only checked for length. | Security center (Phase 7) |
| Passphrases use the English EFF wordlist only. | French wordlist with a compatible license (before v0.1) |
| `opaque-ke` 4 depends on `crypto-bigint` 0.5 (RUSTSEC-2026-0387). The affected code is not linked with our cipher suite (verified in CI); the exception disappears with `opaque-ke` 5. | Migrate when `opaque-ke` 5 is stable |
| `opaque-ke` 4 and `voprf` 0.5 require `curve25519-dalek` 4, whose AVX-512 backend has an arithmetic bug (RUSTSEC-2026-0620, published 2026-12). Version 4.1.3 compiles that backend only with a nightly compiler; our builds use the pinned stable toolchain, and CI verifies that no AVX-512 code is linked. The 5.x line (`ed25519-dalek` 3) is at the fixed 5.1.0. | Migrate when `opaque-ke` allows `curve25519-dalek` 5 |
| GitHub Actions in CI are pinned to major version tags, not commit SHAs. | Pin to SHAs when the release pipeline is set up (Phase 8) |

## Platform and design

* Data already decrypted by a revoked device or a share recipient cannot be erased remotely (AUDIT K-4).
* Losing the master password, the recovery key and every trusted device makes the vault unrecoverable, by design (K-5).
* An offline device keeps working with the state it last synchronized, including an old password, until it reconnects (K-6).
* Android 10–13: no system-wide third-party passkey provider (API 34+ required) (P-1).
* Windows: native passkey provider only on recent Windows 11 builds; elsewhere via the browser extension (P-2).
* Linux: no system autofill or passkey provider, no standard hardware-backed key store; local protection is software (OS keyring) (P-3).
* macOS/iOS system AutoFill requires a native Swift extension and an Apple Developer account (P-4).
* Passkey login to a self-hosted server requires a domain name and a valid TLS certificate (P-6).
* The web application trusts the server that delivers its code (P-7).
* Browser extension: automatic form detection and saving need the optional access to every site; without it, click-to-fill only, on the page where the popup is opened (P-9).
* Peer-to-peer sync works while apps are active; a relay is needed across NATs (P-10).
* The browser extension holds no vault: it follows the desktop application's lock, so locking on system sleep depends on the desktop (V-A4) (P-11).
* Breach detection only knows publicly known breaches (SEC-2).
* Memory zeroization is best effort, and impossible to guarantee in garbage-collected UI layers (Kotlin, Swift, JavaScript). In Rust, secret buffers are wiped when dropped and, on the import and item-encoding paths, when they grow; temporary buffers of third-party code (for example the JSON parser's scratch buffer for escaped strings when an item is decrypted) are not.
