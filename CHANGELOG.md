# Changelog

All notable changes are documented here. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
semantic versioning once releases begin.

## [Unreleased]

### Fixed — v0.1 work (2026-12-02)
- Synchronization: when the server applied a push whose response was lost,
  a later retry received the change's recorded (older) outcome while the
  pull cursor had already moved past the item's newer server states (an
  edit or a deletion made meanwhile on another device); the device never
  received them and diverged. The stored cursor now stays before any item
  left for the push (ADR-0008 amendment). Found by the new randomized
  simulation; present since M3.

- Dependencies: `curve25519-dalek` 5.0.0 → 5.1.0 (fixed for
  RUSTSEC-2026-0620; the 4.1.3 line keeps a verified exception) and
  `pin-project-lite` 0.2.18 → 0.2.19 (0.2.18 was yanked).

- Desktop: white text on the dark theme's danger buttons (2.75:1) and the
  dimmed rows of revoked devices (about 2.5:1) failed WCAG contrast; found
  by the accessibility audit. Danger buttons now use a dedicated text
  token (dark text in the dark theme) and revoked rows dim their icon only.

### Changed — v0.1 work (2026-12-02)
- Desktop: a synchronization, the device list and a revocation no longer
  block the window: their network requests run without holding the vault;
  the synchronization engine works in short local steps that re-read what
  they decide on (an edit made meanwhile is never overwritten); locking
  stops a running synchronization.
- `lk-sync`: `VaultAccess`, `sync_vault_with`, `resync_vault_with`,
  `login_device`, `SyncError::Stopped`; push outcomes must match the
  changes sent. `lk-client`: jobs (`SyncJob`, `DevicesJob`, `RevokeJob`,
  `VaultSource`), `register_only`, error code `locked`. `AuthKey` can be
  cloned (it authenticates, never decrypts).

### Added — v0.1 work (2026-12-02)
- Randomized multi-device synchronization simulation against the real
  server (V-Y3) with a replay of every push (V-Y2); tests of edits made
  while a request is in flight, of a lock during a pass, of client jobs,
  and of a desktop that stays responsive during a slow synchronization.
- Automated accessibility audit of the desktop interface (axe-core in
  Playwright, WCAG 2.0/2.1/2.2 A and AA, every screen and dialog, both
  themes and languages); `@axe-core/playwright` 4.14.0 and `axe-core`
  4.14.1 as test-only dependencies (MPL-2.0, not shipped).
- Server authorization matrix (V-Y5): every authenticated route against
  missing, malformed, logged-out, expired and revoked-device sessions,
  every session scope and another account's identifiers; the route list
  is checked against the router.
- Store crash-safety test (V-S2): a writer process killed 40 times at
  random points; the store always opens, passes SQLite's integrity check
  and holds an exact prefix of the planned changes.

### Added — M6: NordPass import (2026-11-28)
- ADR-0012: import pipeline (read in memory, parse, preview, confirm,
  encrypt each item, report), duplicate policy and desktop file access.
- `lk-import`: export read into one wiped buffer (no temporary file, 16 MiB
  limit), strict RFC 4180 CSV reader with wiped field buffers, NordPass
  mapping (**provisional** until checked against a fake-data export, AUDIT
  D-2) with column aliases, type inference, folders kept, values the vault
  refuses kept as custom fields, issues reported by line as codes only;
  fuzz target `import_nordpass`.
- `lk-client`: import preview without secrets (new, duplicate, similar; in
  the vault or earlier in the file), saving with a report; exact duplicates
  are never imported, similar entries only on request.
- CLI: `lk import nordpass <file> [--dry-run] [--include-similar]`.
- Desktop: Import screen (French and English) with the native file dialog
  opened by Rust (`tauri-plugin-dialog`, no JavaScript command granted),
  preview, option for similar entries, report, deletion of the chosen
  export; the pending import is dropped on lock; error codes `import_*`.
- Tests: CSV and mapping unit tests, properties, client import tests, CLI
  end to end, desktop back end, Vitest, Playwright, and the real-application
  WebDriver scenario (import, duplicates, deletion of the file, no
  plaintext on disk, synchronization).

### Changed — M6
- Item encoding (`lk-vault`) serializes into a buffer wiped each time it
  grows, so no partial copy of an item's plaintext is left in freed memory.
- AUDIT decision 11 resolved: application identifier `app.lastkeys.desktop`
  confirmed; decision 12 added (extension IDs and store publication).

### Added — M5: browser extension connected to the desktop (2026-11-27)
- ADR-0011: the extension asks the running desktop application through
  native messaging; no key, no decryption and no vault in the browser;
  mutual authentication of every connection; access to every site optional
  (AUDIT P-9).
- `lk-autofill`: which stored URL may be used on which page (Public Suffix
  List with private suffixes, punycode comparison, IP addresses and
  localhost exact, ports, no https→http downgrade, no fuzzy matching).
- `lk-client`: origin-checked autofill operations (candidates for a page,
  credentials for a page and frame with cross-origin confirmation, copy of
  login fields, save proposals, saving and password updates); error codes
  `ineligible_page`, `origin_mismatch`, `confirmation_required`.
- `lk-bridge`: frames, request types with limits, pairing codes, client IDs,
  pairing keys and HMAC-SHA-256 proofs (known-answer vectors shared with the
  extension), endpoint names, native messaging manifests and locations,
  relay argument recognition.
- Desktop: local endpoint (Unix socket in a `0700` directory, or named
  pipe), pairing dialog with a code, browser integration settings
  (registered browsers, paired extensions, revocation), relay mode of the
  executable started by the browser, explicit extension actions counted as
  activity, refresh and synchronization after a login is saved from the
  browser.
- `apps/extension`: Manifest V3 builds for Chromium (Chrome, Brave) and
  Firefox, popup in French and English with the desktop's design tokens,
  form detection (login, two-step, registration, password change, one-time
  codes; hidden fields ignored), fill on user action only, confirmation for
  frames of another origin, copy through the desktop, save and update
  proposals with a toolbar badge, password generation, optional access to
  every site with click-to-fill fallback.
- Tests: Rust (matching matrix, autofill operations, bridge protocol over a
  real socket, the executable in relay mode), Vitest (detection, filling,
  capture, session and protocol against a scripted desktop, router, popup,
  manifests, translations), and an end-to-end test with the real desktop
  application, Chromium and the extension; CI job `extension`, autofill
  scenario in `desktop-app`.
- NOTICE: Public Suffix List (MPL-2.0).

### Added — M4: desktop application (2026-11-26)
- ADR-0010: desktop stack (Tauri 2.12, React 19.3, TypeScript 6.0, Vite 8.3,
  no UI library) and security model (secrets stay in Rust, views with
  presence flags, explicit reveal, copy from Rust, edits as secret changes,
  strict CSP, no plugin for the web view).
- `lk-client`: application layer shared by every client (vault lifecycle,
  items through edit drafts, views without secrets, TOTP, account, sync,
  devices, stable error codes); the `lk` CLI now uses it.
- `apps/desktop`: Tauri back end `lk-desktop` (commands on blocking
  threads, auto-lock after inactivity, clipboard cleared after a delay and on
  lock and exit, excluded from clipboard history, settings) and React UI in
  French and English with light/dark/system themes: onboarding, unlock and
  recovery, vault list with search and filters, item details with TOTP and
  password history, editors for logins, notes, cards and identities,
  generator, devices, settings, sync status and restore handling.
- Tests: Rust back-end tests, Vitest (catalogues, WCAG contrast, drafts,
  screens), Playwright, and a WebDriver test of the real application with a
  real server; CI jobs `desktop-ui`, `desktop-app`, `desktop-bundle`.
- Licence policy: MPL-2.0 (unmodified Tauri dependencies, listed in
  NOTICE), BSL-1.0 and the LLVM exception accepted; Dependabot for npm with
  a two-week cooldown.

### Added — M3: server and synchronization (2026-11-25)
- ADR-0005 accepted (OPAQUE), ADR-0008 (sync protocol, amended with the
  restore procedure), ADR-0009 (server stack); AUDIT decisions 3 and 5
  resolved.
- `lk-auth`: OPAQUE registration and login (opaque-ke 4.0.1), session tokens
  derived from the OPAQUE session key and stored hashed.
- `lk-protocol`: API v1 types.
- `lk-server`: pre-login, registration, login, sessions (full, enrollment,
  recovery), credential replacement, devices and revocation, vault keys,
  push/pull synchronization with a server history identifier, rate limits,
  body limits, migrations; `generate-secret`, `migrate`, `serve`,
  `healthcheck` commands; secrets and database URL readable from files.
- `lk-sync`: typed API client over HTTPS (rustls, platform certificate
  verifier; plain HTTP only to the local machine), account registration,
  device enrollment, sync engine (pull, push, conflict copies without
  duplicates, rollback detection, full resynchronization after a restore).
- `lk-store`: schema v2 (server revisions, cursors, remote) and v3 (server
  history), with migrations tested from the frozen v1 schema.
- `lk` CLI: `register`, `login`, `sync` (`--reset`), `devices`, `revoke`;
  password change and recovery-key rotation update the server credential.
- Self-hosting: `infra/` Dockerfile (unprivileged, read-only container,
  health check), Docker Compose stack with Caddy (automatic TLS) and
  PostgreSQL 16 on an internal network, Docker secrets, `setup.sh`,
  `backup.sh`, `restore.sh` (starts a new server history).
- Security: RUSTSEC-2026-0387 exception justified by proof that the affected
  code is not linked, enforced by the `advisory-guard` CI job; canary checks
  on database dumps and server logs (V-Y1).
- CI: server, synchronization and CLI end-to-end tests with a PostgreSQL 16
  service; Compose smoke test (TLS, registration, sync, backup, volume
  destruction, restore of an older backup, resynchronization, new device);
  Dependabot for the Docker base images.

### Added — M2: local vault (2026-11-25)
- `lk-generator`: password generator (classes, minimums, exclusions,
  uniform draws, Fisher–Yates shuffle) and EFF-wordlist passphrases, with
  exact entropy; χ² uniformity test.
- `lk-totp`: HOTP/TOTP (SHA1/256/512, 6–8 digits), `otpauth://` parsing and
  generation, clock-skew assessment; RFC 4226/6238 vectors.
- `lk-vault`: item schema v1 (logins with URLs/TOTP/backup codes, secure
  notes, payment cards, identities with documents; folders, tags, notes,
  custom fields), validation, bounded password history with restore/delete,
  metadata-only search, fully redacted `Debug`; JSON codec with schema probe.
- `lk-store`: SQLite local store (WAL, `synchronous=FULL`, foreign keys,
  `secure_delete`, owner-only files), transactional writes, tombstones,
  offline change queue, forward-only migrations; canary test proving no
  plaintext reaches the disk.
- `lk` CLI: init, info, add/list/show/edit/delete, history, totp, generate,
  passwd (including recovery-key reset), recovery rotate; secrets never
  accepted as arguments.
- `lk-core`: device identity sealed under the account key; `ChangeId`.
- HPKE cross-implementation vector with pyhpke/OpenSSL; `item_decode` fuzz
  target; `NOTICE` (EFF wordlist attribution).
- CI: `actions/checkout@v5`; WebAssembly check covers the new portable crates.

### Added — M0: foundation (2026-11-25)
- Rust workspace (edition 2024) with pinned toolchain 1.97.0, centrally pinned
  dependencies, committed lock file and strict lints (`unsafe` forbidden, no
  `unwrap`/`expect`/`panic` in production code, `panic = "abort"` in release).
- CI: formatting, Clippy, tests on Linux/Windows/macOS (dev and release
  profiles), WebAssembly build check, `cargo deny`, rustdoc; nightly fuzzing
  workflow; Dependabot.
- Documentation: specification, coherence audit with validation criteria,
  architecture, cryptographic specification, threat model, roadmap, testing,
  platform compatibility, privacy, known limitations, API/deployment/
  self-hosting (planned components), ADRs 0001–0007, status READMEs for every
  future application.

### Added — M1: cryptographic core (2026-11-25)
- `lk-crypto`: OS CSPRNG access; NFC master-password normalization; Argon2id
  with enforced parameter bounds; HKDF-SHA256 with a label registry;
  versioned XChaCha20-Poly1305 envelope with purpose, key identifier and
  context binding; key wrapping; Ed25519 signatures with domain separation;
  HPKE (RFC 9180) sealing and key transfer; recovery key with Crockford Base32
  display and checksum.
- `lk-core`: account creation; `AccountKeyBundle` unlock by password,
  pre-derived password keys, recovery key or transferred account key, with
  public-key consistency checks; password change and recovery-key rotation
  without re-encryption; vault keys and per-item keys with location-bound
  ciphertexts; device identities with sealed storage; account-signed device
  certificates and revocations; trusted-device list computation; signed
  HPKE account-key transfer refused toward uncertified or revoked devices.
- Tests: 90 unit/integration/property tests, 4 fuzz targets, Argon2id
  benchmark example.
