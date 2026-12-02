# Testing

## How to run

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked --exclude lk-server             # dev profile (dependencies optimized)
cargo test --workspace --locked --exclude lk-server --release   # production profile (panic = abort)
cargo check -p lk-core -p lk-crypto -p lk-generator -p lk-totp -p lk-autofill --target wasm32-unknown-unknown --locked
cargo deny check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --document-private-items
```

Server, synchronization and end-to-end tests need a PostgreSQL 16 role with
`CREATEDB` rights (each test creates and drops its own database):

```bash
export LK_TEST_DATABASE_URL=postgres://lastkeys:lastkeys-dev@127.0.0.1/postgres
cargo test -p lk-server --locked
cargo test -p lk-cli --features server-e2e --test sync_e2e --locked
```

Self-hosting smoke test (Docker with Compose v2, a release `lk` binary and the
server image; takes a few minutes, uses ports 18080/18081/18443 on 127.0.0.1
and touches nothing outside a temporary copy of `infra/`):

```bash
cargo build --release --locked -p lk-cli
docker build -f infra/Dockerfile -t lastkeys/server:local .
LK_BIN=target/release/lk scripts/compose-smoke-test.sh
```

Desktop application (see also [apps/desktop/README.md](../apps/desktop/README.md)):

```bash
cd apps/desktop
npm ci && npm run lint && npm run typecheck && npm test && npm run test:e2e
npx tauri build --debug --no-bundle
LK_E2E_SERVER=http://127.0.0.1:18090 xvfb-run -a node e2e-tauri/run.mjs   # server optional
```

`cargo test` rebuilds `target/debug/last-keys` without the embedded
interface (it then loads the development server): run `npx tauri build
--debug --no-bundle` again before the WebDriver scenarios.

Browser extension (see also [apps/extension/README.md](../apps/extension/README.md)):

```bash
cd apps/extension
npm ci && npm run lint && npm run typecheck && npm test
LK_EXTENSION_E2E=1 npm run build            # dist/chrome, dist/firefox, dist/chrome-e2e
xvfb-run -a node e2e/run.mjs                # needs the desktop build above
```

The synchronization simulation runs with the server tests (10 000
operations, about 80 s). `LK_SIM_OPS` changes the number of operations and
`LK_SIM_SEED` (hexadecimal) the seed; a failure prints its seed, and the same
seed replays the same choices:

```bash
LK_SIM_SEED=5 LK_SIM_OPS=1000 cargo test -p lk-server --test sync_simulation -- --nocapture
```

Fuzzing (nightly toolchain and `cargo install cargo-fuzz`):

```bash
cd fuzz
cargo +nightly fuzz run envelope_parse -- -max_total_time=300 -use_value_profile=1
```

Targets: `envelope_parse`, `sealed_parse`, `recovery_parse`, `bundle_json`, `item_decode`, `import_nordpass`.

KDF benchmark (always in release mode, on the device being measured):

```bash
cargo run --release -p lk-crypto --example kdf_bench
```

## Test inventory (M6)

| Crate | Suites | Tests | What it covers |
|-------|--------|-------|----------------|
| `lk-crypto` | unit (56), properties (10) | 66 | RNG; secret redaction; HKDF (RFC 5869 vector); Argon2id (bounds, NFC, reference-implementation vector); envelope (layout, every bit flip, every truncation, strict parsing, purpose/key/context binding); Ed25519 (RFC 8032 vector, domain separation); HPKE (round trip, binding, tampering, strict parsing, **cross-implementation vector**); recovery key (format vectors, lenient input, typos); parsers never panic (512 cases each) |
| `lk-core` | unit (15), flows (11) | 26 | Account creation/unlock, wrong credentials, hostile KDF parameters, substituted public keys, swapped private keys, versions, JSON round trips; complete lifecycle; item swap/move/relabel detection; vault-key account binding; forged/tampered certificates and revocations; transfer binding, refusal toward revoked or uncertified devices; device identity sealed under the account key |
| `lk-generator` | unit (13), statistics (2) | 15 | Policy constraints and errors, exact entropy, passphrase shape; **χ² uniformity over 10⁶ characters**; wordlist SHA-256 integrity |
| `lk-totp` | vectors (13), properties (3) | 16 | **RFC 4226 and RFC 6238 vectors** (SHA1/256/512, recomputed with Python `hmac`); otpauth parsing, round trip, reserved characters, rejections; clock skew; parsers never panic (1024 cases each) |
| `lk-vault` | unit (11), codec (7), properties (3) | 21 | URL/TOTP normalization, Luhn, field validation, bounded password history with restore/delete, search excludes secrets, fully redacted `Debug`; encrypted round trips; newer schema reported, unknown fields rejected, decoded items validated, size limits (an oversized item is refused while it is serialized; the hand-grown, wiped buffer gives the same JSON); decoder never panics |
| `lk-store` | store (11), sync state (7), crash (1, plus the writer it starts) | 19 | **Crash safety (V-S2)**: a writer process killed 40 times, while it opens the store or after a random number of writes (independent of the machine's speed); after each kill the store opens, passes `PRAGMA integrity_check` and holds exactly a prefix of the planned changes, item states and queued changes together;  Create/open/refuse overwrite, reopen + unlock + decrypt, revisions/tombstones/change queue, rollback on failure, vault and account mismatch, password-change persistence, newer schema refused, tampered rows detected, owner-only files, **V-S1 canary test (no plaintext in database or WAL)**; sync metadata: monotonic cursors, server revisions, remote states applied without touching pending local changes, **rollback to an older revision refused**, server history per vault, full-resynchronization reset (live items queued, nothing local deleted), genuine migration from the frozen schema v1 to the latest |
| `lk-auth` | unit (2), opaque (8), properties (1) | 11 | OPAQUE: same session token on both sides, wrong key, unknown account indistinguishable (equal response length), identifier binding, tampering, serialization, foreign server secret, malformed input; server decoders never panic |
| `lk-protocol` | unit (2) | 2 | Wire format of error codes and push outcomes |
| `lk-server` | unit (1), auth (12), authorization (4), devices (5), sync (10), client sync (12), client jobs (1), sync simulation (1) | 46 | **Authorization matrix (V-Y5)**: every authenticated route × no session, malformed token, logged-out, expired, revoked device (no side effect); session scopes on every route; another account's identifiers; route list checked against the router; **Against a real PostgreSQL** with a client built from the real crates: **randomized simulation (V-Y3)**: 5 devices, 10 000 seeded operations (creations, edits, deletions, offline periods, random order, duplicated pushes, responses lost after the server applied them), then convergence, no lost, invented or duplicated version, tombstones, and **every push ever sent replayed in a random order without changing the server (V-Y2)**; **a lost push response never hides later server changes**; **an edit made while a push or a pull is in flight is never overwritten** (pushed next, or kept as the conflict copy instead of the version sent), **locking during a pass stops it and the next pass loses and duplicates nothing**; `lk-client` jobs stop on a locked vault or another account's vault, and the device list completes after the vault is locked; registration, login, enrollment, fake pre-login, wrong/unknown credentials, duplicate e-mail, closed registration, hostile bundles and certificates, single-use expiring attempts, recovery sessions, logout, rate limits; device enrollment, foreign certificates, revocation (immediate, permanent), forged revocations, immutable device keys; push/pull, decryption on another device, idempotent replays, conflicts, tombstones, misplaced/malformed items, account isolation, pagination, large items, oversized requests refused (256 KiB / 32 MiB, **V-Y6**), password change and recovery reset, bundle identity; **V-Y1** (no plaintext or password in the database); **multi-device synchronization over real HTTP with the `lk-sync` engine**: concurrent edits converge with a conflict copy (no version lost), deletion against edit keeps the edit, offline edits folded and retries safe, revoked device can no longer sync, wrong password cannot enroll; **restored backup detected** (new history, or cursor ahead of the server) and full resynchronization keeping every version without duplicate copies, then normal sync and a new device |
| `lk-sync` | unit (4) | 4 | Server URL policy (HTTPS only, plain HTTP only to the local machine), conflict copies marked and bounded in size, content comparison and content digest ignoring the modification time only |
| `lk-cli` | unit (1), end to end (7) | 8 | Real binary: full workflow (add/list/search/show/reveal/TOTP/edit/history/restore/delete/info), wrong password, recovery-key password reset and rotation, init guards, secrets refused as arguments, generator, item references; **NordPass import** (dry run saves nothing, import, re-import adds nothing, similar entries on request, a file of another format refused, no secret printed) |
| `lk-cli` (feature `server-e2e`) | sync end to end (2) | 2 | Real binary against an in-process server on PostgreSQL: registration (wrong recovery key refused), enrollment of a second device with e-mail + master password, edits propagated with password history, `devices`, `revoke` (revoked device locked out), password change and recovery-key reset updating the server credential, `sync --reset` against a healthy server changes nothing, third device enrolled with the reset password; plain HTTP to a remote host refused |
| `lk-autofill` | matching (9) | 9 | **V-A1**: exact host and same site, Public Suffix List ICANN and private sections (`alice.github.io` ≠ `bob.github.io`, `co.uk`), substring, suffix and user-info tricks, **look-alike Unicode domains never match** (punycode comparison, display in Unicode), IP addresses, IPv6, localhost and single-label hosts exact only, ports, **no https→http downgrade**, ineligible schemes (`file:`, `javascript:`, `data:`, browser and extension pages), stored URL and title for a saved login |
| `lk-bridge` | unit (12) | 12 | Frames (round trip, empty, oversized announcements refused before allocation, truncation); every request parsed, malformed and oversized requests refused, secrets redacted in `Debug`; **HMAC proofs bound to every input and direction, known-answer vector computed with Python** (shared with the extension); pairing codes from the unambiguous alphabet; endpoint names (socket path, per-user pipe name, case-insensitive); native host manifests and per-browser locations on Linux, macOS and Windows; relay arguments of Chromium and Firefox recognised, anything else refused |
| `lk-import` | unit (6), nordpass (7), properties (2) | 15 | CSV: quotes, doubled quotes, line breaks in quotes, CRLF/LF, blank lines; stray quote, text after a quote, unterminated quote, too many or too long fields refused **with the line, never the content**; `Debug` without content. NordPass (provisional mapping): header aliases, expiry formats, type names; every entry type (login with several URLs and TOTP, note, card, identity, folder row) with folders kept; **values the vault refuses kept as custom fields** and reported; rows that cannot be imported (unknown type, empty, more fields than the header) reported by line; types inferred without a `type` column; e-mail column; files that are not NordPass exports (missing columns, binary, empty, oversized, BOM); file reading in one buffer. Properties: arbitrary bytes never panic, written records read back identically |
| `lk-client` | unit (1), vault (9), autofill (7), import (5) | 22 | Import: **preview without secrets** compared with the vault and with earlier lines (duplicate, similar by exact host and username, new), card and note similarity, **exact duplicates never imported and re-importing adds nothing**, similar entries only on request and once, folders, times and per-type report. Autofill: candidates of a page only (look-alikes, other users' `github.io` sites, http pages excluded), ordering, **every fill re-checked against page and frame, frame of another origin needs confirmation, frame of another site refused even when confirmed**, copies limited to login fields of matching logins, save proposals (new, update, unchanged; case-insensitive usernames; a look-alike never updates the genuine login), saving with password history, updates refused for another site or username. Application layer: create/lock/unlock with password and recovery key, master password rules, edit drafts (keep/set/clear, history on replaced or removed passwords, kept custom fields and documents need their source, type changes refused, validation), **serialized views contain no secret**, explicit field access, TOTP (RFC 6238 vector), cards and identities, search never over secrets, references, local password change and recovery rotation, server operations refused before registration; every error code listed once |
| `lk-desktop` | unit (19), bridge (6) | 25 | Desktop back end without a window: **a synchronization waiting for a slow server does not block the other commands** (listing and locking answer at once), **import** (preview, nothing saved before confirmation, report and change notification, pending import used once, cancel, only the chosen file deleted and once, **pending import and chosen file dropped on lock**, every file error code), onboarding rules, lock/unlock, **auto-lock after inactivity**, **clipboard cleared after the delay only if it still holds the secret, and on lock**, settings validation and persistence, re-authentication for sensitive operations (except after a recovery-key unlock), generator, items through drafts; every error code has an English translation in the UI; paired-browser store (`0600` file, no key in listings, limit), pairing broker (one request, growing delay after refusals), native host installation per browser and removal of our files only, application identifier equal to the Tauri configuration. **Bridge over a real socket**: pairing with the same code in the dialog, mutual authentication, origin-checked list/fill/copy/save, cross-origin frame confirmation, lock and unlock events, revocation closing every session, nothing before the relay's announcement, requests before authentication refused, wrong or replayed proofs, malformed and oversized frames, refused and busy pairings, one server per endpoint and clean stop; **the real executable in relay mode** with native messaging framing, and its `desktop_unavailable` answer |
| Desktop UI, Vitest | catalogues (8), contrast (45), drafts (5), screens (14) | 72 | French and English define the same keys and placeholders, plural pairs, French typography; **WCAG AA contrast (4.5:1) of every text colour pair in both themes**; editor drafts never load secrets; unlock, recovery key, onboarding rules, reveal/hide, auto-lock screen; browser integration (turn on, browsers, connected extensions, removal), pairing dialog with the code (closing refuses; shown over the unlock screen too), list refreshed after a login saved from the browser; import (statuses, matches, warnings and rows not imported, **no secret in the preview**, import, report, file deletion, re-import with nothing new, similar entries on request, wrong format, closed dialog, French) |
| Desktop UI, Playwright | `e2e/app.spec.ts` (11), `e2e/a11y.spec.ts` (24) | 35 | **Accessibility (V-U2)**: axe-core on every screen and dialog (welcome, creation, recovery key, unlock and recovery unlock, vault, login/card/identity details, editors, type picker, delete and pairing dialogs, generator, import intro/preview/report, devices, settings with browser integration), WCAG 2.0/2.1/2.2 A and AA, zero violations, in English and French and both themes. The built interface in Chromium with the scripted back end: first start to first item, password change and history restore, copy notice, search and filters, delete confirmation, generator options, language and theme switching, lock/unlock and auto-lock, device revocation, keyboard navigation, import with similar entries and file deletion |
| Desktop application, WebDriver | `e2e-tauri/run.mjs` | 1 scenario (13 steps) | **The real application** (Rust back end + UI, WebKitGTK) driven through tauri-driver: onboarding with Argon2id, add a login, explicit reveal, **copy to the system clipboard and automatic clearing** (read back with xclip), **registration and synchronization with a real `lk-server` on PostgreSQL**, device list verified with the account key, **NordPass import from a file read by Rust** (preview counts, duplicate and similar entries, no secret shown, report, **the export deleted from disk**), **no plaintext (including the imported secrets) in the vault database or WAL**, lock and wrong password, generator, restart with the item persisted and an automatic sync, settings persisted. Run on the debug build and on the release package installed from the `.deb` |
| Extension, Vitest | content (15), background (23), popup (15), manifests (3) | 56 | Form detection (login, two-step, registration, password change, one-time codes, forms without `<form>`) and **hidden, off-screen, disabled and read-only fields never used**; filling with input/change events; generated passwords only into new-password fields; capture on submit, submit button and Enter, once per submission; **authentication vectors shared with Rust**, non-extractable key; session against a scripted desktop computing proofs independently: mutual authentication, **no proof sent to an impostor**, lock events, unknown or revoked pairing forgotten, pairing approved or refused, reconnection, **no notification loop and the pairing connection kept while the popup asks for the state**; router: page view, top-frame fill, cross-origin confirmation, every frame checked, ineligible pages, save/update/unchanged, submissions while locked, expiry, **concurrent frame reports all kept**, generated password only for frames of the page's origin, access to every site reported; popup in every state, French, confirmation, copy, save, generate, host access proposal; manifests (least privilege, IDs equal to the native host's list) |
| Autofill end to end | `apps/extension/e2e/run.mjs` | 1 scenario (12 steps) | **Real desktop application** (WebDriver) **+ Chromium with the extension** (Playwright) **+ native messaging** registered by the application: create a vault and a login, turn on browser integration (manifest written for Chromium), extension ID allowed by the host, **pairing with the same code in the popup and the desktop dialog**, fill into the page, **another site gets nothing**, **embedded form of another origin filled only after confirmation**, generated password into new-password fields, **submitted credentials saved into the desktop vault**, lock followed by the popup (no password field in the browser), revocation, no secret in the vault files |
| Compose smoke test | `scripts/compose-smoke-test.sh` | 1 scenario | Real images and Compose file: setup, all services healthy, HTTPS through Caddy, server runs as uid 10001, PostgreSQL not published; register + sync with the real `lk` binary; backup, one more change, destruction of every volume, restore of the older backup with `restore.sh`, sync refused until `lk sync --reset`, resynchronization uploading the missing item, enrollment of a new device that receives all items (**V-Y7**); canary item, master password and e-mail absent from a plain `pg_dump` and from the server logs (**V-Y1**) |
| Fuzz | `fuzz/fuzz_targets/` | 6 targets | Parsers never panic; accepted envelopes and sealed messages are canonical; recovery keys and items re-encode identically; every entry the NordPass importer accepts is a valid item |

**Total: 319 Rust tests** (317 in the default feature set + 2 behind `server-e2e`), **107 desktop UI tests** (72 Vitest + 35 Playwright), **56 extension tests**, the real-application WebDriver scenario, the autofill end-to-end scenario and the Compose smoke scenario. Server and end-to-end tests require `LK_TEST_DATABASE_URL`; in CI they run in the `server-tests` job, the smoke test in `compose-smoke`, the UI tests in `desktop-ui`, the extension tests in `extension`, the real application and the autofill scenario in `desktop-app`.

## Manual autofill matrix (criterion V-A3)

Automated today: Chromium on Linux (above). Before v0.1, each cell below is
run by hand with the published builds and recorded here (date, versions,
result). Not run yet: ⬜.

| Check | Chrome Linux | Chrome Windows | Chrome macOS | Brave (any) | Firefox Linux | Firefox Windows | Firefox macOS |
|-------|--------------|----------------|--------------|-------------|---------------|-----------------|---------------|
| Turning on browser integration registers the browser ("Ready") | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Pairing: same code, approval in the desktop; refusal shown in the popup | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Access to every site proposed; declining keeps click-to-fill working | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Fill on a real login page (username + password), then the TOTP step | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Look-alike domain and another site: nothing offered | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Embedded login of another origin: confirmation | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Save after sign-up, update after a password change | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Copy username/password/code, clipboard cleared by the desktop | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Desktop locked: popup asks to unlock in the application | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Desktop closed: popup says it is not reachable | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| Revocation in the desktop disconnects the extension | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |

## Results — 2026-12-02, v0.1 work (Linux x86_64, toolchain 1.97.0)

| Check | Result |
|-------|--------|
| `cargo fmt --check`, `cargo clippy -D warnings` (all targets, all features) | pass |
| `cargo test --workspace` with PostgreSQL 16 (dev profile) | 312 passed, 0 failed |
| `cargo test --workspace --exclude lk-server --release` | 270 passed, 0 failed |
| `cargo test -p lk-cli --features server-e2e --test sync_e2e` | 2 passed, 0 failed |
| `cargo check` wasm32, `cargo doc -D warnings` | pass |
| `cargo deny check` | pass, with the new exception RUSTSEC-2026-0620 (AVX-512 backend of `curve25519-dalek` 4.1.3, compiled only by nightly compilers); the advisory guard confirms 0 AVX-512 and 0 `crypto_bigint` symbols linked |
| Synchronization simulation (V-Y3, V-Y2) | 12 runs passed: seeds 1–8 with 1 000 operations, the default seed and seeds 1–3 with 10 000 (≈ 80–110 s each). Before the fix, seed 5 diverged (lost push response + later remote change) |
| Mutation checks | snapshot-based conflict resolution → the in-flight conflict test fails; cursor moved past items left for the push → seed 5 and the deterministic lost-response test fail; desktop synchronization holding the lock → the responsiveness test fails (1.2 s wait) |
| Desktop application, WebDriver, with a real server | 13/13 steps |
| Autofill end to end | 12/12 steps |
| CI run for commit `a531f01` | 14 of 16 jobs green (Rust tests on Linux and Windows, server tests with the simulation, Compose smoke test, desktop UI, real application, autofill end to end, extension, Linux and Windows installers, WebAssembly, cargo-deny with the new exception, advisory guard, docs). The two macOS jobs never started: GitHub found no hosted macOS runner ("not acquired by Runner … even after multiple attempts", macOS arm64 capacity notice); re-run with the next commit |
| CI run for commit `2f6fd6c` | 15 of 16 jobs green, including **Tests (macos-latest)** (dev and release); the macOS installer job was again not scheduled for lack of a hosted macOS runner (re-run once, same result) |
| CI run for commit `8844441` | 15 of 16 jobs green, **macOS installers built for the first time on this branch since 2026-11-28**; cargo-deny green after the dependency fix. Tests (macos-latest) failed in release mode only: the store crash test's writer finished its plan before enough kills on that fast machine (a test-design assumption, not a store defect); the test now kills after a random number of writes, whatever the speed |

## Results — 2026-11-28, M6 (Linux x86_64, toolchain 1.97.0)

| Check | Result |
|-------|--------|
| `cargo fmt --check`, `cargo clippy -D warnings` (all targets, all features) | pass |
| `cargo test --workspace` with PostgreSQL 16 (dev profile) | 304 passed, 0 failed |
| `cargo test --workspace --exclude lk-server --release` | 269 passed, 0 failed |
| `cargo test -p lk-cli --features server-e2e --test sync_e2e` | 2 passed, 0 failed |
| `cargo check` wasm32-unknown-unknown, `cargo deny check`, `cargo doc -D warnings`, advisory guard | pass |
| Desktop UI: ESLint, TypeScript, Vitest, build, Playwright | pass (66 + 11 tests) |
| Desktop application, WebDriver, with a real server | 13/13 steps (3 items on the server, the import canary absent from a `pg_dump`) |
| Extension: ESLint, TypeScript, Vitest, builds | pass (56 tests) |
| Autofill end to end (desktop rebuilt with the dialog plugin) | 12/12 steps |
| Fuzzing | no crash: `import_nordpass` 951 k runs (180 s), `item_decode` 3.34 M runs (60 s, after the encoding change) |
| Mutation checks | dropping the pending import on lock removed → desktop test fails; duplicate detection disabled → client import tests fail |
| CI run 49 (commit `116b9f2`) | all 16 jobs green: Rust tests on Linux, Windows and macOS (dev and release), server tests, Compose smoke test, desktop UI, **real desktop application with the import step and a real server**, autofill end to end, extension, installers for the three systems (dialog plugin built on each), WebAssembly, dependency policy, docs |
| NordPass compatibility | **not checked**: no real export available yet (AUDIT D-2) |

## Results — 2026-11-27, end of M5 (Linux x86_64, toolchain 1.97.0)

| Check | Result |
|-------|--------|
| `cargo fmt --check`, `cargo clippy -D warnings` (all targets, all features) | pass |
| `cargo test --workspace` with PostgreSQL 16 (dev profile) | 280 passed, 0 failed |
| `cargo test --workspace --exclude lk-server --release` | 245 passed, 0 failed |
| `cargo test -p lk-cli --features server-e2e --test sync_e2e` | 2 passed, 0 failed |
| `cargo check` wasm32-unknown-unknown (adds `lk-autofill`) | pass (compile only) |
| `cargo deny check`, `cargo doc -D warnings` | pass |
| Desktop UI: ESLint, TypeScript, Vitest, build, Playwright | pass (62 + 10 tests) |
| Desktop application, WebDriver, with a real server | 12/12 steps |
| Extension: `npm ls`, ESLint, TypeScript, Vitest, Chromium and Firefox builds | pass (56 tests) |
| Autofill end to end (desktop + Chromium + extension + native messaging) | 12/12 steps, run twice |
| Compose smoke test | passed locally after making the Caddy health check wait (the server and infrastructure are unchanged since M3) |
| CI run 47 (commit `8b592e3`) | all 16 jobs green: Rust tests on Linux, Windows (bridge over a named pipe, relay executable) and macOS, server tests, Compose smoke test, desktop UI, real desktop application, **autofill end to end with Chromium**, extension, installers for the three systems, WebAssembly, dependency policy, docs |

## Results — 2026-11-25, end of M3 (Linux x86_64, toolchain 1.97.0)

| Check | Result |
|-------|--------|
| `cargo fmt --check` | pass |
| `cargo clippy -D warnings` (all targets, all features) | pass |
| `cargo test --workspace` with PostgreSQL 16 (dev profile) | 221 passed, 0 failed |
| `cargo test --workspace --exclude lk-server --release` | 186 passed, 0 failed |
| `cargo test -p lk-cli --features server-e2e --test sync_e2e` | 2 passed, 0 failed |
| Compose smoke test (`scripts/compose-smoke-test.sh`, Docker 29.9, amd64) | passed, including the restore of an older backup and `lk sync --reset` |
| `cargo check` wasm32-unknown-unknown (`lk-crypto`, `lk-core`, `lk-generator`, `lk-totp`) | pass (compile only) |
| `cargo deny check` | advisories ok, bans ok, licenses ok, sources ok |
| `scripts/check-advisory-unlinked.sh` | 0 `crypto_bigint` symbols linked (RUSTSEC-2026-0387 not reachable) |
| `cargo doc -D warnings` | pass |
| Fuzzing | no crash: `envelope_parse` 6.28 M runs (60 s), `sealed_parse` 5.98 M (60 s), `recovery_parse` 2.49 M (60 s), `bundle_json` 1.28 M (60 s), `item_decode` 0.99 M (45 s) |
| HPKE interoperability (V-C3) | pyhpke 0.6.5 (pyca/cryptography, OpenSSL) → `lk-crypto`: regression test; `lk-crypto` → pyhpke: verified once with a throw-away program (message opened by Python) |
| Windows, macOS | CI run 45630834635 (commit `dc25306`, M1): all jobs green, 90/90 tests on `windows-latest` and `macos-latest`. Later commits: see the CI run of each commit. |

## KDF benchmark campaign (criterion V-C8)

Goal: fix the default Argon2id parameters from measurements, so that unlock
stays ≤ 1 s on the reference low-end Android 10 device and ≤ 2 s in
WebAssembly on a mid-range laptop, with memory ≥ 64 MiB.

| Device | 64 MiB t=2 p=1 | 64 MiB t=3 p=1 | 64 MiB t=3 p=4 | 128 MiB t=3 p=4 | 256 MiB t=3 p=4 |
|--------|---------------|---------------|---------------|----------------|----------------|
| Server vCPU, Intel Xeon 2.1 GHz (dev container), native | 126 ms | 145 ms | 147 ms | 311 ms | 728 ms |
| Reference low-end Android 10 device | pending (needs the device) | | | | |
| iPhone (iOS 17 minimum device) | pending (needs the device) | | | | |
| Mid-range laptop, WASM in Chrome/Firefox | pending (browser harness, M13) | | | | |

Medians of 5 runs. The `argon2` crate computes lanes sequentially (the
`parallel` feature is not enabled), so `p` changes the memory layout but not
the wall-clock time on native targets.

## Test policy

* Every security property claimed in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) has a
  test that fails if the property is broken (negative tests, not just round
  trips).
* Every parser of untrusted input gets property tests and a fuzz target.
* Known-answer vectors come from standards or from an independent
  implementation, never from the code under test.
* No test is skipped or disabled to make CI pass.
* Integration tests use only public APIs.
