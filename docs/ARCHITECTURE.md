# Architecture

Status legend: ✅ implemented and tested · 🔜 next milestone · 📐 designed, not implemented · ⬜ not started.

## 1. Principles

1. **One cryptographic core.** Every client links the same Rust crates
   (`lk-crypto`, `lk-core`). Formats are produced and parsed by one
   implementation, so a vault written on Android opens byte-for-byte on Linux,
   in the browser or on iOS.
2. **The server is untrusted.** It stores ciphertext and the minimum metadata
   needed to synchronize. It authorizes requests but never decrypts.
3. **The core performs no I/O and reads no clock.** Storage, network, time and
   platform key stores are supplied by adapters. This keeps the core portable
   (including WebAssembly), deterministic under test and easy to audit.
4. **Native integrations at the edges.** Autofill, biometrics, hardware key
   stores and passkey providers are implemented natively per platform, behind
   narrow interfaces to the core.
5. **Fail closed.** Any malformed, unexpected or unverifiable input is an error,
   never a silent fallback.

## 2. Component overview

```text
                 ┌──────────────────────────── clients ─────────────────────────────┐
                 │ Desktop (Tauri 2)  Android (Kotlin)  iOS (Swift)  Web (React)  Ext │
                 │      │ direct         │ UniFFI          │ UniFFI     │ WASM   │WASM│
                 │      └───────────────┴──────┬──────────┴────────────┴────────┘    │
                 │                             ▼                                     │
                 │   lk-core (keys, vault, devices, sync state) ── lk-crypto         │
                 │   lk-store (local encrypted store, offline queue)                 │
                 └──────────────┬───────────────────────────────┬────────────────────┘
                                │ HTTPS REST + WebSocket        │ P2P (authenticated)
                                ▼                               ▼
                 ┌──────────── server (cloud or self-hosted) ───────────┐
                 │ API (Rust) ─ auth (OPAQUE) ─ device registry ─ sync   │
                 │ PostgreSQL (metadata + ciphertext) ─ object storage   │
                 │ relay (P2P fallback) ─ background jobs                │
                 └──────────────────────────────────────────────────────┘
```

## 3. Repository layout

```text
Cargo.toml            Rust workspace (pinned dependencies, strict lints)
rust-toolchain.toml   Pinned compiler (1.97.0)
deny.toml             Dependency policy (licenses, advisories, sources)
crates/
  lk-crypto/          ✅ primitives: KDF, envelope, HPKE, signatures, recovery key
  lk-core/            ✅ key hierarchy, vault/item keys, device identities
  lk-generator/       ✅ password and passphrase generator
  lk-totp/            ✅ HOTP/TOTP and otpauth URIs
  lk-vault/           ✅ item schema, validation, password history
  lk-store/           ✅ local encrypted SQLite store, offline change queue, sync state
  lk-auth/            ✅ OPAQUE registration and login, session tokens
  lk-protocol/        ✅ API v1 data types shared by server and clients
  lk-sync/            ✅ client sync engine and typed API client
  lk-client/          ✅ application layer shared by the CLI and the desktop app
  lk-autofill/        ✅ which stored URL may be used on which page
  lk-bridge/          ✅ browser bridge protocol (desktop ⇄ extension)
  lk-import/          ✅ importers (NordPass; mapping provisional, AUDIT D-2)
fuzz/                 ✅ libFuzzer targets (nightly)
apps/
  cli/                ✅ `lk` command-line client (local vault + synchronization)
  server/             ✅ synchronization server (axum, PostgreSQL)
  desktop/            ✅ desktop application (Tauri 2, React)
  …                   ⬜ other applications, each with a status README
infra/                ✅ Docker image, Compose stack, setup/backup/restore scripts
scripts/              ✅ CI helpers (advisory guard, Compose smoke test)
docs/                 specification, architecture, security, ADRs, audit
.github/workflows/    ✅ CI
```

### Crate map (current and planned)

| Crate | Milestone | Responsibility | Status |
|-------|-----------|----------------|--------|
| `lk-crypto` | M1 | Argon2id, HKDF labels, XChaCha20-Poly1305 envelope, HPKE, Ed25519, recovery key, OS RNG | ✅ |
| `lk-core` | M1 | Account key bundle, password change, recovery-key rotation, vault keys, item encryption, device identity, certificates, revocations, account-key transfer | ✅ |
| `lk-vault` | M2 | Item schema v1 (logins, secure notes, payment cards, identities; TOTP, backup codes, custom fields, password history), validation, in-memory search. Passkeys and documents join in M9/M12 | ✅ |
| `lk-generator` | M2 | Passwords, passphrases, exact entropy of generated secrets | ✅ |
| `lk-totp` | M2 | HOTP/TOTP (RFC 4226/6238), `otpauth://` parsing and generation, clock-skew check | ✅ |
| `lk-store` | M2, M3 | Local encrypted store (SQLite), migrations, tombstones, offline change queue, sync cursors, server revisions and history | ✅ |
| `lk-auth` | M3 | OPAQUE registration/login (RFC 9807), session tokens | ✅ |
| `lk-protocol` | M3 | Versioned API data types shared by server and clients | ✅ |
| `lk-sync` | M3 | Typed API client, account registration and device enrollment, sync engine (pull/push, conflict copies, rollback detection, full resynchronization; local access in short steps, so a client can keep its vault usable during network requests) | ✅ |
| `lk-client` | M4 | Application layer shared by every client: vault lifecycle (create, enroll, unlock), items through edit drafts, view models without secrets, TOTP, account, sync, devices; server operations as jobs that run without holding the vault | ✅ |
| `lk-import` | M6 | Export read in wiped memory, strict CSV reader, NordPass mapping (provisional until AUDIT D-2), issues by line ([ADR-0012](adr/0012-import.md)); Bitwarden, 1Password and CSV later | ✅ (NordPass mapping provisional) |
| `lk-autofill` | M5 | Which stored URL may be used on which page: Public Suffix List (private section included), punycode, ports, schemes | ✅ |
| `lk-bridge` | M5 | Browser bridge (ADR-0011): frames, requests, pairing material, mutual authentication, endpoint names, native messaging manifests | ✅ |
| `lk-wasm` | M13 | `wasm-bindgen` bindings for the web app and the standalone extension mode | 📐 |
| `lk-ffi` | Phase 6 | UniFFI bindings for Kotlin and Swift | 📐 |

| Application | Milestone | Stack | Status |
|-------------|-----------|-------|--------|
| `apps/cli` | M2, M3 | Rust (`lk` command) for end-to-end verification and power users | ✅ |
| `apps/server` | M3 | Rust (axum), PostgreSQL, REST (WebSocket later), Docker Compose | ✅ |
| `apps/desktop` | M4 | Tauri 2 (Rust back end `lk-desktop` on `lk-client`) + React/TypeScript UI ([ADR-0010](adr/0010-desktop-application.md)) | ✅ |
| `apps/extension` | M5 | TypeScript, Manifest V3 (Chromium, Firefox), React popup; connected to the desktop through native messaging, no cryptography or vault in the browser ([ADR-0011](adr/0011-browser-extension.md)); standalone mode with `lk-wasm` in M13 | ✅ |
| `apps/web` | Phase 6 | React + TypeScript + `lk-wasm` | 📐 |
| `apps/android` | Phase 6 | Kotlin + `lk-ffi` | 📐 |
| `apps/ios` | Phase 6 | Swift + `lk-ffi` | 📐 |

Library choices for future components (web framework, database driver,
P2P stack, UI toolkit details) are made in ADRs at the start of their
milestone, after the maintenance/licensing review of [ADR-0003](adr/0003-dependency-policy.md).

## 4. Cryptographic design (summary)

The normative description, with byte layouts, is in
[CRYPTOGRAPHY.md](CRYPTOGRAPHY.md). Key hierarchy ([ADR-0002](adr/0002-key-hierarchy.md)):

```text
master password ─Argon2id─► master key ─HKDF─┬─► password wrapping key ──┐
                                             └─► server auth key          │
recovery key (256-bit) ─────────HKDF─────────┬─► recovery wrapping key ──┤ wrap
                                             └─► recovery auth key        ▼
trusted device ──HPKE(account key)──────────────────────────────► ACCOUNT KEY (random 256-bit)
                                                                    │ wraps
          ┌──────────────────────────┬──────────────────────────────┤
          ▼                          ▼                              ▼
 account signing key (Ed25519)  account encryption key (X25519)  vault keys ─► item keys ─► item content
          │ certifies / revokes
          ▼
 device identities (one per installation: Ed25519 + X25519, never copied)
```

* Changing the master password or the recovery key re-wraps the account key
  only; no vault data is re-encrypted and the server decrypts nothing.
* Every ciphertext is an envelope naming its version, suite, purpose and key,
  bound to a context that encodes *where* it belongs (account, vault, item).
* The trusted device list is computed by clients from account-signed
  certificates and revocations; the server cannot inject a device.

## 5. Data flows

### Account creation (implemented in `lk-core::create_account`)
1. Client normalizes the password (NFC) and runs Argon2id with a fresh salt.
2. Client generates the account key, account key pairs and recovery key.
3. Client builds the `AccountKeyBundle` (everything encrypted) and obtains the
   server auth secret; the recovery key is shown once.
4. (M3) Client registers with the server via OPAQUE and uploads the bundle.

### Unlock on a provisioned device
Local bundle + master password (Argon2id) — or, from Phase 5, the device-local
key released by biometrics/PIN — yields the account key. No network needed.

### New device enrollment by a trusted device (implemented primitives)
1. New device generates its `DeviceIdentity` and publishes `DevicePublicInfo`.
2. User confirms the pairing on the trusted device (out-of-band check, Phase 5).
3. Trusted device certifies the new device and sends an `AccountKeyTransfer`
   (account key sealed with HPKE to the new device, signed by the trusted
   device). Transfers to uncertified or revoked devices are refused.
4. New device verifies the signature, decrypts the account key, unlocks the
   bundle (which proves the key belongs to the account) and verifies that the
   sender is certified and not revoked.

### Synchronization (✅ M3)
Encrypted items carry `(vault_id, item_id, format_version)`; the server adds
a per-item revision and a per-account sequence number, and records every
client-generated change ID (idempotent pushes). Clients pull states after
their cursor, then push their latest local states with the revision they are
based on; the server accepts or answers "conflict" with its current state.
Clients merge: concurrent edits produce conflict copies, never silent
overwrites; deletions are tombstones. Any sign that the server went back in
time (restored backup or attack) stops synchronization until the user asks
for a full resynchronization. Details: [ADR-0008](adr/0008-sync-protocol.md).

## 6. Platform adapters (📐)

The core exposes interfaces the platforms implement:

| Interface | Desktop | Android | iOS | Web/extension |
|-----------|---------|---------|-----|---------------|
| Secure key store (device-local key, device identity) | Windows Hello/TPM, macOS Keychain, Linux Secret Service | Android Keystore (StrongBox when present) | Keychain + Secure Enclave | Non-extractable WebCrypto key / session memory only |
| User presence | Windows Hello, Touch ID | BiometricPrompt | LocalAuthentication | WebAuthn |
| Local storage | SQLite file | SQLite | SQLite (App Group) | IndexedDB (ciphertext only) |
| Autofill | Browser extension | Autofill Framework, Credential Manager | Credential Provider extension | Content scripts |

Each adapter reports the protection level it actually provides
(software, OS key store, hardware-backed, hardware-backed with user presence).

## 7. Cross-cutting concerns

* **Errors** never contain secrets; user-facing messages are mapped from typed
  errors.
* **Time**: the core receives Unix timestamps from the caller.
* **Internationalization**: UI strings live in the applications (FR/EN
  resource files); the core returns typed errors, not text.
* **Versioning**: every persisted or transmitted structure carries a format
  version; readers reject unknown versions instead of guessing.
