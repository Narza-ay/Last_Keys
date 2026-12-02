//! Application state and every operation of the desktop back end, without
//! any dependency on Tauri, so that it can be tested directly. Commands
//! (`commands.rs`) are thin wrappers around these methods.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lk_client::{
    AutofillCandidate, AutofillCredentials, Credential, DeviceId, DevicesJob, Field, FillTarget,
    ImportError, ImportOptions, ImportPreview, ImportReport, ItemDraft, ItemId, ItemSummary,
    ItemView, MasterPassword, Parsed, Platform, RecoveryKey, RevokeJob, SaveProposal, Source,
    SyncJob, TotpView, Vault, VaultInfo, Zeroizing,
};
use lk_generator::{PassphrasePolicy, PasswordPolicy, StrengthLevel};
use serde::{Deserialize, Serialize};

use crate::clipboard::{ClipboardBackend, ClipboardGuard};
use crate::error::{UiError, UiResult};
use crate::settings::Settings;

/// Current Unix time (seconds).
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Platform of this build.
#[must_use]
pub const fn current_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Linux
    }
}

/// A sensible default name for this device (editable by the user).
#[must_use]
pub fn default_device_name() -> String {
    let from_env = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok();
    let from_file = || {
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|h| h.trim().to_owned())
    };
    from_env
        .or_else(from_file)
        .map(|n| n.trim().chars().take(64).collect::<String>())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| {
            match current_platform() {
                Platform::Windows => "Windows PC",
                Platform::MacOs => "Mac",
                _ => "Linux computer",
            }
            .to_owned()
        })
}

/// Where the application keeps its files.
#[derive(Clone, Debug)]
pub struct Paths {
    /// The vault (an `lk-store` file).
    pub vault: PathBuf,
    /// Preferences.
    pub settings: PathBuf,
}

impl Paths {
    /// Both files in one directory.
    #[must_use]
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            vault: dir.join("vault.lkvault"),
            settings: dir.join("settings.json"),
        }
    }
}

/// What the UI needs to know at start-up and after a lock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    /// A vault exists on this device.
    pub vault_exists: bool,
    /// It is unlocked.
    pub unlocked: bool,
    /// Platform.
    pub platform: Platform,
    /// Application version.
    pub version: &'static str,
    /// Suggested device name for onboarding.
    pub default_device_name: String,
}

/// Options of the password generator, as sent by the UI.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordOptions {
    /// Length.
    pub length: usize,
    /// Lower-case letters.
    pub lowercase: bool,
    /// Upper-case letters.
    pub uppercase: bool,
    /// Digits.
    pub digits: bool,
    /// Symbols.
    pub symbols: bool,
    /// Leave out easily confused characters.
    pub exclude_ambiguous: bool,
}

/// Options of the passphrase generator, as sent by the UI.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassphraseOptions {
    /// Number of words.
    pub words: usize,
    /// Separator.
    pub separator: String,
    /// Capitalize each word.
    pub capitalize: bool,
    /// Add a number.
    pub include_number: bool,
}

/// A generated secret, shown in the generator.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedView {
    /// The secret.
    pub value: String,
    /// Entropy (bits).
    pub entropy_bits: f64,
    /// Strength level.
    pub level: StrengthLevel,
}

/// Result of a copy: when the clipboard will be cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyResult {
    /// Seconds until the clipboard is cleared.
    pub clears_in_seconds: u32,
}

fn master_password(text: &str) -> UiResult<MasterPassword> {
    let text = Zeroizing::new(text.to_owned());
    MasterPassword::new(&text).map_err(|_| UiError::new("invalid_input", "invalid master password"))
}

fn recovery_key(text: &str) -> UiResult<RecoveryKey> {
    RecoveryKey::parse(text)
        .map_err(|_| UiError::new("invalid_recovery_key", "this is not a valid recovery key"))
}

fn display(recovery_key: &RecoveryKey) -> UiResult<String> {
    recovery_key
        .to_display_string()
        .map(|s| s.as_str().to_owned())
        .map_err(|_| UiError::internal())
}

/// A change of the vault's state that other parts of the application (the
/// browser bridge) must learn about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultEvent {
    /// The vault was locked.
    Locked,
    /// The vault was unlocked (or created, or enrolled).
    Unlocked,
    /// Items were added or changed outside the user interface.
    Changed,
}

/// Receives [`VaultEvent`]s; called with the core's lock held, so it must
/// only forward them.
pub type Observer = Box<dyn Fn(VaultEvent) + Send>;

/// The password policy used for passwords generated from the browser.
const AUTOFILL_PASSWORD: PasswordOptions = PasswordOptions {
    length: 20,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
    exclude_ambiguous: false,
};

/// An export read from disk and waiting for the user's decision. Its
/// items stay in Rust (wiped when dropped) and are dropped on lock.
struct PendingImport {
    parsed: Parsed,
}

/// What the import screen shows once a file is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportLoaded {
    /// Name of the file (without its directory).
    pub file_name: String,
    /// What the import would do.
    pub preview: ImportPreview,
}

fn import_error(e: &ImportError) -> UiError {
    let kind = match e {
        ImportError::TooLarge => "import_too_large",
        ImportError::NotText => "import_not_text",
        ImportError::Csv(_) => "import_invalid_csv",
        ImportError::MissingColumns(_) => "import_wrong_format",
        ImportError::TooManyEntries => "import_too_many",
        ImportError::Empty => "import_empty",
        // Variants added later read as "this is not that format".
        _ => "import_wrong_format",
    };
    UiError::new(kind, e.to_string())
}

/// The desktop back end.
pub struct DesktopCore {
    paths: Paths,
    platform: Platform,
    vault: Option<Vault>,
    settings: Settings,
    last_activity: Instant,
    clipboard: ClipboardGuard,
    observer: Option<Observer>,
    pending_import: Option<PendingImport>,
    /// The export last chosen in the file dialog: the only file the user
    /// can ask the application to delete.
    import_file: Option<PathBuf>,
}

impl DesktopCore {
    /// Starts locked, with the stored preferences.
    #[must_use]
    pub fn new(
        paths: Paths,
        platform: Platform,
        clipboard: Box<dyn ClipboardBackend>,
        now: Instant,
    ) -> Self {
        let settings = Settings::load(&paths.settings);
        Self {
            paths,
            platform,
            vault: None,
            settings,
            last_activity: now,
            clipboard: ClipboardGuard::new(clipboard),
            observer: None,
            pending_import: None,
            import_file: None,
        }
    }

    /// Registers the receiver of [`VaultEvent`]s.
    pub fn set_observer(&mut self, observer: Observer) {
        self.observer = Some(observer);
    }

    fn notify(&self, event: VaultEvent) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }

    fn set_vault(&mut self, vault: Vault) {
        self.vault = Some(vault);
        self.notify(VaultEvent::Unlocked);
    }

    /// The paths of the application's files.
    #[must_use]
    pub const fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Whether the vault is unlocked.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.vault.is_some()
    }

    fn vault(&self) -> UiResult<&Vault> {
        self.vault.as_ref().ok_or_else(UiError::locked)
    }

    fn vault_mut(&mut self) -> UiResult<&mut Vault> {
        self.vault.as_mut().ok_or_else(UiError::locked)
    }

    // ------------------------------------------------- status & settings

    /// Start-up information.
    #[must_use]
    pub fn status(&self) -> AppStatus {
        AppStatus {
            vault_exists: self.paths.vault.exists(),
            unlocked: self.vault.is_some(),
            platform: self.platform,
            version: env!("CARGO_PKG_VERSION"),
            default_device_name: default_device_name(),
        }
    }

    /// Current preferences.
    #[must_use]
    pub fn settings(&self) -> Settings {
        self.settings.clone()
    }

    /// Replaces the preferences.
    ///
    /// # Errors
    /// `invalid_setting`, or `internal` if they cannot be saved.
    pub fn set_settings(&mut self, settings: Settings) -> UiResult<Settings> {
        settings.validate()?;
        settings.save(&self.paths.settings)?;
        self.settings = settings;
        Ok(self.settings.clone())
    }

    // ---------------------------------------------------------- locking

    /// Records user activity (postpones auto-lock).
    pub fn touch(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// Periodic work: clipboard clearing and auto-lock. Returns `true` when
    /// this call locked the vault.
    pub fn tick(&mut self, now: Instant) -> bool {
        self.clipboard.tick(now);
        let idle = now.saturating_duration_since(self.last_activity);
        let limit =
            Duration::from_secs(u64::from(self.settings.auto_lock_minutes).saturating_mul(60));
        if self.vault.is_some() && idle >= limit {
            self.lock();
            return true;
        }
        false
    }

    /// Locks: the vault is dropped (keys zeroized) and a copied secret is
    /// removed from the clipboard.
    pub fn lock(&mut self) {
        self.pending_import = None;
        self.import_file = None;
        let was_unlocked = self.vault.take().is_some();
        self.clipboard.clear_if_ours();
        if was_unlocked {
            self.notify(VaultEvent::Locked);
        }
    }

    // ------------------------------------------------- vault lifecycle

    /// Creates the account and vault; returns the recovery key to show once.
    ///
    /// # Errors
    /// `vault_exists`, `weak_master_password`, `password_mismatch`.
    pub fn create_vault(
        &mut self,
        password: &str,
        confirmation: &str,
        device_name: &str,
        now: Instant,
    ) -> UiResult<String> {
        let password = lk_client::new_master_password(password, confirmation)?;
        let created = Vault::create(
            &self.paths.vault,
            &password,
            device_name.trim(),
            self.platform,
            unix_now(),
        )?;
        let shown = display(&created.recovery_key)?;
        self.set_vault(created.vault);
        self.touch(now);
        Ok(shown)
    }

    /// Enrolls this device in an existing account; returns the number of
    /// items received.
    ///
    /// # Errors
    /// `vault_exists`, `invalid_credentials`, `network`, server errors.
    pub fn enroll(
        &mut self,
        server: &str,
        email: &str,
        password: &str,
        device_name: &str,
        now: Instant,
    ) -> UiResult<usize> {
        let password = master_password(password)?;
        let enrolled = Vault::enroll(
            &self.paths.vault,
            server,
            email,
            &password,
            device_name.trim(),
            self.platform,
            unix_now(),
        )?;
        self.set_vault(enrolled.vault);
        self.touch(now);
        Ok(enrolled.received)
    }

    /// Unlocks with the master password.
    ///
    /// # Errors
    /// `no_vault`, `invalid_credentials`.
    pub fn unlock(&mut self, password: &str, now: Instant) -> UiResult<()> {
        let password = master_password(password)?;
        let vault = Vault::unlock(&self.paths.vault, &Credential::MasterPassword(&password))?;
        self.set_vault(vault);
        self.touch(now);
        Ok(())
    }

    /// Unlocks with the recovery key (then the master password can be
    /// reset).
    ///
    /// # Errors
    /// `invalid_recovery_key`, `invalid_credentials`.
    pub fn unlock_with_recovery_key(&mut self, key: &str, now: Instant) -> UiResult<()> {
        let key = recovery_key(key)?;
        let vault = Vault::unlock(&self.paths.vault, &Credential::RecoveryKey(&key))?;
        self.set_vault(vault);
        self.touch(now);
        Ok(())
    }

    /// Vault information.
    ///
    /// # Errors
    /// `locked`.
    pub fn info(&self) -> UiResult<VaultInfo> {
        Ok(self.vault()?.info()?)
    }

    // ------------------------------------------------------------ items

    /// Item list.
    ///
    /// # Errors
    /// `locked`.
    pub fn list_items(&self, query: &str) -> UiResult<Vec<ItemSummary>> {
        Ok(self.vault()?.items(query)?)
    }

    /// Item view (no secret values).
    ///
    /// # Errors
    /// `locked`, `not_found`.
    pub fn get_item(&self, id: &ItemId) -> UiResult<ItemView> {
        Ok(self.vault()?.item_view(id)?)
    }

    /// Value of one field, for an explicit reveal.
    ///
    /// # Errors
    /// `locked`, `not_found`.
    pub fn reveal_field(&self, id: &ItemId, field: Field) -> UiResult<String> {
        Ok(self
            .vault()?
            .field_value(id, field, unix_now())?
            .as_str()
            .to_owned())
    }

    /// Copies one field to the clipboard without sending it to the UI.
    ///
    /// # Errors
    /// `locked`, `not_found`, `clipboard`.
    pub fn copy_field(&mut self, id: &ItemId, field: Field, now: Instant) -> UiResult<CopyResult> {
        let value = self.vault()?.field_value(id, field, unix_now())?;
        self.copy_text(&value, now)
    }

    /// Copies a text (e.g. a freshly generated password) with the same
    /// clearing policy.
    ///
    /// # Errors
    /// `clipboard`.
    pub fn copy_text(&mut self, value: &str, now: Instant) -> UiResult<CopyResult> {
        let seconds = self.settings.clipboard_clear_seconds;
        self.clipboard
            .copy(value, now, Duration::from_secs(u64::from(seconds)))?;
        Ok(CopyResult {
            clears_in_seconds: seconds,
        })
    }

    /// Current TOTP code.
    ///
    /// # Errors
    /// `locked`, `no_totp`.
    pub fn totp(&self, id: &ItemId) -> UiResult<TotpView> {
        Ok(self.vault()?.totp(id, unix_now())?)
    }

    /// Adds an item.
    ///
    /// # Errors
    /// `locked`, `invalid_input`.
    pub fn create_item(&mut self, draft: ItemDraft) -> UiResult<ItemId> {
        Ok(self.vault_mut()?.create_from_draft(draft, unix_now())?)
    }

    /// Modifies an item.
    ///
    /// # Errors
    /// `locked`, `not_found`, `invalid_input`, `wrong_item_type`.
    pub fn update_item(&mut self, id: &ItemId, draft: ItemDraft) -> UiResult<()> {
        self.vault_mut()?.update_from_draft(id, draft, unix_now())?;
        Ok(())
    }

    /// Deletes an item.
    ///
    /// # Errors
    /// `locked`, `not_found`.
    pub fn delete_item(&mut self, id: &ItemId) -> UiResult<()> {
        Ok(self.vault_mut()?.delete_item(id, unix_now())?)
    }

    /// Restores a previous password.
    ///
    /// # Errors
    /// `locked`, `not_found`, `invalid_input`.
    pub fn restore_password(&mut self, id: &ItemId, index: usize) -> UiResult<()> {
        self.vault_mut()?.restore_password(id, index, unix_now())?;
        Ok(())
    }

    /// Deletes a previous password.
    ///
    /// # Errors
    /// `locked`, `not_found`, `invalid_input`.
    pub fn delete_history_entry(&mut self, id: &ItemId, index: usize) -> UiResult<()> {
        self.vault_mut()?
            .delete_history_entry(id, index, unix_now())?;
        Ok(())
    }

    // -------------------------------------------------------- generator

    /// Generates a password.
    ///
    /// # Errors
    /// `invalid_input` for impossible options.
    pub fn generate_password(&self, options: &PasswordOptions) -> UiResult<GeneratedView> {
        let min = |enabled: bool| usize::from(enabled);
        let generated = lk_generator::generate_password(&PasswordPolicy {
            length: options.length,
            lowercase: options.lowercase,
            uppercase: options.uppercase,
            digits: options.digits,
            symbols: options.symbols,
            min_lowercase: min(options.lowercase),
            min_uppercase: min(options.uppercase),
            min_digits: min(options.digits),
            min_symbols: min(options.symbols),
            exclude_ambiguous: options.exclude_ambiguous,
            exclude: String::new(),
        })?;
        Ok(GeneratedView {
            value: generated.expose_secret().to_owned(),
            entropy_bits: generated.entropy_bits(),
            level: generated.level(),
        })
    }

    /// Generates a passphrase.
    ///
    /// # Errors
    /// `invalid_input` for impossible options.
    pub fn generate_passphrase(&self, options: &PassphraseOptions) -> UiResult<GeneratedView> {
        let generated = lk_generator::generate_passphrase(&PassphrasePolicy {
            words: options.words,
            separator: options.separator.clone(),
            capitalize: options.capitalize,
            include_number: options.include_number,
        })?;
        Ok(GeneratedView {
            value: generated.expose_secret().to_owned(),
            entropy_bits: generated.entropy_bits(),
            level: generated.level(),
        })
    }

    // ---------------------------------------------- autofill (ADR-0011)

    /// Logins that match the top-level page.
    ///
    /// # Errors
    /// `locked`, `ineligible_page`.
    pub fn autofill_candidates(&self, page_url: &str) -> UiResult<Vec<AutofillCandidate>> {
        Ok(self.vault()?.autofill_candidates(page_url)?)
    }

    /// Credentials of one fill (an explicit user action: counts as
    /// activity).
    ///
    /// # Errors
    /// `locked`, `ineligible_page`, `origin_mismatch`,
    /// `confirmation_required`, `not_found`, `wrong_item_type`.
    pub fn autofill_fill(
        &mut self,
        id: &ItemId,
        target: &FillTarget<'_>,
        now: Instant,
    ) -> UiResult<AutofillCredentials> {
        let credentials = self.vault()?.autofill_credentials(id, target, unix_now())?;
        self.touch(now);
        Ok(credentials)
    }

    /// Copies the username, password or TOTP code of a login that matches
    /// the page (explicit user action).
    ///
    /// # Errors
    /// As [`Self::autofill_fill`]; `clipboard`.
    pub fn autofill_copy(
        &mut self,
        id: &ItemId,
        page_url: &str,
        field: Field,
        now: Instant,
    ) -> UiResult<CopyResult> {
        let value = self
            .vault()?
            .autofill_field(id, page_url, field, unix_now())?;
        self.touch(now);
        self.copy_text(&value, now)
    }

    /// What to propose for credentials submitted on a page.
    ///
    /// # Errors
    /// `locked`, `ineligible_page`, `invalid_input`.
    pub fn save_proposal(
        &self,
        page_url: &str,
        username: Option<&str>,
        password: &str,
    ) -> UiResult<SaveProposal> {
        Ok(self.vault()?.save_proposal(page_url, username, password)?)
    }

    /// Saves submitted credentials, confirmed by the user in the extension.
    ///
    /// # Errors
    /// `locked`, `ineligible_page`, `origin_mismatch`, `invalid_input`.
    pub fn save_login(
        &mut self,
        page_url: &str,
        username: Option<&str>,
        password: &str,
        update: Option<&ItemId>,
        now: Instant,
    ) -> UiResult<ItemId> {
        let id = self
            .vault_mut()?
            .save_login(page_url, username, password, update, unix_now())?;
        self.touch(now);
        self.notify(VaultEvent::Changed);
        Ok(id)
    }

    /// A password for a registration or password-change form.
    ///
    /// # Errors
    /// `locked`.
    pub fn generate_for_autofill(&mut self, now: Instant) -> UiResult<Zeroizing<String>> {
        self.vault()?;
        let generated = self.generate_password(&AUTOFILL_PASSWORD)?;
        self.touch(now);
        Ok(Zeroizing::new(generated.value))
    }

    // ------------------------------------------------ import (ADR-0012)

    /// Reads an export chosen in the file dialog (in memory only) and
    /// returns what importing it would do.
    ///
    /// # Errors
    /// `locked`; `import_unreadable` when the file cannot be read;
    /// `import_wrong_format`, `import_invalid_csv`, `import_not_text`,
    /// `import_too_large`, `import_too_many`, `import_empty`.
    pub fn import_load(&mut self, source: Source, path: &Path) -> UiResult<ImportLoaded> {
        self.vault()?;
        self.pending_import = None;
        self.import_file = None;
        let bytes = lk_import::read_file(path).map_err(|e| {
            // A file over the size limit is refused before it is read.
            match e.get_ref().and_then(|i| i.downcast_ref::<ImportError>()) {
                Some(inner) => import_error(inner),
                None => UiError::new("import_unreadable", "the file cannot be read"),
            }
        })?;
        let parsed = lk_import::parse(source, &bytes, unix_now()).map_err(|e| import_error(&e))?;
        drop(bytes);
        let preview = self.vault()?.import_preview(&parsed)?;
        self.pending_import = Some(PendingImport { parsed });
        self.import_file = Some(path.to_owned());
        Ok(ImportLoaded {
            file_name: path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            preview,
        })
    }

    /// Saves the pending import.
    ///
    /// # Errors
    /// `locked`; `not_found` when nothing is pending; store errors.
    pub fn import_commit(&mut self, include_similar: bool, now: Instant) -> UiResult<ImportReport> {
        self.vault()?;
        let pending = self
            .pending_import
            .take()
            .ok_or_else(|| UiError::new("not_found", "no import is waiting"))?;
        let report = self.vault_mut()?.import_items(
            pending.parsed,
            ImportOptions { include_similar },
            unix_now(),
        )?;
        self.touch(now);
        self.notify(VaultEvent::Changed);
        Ok(report)
    }

    /// Drops the pending import.
    pub fn import_cancel(&mut self) {
        self.pending_import = None;
    }

    /// Deletes the export last chosen in the file dialog (never a path sent
    /// by the interface).
    ///
    /// # Errors
    /// `not_found` when no file was chosen; `import_not_deleted` when it
    /// cannot be deleted.
    pub fn import_delete_file(&mut self) -> UiResult<()> {
        let path = self
            .import_file
            .take()
            .ok_or_else(|| UiError::new("not_found", "no export file was chosen"))?;
        std::fs::remove_file(&path)
            .map_err(|_| UiError::new("import_not_deleted", "the file cannot be deleted"))
    }

    // ---------------------------------------------------------- account

    fn verify(&self, current_password: &str) -> UiResult<()> {
        // A missing or malformed current password is simply a wrong one.
        let password = master_password(current_password)
            .map_err(|_| UiError::from(lk_client::ClientError::InvalidCredentials))?;
        Ok(self.vault()?.verify_master_password(&password)?)
    }

    /// Changes the master password. The current one is required, except
    /// after unlocking with the recovery key (password reset).
    ///
    /// # Errors
    /// `invalid_credentials`, `weak_master_password`, `password_mismatch`,
    /// network or server errors.
    pub fn change_master_password(
        &mut self,
        current: Option<&str>,
        new: &str,
        confirmation: &str,
    ) -> UiResult<()> {
        if self.vault()?.unlock_method() == lk_client::UnlockMethod::MasterPassword {
            self.verify(current.unwrap_or_default())?;
        }
        let new = lk_client::new_master_password(new, confirmation)?;
        Ok(self.vault_mut()?.change_master_password(&new, unix_now())?)
    }

    /// Replaces the recovery key (current master password required);
    /// returns the new key to show once.
    ///
    /// # Errors
    /// `invalid_credentials`, `needs_master_password`, network or server
    /// errors.
    pub fn rotate_recovery_key(&mut self, current_password: &str) -> UiResult<String> {
        self.verify(current_password)?;
        let key = self.vault_mut()?.rotate_recovery_key(unix_now())?;
        display(&key)
    }

    // ----------------------------------------------------------- server
    //
    // Network requests run without this back end's lock (see
    // `crate::background`): these methods only prepare them.

    /// Registers the account on a server (no synchronization: see
    /// `background::register`). Registration is rare and explicit; it runs
    /// under the lock.
    ///
    /// # Errors
    /// `invalid_recovery_key`, `invalid_credentials`, `email_taken`,
    /// `invalid_server_url`, `network`, server errors.
    pub fn register_only(&mut self, server: &str, email: &str, recovery: &str) -> UiResult<()> {
        let key = recovery_key(recovery)?;
        Ok(self.vault_mut()?.register_only(server, email, &key)?)
    }

    /// Prepares a synchronization (with `reset`, a full resynchronization
    /// after a server restore).
    ///
    /// # Errors
    /// `locked`, `not_registered`, `needs_master_password`.
    pub fn prepare_sync(&self, reset: bool) -> UiResult<SyncJob> {
        Ok(self.vault()?.sync_job(reset, unix_now())?)
    }

    /// Prepares the download of the account's devices.
    ///
    /// # Errors
    /// As [`Self::prepare_sync`].
    pub fn prepare_devices(&self) -> UiResult<DevicesJob> {
        Ok(self.vault()?.devices_job()?)
    }

    /// Prepares the revocation of another device.
    ///
    /// # Errors
    /// `cannot_revoke_self`, or as [`Self::prepare_sync`].
    pub fn prepare_revoke(&self, device: DeviceId) -> UiResult<RevokeJob> {
        Ok(self.vault()?.revoke_job(device, unix_now())?)
    }

    /// The unlocked vault, for the steps of a running synchronization.
    pub(crate) fn unlocked_vault(&mut self) -> Option<&mut Vault> {
        self.vault.as_mut()
    }
}

#[cfg(test)]
mod tests;
