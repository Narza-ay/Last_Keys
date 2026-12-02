//! Server operations that run without holding the vault.
//!
//! A job is prepared from an unlocked [`Vault`] (a quick, local step) and
//! then run without it: the network requests, which can take up to the
//! transport timeout when the server is slow or unreachable, never block
//! the other operations of an application that shares its vault between
//! threads. A job holds a copy of the server authentication key (it can
//! log in, never decrypt) and only the public parts of the account keys.
//!
//! A synchronization still has to read and write the vault: it does so
//! through [`VaultSource`], in short steps that each read, decide and write
//! at once (see `lk_sync::engine`). Locking the vault stops it at the next
//! step with [`ClientError::Locked`]; nothing is lost.

use lk_core::{AccountId, DeviceId, DeviceRevocation, VaultKey, WrappedVaultKey};
use lk_crypto::{AuthKey, VerifyingKey};
use lk_store::Store;
use lk_sync::{
    Api, SyncError, UreqTransport, VaultAccess, login_device, resync_vault_with, sync_vault_with,
};

use crate::error::{ClientError, Result};
use crate::vault::Vault;
use crate::view::{DeviceStatus, DeviceView, SyncSummary};

/// What a job needs to reach the server.
struct Remote {
    server: String,
    email: String,
    auth: AuthKey,
    device_id: DeviceId,
}

impl Remote {
    fn of(vault: &Vault) -> Result<Self> {
        let (server, email) = vault.remote_binding()?.ok_or(ClientError::NotRegistered)?;
        Ok(Self {
            server,
            email,
            auth: vault.auth_key()?.clone(),
            device_id: vault.device_id(),
        })
    }

    /// Logs in, runs `f`, logs out (whatever `f` returned).
    fn session<R>(
        &self,
        f: impl FnOnce(&Api<UreqTransport>, &lk_sync::Session) -> Result<R>,
    ) -> Result<R> {
        let api = Api::new(UreqTransport::new(&self.server)?);
        let session = login_device(&api, &self.email, &self.auth, self.device_id)?;
        let result = f(&api, &session);
        let _ = api.logout(&session);
        result
    }
}

/// Gives a synchronization short, exclusive access to the vault it was
/// prepared from.
pub trait VaultSource {
    /// Runs `f` with the vault.
    ///
    /// # Errors
    /// The error of `f`, or [`ClientError::Locked`] when the vault is no
    /// longer unlocked.
    fn with_vault<R>(&mut self, f: impl FnOnce(&mut Vault) -> Result<R>) -> Result<R>;
}

/// A vault held for the whole synchronization (command-line use).
impl VaultSource for Vault {
    fn with_vault<R>(&mut self, f: impl FnOnce(&mut Vault) -> Result<R>) -> Result<R> {
        f(self)
    }
}

/// A synchronization of every vault of the account.
pub struct SyncJob {
    remote: Remote,
    account_id: AccountId,
    vaults: Vec<WrappedVaultKey>,
    reset: bool,
    now: u64,
}

impl core::fmt::Debug for SyncJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncJob")
            .field("account", &self.account_id)
            .field("reset", &self.reset)
            .finish_non_exhaustive()
    }
}

impl SyncJob {
    pub(crate) fn prepare(vault: &Vault, reset: bool, now: u64) -> Result<Self> {
        Ok(Self {
            remote: Remote::of(vault)?,
            account_id: vault.account_id(),
            vaults: vault.wrapped_vault_keys()?,
            reset,
            now,
        })
    }

    /// The account this job synchronizes.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Runs the synchronization (with `reset`, a full resynchronization, see
    /// `lk_sync::resync_vault`).
    ///
    /// # Errors
    /// [`ClientError::Locked`] when the vault was locked meanwhile, network,
    /// server, rollback or store errors.
    pub fn run<S: VaultSource>(self, source: &mut S) -> Result<SyncSummary> {
        let Self {
            remote,
            account_id,
            vaults,
            reset,
            now,
        } = self;
        remote.session(|api, session| {
            let mut total = SyncSummary::default();
            for wrapped in &vaults {
                let mut access = SourceAccess {
                    source: &mut *source,
                    account_id,
                    wrapped,
                    stopped: None,
                };
                let report = if reset {
                    resync_vault_with(api, session, &mut access, wrapped, now)
                } else {
                    sync_vault_with(api, session, &mut access, wrapped, now)
                };
                match report {
                    Ok(report) => total.add(&report),
                    Err(SyncError::Stopped) => {
                        return Err(access.stopped.take().unwrap_or(ClientError::Locked));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(total)
        })
    }
}

/// Adapts a [`VaultSource`] to the engine's access to one vault.
struct SourceAccess<'a, S> {
    source: &'a mut S,
    account_id: AccountId,
    wrapped: &'a WrappedVaultKey,
    /// Why the vault became unavailable.
    stopped: Option<ClientError>,
}

impl<S: VaultSource> VaultAccess for SourceAccess<'_, S> {
    fn with<R>(
        &mut self,
        f: impl FnOnce(&mut Store, &VaultKey) -> lk_sync::Result<R>,
    ) -> lk_sync::Result<R> {
        let account_id = self.account_id;
        let wrapped = self.wrapped;
        let mut outcome = None;
        let held = self.source.with_vault(|vault| {
            // Locked and unlocked again is fine; another account is not.
            if vault.account_id() != account_id {
                return Err(ClientError::Locked);
            }
            outcome = Some(vault.with_store_and_key(wrapped, f)?);
            Ok(())
        });
        match (held, outcome) {
            (Ok(()), Some(result)) => result,
            (Ok(()), None) => Err(SyncError::Stopped),
            (Err(e), _) => {
                self.stopped = Some(e);
                Err(SyncError::Stopped)
            }
        }
    }
}

/// The account's device list, verified with the account's public key.
pub struct DevicesJob {
    remote: Remote,
    account_id: AccountId,
    account_key: VerifyingKey,
}

impl core::fmt::Debug for DevicesJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevicesJob")
            .field("account", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl DevicesJob {
    pub(crate) fn prepare(vault: &Vault) -> Result<Self> {
        Ok(Self {
            remote: Remote::of(vault)?,
            account_id: vault.account_id(),
            account_key: vault.account_signing_key(),
        })
    }

    /// Downloads and verifies the list (fails closed: one forged entry
    /// rejects the whole list).
    ///
    /// # Errors
    /// [`ClientError::UntrustedDeviceList`], network or server errors.
    pub fn run(self) -> Result<Vec<DeviceView>> {
        let list = self
            .remote
            .session(|api, session| Ok(api.devices(session)?))?;
        let certificates: Vec<_> = list.devices.iter().map(|d| d.certificate.clone()).collect();
        let revocations: Vec<_> = list
            .devices
            .iter()
            .filter_map(|d| d.revocation.clone())
            .collect();
        let trusted = lk_core::trusted_devices(
            &self.account_id,
            &self.account_key,
            &certificates,
            &revocations,
        )
        .map_err(|_| ClientError::UntrustedDeviceList)?;
        let mut out = Vec::new();
        for entry in &list.devices {
            let d = &entry.certificate.device;
            let status = if entry.revocation.is_some() {
                DeviceStatus::Revoked
            } else if !trusted.iter().any(|t| t.device_id == d.device_id) {
                // Unreachable after a successful verification; fail closed.
                return Err(ClientError::UntrustedDeviceList);
            } else if d.device_id == self.remote.device_id {
                DeviceStatus::ThisDevice
            } else {
                DeviceStatus::Active
            };
            out.push(DeviceView {
                id: d.device_id,
                name: d.name.clone(),
                platform: d.platform,
                status,
                enrolled_at: d.created_at_unix,
                last_seen: entry.last_seen_unix,
            });
        }
        out.sort_by(|a, b| {
            (
                a.status != DeviceStatus::ThisDevice,
                a.status == DeviceStatus::Revoked,
                a.enrolled_at,
            )
                .cmp(&(
                    b.status != DeviceStatus::ThisDevice,
                    b.status == DeviceStatus::Revoked,
                    b.enrolled_at,
                ))
        });
        Ok(out)
    }
}

/// The revocation of another device, signed while the vault was held.
pub struct RevokeJob {
    remote: Remote,
    revocation: DeviceRevocation,
}

impl core::fmt::Debug for RevokeJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RevokeJob").finish_non_exhaustive()
    }
}

impl RevokeJob {
    pub(crate) fn prepare(vault: &Vault, device: DeviceId, now: u64) -> Result<Self> {
        if device == vault.device_id() {
            return Err(ClientError::CannotRevokeSelf);
        }
        let remote = Remote::of(vault)?;
        let revocation = vault.sign_revocation(device, now)?;
        Ok(Self { remote, revocation })
    }

    /// Sends the revocation: the server refuses the device from its next
    /// request. Data it already decrypted cannot be erased remotely.
    ///
    /// # Errors
    /// Network or server errors.
    pub fn run(self) -> Result<()> {
        self.remote
            .session(|api, session| Ok(api.revoke(session, &self.revocation)?))
    }
}
