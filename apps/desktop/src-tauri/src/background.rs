//! Server operations that run without holding the back end.
//!
//! A synchronization can wait up to the network timeout when the server is
//! slow or unreachable. It is prepared under the back end's lock in a
//! moment (`lk_client::jobs`); its requests then run without the lock, so
//! every other command (browsing, copying, editing, autofill from the
//! browser, auto-lock) keeps working. The synchronization reads and writes
//! the vault in short steps, each under the lock and each re-reading what
//! it decides on, so a change made in the meantime is never overwritten.
//! Locking the vault stops it at its next step (`locked`); nothing is lost.

use std::sync::{Mutex, PoisonError};

use lk_client::{ClientError, DeviceId, DeviceView, SyncSummary, Vault, VaultSource};

use crate::commands::Shared;
use crate::error::{UiError, UiResult};

/// One synchronization at a time: a second request waits for the first.
static ONE_SYNC: Mutex<()> = Mutex::new(());

/// The vault of the back end, held for one step at a time.
struct SharedVault<'a>(&'a Shared);

impl VaultSource for SharedVault<'_> {
    fn with_vault<R>(
        &mut self,
        f: impl FnOnce(&mut Vault) -> lk_client::Result<R>,
    ) -> lk_client::Result<R> {
        let mut core = self.0.lock().map_err(|_| ClientError::Locked)?;
        let vault = core.unlocked_vault().ok_or(ClientError::Locked)?;
        f(vault)
    }
}

/// Synchronizes (with `reset`, a full resynchronization after a server
/// restore).
///
/// # Errors
/// `locked` (also when the vault is locked during the synchronization),
/// `not_registered`, `server_rollback`, `network`, server errors.
pub fn sync(shared: &Shared, reset: bool) -> UiResult<SyncSummary> {
    let _one = ONE_SYNC.lock().unwrap_or_else(PoisonError::into_inner);
    let job = shared
        .lock()
        .map_err(|_| UiError::internal())?
        .prepare_sync(reset)?;
    Ok(job.run(&mut SharedVault(shared))?)
}

/// Registers the account on a server, then synchronizes.
///
/// # Errors
/// As `DesktopCore::register_only` and [`sync`].
pub fn register(
    shared: &Shared,
    server: &str,
    email: &str,
    recovery_key: &str,
) -> UiResult<SyncSummary> {
    shared
        .lock()
        .map_err(|_| UiError::internal())?
        .register_only(server, email, recovery_key)?;
    sync(shared, false)
}

/// The account's devices, verified with the account key.
///
/// # Errors
/// `locked`, `not_registered`, `untrusted_device_list`, `network`.
pub fn devices(shared: &Shared) -> UiResult<Vec<DeviceView>> {
    let job = shared
        .lock()
        .map_err(|_| UiError::internal())?
        .prepare_devices()?;
    Ok(job.run()?)
}

/// Revokes another device.
///
/// # Errors
/// `locked`, `cannot_revoke_self`, `network`, server errors.
pub fn revoke_device(shared: &Shared, device: DeviceId) -> UiResult<()> {
    let job = shared
        .lock()
        .map_err(|_| UiError::internal())?
        .prepare_revoke(device)?;
    Ok(job.run()?)
}

#[cfg(test)]
mod tests;
