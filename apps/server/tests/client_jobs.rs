//! Server operations of the application layer (`lk-client`) run as jobs:
//! prepared from the vault, run without holding it, stopped when it is
//! locked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use lk_client::{
    ClientError, DeviceView, ErrorKind, ItemDraft, MasterPassword, Platform, Vault, VaultSource,
};

const EMAIL: &str = "jobs@example.com";
const PASSWORD: &str = "correct horse battery staple";

/// A vault that is locked.
struct Locked;

impl VaultSource for Locked {
    fn with_vault<R>(
        &mut self,
        _: impl FnOnce(&mut Vault) -> lk_client::Result<R>,
    ) -> lk_client::Result<R> {
        Err(ClientError::Locked)
    }
}

/// Some vault (possibly of another account).
struct Holding<'a>(&'a mut Vault);

impl VaultSource for Holding<'_> {
    fn with_vault<R>(
        &mut self,
        f: impl FnOnce(&mut Vault) -> lk_client::Result<R>,
    ) -> lk_client::Result<R> {
        f(self.0)
    }
}

fn note(title: &str) -> ItemDraft {
    serde_json::from_value(serde_json::json!({
        "title": title,
        "notes": {"op": "set", "value": "body"},
        "content": {"type": "secure_note"}
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jobs_run_without_the_vault_and_stop_when_it_is_locked() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let password = MasterPassword::new(PASSWORD).unwrap();
        let created = Vault::create(
            &dir.path().join("a.lkvault"),
            &password,
            "Laptop",
            Platform::Linux,
            NOW,
        )
        .unwrap();
        let mut vault = created.vault;
        vault
            .register_only(&url, EMAIL, &created.recovery_key)
            .unwrap();
        vault.create_from_draft(note("Bank"), NOW).unwrap();

        // Locked before the first step: nothing happens, nothing is lost.
        let err = vault
            .sync_job(false, NOW)
            .unwrap()
            .run(&mut Locked)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Locked);
        // A vault of another account is refused like a locked one.
        let mut other = Vault::create(
            &dir.path().join("other.lkvault"),
            &password,
            "Other",
            Platform::Linux,
            NOW,
        )
        .unwrap()
        .vault;
        let err = vault
            .sync_job(false, NOW)
            .unwrap()
            .run(&mut Holding(&mut other))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Locked);
        assert!(other.items("").unwrap().is_empty());

        // Run through the vault it was prepared from: the item is sent.
        let summary = vault
            .sync_job(false, NOW)
            .unwrap()
            .run(&mut Holding(&mut vault))
            .unwrap();
        assert_eq!((summary.sent, summary.conflicts), (1, 0));

        // The device list and a revocation need nothing of the vault once
        // prepared: they complete after it is locked (dropped).
        let devices = vault.devices_job().unwrap();
        assert!(matches!(
            vault.revoke_job(devices_id(&vault), NOW),
            Err(ClientError::CannotRevokeSelf)
        ));
        drop(vault);
        let list: Vec<DeviceView> = devices.run().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Laptop");
    })
    .await
    .unwrap();
    server.cleanup().await;
}

fn devices_id(vault: &Vault) -> lk_client::DeviceId {
    vault.info().unwrap().device_id
}
