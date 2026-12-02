//! The client synchronization engine (`lk-sync`) against the real server,
//! over real HTTP, with several devices (ADR-0008 merge rules).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

use common::*;
use lk_core::{
    AccountKeys, DeviceIdentity, PasswordKeys, Platform, VaultKey, WrappedVaultKey, create_account,
};
use lk_crypto::{KdfParams, MasterPassword};
use lk_store::Store;
use lk_sync::{
    Api, Direct, HttpResponse, Method, SyncError, SyncReport, Transport, UreqTransport,
    VaultAccess, enroll_device, login_registered, register_account, resync_vault, sync_vault,
    sync_vault_with,
};
use lk_vault::{ItemContent, ItemData, SecureNote, codec};

const EMAIL: &str = "sync@example.com";
const PASSWORD: &str = "correct horse battery staple";

/// One client device: its local store, keys and identity.
struct Device {
    _dir: tempfile::TempDir,
    path: PathBuf,
    identity: DeviceIdentity,
    keys: AccountKeys,
    vault: VaultKey,
    wrapped: WrappedVaultKey,
}

fn note(title: &str, body: &str, now: u64) -> ItemData {
    let mut item = ItemData::new(title, ItemContent::SecureNote(SecureNote {}), now).unwrap();
    item.notes = Some(body.into());
    item
}

impl Device {
    fn store(&self) -> Store {
        Store::open(&self.path).unwrap()
    }

    fn add(&self, title: &str, body: &str) -> lk_core::ItemId {
        let sealed = codec::seal_new(&self.vault, &note(title, body, NOW)).unwrap();
        self.store().upsert_item(&sealed, NOW).unwrap();
        sealed.item_id
    }

    fn edit(&self, id: &lk_core::ItemId, body: &str) {
        let mut store = self.store();
        let stored = store.item(id).unwrap().expect("item exists locally");
        let mut data = codec::open(&self.vault, &stored.item).unwrap();
        data.notes = Some(body.into());
        data.updated_at = NOW + 1;
        let sealed = codec::seal_update(&self.vault, &stored.item, &data).unwrap();
        store.upsert_item(&sealed, NOW + 1).unwrap();
    }

    fn delete(&self, id: &lk_core::ItemId) {
        self.store().delete_item(id, NOW + 2).unwrap();
    }

    /// (title, notes) of every live item, sorted.
    fn contents(&self) -> Vec<(String, String)> {
        let store = self.store();
        let mut out: Vec<(String, String)> = store
            .items(&self.vault.vault_id())
            .unwrap()
            .iter()
            .map(|s| {
                let d = codec::open(&self.vault, &s.item).unwrap();
                (
                    d.title,
                    d.notes.map(|n| n.expose().to_owned()).unwrap_or_default(),
                )
            })
            .collect();
        out.sort();
        out
    }

    fn sync(&self, url: &str) -> Result<SyncReport, SyncError> {
        self.run(url, false, NOW + 10)
    }

    fn resync(&self, url: &str, now: u64) -> Result<SyncReport, SyncError> {
        self.run(url, true, now)
    }

    fn run(&self, url: &str, reset: bool, now: u64) -> Result<SyncReport, SyncError> {
        let api = Api::new(UreqTransport::new(url).unwrap());
        let store = self.store();
        let keys = PasswordKeys::derive(
            &MasterPassword::new(PASSWORD).unwrap(),
            &store.account_bundle().unwrap().kdf,
        )
        .unwrap();
        let session = login_registered(&api, EMAIL, &keys, &self.identity)?;
        let mut store = store;
        let pass = if reset { resync_vault } else { sync_vault };
        pass(&api, &session, &mut store, &self.vault, &self.wrapped, now)
    }
}

/// Forwards requests to the server and, once, runs `hook` right after the
/// first request matching `method` and `path` was answered: the local edit
/// it makes happens while the client still holds a response it has not
/// processed, as when the user keeps working during a synchronization.
struct InFlight<'a> {
    inner: UreqTransport,
    method: Method,
    path: &'static str,
    hook: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
}

impl Transport for InFlight<'_> {
    fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SyncError> {
        let response = self.inner.send(method, path, token, body)?;
        if method == self.method && path.contains(self.path) {
            let hook = self.hook.borrow_mut().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        Ok(response)
    }
}

/// Forwards requests; the response to the first push is lost after the
/// server applied it (the client gets a network error).
struct LosesFirstPushResponse {
    inner: UreqTransport,
    lost: Cell<bool>,
}

impl Transport for LosesFirstPushResponse {
    fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SyncError> {
        let response = self.inner.send(method, path, token, body)?;
        if method == Method::Post && path.ends_with("/changes") && !self.lost.replace(true) {
            return Err(SyncError::Transport("response lost".into()));
        }
        Ok(response)
    }
}

/// Requests that change the server's items (push).
const PUSH: (Method, &str) = (Method::Post, "/changes");
/// Requests that read them (pull).
const PULL: (Method, &str) = (Method::Get, "/changes?since=");

/// Access that becomes unavailable once `locked` is set (the user locked
/// the vault during the pass).
struct Lockable<'a> {
    direct: Direct<'a>,
    locked: Rc<Cell<bool>>,
}

impl VaultAccess for Lockable<'_> {
    fn with<R>(
        &mut self,
        f: impl FnOnce(&mut Store, &VaultKey) -> Result<R, SyncError>,
    ) -> Result<R, SyncError> {
        if self.locked.get() {
            return Err(SyncError::Stopped);
        }
        self.direct.with(f)
    }
}

impl Device {
    /// A pass during which `hook` runs while a `request` is in flight;
    /// `locked`, when set by the hook, makes the vault unavailable.
    fn sync_during<'a>(
        &self,
        url: &str,
        request: (Method, &'static str),
        locked: Rc<Cell<bool>>,
        hook: impl FnOnce() + 'a,
    ) -> Result<SyncReport, SyncError> {
        let api = Api::new(InFlight {
            inner: UreqTransport::new(url).unwrap(),
            method: request.0,
            path: request.1,
            hook: RefCell::new(Some(Box::new(hook))),
        });
        let mut store = self.store();
        let keys = PasswordKeys::derive(
            &MasterPassword::new(PASSWORD).unwrap(),
            &store.account_bundle().unwrap().kdf,
        )
        .unwrap();
        let session = login_registered(&api, EMAIL, &keys, &self.identity)?;
        let mut access = Lockable {
            direct: Direct {
                store: &mut store,
                vault: &self.vault,
            },
            locked,
        };
        sync_vault_with(&api, &session, &mut access, &self.wrapped, NOW + 10)
    }

    /// A pass whose first push response is lost.
    fn sync_losing_push_response(&self, url: &str) -> Result<SyncReport, SyncError> {
        let api = Api::new(LosesFirstPushResponse {
            inner: UreqTransport::new(url).unwrap(),
            lost: Cell::new(false),
        });
        let mut store = self.store();
        let keys = PasswordKeys::derive(
            &MasterPassword::new(PASSWORD).unwrap(),
            &store.account_bundle().unwrap().kdf,
        )
        .unwrap();
        let session = login_registered(&api, EMAIL, &keys, &self.identity)?;
        sync_vault(
            &api,
            &session,
            &mut store,
            &self.vault,
            &self.wrapped,
            NOW + 10,
        )
    }

    fn pending(&self) -> usize {
        self.store().pending_changes().unwrap().len()
    }
}

/// What `infra/backup.sh` captures of the synchronization data, kept in the
/// test database itself.
async fn backup(server: &TestServer) {
    for sql in [
        "CREATE TABLE backup_items AS SELECT * FROM items",
        "CREATE TABLE backup_applied AS SELECT * FROM applied_changes",
        "CREATE TABLE backup_seq AS SELECT * FROM account_seq",
    ] {
        sqlx::query(sql).execute(&server.pool).await.unwrap();
    }
}

/// Puts the backed-up synchronization data back, as `pg_restore` does; with
/// `new_history`, also what `infra/restore.sh` does afterwards.
async fn restore(server: &TestServer, new_history: bool) {
    let mut statements = vec![
        "DELETE FROM applied_changes",
        "DELETE FROM items",
        "INSERT INTO items SELECT * FROM backup_items",
        "INSERT INTO applied_changes SELECT * FROM backup_applied",
        "UPDATE account_seq a SET last_seq = b.last_seq FROM backup_seq b WHERE a.account_id = b.account_id",
    ];
    if new_history {
        statements.push("UPDATE server_meta SET history_id = gen_random_uuid()");
    }
    for sql in statements {
        sqlx::query(sql).execute(&server.pool).await.unwrap();
    }
}

/// Device A creates the account locally and registers it on the server.
fn first_device(url: &str) -> Device {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.lkvault");
    let account = create_account(
        &MasterPassword::new(PASSWORD).unwrap(),
        KdfParams::recommended(),
    )
    .unwrap();
    let identity = DeviceIdentity::generate().unwrap();
    let cert = account
        .keys
        .certify_device(
            identity.public_info("A", Platform::Linux, NOW).unwrap(),
            NOW,
        )
        .unwrap();
    let sealed = account.keys.seal_device_identity(&identity).unwrap();
    let mut store = Store::create(&path, &account.bundle, &sealed, Some(&cert), NOW).unwrap();
    let (vault, wrapped) = account.keys.create_vault().unwrap();
    store.put_wrapped_vault_key(&wrapped).unwrap();
    let api = Api::new(UreqTransport::new(url).unwrap());
    let password_keys =
        PasswordKeys::derive(&MasterPassword::new(PASSWORD).unwrap(), &account.bundle.kdf).unwrap();
    register_account(
        &api,
        EMAIL,
        &password_keys,
        &account.recovery_key,
        &account.bundle,
        &cert,
    )
    .unwrap();
    store.set_remote(url, EMAIL).unwrap();
    Device {
        _dir: dir,
        path,
        identity,
        keys: account.keys,
        vault,
        wrapped,
    }
}

/// Device B knows only the e-mail and the password.
fn new_device(url: &str, name: &str) -> Device {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("{name}.lkvault"));
    let api = Api::new(UreqTransport::new(url).unwrap());
    let identity = DeviceIdentity::generate().unwrap();
    let e = enroll_device(
        &api,
        EMAIL,
        &MasterPassword::new(PASSWORD).unwrap(),
        &identity,
        name,
        Platform::Android,
        NOW,
    )
    .unwrap();
    let sealed = e.keys.seal_device_identity(&identity).unwrap();
    let mut store = Store::create(&path, &e.bundle, &sealed, Some(&e.certificate), NOW).unwrap();
    let wrapped = api.vault_keys(&e.session).unwrap().remove(0);
    store.put_wrapped_vault_key(&wrapped).unwrap();
    let vault = e.keys.open_vault_key(&wrapped).unwrap();
    store.set_remote(url, EMAIL).unwrap();
    Device {
        _dir: dir,
        path,
        identity,
        keys: e.keys,
        vault,
        wrapped,
    }
}

/// Runs blocking client code off the async runtime that serves HTTP.
async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_converge_and_never_lose_a_version() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    let result = blocking(move || {
        let a = first_device(&url);
        let bank = a.add("Bank", "pin 1234");
        a.add("Wifi", "hunter2");
        let r = a.sync(&url).unwrap();
        assert_eq!((r.pushed, r.conflicts), (2, 0));

        // A second device enrolls and receives everything.
        let b = new_device(&url, "B");
        let r = b.sync(&url).unwrap();
        assert_eq!(r.pulled, 2);
        assert_eq!(b.contents(), a.contents());

        // Edits and deletions propagate both ways.
        b.edit(&bank, "pin 5678");
        b.sync(&url).unwrap();
        a.sync(&url).unwrap();
        assert!(a.contents().contains(&("Bank".into(), "pin 5678".into())));

        // Concurrent offline edits of the same item: a conflict copy keeps
        // the losing version; both devices end with both versions.
        a.edit(&bank, "edited on A");
        b.edit(&bank, "edited on B");
        let ra = a.sync(&url).unwrap();
        assert_eq!(ra.conflicts, 0);
        let rb = b.sync(&url).unwrap();
        assert_eq!((rb.conflicts, rb.conflict_copies.len()), (1, 1));
        a.sync(&url).unwrap();
        let expected = vec![
            ("Bank".to_owned(), "edited on A".to_owned()),
            ("Bank (conflict copy)".to_owned(), "edited on B".to_owned()),
            ("Wifi".to_owned(), "hunter2".to_owned()),
        ];
        assert_eq!(a.contents(), expected);
        assert_eq!(b.contents(), expected);

        // The same edit on both devices is not a conflict copy.
        let wifi = a
            .store()
            .items(&a.vault.vault_id())
            .unwrap()
            .into_iter()
            .find(|s| codec::open(&a.vault, &s.item).unwrap().title == "Wifi")
            .unwrap()
            .item
            .item_id;
        a.edit(&wifi, "same new password");
        b.edit(&wifi, "same new password");
        a.sync(&url).unwrap();
        let r = b.sync(&url).unwrap();
        assert_eq!(
            (r.conflicts, r.conflict_copies.len()),
            (0, 0),
            "the same edit on both devices is not a conflict"
        );

        // Deletion propagates.
        a.delete(&wifi);
        a.sync(&url).unwrap();
        b.sync(&url).unwrap();
        assert!(!b.contents().iter().any(|(t, _)| t == "Wifi"));
        a.contents()
    })
    .await;
    assert_eq!(result.len(), 2);
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_versus_edit_keeps_the_edit() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        let x = a.add("Doc", "v1");
        let y = a.add("Card", "v1");
        a.sync(&url).unwrap();
        let b = new_device(&url, "B");
        b.sync(&url).unwrap();

        // A deletes X while B edits it: B's edit survives (remote wins over
        // a local deletion).
        a.delete(&x);
        b.edit(&x, "v2 from B");
        b.sync(&url).unwrap();
        a.sync(&url).unwrap();
        assert!(a.contents().contains(&("Doc".into(), "v2 from B".into())));

        // B deletes Y while A edits it: when B pushed first, A's edit is kept
        // as a re-created copy.
        b.delete(&y);
        a.edit(&y, "v2 from A");
        b.sync(&url).unwrap();
        let r = a.sync(&url).unwrap();
        assert_eq!(r.conflict_copies.len(), 1);
        b.sync(&url).unwrap();
        assert!(
            b.contents()
                .contains(&("Card (conflict copy)".into(), "v2 from A".into()))
        );
        assert_eq!(a.contents(), b.contents());
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_edits_are_folded_and_retries_are_safe() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        let id = a.add("Note", "1");
        for v in ["2", "3", "4"] {
            a.edit(&id, v);
        }
        let r = a.sync(&url).unwrap();
        assert_eq!(r.pushed, 1, "four local versions, one push");
        // A second pass has nothing to do.
        let r = a.sync(&url).unwrap();
        assert_eq!((r.pushed, r.pulled, r.conflicts), (0, 0, 0));
        assert!(a.store().pending_changes().unwrap().is_empty());
        // An item created and deleted offline never reaches the server.
        let ghost = a.add("Ghost", "x");
        a.delete(&ghost);
        assert_eq!(a.sync(&url).unwrap().pushed, 0);
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_device_can_no_longer_sync() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        a.add("Secret", "s");
        a.sync(&url).unwrap();
        let b = new_device(&url, "B");
        b.sync(&url).unwrap();

        let api = Api::new(UreqTransport::new(&url).unwrap());
        let keys = PasswordKeys::derive(
            &MasterPassword::new(PASSWORD).unwrap(),
            &a.store().account_bundle().unwrap().kdf,
        )
        .unwrap();
        let session = login_registered(&api, EMAIL, &keys, &a.identity).unwrap();
        let revocation = a.keys.revoke_device(b.identity.device_id(), NOW).unwrap();
        api.revoke(&session, &revocation).unwrap();

        assert!(matches!(b.sync(&url), Err(SyncError::DeviceRevoked)));
        // A keeps working.
        a.add("After", "a");
        assert_eq!(a.sync(&url).unwrap().pushed, 1);
        // Hidden: B's keys are unused after revocation.
        let _ = &b.keys;
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_cannot_enroll() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let _a = first_device(&url);
        let api = Api::new(UreqTransport::new(&url).unwrap());
        let identity = DeviceIdentity::generate().unwrap();
        let result = enroll_device(
            &api,
            EMAIL,
            &MasterPassword::new("not the password").unwrap(),
            &identity,
            "X",
            Platform::Cli,
            NOW,
        );
        assert!(matches!(result, Err(SyncError::InvalidCredentials)));
        let unknown = enroll_device(
            &api,
            "nobody@example.com",
            &MasterPassword::new(PASSWORD).unwrap(),
            &identity,
            "X",
            Platform::Cli,
            NOW,
        );
        assert!(matches!(unknown, Err(SyncError::InvalidCredentials)));
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restored_backup_is_detected_and_resync_keeps_every_version() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    let u = url.clone();
    let (a, b, bank) = blocking(move || {
        let a = first_device(&u);
        let bank = a.add("Bank", "pin 1");
        a.add("Wifi", "w1");
        a.sync(&u).unwrap();
        let b = new_device(&u, "B");
        b.sync(&u).unwrap();
        (a, b, bank)
    })
    .await;
    backup(&server).await;

    // After the backup: a new item and an edit, seen by both devices.
    let u = url.clone();
    let (a, b) = blocking(move || {
        a.add("Late", "created after the backup");
        a.edit(&bank, "pin 2");
        assert_eq!(a.sync(&u).unwrap().pushed, 2);
        assert_eq!(b.sync(&u).unwrap().pulled, 2);
        assert_eq!(a.contents(), b.contents());
        (a, b)
    })
    .await;
    restore(&server, true).await;

    let u = url.clone();
    blocking(move || {
        // Both devices refuse the older server and keep their data.
        let before = a.contents();
        assert!(matches!(a.sync(&u), Err(SyncError::ServerRollback(_))));
        assert!(matches!(b.sync(&u), Err(SyncError::ServerRollback(_))));
        assert_eq!(a.contents(), before);

        // Resynchronization: the missing item is uploaded again; the edit
        // the server lost is kept as a conflict copy.
        let expected = vec![
            ("Bank".to_owned(), "pin 1".to_owned()),
            ("Bank (conflict copy)".to_owned(), "pin 2".to_owned()),
            ("Late".to_owned(), "created after the backup".to_owned()),
            ("Wifi".to_owned(), "w1".to_owned()),
        ];
        let r = a.resync(&u, NOW + 100).unwrap();
        assert_eq!(r.conflict_copies.len(), 1);
        assert_eq!(a.contents(), expected);
        // B finds A's copy and does not create the same one again, although
        // its copy would carry another modification time.
        let r = b.resync(&u, NOW + 200).unwrap();
        assert!(r.conflict_copies.is_empty(), "{r:?}");
        assert_eq!(b.contents(), expected);
        assert_eq!(a.sync(&u).unwrap(), SyncReport::default());

        // Normal synchronization resumes on the new history.
        b.edit(&bank, "pin 3");
        b.sync(&u).unwrap();
        a.sync(&u).unwrap();
        assert!(a.contents().contains(&("Bank".into(), "pin 3".into())));
        // A device enrolled now receives every version exactly once.
        let c = new_device(&u, "C");
        c.sync(&u).unwrap();
        assert_eq!(c.contents(), a.contents());
        assert_eq!(c.contents().len(), 4);
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_without_new_history_is_still_detected() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    let u = url.clone();
    let a = blocking(move || {
        let a = first_device(&u);
        a.add("One", "1");
        a.sync(&u).unwrap();
        a
    })
    .await;
    backup(&server).await;
    let u = url.clone();
    let a = blocking(move || {
        let two = a.add("Two", "2");
        a.sync(&u).unwrap();
        a.edit(&two, "2b");
        a.sync(&u).unwrap();
        a
    })
    .await;
    // A restore that forgot to replace the history identifier.
    restore(&server, false).await;
    let u = url.clone();
    blocking(move || {
        // The cursor is ahead of the server: refused.
        assert!(matches!(a.sync(&u), Err(SyncError::ServerRollback(_))));
        let r = a.resync(&u, NOW + 100).unwrap();
        assert_eq!(r.pushed, 1, "only the lost item is uploaded again");
        assert!(r.conflict_copies.is_empty());
        assert_eq!(
            a.contents(),
            vec![("One".into(), "1".into()), ("Two".into(), "2b".into())]
        );
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_made_while_a_push_is_in_flight_is_pushed_too() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        let item = a.add("Bank", "v1");
        a.sync(&url).unwrap();
        a.edit(&item, "v2");
        // v2 is on its way to the server when the user saves v3.
        let report = a
            .sync_during(&url, PUSH, Rc::default(), || a.edit(&item, "v3"))
            .unwrap();
        assert_eq!((report.pushed, report.conflicts), (2, 0));
        assert_eq!(a.pending(), 0);
        let b = new_device(&url, "B");
        b.sync(&url).unwrap();
        let expected = vec![("Bank".to_owned(), "v3".to_owned())];
        assert_eq!(a.contents(), expected);
        assert_eq!(b.contents(), expected);
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_made_while_a_conflicting_push_is_in_flight_is_kept() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        let item = a.add("Bank", "v1");
        a.sync(&url).unwrap();
        let b = new_device(&url, "B");
        b.sync(&url).unwrap();
        b.edit(&item, "edited on B");
        b.sync(&url).unwrap();
        // A's edit conflicts with B's; while the server's answer is in
        // flight, the user edits again on A. The latest local version is
        // the one kept (an earlier copy would lose it).
        a.edit(&item, "first edit on A");
        let report = a
            .sync_during(&url, PUSH, Rc::default(), || {
                a.edit(&item, "second edit on A")
            })
            .unwrap();
        assert_eq!((report.conflicts, report.conflict_copies.len()), (1, 1));
        assert_eq!(a.pending(), 0);
        b.sync(&url).unwrap();
        let expected = vec![
            ("Bank".to_owned(), "edited on B".to_owned()),
            (
                "Bank (conflict copy)".to_owned(),
                "second edit on A".to_owned(),
            ),
        ];
        assert_eq!(a.contents(), expected);
        assert_eq!(b.contents(), expected);
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_made_while_a_pull_is_in_flight_is_not_overwritten() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        let item = a.add("Bank", "v1");
        a.sync(&url).unwrap();
        let b = new_device(&url, "B");
        b.sync(&url).unwrap();
        b.edit(&item, "edited on B");
        b.sync(&url).unwrap();
        // B's version is being downloaded when the user edits on A.
        let report = a
            .sync_during(&url, PULL, Rc::default(), || a.edit(&item, "edited on A"))
            .unwrap();
        assert_eq!((report.conflicts, report.conflict_copies.len()), (1, 1));
        b.sync(&url).unwrap();
        let expected = vec![
            ("Bank".to_owned(), "edited on B".to_owned()),
            ("Bank (conflict copy)".to_owned(), "edited on A".to_owned()),
        ];
        assert_eq!(a.contents(), expected);
        assert_eq!(b.contents(), expected);
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locking_during_a_pass_stops_it_and_loses_nothing() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        a.add("Bank", "v1");
        a.add("Mail", "v1");
        // Locked while the push is in flight: its answer is not recorded.
        let locked = Rc::new(Cell::new(false));
        let flag = Rc::clone(&locked);
        let stopped = a.sync_during(&url, PUSH, locked, move || flag.set(true));
        assert!(matches!(stopped, Err(SyncError::Stopped)), "{stopped:?}");
        assert_eq!(a.pending(), 2);
        // The next pass replays the same changes (idempotent on the
        // server): nothing is duplicated.
        let report = a.sync(&url).unwrap();
        assert_eq!((report.pushed, report.conflicts), (2, 0));
        assert_eq!(a.pending(), 0);
        let b = new_device(&url, "B");
        let received = b.sync(&url).unwrap();
        assert_eq!(received.pulled, 2);
        assert_eq!(b.contents(), a.contents());
    })
    .await;
    server.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_push_response_never_hides_later_server_changes() {
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    blocking(move || {
        let a = first_device(&url);
        let item = a.add("Bank", "v1");
        a.sync(&url).unwrap();
        let b = new_device(&url, "B");
        b.sync(&url).unwrap();
        // The server applies A's edit, but A never hears of it.
        a.edit(&item, "edited on A");
        assert!(matches!(
            a.sync_losing_push_response(&url),
            Err(SyncError::Transport(_))
        ));
        assert_eq!(a.pending(), 1);
        // B sees the edit, then deletes the item.
        b.sync(&url).unwrap();
        assert_eq!(
            b.contents(),
            [("Bank".to_owned(), "edited on A".to_owned())]
        );
        b.delete(&item);
        b.sync(&url).unwrap();
        // A's retry learns the recorded (older) outcome of its edit; the
        // deletion pulled before it must still be applied.
        a.sync(&url).unwrap();
        assert_eq!(a.pending(), 0);
        assert!(a.contents().is_empty(), "{:?}", a.contents());
        assert!(b.contents().is_empty());
    })
    .await;
    server.cleanup().await;
}
