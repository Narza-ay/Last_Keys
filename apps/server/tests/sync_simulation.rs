//! Randomized multi-device synchronization against the real server
//! (criteria V-Y3 "no lost writes" and V-Y2 "idempotence", ADR-0008).
//!
//! Five devices create, edit and delete items, go offline and back, and
//! synchronize in a random order, while the network duplicates push
//! requests and loses responses after the server applied them. At the end,
//! once every device is back online:
//! * every device holds the same items;
//! * every version a user wrote is still there, unless a device that held
//!   it replaced or deleted it afterwards (conflicts keep both versions);
//! * nothing appears that nobody wrote, and no version appears twice;
//! * deleted items are tombstones on the server;
//! * replaying every push request ever sent, in another order, changes
//!   nothing on the server.
//!
//! `LK_SIM_OPS` sets the number of operations (default 10 000) and
//! `LK_SIM_SEED` the random seed (printed, to reproduce a failure).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // Counters and times of a bounded simulation.
    clippy::arithmetic_side_effects,
    // The seed and the operation counts are printed (with --nocapture).
    clippy::print_stderr
)]

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use common::*;
use lk_core::{DeviceIdentity, ItemId, Platform, VaultKey, WrappedVaultKey, create_account};
use lk_crypto::{KdfParams, MasterPassword};
use lk_store::Store;
use lk_sync::{
    Api, HttpResponse, Method, Session, SyncError, Transport, UreqTransport, enroll_device,
    login_registered, register_account, sync_vault,
};
use lk_vault::{ItemContent, ItemData, SecureNote, codec};

const EMAIL: &str = "simulation@example.com";
const PASSWORD: &str = "correct horse battery staple";
const DEVICES: usize = 5;

/// SplitMix64: small, deterministic, good enough to drive a simulation.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n > 0`).
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn percent(&mut self) -> usize {
        self.below(100)
    }
}

/// A network fault for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    /// The push request reaches the server twice.
    DuplicatePush,
    /// The server applies the push, the response is lost.
    LosePushResponse,
    /// The pull response is lost.
    LosePullResponse,
}

/// A push request as sent (to replay it at the end).
struct Sent {
    path: String,
    token: String,
    body: Vec<u8>,
}

/// The real transport, with faults injected on demand and every push
/// request recorded.
struct Network {
    inner: UreqTransport,
    fault: Rc<RefCell<Fault>>,
    sent: Rc<RefCell<Vec<Sent>>>,
}

impl Transport for Network {
    fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SyncError> {
        let is_push = method == Method::Post && path.ends_with("/changes");
        let is_pull = method == Method::Get && path.contains("/changes?since=");
        if is_push {
            self.sent.borrow_mut().push(Sent {
                path: path.to_owned(),
                token: token.unwrap().to_owned(),
                body: body.unwrap().to_vec(),
            });
        }
        let fault = *self.fault.borrow();
        match fault {
            Fault::DuplicatePush if is_push => {
                self.inner.send(method, path, token, body)?;
                self.fault.replace(Fault::None);
                self.inner.send(method, path, token, body)
            }
            Fault::LosePushResponse if is_push => {
                self.inner.send(method, path, token, body)?;
                self.fault.replace(Fault::None);
                Err(SyncError::Transport("simulated: response lost".into()))
            }
            Fault::LosePullResponse if is_pull => {
                self.inner.send(method, path, token, body)?;
                self.fault.replace(Fault::None);
                Err(SyncError::Transport("simulated: response lost".into()))
            }
            _ => self.inner.send(method, path, token, body),
        }
    }
}

struct Device {
    store: Store,
    vault: VaultKey,
    wrapped: WrappedVaultKey,
    api: Api<Network>,
    /// The fault the next request meets (shared with the transport).
    fault: Rc<RefCell<Fault>>,
    /// Decrypted (local revision, title, body) of items.
    cache: RefCell<HashMap<ItemId, (u64, String, String)>>,
    session: Session,
    online: bool,
}

/// What the users wrote, to check that nothing was lost.
#[derive(Default)]
struct Ledger {
    /// Every version written (the note body is its identifier).
    written: BTreeSet<String>,
    /// Versions replaced or deleted by a device that held them.
    superseded: BTreeSet<String>,
    /// Every item identifier created by a user.
    created: BTreeSet<ItemId>,
    next: u64,
}

impl Ledger {
    fn new_version(&mut self, device: usize) -> String {
        self.next += 1;
        let v = format!("d{device}-v{}", self.next);
        self.written.insert(v.clone());
        v
    }
}

fn note(title: &str, body: &str, now: u64) -> ItemData {
    let mut item = ItemData::new(title, ItemContent::SecureNote(SecureNote {}), now).unwrap();
    item.notes = Some(body.into());
    item
}

impl Device {
    /// Live items and their bodies, sorted by title and body: item
    /// identifiers are random, and the choices of the simulation must not
    /// depend on them. Items are decrypted only when their local revision
    /// changed.
    fn live(&self) -> Vec<(ItemId, String, String)> {
        let mut cache = self.cache.borrow_mut();
        let stored = self.store.items(&self.vault.vault_id()).unwrap();
        let mut live = Vec::with_capacity(stored.len());
        for s in &stored {
            let id = s.item.item_id;
            let fresh = cache.get(&id).is_some_and(|(rev, _, _)| *rev == s.revision);
            if !fresh {
                let d = codec::open(&self.vault, &s.item).unwrap();
                let body = d.notes.map(|n| n.expose().to_owned()).unwrap_or_default();
                cache.insert(id, (s.revision, d.title, body));
            }
            let (_, title, body) = &cache[&id];
            live.push((id, title.clone(), body.clone()));
        }
        live.sort_by(|a, b| (&a.1, &a.2).cmp(&(&b.1, &b.2)));
        live
    }

    fn create(&mut self, ledger: &mut Ledger, me: usize, now: u64) {
        let body = ledger.new_version(me);
        let sealed =
            codec::seal_new(&self.vault, &note(&format!("item {body}"), &body, now)).unwrap();
        ledger.created.insert(sealed.item_id);
        self.store.upsert_item(&sealed, now).unwrap();
    }

    fn edit(&mut self, rng: &mut Rng, ledger: &mut Ledger, me: usize, now: u64) {
        let live = self.live();
        if live.is_empty() {
            return self.create(ledger, me, now);
        }
        let (id, _, old) = &live[rng.below(live.len())];
        let stored = self.store.item(id).unwrap().unwrap();
        let mut data = codec::open(&self.vault, &stored.item).unwrap();
        let body = ledger.new_version(me);
        data.notes = Some(body.as_str().into());
        data.updated_at = now;
        let sealed = codec::seal_update(&self.vault, &stored.item, &data).unwrap();
        self.store.upsert_item(&sealed, now).unwrap();
        ledger.superseded.insert(old.clone());
    }

    fn delete(&mut self, rng: &mut Rng, ledger: &mut Ledger, now: u64) {
        let live = self.live();
        if live.is_empty() {
            return;
        }
        let (id, _, old) = &live[rng.below(live.len())];
        self.store.delete_item(id, now).unwrap();
        ledger.superseded.insert(old.clone());
    }

    /// One pass; `Ok(true)` when it changed something.
    fn sync(&mut self, fault: Fault, now: u64) -> Result<bool, SyncError> {
        self.fault.replace(fault);
        let result = sync_vault(
            &self.api,
            &self.session,
            &mut self.store,
            &self.vault,
            &self.wrapped,
            now,
        );
        self.fault.replace(Fault::None);
        result.map(|r| r.pulled + r.pushed + r.conflict_copies.len() > 0)
    }
}

fn network(url: &str, sent: &Rc<RefCell<Vec<Sent>>>) -> (Api<Network>, Rc<RefCell<Fault>>) {
    let fault = Rc::new(RefCell::new(Fault::None));
    let api = Api::new(Network {
        inner: UreqTransport::new(url).unwrap(),
        fault: Rc::clone(&fault),
        sent: Rc::clone(sent),
    });
    (api, fault)
}

fn devices(url: &str, sent: &Rc<RefCell<Vec<Sent>>>, dir: &std::path::Path) -> Vec<Device> {
    let password = MasterPassword::new(PASSWORD).unwrap();
    // The first device creates and registers the account.
    let account = create_account(&password, KdfParams::recommended()).unwrap();
    let identity = DeviceIdentity::generate().unwrap();
    let cert = account
        .keys
        .certify_device(
            identity.public_info("d0", Platform::Linux, NOW).unwrap(),
            NOW,
        )
        .unwrap();
    let sealed = account.keys.seal_device_identity(&identity).unwrap();
    let mut store = Store::create(
        &dir.join("d0.lkvault"),
        &account.bundle,
        &sealed,
        Some(&cert),
        NOW,
    )
    .unwrap();
    let (vault, wrapped) = account.keys.create_vault().unwrap();
    store.put_wrapped_vault_key(&wrapped).unwrap();
    let (api, fault) = network(url, sent);
    let password_keys = lk_core::PasswordKeys::derive(&password, &account.bundle.kdf).unwrap();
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
    let session = login_registered(&api, EMAIL, &password_keys, &identity).unwrap();
    let mut first = Device {
        store,
        vault,
        wrapped,
        api,
        fault,
        cache: RefCell::default(),
        session,
        online: true,
    };
    // The vault key reaches the server with the first synchronization.
    first.sync(Fault::None, NOW).unwrap();
    let mut all = vec![first];
    for n in 1..DEVICES {
        let name = format!("d{n}");
        let (api, fault) = network(url, sent);
        let identity = DeviceIdentity::generate().unwrap();
        let e = enroll_device(
            &api,
            EMAIL,
            &password,
            &identity,
            &name,
            Platform::Android,
            NOW,
        )
        .unwrap();
        let sealed = e.keys.seal_device_identity(&identity).unwrap();
        let mut store = Store::create(
            &dir.join(format!("{name}.lkvault")),
            &e.bundle,
            &sealed,
            Some(&e.certificate),
            NOW,
        )
        .unwrap();
        let wrapped = api.vault_keys(&e.session).unwrap().remove(0);
        store.put_wrapped_vault_key(&wrapped).unwrap();
        let vault = e.keys.open_vault_key(&wrapped).unwrap();
        store.set_remote(url, EMAIL).unwrap();
        all.push(Device {
            store,
            vault,
            wrapped,
            api,
            fault,
            cache: RefCell::default(),
            session: e.session,
            online: true,
        });
    }
    all
}

/// Operation counts, for the report.
#[derive(Debug, Default)]
struct Counts {
    creates: usize,
    edits: usize,
    deletes: usize,
    syncs: usize,
    faults: usize,
    offline: usize,
}

fn simulate(
    url: &str,
    ops: usize,
    seed: u64,
) -> (BTreeSet<String>, BTreeSet<ItemId>, Rc<RefCell<Vec<Sent>>>) {
    let dir = tempfile::tempdir().unwrap();
    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut devices = devices(url, &sent, dir.path());
    let mut rng = Rng(seed);
    let mut ledger = Ledger::default();
    let mut counts = Counts::default();
    for step in 0..ops {
        let now = NOW + 100 + u64::try_from(step).unwrap();
        let me = rng.below(DEVICES);
        let roll = rng.percent();
        let device = &mut devices[me];
        match roll {
            0..=29 => {
                device.edit(&mut rng, &mut ledger, me, now);
                counts.edits += 1;
            }
            30..=44 => {
                device.create(&mut ledger, me, now);
                counts.creates += 1;
            }
            45..=52 => {
                device.delete(&mut rng, &mut ledger, now);
                counts.deletes += 1;
            }
            53..=57 => {
                device.online = !device.online;
                counts.offline += 1;
            }
            _ if device.online => {
                let fault = match rng.percent() {
                    0..=9 => Fault::DuplicatePush,
                    10..=17 => Fault::LosePushResponse,
                    18..=23 => Fault::LosePullResponse,
                    _ => Fault::None,
                };
                counts.syncs += 1;
                match device.sync(fault, now) {
                    Ok(_) => {}
                    Err(SyncError::Transport(_)) if fault != Fault::None => counts.faults += 1,
                    Err(e) => panic!("seed {seed}, step {step}, device {me}, {fault:?}: {e}"),
                }
            }
            _ => {}
        }
    }
    // Everyone back online until nothing changes any more.
    let end = NOW + 100 + u64::try_from(ops).unwrap();
    let mut settled = false;
    for _ in 0..10 {
        let mut changed = false;
        for device in &mut devices {
            device.online = true;
            changed |= device.sync(Fault::None, end).unwrap();
        }
        if !changed {
            settled = true;
            break;
        }
    }
    assert!(settled, "seed {seed}: synchronization never settled");
    eprintln!("simulation (seed {seed:#x}): {counts:?}");

    // Every device holds the same items.
    let reference: BTreeMap<ItemId, (String, String)> = devices[0]
        .live()
        .into_iter()
        .map(|(id, t, b)| (id, (t, b)))
        .collect();
    for (n, device) in devices.iter().enumerate().skip(1) {
        let mine: BTreeMap<ItemId, (String, String)> = device
            .live()
            .into_iter()
            .map(|(id, t, b)| (id, (t, b)))
            .collect();
        if mine != reference {
            for (id, v) in &reference {
                if mine.get(id) != Some(v) {
                    eprintln!(
                        "item {id}: device 0 {v:?} / device {n} {:?} / local {:?} / pending {}",
                        mine.get(id),
                        device
                            .store
                            .local_item(id)
                            .unwrap()
                            .map(|l| (l.server_revision, l.item.is_some())),
                        device
                            .store
                            .pending_changes()
                            .unwrap()
                            .iter()
                            .filter(|c| c.item_id == *id)
                            .count(),
                    );
                }
            }
            for (id, v) in &mine {
                if !reference.contains_key(id) {
                    eprintln!(
                        "item {id}: only on device {n} {v:?} local {:?} pending {}; device 0 local {:?}",
                        device
                            .store
                            .local_item(id)
                            .unwrap()
                            .map(|l| (l.server_revision, l.item.is_some())),
                        device
                            .store
                            .pending_changes()
                            .unwrap()
                            .iter()
                            .filter(|c| c.item_id == *id)
                            .count(),
                        devices[0]
                            .store
                            .local_item(id)
                            .unwrap()
                            .map(|l| (l.server_revision, l.item.is_some())),
                    );
                }
            }
            panic!("seed {seed}: device {n} differs from device 0");
        }
        assert!(
            device.store.pending_changes().unwrap().is_empty(),
            "seed {seed}: device {n} still has changes to push"
        );
    }

    // No lost write, nothing invented, nothing twice.
    let bodies: Vec<String> = reference.values().map(|(_, b)| b.clone()).collect();
    let unique: BTreeSet<&String> = bodies.iter().collect();
    assert_eq!(
        unique.len(),
        bodies.len(),
        "seed {seed}: a version appears twice"
    );
    for body in &bodies {
        assert!(
            ledger.written.contains(body),
            "seed {seed}: {body} was never written"
        );
    }
    let lost: Vec<&String> = ledger
        .written
        .iter()
        .filter(|v| !ledger.superseded.contains(*v) && !unique.contains(v))
        .collect();
    assert!(lost.is_empty(), "seed {seed}: lost versions {lost:?}");
    assert!(
        counts.creates + counts.edits + counts.deletes + counts.syncs >= ops / 2,
        "the operation mix is degenerate"
    );
    let deleted: BTreeSet<ItemId> = ledger
        .created
        .iter()
        .filter(|id| !reference.contains_key(id))
        .copied()
        .collect();
    let live_ids = reference.keys().map(ToString::to_string).collect();
    (live_ids, deleted, sent)
}

/// The server's items: (item, revision, seq, deleted, content digest).
async fn server_items(server: &TestServer) -> Vec<(String, i64, i64, bool, Option<String>)> {
    sqlx::query_as(
        "SELECT item_id::text, revision, seq, deleted, md5(encrypted::text) FROM items ORDER BY item_id",
    )
    .fetch_all(&server.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn randomized_devices_never_lose_a_write() {
    let ops: usize = std::env::var("LK_SIM_OPS")
        .ok()
        .map_or(10_000, |v| v.parse().unwrap());
    let seed: u64 = std::env::var("LK_SIM_SEED")
        .ok()
        .map_or(0x4C4B_5359_4E43_0001, |v| {
            u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap()
        });
    let server = TestServer::default().await;
    let url = server.serve_http().await;
    let simulation_url = url.clone();
    let (live_ids, deleted, replay) = tokio::task::spawn_blocking(move || {
        let (live_ids, deleted, sent) = simulate(&simulation_url, ops, seed);
        let replay: Vec<(String, String, Vec<u8>)> = sent
            .borrow()
            .iter()
            .map(|s| (s.path.clone(), s.token.clone(), s.body.clone()))
            .collect();
        (live_ids, deleted, replay)
    })
    .await
    .unwrap();

    // The server holds the same live items; every item deleted after
    // reaching it is a tombstone (one created and deleted offline never
    // reached it).
    let before = server_items(&server).await;
    let live: BTreeSet<String> = before
        .iter()
        .filter(|r| !r.3)
        .map(|r| r.0.clone())
        .collect();
    assert_eq!(
        live, live_ids,
        "seed {seed}: the server's live items differ"
    );
    let tombstones: BTreeSet<String> = before
        .iter()
        .filter(|r| r.3 && r.4.is_none())
        .map(|r| r.0.clone())
        .collect();
    assert_eq!(tombstones.len() + live.len(), before.len());
    let reached = deleted
        .iter()
        .filter(|id| tombstones.contains(&id.to_string()))
        .count();
    assert!(reached > 0, "seed {seed}: no deletion reached the server");

    // Idempotence (V-Y2): replaying every push ever sent, in another
    // order, leaves the server exactly as it was.
    let count = replay.len();
    let statuses = tokio::task::spawn_blocking(move || {
        let transport = UreqTransport::new(&url).unwrap();
        let mut order: Vec<usize> = (0..replay.len()).collect();
        let mut rng = Rng(seed ^ 0xA5A5);
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        order
            .into_iter()
            .map(|i| {
                let (path, token, body) = &replay[i];
                transport
                    .send(Method::Post, path, Some(token), Some(body))
                    .unwrap()
                    .status
            })
            .collect::<Vec<u16>>()
    })
    .await
    .unwrap();
    assert!(count > 0);
    assert!(
        statuses.iter().all(|s| *s == 200),
        "seed {seed}: replay refused"
    );
    assert_eq!(
        server_items(&server).await,
        before,
        "seed {seed}: replay changed the server"
    );
    server.cleanup().await;
}
