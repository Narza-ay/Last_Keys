//! Crash safety (criterion V-S2): a writer process is killed at random
//! points while it changes the store, many times over. After every kill
//! the store must open, pass SQLite's integrity check, and hold exactly a
//! prefix of the planned changes: each change wholly applied (item state
//! and queued change together) or not at all, in order.
//!
//! Killing the process exercises crashes of the application, not power
//! loss: committed transactions are synced to disk (`synchronous = FULL`),
//! which only a real power cut could check.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // Counters of a bounded test.
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use lk_core::{DeviceIdentity, EncryptedItem, ItemId, Platform, create_account};
use lk_crypto::{KdfParams, MasterPassword};
use lk_store::{ChangeKind, Store};
use serde::{Deserialize, Serialize};

const NOW: u64 = 1_764_000_000;
/// Planned changes (the writer stops when they are all applied).
const PLAN: usize = 20_000;
/// Items the plan cycles over.
const ITEMS: usize = 6;
/// Kills.
const ROUNDS: usize = 40;

/// One planned change: an upsert of `item`, or the deletion of `item_id`.
#[derive(Clone, Serialize, Deserialize)]
struct Op {
    item_id: ItemId,
    item: Option<EncryptedItem>,
}

/// Small deterministic generator for the kill delays.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n
    }
}

/// Creates the store and the plan of changes.
fn prepare(dir: &Path) -> Vec<Op> {
    let account = create_account(
        &MasterPassword::new("master pw").unwrap(),
        KdfParams::recommended(),
    )
    .unwrap();
    let device = DeviceIdentity::generate().unwrap();
    let info = device.public_info("Writer", Platform::Cli, NOW).unwrap();
    let cert = account.keys.certify_device(info, NOW).unwrap();
    let sealed = account.keys.seal_device_identity(&device).unwrap();
    let mut store = Store::create(
        &dir.join("vault.lkvault"),
        &account.bundle,
        &sealed,
        Some(&cert),
        NOW,
    )
    .unwrap();
    let (vault, wrapped) = account.keys.create_vault().unwrap();
    store.put_wrapped_vault_key(&wrapped).unwrap();

    let mut current: Vec<Option<EncryptedItem>> = vec![None; ITEMS];
    let mut ids: Vec<Option<ItemId>> = vec![None; ITEMS];
    let mut plan = Vec::with_capacity(PLAN);
    for i in 0..PLAN {
        let slot = i % ITEMS;
        let plaintext = format!("change {i}").into_bytes();
        let op = match (&current[slot], i % 9 == 8) {
            // Delete a live item now and then.
            (Some(_), true) => {
                current[slot] = None;
                Op {
                    item_id: ids[slot].unwrap(),
                    item: None,
                }
            }
            _ => {
                let item = match ids[slot] {
                    // Revive or update: same identifier and item key.
                    Some(_) => vault
                        .update_item(
                            current[slot]
                                .as_ref()
                                .or(plan_last(&plan, ids[slot]))
                                .unwrap(),
                            &plaintext,
                        )
                        .unwrap(),
                    None => vault.create_item(&plaintext).unwrap(),
                };
                ids[slot] = Some(item.item_id);
                current[slot] = Some(item.clone());
                Op {
                    item_id: item.item_id,
                    item: Some(item),
                }
            }
        };
        plan.push(op);
    }
    std::fs::write(dir.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
    plan
}

/// The last upserted version of an item in the plan (to revive a deleted
/// item with its own key).
fn plan_last(plan: &[Op], id: Option<ItemId>) -> Option<&EncryptedItem> {
    plan.iter()
        .rev()
        .filter(|op| Some(op.item_id) == id)
        .find_map(|op| op.item.as_ref())
}

/// Runs only as the child process started by the test below: applies the
/// plan from where the store stands, until it is killed.
#[test]
#[ignore = "started (and killed) by killing_the_writer_never_corrupts_the_store"]
fn crash_writer() {
    let Ok(dir) = std::env::var("LK_CRASH_DIR") else {
        return;
    };
    let dir = Path::new(&dir);
    let plan: Vec<Op> =
        serde_json::from_slice(&std::fs::read(dir.join("plan.json")).unwrap()).unwrap();
    let mut store = Store::open(&dir.join("vault.lkvault")).unwrap();
    let done = store.pending_changes().unwrap().len();
    for (i, op) in plan.iter().enumerate().skip(done) {
        let now = NOW + u64::try_from(i).unwrap();
        match &op.item {
            Some(item) => {
                store.upsert_item(item, now).unwrap();
            }
            None => store.delete_item(&op.item_id, now).unwrap(),
        }
    }
}

/// Checks the store after a kill; returns how many changes it holds.
fn check(dir: &Path, plan: &[Op]) -> usize {
    let path = dir.join("vault.lkvault");
    let integrity: String = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let store = Store::open(&path).unwrap();
    let queue = store.pending_changes().unwrap();
    let done = queue.len();
    assert!(done <= plan.len());
    // The queue is exactly the first `done` changes, in order, with the
    // revisions they produced.
    let mut revisions: BTreeMap<ItemId, u64> = BTreeMap::new();
    let mut state: BTreeMap<ItemId, Option<&EncryptedItem>> = BTreeMap::new();
    for (change, op) in queue.iter().zip(plan) {
        let revision = revisions.entry(op.item_id).or_default();
        *revision += 1;
        assert_eq!(change.item_id, op.item_id);
        assert_eq!(change.revision, *revision);
        let kind = if op.item.is_some() {
            ChangeKind::Upsert
        } else {
            ChangeKind::Delete
        };
        assert_eq!(change.kind, kind);
        state.insert(op.item_id, op.item.as_ref());
    }
    // Every item is in the state its last change left it in.
    for (id, expected) in &state {
        let local = store.local_item(id).unwrap().unwrap();
        assert_eq!(
            local.item.as_ref(),
            *expected,
            "item {id} after {done} changes"
        );
        if let Some(item) = expected {
            assert_eq!(store.item(id).unwrap().unwrap().revision, revisions[id]);
            assert_eq!(item.item_id, *id);
        }
    }
    done
}

#[test]
fn killing_the_writer_never_corrupts_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let plan = prepare(dir.path());
    let exe = std::env::current_exe().unwrap();
    let mut rng = Rng(0x5EED_0002);
    let mut done = 0;
    let mut killed = 0;
    let mut killed_after_writes = 0;
    for round in 0..ROUNDS {
        let mut child = Command::new(&exe)
            .args(["crash_writer", "--exact", "--ignored", "--test-threads=1"])
            .env("LK_CRASH_DIR", dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Every fifth round, kill while the writer starts and opens the
        // store; otherwise once it has written a random number of changes
        // (whatever the speed of the machine and its disk).
        let writes = if round % 5 == 0 {
            std::thread::sleep(Duration::from_millis(rng.below(30)));
            0
        } else {
            let target = done + 1 + usize::try_from(rng.below(200)).unwrap();
            wait_for_changes(dir.path(), target.min(plan.len()), &mut child);
            target
        };
        if child.try_wait().unwrap().is_none() {
            child.kill().unwrap();
            killed += 1;
            if writes > 0 {
                killed_after_writes += 1;
            }
        }
        child.wait().unwrap();
        let now = check(dir.path(), &plan);
        assert!(
            now >= done,
            "round {round}: changes went missing ({done} → {now})"
        );
        done = now;
        if done == plan.len() {
            break;
        }
    }
    assert!(
        killed >= ROUNDS * 3 / 4,
        "the writer was rarely killed ({killed})"
    );
    assert!(
        killed_after_writes >= ROUNDS / 2,
        "the writer was rarely killed in the middle of its writes ({killed_after_writes})"
    );
    assert!(done > 0, "the writer never wrote");
}

/// Waits until the store holds `target` changes, the writer stops, or a
/// minute passes. Reads through its own connection (WAL readers do not
/// block the writer).
fn wait_for_changes(dir: &Path, target: usize, child: &mut std::process::Child) {
    let path = dir.join("vault.lkvault");
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        let count: Option<i64> = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .and_then(|c| c.query_row("SELECT count(*) FROM pending_changes", [], |r| r.get(0)))
        .ok();
        if count.and_then(|c| usize::try_from(c).ok()) >= Some(target) {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
