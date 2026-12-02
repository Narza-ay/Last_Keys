//! A synchronization waiting for a slow server never blocks the other
//! commands.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lk_client::Platform;

use crate::clipboard::MemoryClipboard;
use crate::core::{DesktopCore, Paths};

const PASSWORD: &str = "correct horse battery staple";
/// How long the fake server takes to answer.
const SERVER_DELAY: Duration = Duration::from_millis(1500);

/// A server that answers every request with 503, after a delay.
fn slow_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            std::thread::spawn(move || {
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf);
                std::thread::sleep(SERVER_DELAY);
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
            });
        }
    });
    url
}

#[test]
fn other_commands_run_while_a_synchronization_waits() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::in_dir(dir.path());
    let vault_path = paths.vault.clone();
    let mut core = DesktopCore::new(
        paths,
        Platform::Linux,
        Box::new(MemoryClipboard::default()),
        Instant::now(),
    );
    core.create_vault(PASSWORD, PASSWORD, "Laptop", Instant::now())
        .unwrap();
    // Bound to a server that takes a while to answer.
    lk_store::Store::open(&vault_path)
        .unwrap()
        .set_remote(&slow_server(), "user@example.com")
        .unwrap();
    let shared = Arc::new(Mutex::new(core));

    let syncing = Arc::clone(&shared);
    let started = Instant::now();
    let sync = std::thread::spawn(move || super::sync(&syncing, false));
    std::thread::sleep(Duration::from_millis(300));

    // While the request is in flight, the vault answers at once.
    let t = Instant::now();
    let items = shared.lock().unwrap().list_items("").unwrap();
    assert!(items.is_empty());
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "list_items waited {:?}",
        t.elapsed()
    );
    // So does locking; the synchronization then ends with the server's
    // error (its login never got a session).
    shared.lock().unwrap().lock();
    let result = sync.join().unwrap();
    assert!(started.elapsed() >= SERVER_DELAY);
    let err = result.unwrap_err();
    assert!(err.kind == "server" || err.kind == "locked", "{err:?}");
    // Once locked, nothing can be prepared.
    assert_eq!(super::sync(&shared, false).unwrap_err().kind, "locked");
    assert_eq!(super::devices(&shared).unwrap_err().kind, "locked");
}
