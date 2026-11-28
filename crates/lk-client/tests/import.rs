//! Import preview, duplicate detection and saving (spec IMP-1).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use lk_client::{
    EntryStatus, Field, ImportOptions, ItemDraft, ItemId, ItemKind, MasterPassword, Match,
    Platform, Source, Vault,
};
use serde_json::json;

const NOW: u64 = 1_764_000_000;

struct Fixture {
    _dir: tempfile::TempDir,
    vault: Vault,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let created = Vault::create(
        &dir.path().join("vault.lkvault"),
        &MasterPassword::new("correct horse battery staple").unwrap(),
        "Laptop",
        Platform::Linux,
        NOW,
    )
    .unwrap();
    Fixture {
        _dir: dir,
        vault: created.vault,
    }
}

fn add_login(vault: &mut Vault, title: &str, username: &str, password: &str, url: &str) -> ItemId {
    let draft: ItemDraft = serde_json::from_value(json!({
        "title": title,
        "content": {
            "type": "login",
            "username": username,
            "password": {"op": "set", "value": password},
            "urls": [url],
        }
    }))
    .unwrap();
    vault.create_from_draft(draft, NOW).unwrap()
}

const EXPORT: &str = "name,url,username,password,note,folder,cardnumber,cvc,expirydate,type\n\
Forum,https://forum.example.org,alice,pw-forum,,Social,,,,password\n\
Bank,https://bank.example.com,alice,pw-new,,Finance,,,,password\n\
Mail,https://mail.example.net,alice,pw-mail,,,,,,password\n\
Mail,https://mail.example.net,alice,pw-mail,,,,,,password\n\
Mail (old),https://mail.example.net,alice,pw-older,,,,,,password\n\
Visa,,,,,Finance,4111111111111111,123,09/27,credit_card\n\
Wi-Fi,,,,home network key,,,,,note\n\
,,,,,,,,,passkey\n";

fn parsed() -> lk_client::Parsed {
    lk_import::parse(Source::NordPass, EXPORT.as_bytes(), NOW).unwrap()
}

#[test]
fn preview_compares_with_the_vault_and_the_file() {
    let mut f = fixture();
    // Same content as line 2 (also a favorite with a password history).
    let forum = add_login(
        &mut f.vault,
        "Forum",
        "alice",
        "pw-forum",
        "https://forum.example.org",
    );
    f.vault
        .update_item(&forum, NOW, |d| {
            d.favorite = true;
            d.folder = Some("Social".to_owned());
            Ok(())
        })
        .unwrap();
    // Same site and username as line 3, another password.
    let bank = add_login(
        &mut f.vault,
        "My bank",
        "Alice",
        "pw-old",
        "https://www.bank.example.com/login",
    );
    let _ = bank;
    let preview = f.vault.import_preview(&parsed()).unwrap();

    let statuses: Vec<(usize, &str, EntryStatus)> = preview
        .entries
        .iter()
        .map(|e| (e.line, e.title.as_str(), e.status))
        .collect();
    assert_eq!(
        statuses,
        [
            (2, "Forum", EntryStatus::Duplicate),
            (3, "Bank", EntryStatus::New),
            (4, "Mail", EntryStatus::New),
            (5, "Mail", EntryStatus::Duplicate),
            (6, "Mail (old)", EntryStatus::Similar),
            (7, "Visa", EntryStatus::New),
            (8, "Wi-Fi", EntryStatus::New),
        ]
    );
    // "www.bank.example.com" and "bank.example.com" are different hosts:
    // only the exact host makes entries similar.
    assert_eq!(preview.entries[1].matched, None);
    assert_eq!(
        preview.entries[0].matched,
        Some(Match::Vault {
            id: forum,
            title: "Forum".to_owned()
        })
    );
    assert_eq!(preview.entries[3].matched, Some(Match::File { line: 4 }));
    assert_eq!(preview.entries[4].matched, Some(Match::File { line: 4 }));
    assert_eq!(preview.entries[5].kind, ItemKind::PaymentCard);
    assert_eq!(preview.entries[5].subtitle.as_deref(), Some("•••• 1111"));
    assert_eq!(preview.entries[0].subtitle.as_deref(), Some("alice"));
    assert_eq!(preview.folders, ["Finance", "Social"]);
    assert_eq!(preview.counts.new, 4);
    assert_eq!(preview.counts.duplicates, 2);
    assert_eq!(preview.counts.similar, 1);
    assert_eq!(preview.counts.failed, 1);
    // The preview never contains secrets.
    let text = serde_json::to_string(&preview).unwrap();
    for secret in [
        "pw-forum",
        "pw-new",
        "pw-mail",
        "4111111111111111",
        "123",
        "home network key",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
    assert!(text.contains("\"status\":\"duplicate\""));
    assert!(text.contains("\"match\":{\"in\":\"file\",\"line\":4}"));
}

#[test]
fn similar_logins_by_host_and_username() {
    let mut f = fixture();
    let existing = add_login(
        &mut f.vault,
        "Bank",
        "Alice",
        "pw-old",
        "https://bank.example.com/login",
    );
    let preview = f.vault.import_preview(&parsed()).unwrap();
    assert_eq!(preview.entries[1].status, EntryStatus::Similar);
    assert_eq!(
        preview.entries[1].matched,
        Some(Match::Vault {
            id: existing,
            title: "Bank".to_owned()
        })
    );
}

#[test]
fn import_saves_new_entries_and_never_duplicates() {
    let mut f = fixture();
    let report = f
        .vault
        .import_items(parsed(), ImportOptions::default(), NOW + 5)
        .unwrap();
    // Lines 2, 3, 4, 7, 8; line 5 is a duplicate of line 4, line 6 similar.
    assert_eq!(report.imported.logins, 3);
    assert_eq!(report.imported.cards, 1);
    assert_eq!(report.imported.notes, 1);
    assert_eq!(report.imported.total(), 5);
    assert_eq!(report.skipped_duplicates, 1);
    assert_eq!(report.skipped_similar, 1);
    assert_eq!(report.failed, 1);

    let items = f.vault.items("").unwrap();
    assert_eq!(items.len(), 5);
    let forum = items.iter().find(|i| i.title == "Forum").unwrap();
    assert_eq!(forum.folder.as_deref(), Some("Social"));
    assert_eq!(forum.updated_at, NOW + 5);
    assert_eq!(
        *f.vault
            .field_value(&forum.id, Field::Password, NOW)
            .unwrap(),
        "pw-forum"
    );
    let card = items
        .iter()
        .find(|i| i.kind == ItemKind::PaymentCard)
        .unwrap();
    assert_eq!(card.folder.as_deref(), Some("Finance"));

    // Importing the same file again adds nothing.
    let again = f
        .vault
        .import_items(parsed(), ImportOptions::default(), NOW + 9)
        .unwrap();
    assert_eq!(again.imported.total(), 0);
    assert_eq!(again.skipped_duplicates, 6);
    assert_eq!(again.skipped_similar, 1);
    assert_eq!(f.vault.items("").unwrap().len(), 5);
    // Asking for similar entries adds the one left out, once.
    let similar = f
        .vault
        .import_items(
            parsed(),
            ImportOptions {
                include_similar: true,
            },
            NOW + 10,
        )
        .unwrap();
    assert_eq!(similar.imported.total(), 1);
    let last = f
        .vault
        .import_items(
            parsed(),
            ImportOptions {
                include_similar: true,
            },
            NOW + 11,
        )
        .unwrap();
    assert_eq!(last.imported.total(), 0);
    assert_eq!(last.skipped_duplicates, 7);
    assert_eq!(f.vault.items("").unwrap().len(), 6);
}

#[test]
fn similar_entries_are_imported_on_request() {
    let mut f = fixture();
    let report = f
        .vault
        .import_items(
            parsed(),
            ImportOptions {
                include_similar: true,
            },
            NOW,
        )
        .unwrap();
    assert_eq!(report.imported.logins, 4);
    assert_eq!(report.skipped_similar, 0);
    let titles: Vec<String> = f
        .vault
        .items("mail")
        .unwrap()
        .into_iter()
        .map(|i| i.title)
        .collect();
    assert_eq!(titles, ["Mail", "Mail (old)"]);
}

#[test]
fn cards_and_notes_similarity() {
    let mut f = fixture();
    let card: ItemDraft = serde_json::from_value(json!({
        "title": "Old card name",
        "content": {"type": "payment_card", "number": {"op": "set", "value": "4111111111111111"}}
    }))
    .unwrap();
    f.vault.create_from_draft(card, NOW).unwrap();
    let note: ItemDraft = serde_json::from_value(json!({
        "title": "wi-fi",
        "notes": {"op": "set", "value": "other text"},
        "content": {"type": "secure_note"}
    }))
    .unwrap();
    f.vault.create_from_draft(note, NOW).unwrap();
    let preview = f.vault.import_preview(&parsed()).unwrap();
    assert_eq!(preview.entries[5].status, EntryStatus::Similar);
    assert_eq!(preview.entries[6].status, EntryStatus::Similar);
}
