//! NordPass import on synthetic exports built from the column names of
//! public migration guides. Real-export validation is pending (AUDIT D-2).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use lk_import::{ImportError, Issue, IssueKind, Source, parse};
use lk_vault::{FieldKind, ItemContent, ItemData, ItemKind};

const NOW: u64 = 1_764_000_000;

const HEADER: &str = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields";

fn row(fields: &[(&str, &str)]) -> String {
    let columns: Vec<&str> = HEADER.split(',').collect();
    columns
        .iter()
        .map(|c| {
            let v = fields.iter().find(|(k, _)| k == c).map_or("", |(_, v)| *v);
            if v.contains([',', '"', '\n']) {
                format!("\"{}\"", v.replace('"', "\"\""))
            } else {
                v.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn export(rows: &[String]) -> String {
    let mut text = String::from(HEADER);
    for r in rows {
        text.push_str("\r\n");
        text.push_str(r);
    }
    text.push_str("\r\n");
    text
}

fn custom(item: &ItemData, name: &str) -> Option<(String, FieldKind)> {
    item.custom_fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| (f.value.expose().to_owned(), f.kind))
}

#[test]
fn every_entry_type() {
    let text = export(&[
        row(&[
            ("name", "Forum"),
            ("url", "https://forum.example.org/login"),
            (
                "additional_urls",
                "https://m.forum.example.org\nhttps://forum.example.org/login",
            ),
            ("username", "alice"),
            ("password", "pa,ss\"word"),
            ("note", "first line\nsecond line"),
            ("folder", "Social"),
            ("type", "password"),
        ]),
        row(&[
            ("name", "Visa"),
            ("cardholdername", "Alice Martin"),
            ("cardnumber", "4111 1111 1111 1111"),
            ("cvc", "123"),
            ("pin", "0000"),
            ("expirydate", "09/27"),
            ("zipcode", "75001"),
            ("folder", "Finance"),
            ("type", "credit_card"),
        ]),
        row(&[
            ("name", "Me"),
            ("full_name", "Alice Marie Martin"),
            ("phone_number", "+33 1 23 45 67 89"),
            ("email", "alice@example.org"),
            ("address1", "1 rue de Rivoli"),
            ("city", "Paris"),
            ("zipcode", "75001"),
            ("country", "fr"),
            ("type", "identity"),
        ]),
        row(&[
            ("name", "Wi-Fi"),
            ("note", "network: home\nkey: 1234"),
            ("type", "note"),
        ]),
        row(&[("name", "Social"), ("type", "folder")]),
    ]);
    let parsed = parse(Source::NordPass, text.as_bytes(), NOW).unwrap();
    assert_eq!(parsed.source, Source::NordPass);
    let kinds: Vec<ItemKind> = parsed.candidates.iter().map(|c| c.item.kind()).collect();
    assert_eq!(
        kinds,
        [
            ItemKind::Login,
            ItemKind::PaymentCard,
            ItemKind::Identity,
            ItemKind::SecureNote
        ]
    );
    assert_eq!(
        parsed.issues,
        // Multi-line fields: the login spans lines 2–4, the note 7–8.
        vec![Issue {
            line: 9,
            kind: IssueKind::FolderRow
        }]
    );
    assert!(parsed.ignored_columns.is_empty());

    let login = &parsed.candidates[0];
    assert_eq!(login.line, 2);
    assert_eq!(login.item.title, "Forum");
    assert_eq!(login.item.folder.as_deref(), Some("Social"));
    assert_eq!(
        login.item.notes.as_ref().unwrap().expose(),
        "first line\nsecond line"
    );
    assert_eq!(login.item.created_at, NOW);
    let ItemContent::Login(l) = &login.item.content else {
        panic!()
    };
    assert_eq!(l.username.as_deref(), Some("alice"));
    assert_eq!(l.password.as_ref().unwrap().expose(), "pa,ss\"word");
    // The duplicate of the main URL is not repeated.
    assert_eq!(
        l.urls,
        [
            "https://forum.example.org/login",
            "https://m.forum.example.org/"
        ]
    );

    let card = &parsed.candidates[1];
    assert_eq!(card.line, 5);
    let ItemContent::PaymentCard(c) = &card.item.content else {
        panic!()
    };
    assert_eq!(c.number.as_ref().unwrap().expose(), "4111111111111111");
    assert_eq!((c.expiry_month, c.expiry_year), (Some(9), Some(2027)));
    assert_eq!(c.security_code.as_ref().unwrap().expose(), "123");
    assert_eq!(c.pin.as_ref().unwrap().expose(), "0000");
    assert_eq!(
        c.billing_address.as_ref().unwrap().postal_code.as_deref(),
        Some("75001")
    );
    assert_eq!(c.cardholder_name.as_deref(), Some("Alice Martin"));

    let ItemContent::Identity(i) = &parsed.candidates[2].item.content else {
        panic!()
    };
    assert_eq!(i.first_name.as_deref(), Some("Alice Marie"));
    assert_eq!(i.last_name.as_deref(), Some("Martin"));
    assert_eq!(i.email.as_deref(), Some("alice@example.org"));
    let address = i.address.as_ref().unwrap();
    assert_eq!(address.country.as_deref(), Some("FR"));
    assert_eq!(address.city.as_deref(), Some("Paris"));

    let note = &parsed.candidates[3].item;
    assert_eq!(
        note.notes.as_ref().unwrap().expose(),
        "network: home\nkey: 1234"
    );
}

#[test]
fn values_the_vault_refuses_are_kept_as_custom_fields() {
    let text = export(&[
        row(&[
            ("name", "Router"),
            ("url", "ftp://192.168.1.1"),
            ("password", "admin"),
            ("type", "password"),
        ]),
        row(&[
            ("name", "Store card"),
            ("cardnumber", "12-34"),
            ("cvc", "12"),
            ("expirydate", "soon"),
            ("type", "credit_card"),
        ]),
        row(&[
            ("name", "Home"),
            ("full_name", "Alice"),
            ("country", "France"),
            ("type", "identity"),
        ]),
        row(&[
            ("name", "Extra"),
            ("password", "x"),
            ("custom_fields", "PIN: 1234"),
            ("type", "password"),
        ]),
    ]);
    let parsed = parse(Source::NordPass, text.as_bytes(), NOW).unwrap();
    assert_eq!(parsed.candidates.len(), 4);
    let router = &parsed.candidates[0].item;
    let ItemContent::Login(l) = &router.content else {
        panic!()
    };
    assert!(l.urls.is_empty());
    assert_eq!(
        custom(router, "URL"),
        Some(("ftp://192.168.1.1".to_owned(), FieldKind::Url))
    );
    let card = &parsed.candidates[1].item;
    assert_eq!(
        custom(card, "Card number"),
        Some(("12-34".to_owned(), FieldKind::Hidden))
    );
    assert_eq!(
        custom(card, "Security code"),
        Some(("12".to_owned(), FieldKind::Hidden))
    );
    assert_eq!(
        custom(card, "Expiry date"),
        Some(("soon".to_owned(), FieldKind::Text))
    );
    let identity = &parsed.candidates[2].item;
    assert_eq!(
        custom(identity, "Country"),
        Some(("France".to_owned(), FieldKind::Text))
    );
    let ItemContent::Identity(i) = &identity.content else {
        panic!()
    };
    assert_eq!(i.first_name.as_deref(), Some("Alice"));
    assert_eq!(i.last_name, None);
    assert_eq!(
        custom(&parsed.candidates[3].item, "NordPass custom fields"),
        Some(("PIN: 1234".to_owned(), FieldKind::Hidden))
    );
    let warnings: Vec<(usize, IssueKind)> =
        parsed.issues.iter().map(|i| (i.line, i.kind)).collect();
    assert_eq!(
        warnings,
        [
            (2, IssueKind::KeptAsCustomField { field: "url" }),
            (
                3,
                IssueKind::KeptAsCustomField {
                    field: "card number"
                }
            ),
            (
                3,
                IssueKind::KeptAsCustomField {
                    field: "security code"
                }
            ),
            (
                3,
                IssueKind::KeptAsCustomField {
                    field: "expiry date"
                }
            ),
            (4, IssueKind::KeptAsCustomField { field: "country" }),
            (
                5,
                IssueKind::KeptAsCustomField {
                    field: "custom_fields"
                }
            ),
        ]
    );
    assert!(parsed.issues.iter().all(|i| !i.kind.is_error()));
}

#[test]
fn rows_that_cannot_be_imported_are_reported() {
    let long_note = "n".repeat(64 * 1024 + 1);
    let mut text = export(&[
        row(&[("name", "Passkey"), ("type", "passkey")]),
        row(&[("folder", "Lonely")]),
        row(&[("name", "Huge"), ("note", &long_note), ("type", "note")]),
        row(&[("name", "Fine"), ("type", "note")]),
    ]);
    // A row with more fields than the header.
    text.push_str(&format!("{},extra\r\n", row(&[("name", "Shifted")])));
    let parsed = parse(Source::NordPass, text.as_bytes(), NOW).unwrap();
    assert_eq!(parsed.candidates.len(), 1);
    assert_eq!(parsed.candidates[0].item.title, "Fine");
    let issues: Vec<(usize, IssueKind)> = parsed.issues.iter().map(|i| (i.line, i.kind)).collect();
    assert_eq!(
        issues,
        [
            (2, IssueKind::UnknownType),
            (3, IssueKind::EmptyEntry),
            (4, IssueKind::InvalidEntry { field: "notes" }),
            (6, IssueKind::ColumnCount),
        ]
    );
    assert!(parsed.issues.iter().all(|i| i.kind.is_error()));
    // Reports carry codes, never values.
    let json = serde_json::to_string(&parsed.issues).unwrap();
    assert!(!json.contains("Lonely") && !json.contains("Passkey"));
    assert!(json.contains("\"code\":\"invalid_entry\",\"field\":\"notes\""));
}

#[test]
fn types_are_inferred_without_a_type_column() {
    let text = "Name,URL,Username,Password,Note,Group,CardNumber,ExpiryDate,Full Name,Email,Favicon\n\
        Bank,bank.example.com,alice,s3cret,,Finance,,,,,x\n\
        Card,,,,,,4111111111111111,2030-01,,,\n\
        Me,,,,,,,,Alice Martin,alice@example.org,\n\
        Only e-mail,,,,,,,,,bob@example.org,\n\
        Memo,,,,remember,,,,,,\n\
        ,https://untitled.example.com,carol,pw,,,,,,,\n";
    let parsed = parse(Source::NordPass, text.as_bytes(), NOW).unwrap();
    let kinds: Vec<(String, ItemKind)> = parsed
        .candidates
        .iter()
        .map(|c| (c.item.title.clone(), c.item.kind()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("Bank".to_owned(), ItemKind::Login),
            ("Card".to_owned(), ItemKind::PaymentCard),
            ("Me".to_owned(), ItemKind::Identity),
            ("Only e-mail".to_owned(), ItemKind::Identity),
            ("Memo".to_owned(), ItemKind::SecureNote),
            // No name: the host of the URL becomes the title.
            ("untitled.example.com".to_owned(), ItemKind::Login),
        ]
    );
    assert_eq!(parsed.candidates[0].item.folder.as_deref(), Some("Finance"));
    let ItemContent::Login(l) = &parsed.candidates[0].item.content else {
        panic!()
    };
    assert_eq!(l.urls, ["https://bank.example.com/"]);
    assert_eq!(parsed.ignored_columns, ["Favicon"]);
}

#[test]
fn a_login_with_an_email_column() {
    let text = "name,username,password,email\nA,,pw,a@example.org\nB,bob,pw,b@example.org\n";
    let parsed = parse(Source::NordPass, text.as_bytes(), NOW).unwrap();
    let ItemContent::Login(a) = &parsed.candidates[0].item.content else {
        panic!()
    };
    assert_eq!(a.username.as_deref(), Some("a@example.org"));
    let b = &parsed.candidates[1].item;
    let ItemContent::Login(bl) = &b.content else {
        panic!()
    };
    assert_eq!(bl.username.as_deref(), Some("bob"));
    assert_eq!(
        custom(b, "E-mail"),
        Some(("b@example.org".to_owned(), FieldKind::Email))
    );
}

#[test]
fn files_that_are_not_nordpass_exports() {
    assert_eq!(
        parse(Source::NordPass, b"title_missing,url\nx,y\n", NOW).unwrap_err(),
        ImportError::MissingColumns(vec!["name"])
    );
    assert_eq!(
        parse(Source::NordPass, b"", NOW).unwrap_err(),
        ImportError::Empty
    );
    assert_eq!(
        parse(Source::NordPass, b"name,url\n", NOW).unwrap_err(),
        ImportError::Empty
    );
    assert_eq!(
        parse(Source::NordPass, b"name\n\xff\xfe\n", NOW).unwrap_err(),
        ImportError::NotText
    );
    assert!(matches!(
        parse(Source::NordPass, b"name,note\nx,\"open", NOW).unwrap_err(),
        ImportError::Csv(_)
    ));
    let huge = vec![b'a'; lk_import::MAX_FILE_BYTES + 1];
    assert_eq!(
        parse(Source::NordPass, &huge, NOW).unwrap_err(),
        ImportError::TooLarge
    );
    // A byte-order mark is accepted.
    let bom = "\u{feff}name,note\nMemo,text\n";
    assert_eq!(
        parse(Source::NordPass, bom.as_bytes(), NOW)
            .unwrap()
            .candidates
            .len(),
        1
    );
}

#[test]
fn reading_a_file() {
    let dir = std::env::temp_dir().join(format!("lk-import-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("export.csv");
    std::fs::write(&path, "name,note\nMemo,text\n").unwrap();
    let bytes = lk_import::read_file(&path).unwrap();
    assert_eq!(bytes.as_slice(), b"name,note\nMemo,text\n");
    assert!(lk_import::read_file(&dir.join("missing.csv")).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
