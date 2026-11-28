//! NordPass CSV exports.
//!
//! **Provisional mapping.** NordPass does not publish its export schema;
//! the column names below come from public third-party migration guides,
//! which disagree on some names (`folder` / `group`). Every known variant is
//! accepted, unknown columns are reported by name, and the mapping must be
//! confirmed against a real export containing fake entries of every type
//! (AUDIT D-2) before compatibility is claimed.
//!
//! Each row is one entry. Its type comes from a `type` column when there is
//! one, otherwise from the columns it fills (card fields → payment card;
//! identity fields → identity; username, password or URL → login; else a
//! secure note). A value that the vault does not accept in its field (a
//! malformed URL, card number, expiry date, country…) is kept in a custom
//! field of the entry and reported: nothing is silently dropped.

use lk_vault::{
    Address, CustomField, FieldKind, Identity, ItemContent, ItemData, Login, PaymentCard,
    SecretString, SecureNote, normalize_totp, normalize_url,
};

use crate::csv::{self, Record};
use crate::{Candidate, ImportError, Issue, IssueKind, MAX_ENTRIES, Parsed, Source, field_of};

/// Columns this importer understands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Column {
    Name,
    Url,
    AdditionalUrls,
    Username,
    Password,
    Totp,
    Note,
    Folder,
    Type,
    CardholderName,
    CardNumber,
    Cvc,
    Pin,
    ExpiryDate,
    ZipCode,
    FullName,
    Email,
    Phone,
    Address1,
    Address2,
    City,
    State,
    Country,
    CustomFields,
}

/// Header names (lower case, spaces and dashes as underscores) and the
/// column they designate. Variants seen in public guides are all listed.
const ALIASES: &[(&str, Column)] = &[
    ("name", Column::Name),
    ("title", Column::Name),
    ("url", Column::Url),
    ("website", Column::Url),
    ("additional_urls", Column::AdditionalUrls),
    ("additionalurls", Column::AdditionalUrls),
    ("username", Column::Username),
    ("login", Column::Username),
    ("password", Column::Password),
    ("totp", Column::Totp),
    ("otp", Column::Totp),
    ("note", Column::Note),
    ("notes", Column::Note),
    ("folder", Column::Folder),
    ("group", Column::Folder),
    ("type", Column::Type),
    ("cardholdername", Column::CardholderName),
    ("cardholder_name", Column::CardholderName),
    ("cardnumber", Column::CardNumber),
    ("card_number", Column::CardNumber),
    ("cvc", Column::Cvc),
    ("cvv", Column::Cvc),
    ("pin", Column::Pin),
    ("expirydate", Column::ExpiryDate),
    ("expiry_date", Column::ExpiryDate),
    ("zipcode", Column::ZipCode),
    ("zip_code", Column::ZipCode),
    ("postal_code", Column::ZipCode),
    ("full_name", Column::FullName),
    ("fullname", Column::FullName),
    ("email", Column::Email),
    ("phone_number", Column::Phone),
    ("phone", Column::Phone),
    ("address1", Column::Address1),
    ("address_1", Column::Address1),
    ("address2", Column::Address2),
    ("address_2", Column::Address2),
    ("city", Column::City),
    ("state", Column::State),
    ("region", Column::State),
    ("country", Column::Country),
    ("custom_fields", Column::CustomFields),
];

fn column_of(header: &str) -> Option<Column> {
    let key: String = header
        .trim()
        .chars()
        .map(|c| {
            if c == ' ' || c == '-' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    ALIASES
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, c)| *c)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Login,
    Note,
    Card,
    Identity,
    Folder,
}

fn kind_from_type(value: &str) -> Option<Kind> {
    let v: String = value
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match v.as_str() {
        "password" | "login" => Some(Kind::Login),
        "note" | "securenote" => Some(Kind::Note),
        "creditcard" | "card" | "paymentcard" => Some(Kind::Card),
        "identity" | "personalinfo" | "personalinformation" => Some(Kind::Identity),
        "folder" => Some(Kind::Folder),
        _ => None,
    }
}

/// One row, with access to its fields by column.
struct Row<'a> {
    map: &'a [Option<Column>],
    record: &'a Record,
}

impl Row<'_> {
    /// The trimmed value of a column, if present and not empty.
    fn get(&self, column: Column) -> Option<&str> {
        self.map
            .iter()
            .zip(&self.record.fields)
            .find(|(c, _)| **c == Some(column))
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
    }

    fn any(&self, columns: &[Column]) -> bool {
        columns.iter().any(|c| self.get(*c).is_some())
    }
}

const CARD_COLUMNS: &[Column] = &[
    Column::CardNumber,
    Column::Cvc,
    Column::ExpiryDate,
    Column::CardholderName,
];
const IDENTITY_COLUMNS: &[Column] = &[
    Column::FullName,
    Column::Phone,
    Column::Address1,
    Column::Address2,
    Column::City,
    Column::State,
    Column::Country,
];
const LOGIN_COLUMNS: &[Column] = &[
    Column::Username,
    Column::Password,
    Column::Url,
    Column::AdditionalUrls,
    Column::Totp,
];

fn infer(row: &Row<'_>) -> Option<Kind> {
    if row.any(CARD_COLUMNS) {
        Some(Kind::Card)
    } else if row.any(IDENTITY_COLUMNS)
        || (row.get(Column::Email).is_some() && !row.any(LOGIN_COLUMNS))
    {
        Some(Kind::Identity)
    } else if row.any(LOGIN_COLUMNS) {
        Some(Kind::Login)
    } else if row.any(&[Column::Name, Column::Note]) {
        Some(Kind::Note)
    } else {
        None
    }
}

/// Collects the custom fields and warnings of one entry.
#[derive(Default)]
struct Extras {
    fields: Vec<CustomField>,
    warnings: Vec<IssueKind>,
}

impl Extras {
    fn keep(&mut self, original: &'static str, label: &str, value: &str, kind: FieldKind) {
        self.fields.push(CustomField {
            name: label.to_owned(),
            value: SecretString::new(value),
            kind,
        });
        self.warnings
            .push(IssueKind::KeptAsCustomField { field: original });
    }
}

/// The value without spaces and dashes, allocated once (no partial copy
/// of a card number is left behind by a reallocation).
fn digits(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    out.extend(value.chars().filter(|c| !matches!(c, ' ' | '-')));
    out
}

fn all_digits(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

/// `MM/YY`, `MM/YYYY`, `MM-YY`, `MM-YYYY`, `YYYY-MM`, `YYYY/MM`.
fn parse_expiry(value: &str) -> Option<(u8, u16)> {
    let parts: Vec<&str> = value.split(['/', '-', '.']).map(str::trim).collect();
    let [a, b] = parts.as_slice() else {
        return None;
    };
    let (month, year) = if a.len() == 4 { (*b, *a) } else { (*a, *b) };
    let month: u8 = month.parse().ok().filter(|m| (1..=12).contains(m))?;
    let year: u16 = match year.len() {
        2 => year.parse::<u16>().ok()?.checked_add(2000)?,
        4 => year.parse().ok()?,
        _ => return None,
    };
    (2000..=2100).contains(&year).then_some((month, year))
}

fn country_code(value: &str) -> Option<String> {
    (value.len() == 2 && value.chars().all(|c| c.is_ascii_alphabetic()))
        .then(|| value.to_ascii_uppercase())
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_owned)
}

fn split_urls(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(['\n', '\r', ',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn login(row: &Row<'_>, extras: &mut Extras) -> (ItemContent, Option<String>) {
    let mut urls = Vec::new();
    let candidates = row.get(Column::Url).into_iter().chain(
        row.get(Column::AdditionalUrls)
            .into_iter()
            .flat_map(split_urls),
    );
    for raw in candidates {
        match normalize_url(raw) {
            Ok(url) if !urls.contains(&url) => urls.push(url),
            Ok(_) => {}
            Err(_) => extras.keep("url", "URL", raw, FieldKind::Url),
        }
    }
    let totp = row
        .get(Column::Totp)
        .and_then(|raw| match normalize_totp(raw) {
            Ok(t) => Some(t),
            Err(_) => {
                extras.keep("totp", "TOTP", raw, FieldKind::Hidden);
                None
            }
        });
    let mut username = row.get(Column::Username).map(str::to_owned);
    if let Some(email) = row.get(Column::Email) {
        if username.is_none() {
            username = Some(email.to_owned());
        } else if username.as_deref() != Some(email) {
            extras.fields.push(CustomField {
                name: "E-mail".to_owned(),
                value: SecretString::new(email),
                kind: FieldKind::Email,
            });
        }
    }
    let fallback_title = urls
        .first()
        .and_then(|u| host_of(u))
        .or_else(|| username.clone());
    let content = ItemContent::Login(Login {
        username,
        password: row.get(Column::Password).map(SecretString::new),
        urls,
        totp,
        backup_codes: Vec::new(),
    });
    (content, fallback_title)
}

fn card(row: &Row<'_>, extras: &mut Extras) -> (ItemContent, Option<String>) {
    let number = row.get(Column::CardNumber).and_then(|raw| {
        let d = digits(raw);
        if all_digits(&d, 12, 19) {
            Some(SecretString::new(d))
        } else {
            extras.keep("card number", "Card number", raw, FieldKind::Hidden);
            None
        }
    });
    let security_code = row.get(Column::Cvc).and_then(|raw| {
        if all_digits(raw, 3, 4) {
            Some(SecretString::new(raw))
        } else {
            extras.keep("security code", "Security code", raw, FieldKind::Hidden);
            None
        }
    });
    let pin = row.get(Column::Pin).and_then(|raw| {
        if all_digits(raw, 4, 12) {
            Some(SecretString::new(raw))
        } else {
            extras.keep("PIN", "PIN", raw, FieldKind::Hidden);
            None
        }
    });
    let expiry = row.get(Column::ExpiryDate).and_then(|raw| {
        let parsed = parse_expiry(raw);
        if parsed.is_none() {
            extras.keep("expiry date", "Expiry date", raw, FieldKind::Text);
        }
        parsed
    });
    let postal_code = row.get(Column::ZipCode).map(str::to_owned);
    let cardholder_name = row.get(Column::CardholderName).map(str::to_owned);
    let fallback = cardholder_name.clone();
    let content = ItemContent::PaymentCard(PaymentCard {
        cardholder_name,
        number,
        expiry_month: expiry.map(|(m, _)| m),
        expiry_year: expiry.map(|(_, y)| y),
        security_code,
        pin,
        billing_address: postal_code.map(|p| Address {
            postal_code: Some(p),
            ..Address::default()
        }),
    });
    (content, fallback)
}

fn identity(row: &Row<'_>, extras: &mut Extras) -> (ItemContent, Option<String>) {
    let full_name = row.get(Column::FullName);
    // The export has one name field: everything before the last word is
    // taken as the first name(s), the last word as the last name.
    let (first_name, last_name) = match full_name.map(|n| n.rsplit_once(' ')) {
        Some(Some((first, last))) => (Some(first.trim().to_owned()), Some(last.trim().to_owned())),
        Some(None) => (full_name.map(str::to_owned), None),
        None => (None, None),
    };
    let country = row.get(Column::Country).and_then(|raw| {
        let code = country_code(raw);
        if code.is_none() {
            extras.keep("country", "Country", raw, FieldKind::Text);
        }
        code
    });
    let address = Address {
        line1: row.get(Column::Address1).map(str::to_owned),
        line2: row.get(Column::Address2).map(str::to_owned),
        city: row.get(Column::City).map(str::to_owned),
        postal_code: row.get(Column::ZipCode).map(str::to_owned),
        region: row.get(Column::State).map(str::to_owned),
        country,
    };
    let empty = Address::default();
    let fallback = full_name
        .map(str::to_owned)
        .or_else(|| row.get(Column::Email).map(str::to_owned));
    let content = ItemContent::Identity(Identity {
        first_name,
        last_name,
        email: row.get(Column::Email).map(str::to_owned),
        phone: row.get(Column::Phone).map(str::to_owned),
        address: (address != empty).then_some(address),
        ..Identity::default()
    });
    (content, fallback)
}

enum RowOutcome {
    Item(Box<ItemData>, Vec<IssueKind>),
    Skip(IssueKind),
}

fn convert(row: &Row<'_>, now: u64) -> RowOutcome {
    let explicit = row.get(Column::Type);
    let kind = match explicit {
        Some(t) => match kind_from_type(t) {
            Some(k) => Some(k),
            None => return RowOutcome::Skip(IssueKind::UnknownType),
        },
        None => infer(row),
    };
    let Some(kind) = kind else {
        return RowOutcome::Skip(IssueKind::EmptyEntry);
    };
    let mut extras = Extras::default();
    let (content, fallback) = match kind {
        Kind::Folder => return RowOutcome::Skip(IssueKind::FolderRow),
        Kind::Login => login(row, &mut extras),
        Kind::Card => card(row, &mut extras),
        Kind::Identity => identity(row, &mut extras),
        Kind::Note => (ItemContent::SecureNote(SecureNote {}), None),
    };
    if let Some(raw) = row.get(Column::CustomFields) {
        extras.keep(
            "custom_fields",
            "NordPass custom fields",
            raw,
            FieldKind::Hidden,
        );
    }
    let title = row
        .get(Column::Name)
        .map(str::to_owned)
        .or(fallback)
        .unwrap_or_else(|| "Untitled".to_owned());
    let item = ItemData {
        schema: lk_vault::ITEM_SCHEMA_VERSION,
        title,
        favorite: false,
        folder: row.get(Column::Folder).map(str::to_owned),
        tags: Vec::new(),
        notes: row.get(Column::Note).map(SecretString::new),
        custom_fields: extras.fields,
        created_at: now,
        updated_at: now,
        content,
        password_history: Vec::new(),
    };
    match item.validate() {
        Ok(()) => RowOutcome::Item(Box::new(item), extras.warnings),
        Err(e) => RowOutcome::Skip(IssueKind::InvalidEntry {
            field: field_of(&e),
        }),
    }
}

/// Reads a NordPass CSV export (text without byte-order mark).
///
/// # Errors
/// [`ImportError`] for a file that is not a NordPass export.
pub(crate) fn parse(text: &str, now: u64) -> Result<Parsed, ImportError> {
    let records = csv::read(text)?;
    let mut iter = records.iter();
    let header = iter.next().ok_or(ImportError::Empty)?;
    let map: Vec<Option<Column>> = header.fields.iter().map(|h| column_of(h)).collect();
    if !map.contains(&Some(Column::Name)) {
        return Err(ImportError::MissingColumns(vec!["name"]));
    }
    let ignored_columns = header
        .fields
        .iter()
        .zip(&map)
        .filter(|(_, c)| c.is_none())
        .map(|(h, _)| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    if records.len().saturating_sub(1) > MAX_ENTRIES {
        return Err(ImportError::TooManyEntries);
    }
    let mut candidates = Vec::new();
    let mut issues = Vec::new();
    for record in iter {
        if record.fields.len() > map.len() {
            issues.push(Issue {
                line: record.line,
                kind: IssueKind::ColumnCount,
            });
            continue;
        }
        let row = Row { map: &map, record };
        match convert(&row, now) {
            RowOutcome::Item(item, warnings) => {
                issues.extend(warnings.into_iter().map(|kind| Issue {
                    line: record.line,
                    kind,
                }));
                candidates.push(Candidate {
                    line: record.line,
                    item: *item,
                });
            }
            RowOutcome::Skip(kind) => issues.push(Issue {
                line: record.line,
                kind,
            }),
        }
    }
    if candidates.is_empty() && issues.is_empty() {
        return Err(ImportError::Empty);
    }
    Ok(Parsed {
        source: Source::NordPass,
        candidates,
        issues,
        ignored_columns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_aliases() {
        assert_eq!(column_of(" Name "), Some(Column::Name));
        assert_eq!(column_of("GROUP"), Some(Column::Folder));
        assert_eq!(column_of("Card Number"), Some(Column::CardNumber));
        assert_eq!(column_of("phone-number"), Some(Column::Phone));
        assert_eq!(column_of("favicon"), None);
    }

    #[test]
    fn expiry_formats() {
        assert_eq!(parse_expiry("09/27"), Some((9, 2027)));
        assert_eq!(parse_expiry("9/2031"), Some((9, 2031)));
        assert_eq!(parse_expiry("2030-12"), Some((12, 2030)));
        assert_eq!(parse_expiry("12.28"), Some((12, 2028)));
        for bad in [
            "13/27", "00/27", "09", "09/2", "09/27/01", "soon", "09/2101",
        ] {
            assert_eq!(parse_expiry(bad), None, "{bad}");
        }
    }

    #[test]
    fn types() {
        assert_eq!(kind_from_type("Password"), Some(Kind::Login));
        assert_eq!(kind_from_type("credit_card"), Some(Kind::Card));
        assert_eq!(kind_from_type("Secure Note"), Some(Kind::Note));
        assert_eq!(kind_from_type("personal_info"), Some(Kind::Identity));
        assert_eq!(kind_from_type("folder"), Some(Kind::Folder));
        assert_eq!(kind_from_type("passkey"), None);
    }
}
