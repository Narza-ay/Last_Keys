//! Import (spec IMP-1, ADR-0012): a preview without secrets, duplicate
//! detection against the vault and inside the file, then saving with a
//! report. Parsing is done by [`lk_import`]; items are encrypted as they are
//! saved, like any other item.

use std::collections::HashMap;

use lk_core::ItemId;
use lk_import::{Issue, Parsed, Source};
use lk_vault::{ItemContent, ItemData, ItemKind};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::vault::Vault;
use crate::view::describe;

/// How an entry relates to what the vault (or the file) already holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    /// Nothing similar exists: imported.
    New,
    /// The same content exists: never imported twice.
    Duplicate,
    /// An entry for the same site and username (same card, same title…)
    /// exists with different content: imported only if the user asks.
    Similar,
}

/// What an entry was compared with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "in", rename_all = "snake_case")]
pub enum Match {
    /// An item of the vault.
    Vault {
        /// Its ID.
        id: ItemId,
        /// Its title.
        title: String,
    },
    /// An earlier entry of the same file.
    File {
        /// Its line.
        line: usize,
    },
}

/// One entry of the preview (no secret values).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewEntry {
    /// Line of the file.
    pub line: usize,
    /// Item type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// Username, cardholder and last digits, or name.
    pub subtitle: Option<String>,
    /// Folder (kept from the export).
    pub folder: Option<String>,
    /// Status.
    pub status: EntryStatus,
    /// What it duplicates or resembles.
    #[serde(rename = "match")]
    pub matched: Option<Match>,
}

/// Numbers of the preview.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewCounts {
    /// New entries.
    pub new: usize,
    /// Exact duplicates (never imported).
    pub duplicates: usize,
    /// Similar entries (imported on request).
    pub similar: usize,
    /// Rows that cannot be imported.
    pub failed: usize,
    /// Entries imported with a warning.
    pub warnings: usize,
}

/// What an import would do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    /// Format of the export.
    pub source: Source,
    /// Entries, in file order.
    pub entries: Vec<PreviewEntry>,
    /// Warnings and errors by line (codes only).
    pub issues: Vec<Issue>,
    /// Columns of the file that are not imported (names only).
    pub ignored_columns: Vec<String>,
    /// Folders of the imported entries.
    pub folders: Vec<String>,
    /// Numbers.
    pub counts: PreviewCounts,
}

/// Choices made in the preview.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportOptions {
    /// Also import entries similar to existing ones (as separate items).
    pub include_similar: bool,
}

/// Items imported per type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KindCounts {
    /// Logins.
    pub logins: usize,
    /// Secure notes.
    pub notes: usize,
    /// Payment cards.
    pub cards: usize,
    /// Identities.
    pub identities: usize,
}

impl KindCounts {
    fn add(&mut self, kind: ItemKind) {
        let n = match kind {
            ItemKind::Login => &mut self.logins,
            ItemKind::SecureNote => &mut self.notes,
            ItemKind::PaymentCard => &mut self.cards,
            ItemKind::Identity => &mut self.identities,
        };
        *n = n.saturating_add(1);
    }

    /// Total.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.logins
            .saturating_add(self.notes)
            .saturating_add(self.cards)
            .saturating_add(self.identities)
    }
}

/// What an import did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    /// Items saved, per type.
    pub imported: KindCounts,
    /// Exact duplicates skipped.
    pub skipped_duplicates: usize,
    /// Similar entries skipped.
    pub skipped_similar: usize,
    /// Rows that could not be imported.
    pub failed: usize,
    /// Warnings and errors by line (codes only).
    pub issues: Vec<Issue>,
}

/// Feeds serialized bytes straight into the hash: the plaintext is never
/// collected in a buffer.
struct HashWriter(Sha256);

impl std::io::Write for HashWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Fingerprint of an item's content, ignoring times, favorite flag and
/// password history (the parts an export does not carry).
fn content_digest(data: &ItemData) -> Option<[u8; 32]> {
    let mut normalized = data.clone();
    normalized.created_at = 0;
    normalized.updated_at = 0;
    normalized.favorite = false;
    normalized.password_history.clear();
    let mut hasher = HashWriter(Sha256::new_with_prefix(b"lk-client import v1\0"));
    serde_json::to_writer(&mut hasher, &normalized).ok()?;
    let digest = hasher.0.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_slice());
    Some(out)
}

fn lower(value: Option<&str>) -> String {
    value.unwrap_or_default().trim().to_lowercase()
}

fn host(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_lowercase)
}

/// Keys under which two entries are "similar".
fn similarity_keys(data: &ItemData) -> Vec<String> {
    let title = data.title.trim().to_lowercase();
    match &data.content {
        ItemContent::Login(l) => {
            let user = lower(l.username.as_deref());
            let hosts: Vec<String> = l.urls.iter().filter_map(|u| host(u)).collect();
            if hosts.is_empty() {
                vec![format!("login\0title\0{title}\0{user}")]
            } else {
                hosts
                    .into_iter()
                    .map(|h| format!("login\0host\0{h}\0{user}"))
                    .collect()
            }
        }
        ItemContent::PaymentCard(c) => match &c.number {
            Some(n) => vec![format!("card\0number\0{}", n.expose())],
            None => vec![format!(
                "card\0title\0{title}\0{}",
                lower(c.cardholder_name.as_deref())
            )],
        },
        ItemContent::Identity(i) => {
            vec![format!("identity\0{title}\0{}", lower(i.email.as_deref()))]
        }
        ItemContent::SecureNote(_) => vec![format!("note\0{title}")],
    }
}

/// What the vault and the entries seen so far contain.
struct Index {
    digests: HashMap<[u8; 32], Match>,
    keys: HashMap<String, Match>,
}

impl Index {
    fn of_vault(items: &[(ItemId, ItemData)]) -> Self {
        let mut index = Self {
            digests: HashMap::new(),
            keys: HashMap::new(),
        };
        for (id, data) in items {
            let m = Match::Vault {
                id: *id,
                title: data.title.clone(),
            };
            index.insert(data, &m);
        }
        index
    }

    fn insert(&mut self, data: &ItemData, m: &Match) {
        if let Some(d) = content_digest(data) {
            self.digests.entry(d).or_insert_with(|| m.clone());
        }
        for key in similarity_keys(data) {
            self.keys.entry(key).or_insert_with(|| m.clone());
        }
    }

    fn status(&self, data: &ItemData) -> (EntryStatus, Option<Match>) {
        if let Some(m) = content_digest(data).and_then(|d| self.digests.get(&d)) {
            return (EntryStatus::Duplicate, Some(m.clone()));
        }
        if let Some(m) = similarity_keys(data).iter().find_map(|k| self.keys.get(k)) {
            return (EntryStatus::Similar, Some(m.clone()));
        }
        (EntryStatus::New, None)
    }
}

impl Vault {
    fn live_items(&self) -> Result<Vec<(ItemId, ItemData)>> {
        Ok(self
            .decrypted()?
            .into_iter()
            .map(|(stored, data)| (stored.item.item_id, data))
            .collect())
    }

    /// What importing `parsed` would do. Entries are compared with the
    /// vault and with the earlier entries of the file.
    ///
    /// # Errors
    /// Store or decryption errors.
    pub fn import_preview(&self, parsed: &Parsed) -> Result<ImportPreview> {
        let mut index = Index::of_vault(&self.live_items()?);
        let mut counts = PreviewCounts::default();
        let mut entries = Vec::with_capacity(parsed.candidates.len());
        let mut folders: Vec<String> = Vec::new();
        for candidate in &parsed.candidates {
            let data = &candidate.item;
            let (status, matched) = index.status(data);
            index.insert(
                data,
                &Match::File {
                    line: candidate.line,
                },
            );
            let n = match status {
                EntryStatus::New => &mut counts.new,
                EntryStatus::Duplicate => &mut counts.duplicates,
                EntryStatus::Similar => &mut counts.similar,
            };
            *n = n.saturating_add(1);
            if let Some(f) = &data.folder
                && !folders.contains(f)
            {
                folders.push(f.clone());
            }
            entries.push(PreviewEntry {
                line: candidate.line,
                kind: data.kind(),
                title: data.title.clone(),
                subtitle: describe(data).0,
                folder: data.folder.clone(),
                status,
                matched,
            });
        }
        counts.failed = parsed.issues.iter().filter(|i| i.kind.is_error()).count();
        let mut warned: Vec<usize> = parsed
            .issues
            .iter()
            .filter(|i| !i.kind.is_error())
            .map(|i| i.line)
            .collect();
        warned.dedup();
        counts.warnings = warned.len();
        folders.sort_by_key(|f| f.to_lowercase());
        Ok(ImportPreview {
            source: parsed.source,
            entries,
            issues: parsed.issues.clone(),
            ignored_columns: parsed.ignored_columns.clone(),
            folders,
            counts,
        })
    }

    /// Saves the entries of `parsed`: new ones, and similar ones when asked;
    /// exact duplicates never. Importing the same file twice therefore adds
    /// nothing the second time.
    ///
    /// # Errors
    /// Store or encryption errors; items saved before the error stay saved
    /// (importing again skips them as duplicates).
    pub fn import_items(
        &mut self,
        parsed: Parsed,
        options: ImportOptions,
        now: u64,
    ) -> Result<ImportReport> {
        let mut index = Index::of_vault(&self.live_items()?);
        let mut report = ImportReport {
            imported: KindCounts::default(),
            skipped_duplicates: 0,
            skipped_similar: 0,
            failed: parsed.issues.iter().filter(|i| i.kind.is_error()).count(),
            issues: parsed.issues.clone(),
        };
        for candidate in parsed.candidates {
            let mut data = candidate.item;
            let (status, _) = index.status(&data);
            index.insert(
                &data,
                &Match::File {
                    line: candidate.line,
                },
            );
            match status {
                EntryStatus::Duplicate => {
                    report.skipped_duplicates = report.skipped_duplicates.saturating_add(1);
                    continue;
                }
                EntryStatus::Similar if !options.include_similar => {
                    report.skipped_similar = report.skipped_similar.saturating_add(1);
                    continue;
                }
                EntryStatus::New | EntryStatus::Similar => {}
            }
            data.created_at = now;
            data.updated_at = now;
            self.create_item(&data, now)?;
            report.imported.add(data.kind());
        }
        Ok(report)
    }
}
