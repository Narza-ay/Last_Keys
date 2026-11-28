//! Serialization and encryption of items.
//!
//! The plaintext of an item is the JSON encoding of [`ItemData`] (UTF-8,
//! at most [`MAX_ITEM_BYTES`]). It is encrypted with the item key by
//! `lk-core` (per-item key wrapped by the vault key, ciphertext bound to the
//! vault and item identifiers).
//!
//! Decoding first reads only the schema version, so that an item written by a
//! newer Last Keys produces [`VaultError::UnsupportedSchema`] (prompting an
//! update) rather than a parse error.

use lk_core::{EncryptedItem, VaultKey};
use lk_crypto::Zeroizing;
use serde::Deserialize;

use crate::error::{Result, VaultError};
use crate::item::{ITEM_SCHEMA_VERSION, ItemData};

/// Maximum size of an item's serialized plaintext (1 MiB).
pub const MAX_ITEM_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct SchemaProbe {
    schema: u16,
}

/// Sink for a plaintext being serialized. Its buffer is wiped when dropped
/// and each time it grows (a reallocation would release the old buffer
/// without wiping it), and it never grows beyond `limit`.
struct WipingWriter {
    buf: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl std::io::Write for WipingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let needed = self.buf.len().saturating_add(data.len());
        if needed > self.limit {
            return Err(std::io::Error::other("the item is too large"));
        }
        if needed > self.buf.capacity() {
            let capacity = needed
                .max(self.buf.capacity().saturating_mul(2))
                .min(self.limit);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.buf);
            // The previous buffer is wiped as it is dropped here.
            self.buf = grown;
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Validates and serializes an item. The buffer is zeroized on drop, and no
/// partial copy is left behind while it is built.
///
/// # Errors
/// Validation errors, or [`VaultError::TooLarge`].
pub fn encode(item: &ItemData) -> Result<Zeroizing<Vec<u8>>> {
    item.validate()?;
    let mut writer = WipingWriter {
        buf: Zeroizing::new(Vec::with_capacity(4096)),
        limit: MAX_ITEM_BYTES,
    };
    match serde_json::to_writer(&mut writer, item) {
        Ok(()) => Ok(writer.buf),
        Err(e) if e.is_io() => Err(VaultError::TooLarge),
        Err(_) => Err(VaultError::Corrupted),
    }
}

/// Parses and validates a serialized item.
///
/// # Errors
/// [`VaultError::UnsupportedSchema`] for items written by a newer version,
/// [`VaultError::Corrupted`] for malformed payloads, validation errors.
pub fn decode(bytes: &[u8]) -> Result<ItemData> {
    if bytes.len() > MAX_ITEM_BYTES {
        return Err(VaultError::TooLarge);
    }
    let probe: SchemaProbe = serde_json::from_slice(bytes).map_err(|_| VaultError::Corrupted)?;
    if probe.schema != ITEM_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedSchema(probe.schema));
    }
    let item: ItemData = serde_json::from_slice(bytes).map_err(|_| VaultError::Corrupted)?;
    item.validate()?;
    Ok(item)
}

/// Encrypts a new item (fresh item identifier and item key).
///
/// # Errors
/// Validation or encryption errors.
pub fn seal_new(vault: &VaultKey, item: &ItemData) -> Result<EncryptedItem> {
    let plaintext = encode(item)?;
    Ok(vault.create_item(&plaintext)?)
}

/// Re-encrypts an existing item with new content (same identifier and item
/// key, fresh nonce).
///
/// # Errors
/// Validation or encryption errors, or if `existing` does not belong to
/// `vault`.
pub fn seal_update(
    vault: &VaultKey,
    existing: &EncryptedItem,
    item: &ItemData,
) -> Result<EncryptedItem> {
    let plaintext = encode(item)?;
    Ok(vault.update_item(existing, &plaintext)?)
}

/// Decrypts and decodes an item.
///
/// # Errors
/// Decryption, schema or validation errors.
pub fn open(vault: &VaultKey, encrypted: &EncryptedItem) -> Result<ItemData> {
    let plaintext = vault.open_item(encrypted)?;
    decode(&plaintext)
}
