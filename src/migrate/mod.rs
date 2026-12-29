//! Read-only, hostile-input-safe migration readers for legacy GNOME Keyring
//! (`.keyring`, plaintext and binary v0) and KDE Wallet (`.kwl` + `.salt`).
//!
//! Legacy files are never modified or deleted so the older root keeps working.

pub mod gnome;
pub mod kde;

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::format::{MAX_ITEMS, MAX_SECRET_BYTES, MAX_STORE_BYTES};

/// One item read from an external password store.
#[derive(Debug, Clone)]
pub struct MigratedItem {
    pub label: String,
    pub item_type: String,
    pub content_type: String,
    pub attributes: BTreeMap<String, String>,
    pub secret: Zeroizing<Vec<u8>>,
}

/// Result of reading an external store without modifying it.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    pub source: String,
    pub format: String,
    pub items: Vec<MigratedItem>,
    pub unreadable: Vec<String>,
}

/// Reads a file up to `MAX_STORE_BYTES + 1` bytes so oversized files fail
/// cleanly without unbounded allocation.
pub fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("opening '{}'", path.display()))?;
    let mut buf = Vec::new();
    let limit = (MAX_STORE_BYTES as u64).saturating_add(1);
    Read::by_ref(&mut f)
        .take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading '{}'", path.display()))?;
    if buf.len() > MAX_STORE_BYTES {
        bail!("file '{}' exceeds maximum size of {MAX_STORE_BYTES} bytes", path.display());
    }
    Ok(buf)
}

/// Detects the format of a password store from its leading bytes.
pub fn detect_format(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(crate::format::MAGIC) {
        return "recsecret";
    }
    if bytes.starts_with(gnome::BINARY_MAGIC) {
        return "gnome-binary";
    }
    let trimmed = trim_leading_ws_bom(bytes);
    if trimmed.starts_with(b"[keyring]") {
        return "gnome-plaintext";
    }
    if bytes.starts_with(kde::KWALLET_MAGIC) {
        return "kde";
    }
    "unknown"
}

fn trim_leading_ws_bom(mut bytes: &[u8]) -> &[u8] {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        bytes = rest;
    }
    while let Some((&b, rest)) = bytes.split_first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Returns legacy store files that exist under `home` for first-login migration (§9).
pub fn auto_migrate_paths(home: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    let gnome_path = home.join(".local/share/keyrings/login.keyring");
    if gnome_path.is_file() {
        out.push((gnome_path, "gnome"));
    }
    let kde_path = home.join(".local/share/kwalletd/kdewallet.kwl");
    if kde_path.is_file() {
        out.push((kde_path, "kde"));
    }
    out
}

/// Dispatches an already-read file buffer to the matching read-only migration reader.
pub fn read_external(path: &Path, bytes: &[u8], format: &str, password: &[u8]) -> Result<MigrationReport> {
    let resolved = if format == "auto" {
        detect_format(bytes)
    } else if format == "gnome" {
        if bytes.starts_with(gnome::BINARY_MAGIC) {
            "gnome-binary"
        } else {
            "gnome-plaintext"
        }
    } else {
        format
    };
    let source = path.display().to_string();
    match resolved {
        "gnome-plaintext" => gnome::read_plaintext(&source, bytes),
        "gnome-binary" => gnome::read_binary(&source, bytes, password),
        "kde" => kde::read_kwallet(path, bytes, password),
        other => bail!("unsupported migration format '{other}'"),
    }
}

/// Safe helper for clamping/validating imported item count and secret size.
pub(crate) fn push_item_bounded(
    items: &mut Vec<MigratedItem>,
    unreadable: &mut Vec<String>,
    item: MigratedItem,
) {
    if items.len() >= MAX_ITEMS {
        unreadable.push(format!("skipped '{}' (limit of {MAX_ITEMS} items reached)", item.label));
        return;
    }
    if item.secret.len() > MAX_SECRET_BYTES {
        unreadable.push(format!(
            "skipped '{}' (secret exceeds {MAX_SECRET_BYTES} bytes)",
            item.label
        ));
        return;
    }
    items.push(item);
}
