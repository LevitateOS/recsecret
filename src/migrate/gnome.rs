//! Read-only parser for legacy GNOME Keyring files (`.keyring`).
//!
//! Supports both the unencrypted INI plaintext format (`[keyring]`) and the
//! binary v0 format (`GnomeKeyring\n\r\0\n`, AES-128-CBC + SHA-256 KDF + MD5 digest).
//! Every count and length is bounded; malformed entries are recorded in `unreadable`
//! without panicking.

use aes::Aes128;
use anyhow::{bail, Result};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use super::{push_item_bounded, MigratedItem, MigrationReport};
use crate::format::{MAX_ITEMS, MAX_SECRET_BYTES, MAX_STORE_BYTES};

pub const BINARY_MAGIC: &[u8; 16] = b"GnomeKeyring\n\r\0\n";
const MAX_HASH_ITERATIONS: u32 = 10_000_000;
const MAX_STR_LEN: usize = 64 * 1024;
const MAX_ATTRS: usize = 256;
const MAX_ACLS: usize = 256;

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("offset overflow reading GNOME keyring"))?;
        if end > self.data.len() {
            bail!("truncated GNOME keyring data");
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a GNOME Keyring length-prefixed string (`0xFFFFFFFF` = null).
    fn read_opt_bytes(&mut self, max_len: usize) -> Result<Option<Vec<u8>>> {
        let len = self.read_u32()?;
        if len == u32::MAX {
            return Ok(None);
        }
        let len_usize = len as usize;
        if len_usize > max_len {
            bail!("GNOME keyring field length {len_usize} exceeds limit {max_len}");
        }
        Ok(Some(self.take(len_usize)?.to_vec()))
    }

    fn read_opt_string(&mut self, max_len: usize) -> Result<Option<String>> {
        let Some(bytes) = self.read_opt_bytes(max_len)? else {
            return Ok(None);
        };
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }
}

fn gnome_item_type_name(code: u32) -> &'static str {
    match code {
        0 => "org.freedesktop.Secret.Generic",
        1 => "org.gnome.keyring.NetworkPassword",
        2 => "org.gnome.keyring.Note",
        _ => "org.freedesktop.Secret.Generic",
    }
}

fn gnome_plaintext_type_name(raw: &str) -> &'static str {
    match raw.trim() {
        "0" | "generic-secret" => "org.freedesktop.Secret.Generic",
        "1" | "network-password" => "org.gnome.keyring.NetworkPassword",
        "2" | "note" => "org.gnome.keyring.Note",
        _ => "org.freedesktop.Secret.Generic",
    }
}

fn unescape_ini_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('s') => out.push(' '),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Reads an unencrypted plaintext GNOME keyring (`[keyring]` INI format).
pub fn read_plaintext(source: &str, bytes: &[u8]) -> Result<MigrationReport> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("plaintext GNOME keyring is not valid UTF-8"))?;

    struct RawItem {
        label: String,
        secret: Zeroizing<Vec<u8>>,
        item_type: String,
        attrs: BTreeMap<String, String>,
    }

    let mut raw_items: BTreeMap<String, RawItem> = BTreeMap::new();
    let mut attr_sections: BTreeMap<(String, String), (Option<String>, Option<String>)> =
        BTreeMap::new();
    let mut unreadable = Vec::new();
    let mut current_section = String::new();

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some(name) = rest.strip_suffix(']') {
                current_section = name.trim().to_string();
                continue;
            }
            unreadable.push(format!("malformed section header: {trimmed}"));
            continue;
        }
        if current_section.is_empty() || current_section == "keyring" {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            unreadable.push(format!("malformed line in [{current_section}]"));
            continue;
        };
        let key = key.trim();
        let val = unescape_ini_value(val);

        if let Some((item_id, attr_key)) = current_section.split_once(':') {
            let entry = attr_sections
                .entry((item_id.to_string(), attr_key.to_string()))
                .or_insert((None, None));
            match key {
                "name" => entry.0 = Some(val),
                "value" => entry.1 = Some(val),
                _ => {}
            }
        } else {
            if raw_items.len() >= MAX_ITEMS && !raw_items.contains_key(&current_section) {
                unreadable.push(format!("item limit reached; skipping [{current_section}]"));
                continue;
            }
            let entry = raw_items
                .entry(current_section.clone())
                .or_insert_with(|| RawItem {
                    label: current_section.clone(),
                    secret: Zeroizing::new(Vec::new()),
                    item_type: "org.freedesktop.Secret.Generic".to_string(),
                    attrs: BTreeMap::new(),
                });
            match key {
                "display-name" => entry.label = val,
                "secret" => {
                    if val.len() > MAX_SECRET_BYTES {
                        unreadable.push(format!(
                            "item [{current_section}] secret exceeds {MAX_SECRET_BYTES} bytes"
                        ));
                    } else {
                        entry.secret = Zeroizing::new(val.into_bytes());
                    }
                }
                "item-type" => entry.item_type = gnome_plaintext_type_name(&val).to_string(),
                _ => {}
            }
        }
    }

    for ((item_id, _), (name, value)) in attr_sections {
        if let (Some(k), Some(v)) = (name, value) {
            if let Some(item) = raw_items.get_mut(&item_id) {
                if item.attrs.len() < MAX_ATTRS {
                    item.attrs.insert(k, v);
                }
            }
        }
    }

    let mut items = Vec::new();
    for (_id, ri) in raw_items {
        push_item_bounded(
            &mut items,
            &mut unreadable,
            MigratedItem {
                label: ri.label,
                item_type: ri.item_type,
                content_type: "text/plain".to_string(),
                attributes: ri.attrs,
                secret: ri.secret,
            },
        );
    }

    Ok(MigrationReport {
        source: source.to_string(),
        format: "gnome-plaintext".to_string(),
        items,
        unreadable,
    })
}

/// Derives AES-128 key (16 B) and IV (16 B) using GNOME Keyring's `symkey_generate_simple`.
fn derive_gnome_key_iv(password: &[u8], salt: &[u8; 8], iterations: u32) -> (Zeroizing<[u8; 16]>, [u8; 16]) {
    let mut digest = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update(salt);
    digest.copy_from_slice(&hasher.finalize());

    let passes = iterations.max(1);
    for _ in 1..passes {
        let mut h = Sha256::new();
        h.update(*digest);
        digest.copy_from_slice(&h.finalize());
    }

    let mut key = Zeroizing::new([0u8; 16]);
    let mut iv = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    iv.copy_from_slice(&digest[16..32]);
    (key, iv)
}

fn decrypt_gnome_cbc(key: &[u8; 16], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < 16 || !ciphertext.len().is_multiple_of(16) {
        bail!("GNOME keyring encrypted buffer length is not a valid AES block multiple");
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let mut dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
        .map_err(|_| anyhow::anyhow!("invalid AES-128-CBC parameters"))?;
    let (blocks, rem) = buf.as_chunks_mut::<16>();
    if !rem.is_empty() {
        bail!("GNOME keyring encrypted buffer is not block-aligned");
    }
    for block in blocks.iter_mut() {
        dec.decrypt_block(block.into());
    }
    Ok(buf)
}

/// Reads a binary v0 encrypted GNOME keyring (`GnomeKeyring\n\r\0\n`).
pub fn read_binary(source: &str, bytes: &[u8], password: &[u8]) -> Result<MigrationReport> {
    if !bytes.starts_with(BINARY_MAGIC) {
        bail!("file does not start with GNOME keyring binary header");
    }
    if password.is_empty() {
        bail!("password is required for encrypted GNOME keyring");
    }

    let mut cur = Cursor::new(&bytes[BINARY_MAGIC.len()..]);
    let major = cur.read_u8()?;
    let minor = cur.read_u8()?;
    let crypto = cur.read_u8()?;
    let hash = cur.read_u8()?;
    if major != 0 || minor != 0 {
        bail!("unsupported GNOME keyring binary version {major}.{minor}");
    }
    if crypto != 0 {
        bail!("unsupported GNOME keyring cipher type {crypto}");
    }
    if hash != 0 {
        bail!("unsupported GNOME keyring hash type {hash}");
    }

    let _keyring_name = cur.read_opt_string(MAX_STR_LEN)?;
    let _ctime = cur.read_u64()?;
    let _mtime = cur.read_u64()?;
    let _flags = cur.read_u32()?;
    let _lock_timeout = cur.read_u32()?;
    let hash_iterations = cur.read_u32()?;
    if hash_iterations == 0 || hash_iterations > MAX_HASH_ITERATIONS {
        bail!("GNOME keyring hash iteration count {hash_iterations} is out of bounds");
    }
    let salt_slice = cur.take(8)?;
    let mut salt = [0u8; 8];
    salt.copy_from_slice(salt_slice);
    // 4 reserved u32 values.
    let _ = cur.take(16)?;

    let item_count = cur.read_u32()? as usize;
    if item_count > MAX_ITEMS {
        bail!("GNOME keyring item count {item_count} exceeds limit {MAX_ITEMS}");
    }

    struct HeaderItem {
        item_type: String,
    }
    let mut header_items = Vec::with_capacity(item_count);
    for _ in 0..item_count {
        let _id = cur.read_u32()?;
        let item_type = gnome_item_type_name(cur.read_u32()?).to_string();
        let attr_count = cur.read_u32()? as usize;
        if attr_count > MAX_ATTRS {
            bail!("GNOME keyring header attribute count {attr_count} exceeds limit {MAX_ATTRS}");
        }
        for _ in 0..attr_count {
            let _name = cur.read_opt_string(MAX_STR_LEN)?;
            let _attr_type = cur.read_u32()?;
            // Public attribute hashes (either string or u32 depending on type).
            if _attr_type == 0 {
                let _ = cur.read_opt_string(MAX_STR_LEN)?;
            } else {
                let _ = cur.read_u32()?;
            }
        }
        header_items.push(HeaderItem { item_type });
    }

    let enc_len = cur.read_u32()? as usize;
    if enc_len > MAX_STORE_BYTES {
        bail!("GNOME keyring encrypted section length {enc_len} exceeds limit");
    }
    let ciphertext = cur.take(enc_len)?;

    let (key, iv) = derive_gnome_key_iv(password, &salt, hash_iterations);
    let decrypted = decrypt_gnome_cbc(&key, &iv, ciphertext)?;

    let expected_md5 = &decrypted[..16];
    let payload = &decrypted[16..];
    let actual_md5 = Md5::digest(payload);
    if actual_md5.as_slice() != expected_md5 {
        bail!("wrong password for GNOME keyring");
    }

    let mut pcur = Cursor::new(payload);
    let mut items = Vec::new();
    let mut unreadable = Vec::new();

    for (idx, hi) in header_items.iter().enumerate() {
        let parse_res = (|| -> Result<MigratedItem> {
            let label = pcur
                .read_opt_string(MAX_STR_LEN)?
                .unwrap_or_else(|| format!("GNOME item {idx}"));
            let secret_vec = pcur
                .read_opt_bytes(MAX_SECRET_BYTES)?
                .unwrap_or_default();
            let _ctime = pcur.read_u64()?;
            let _mtime = pcur.read_u64()?;
            let _reserved_str = pcur.read_opt_string(MAX_STR_LEN)?;
            let _reserved = pcur.take(16)?;
            let attr_count = pcur.read_u32()? as usize;
            if attr_count > MAX_ATTRS {
                bail!("attribute count {attr_count} exceeds limit");
            }
            let mut attributes = BTreeMap::new();
            for _ in 0..attr_count {
                let name = pcur.read_opt_string(MAX_STR_LEN)?;
                let attr_type = pcur.read_u32()?;
                let val = if attr_type == 0 {
                    pcur.read_opt_string(MAX_STR_LEN)?.unwrap_or_default()
                } else {
                    pcur.read_u32()?.to_string()
                };
                if let Some(k) = name {
                    attributes.insert(k, val);
                }
            }
            let acl_count = pcur.read_u32()? as usize;
            if acl_count > MAX_ACLS {
                bail!("ACL count {acl_count} exceeds limit");
            }
            for _ in 0..acl_count {
                let _types_allowed = pcur.read_u32()?;
                let _app_name = pcur.read_opt_string(MAX_STR_LEN)?;
                let _app_path = pcur.read_opt_string(MAX_STR_LEN)?;
                let _reserved_acl_str = pcur.read_opt_string(MAX_STR_LEN)?;
                let _reserved_acl = pcur.read_u32()?;
            }
            Ok(MigratedItem {
                label,
                item_type: hi.item_type.clone(),
                content_type: "text/plain".to_string(),
                attributes,
                secret: Zeroizing::new(secret_vec),
            })
        })();

        match parse_res {
            Ok(item) => push_item_bounded(&mut items, &mut unreadable, item),
            Err(e) => {
                unreadable.push(format!("GNOME binary item #{idx} unreadable: {e}"));
                break;
            }
        }
    }

    Ok(MigrationReport {
        source: source.to_string(),
        format: "gnome-binary".to_string(),
        items,
        unreadable,
    })
}
