//! Read-only parser for KDE Wallet `.kwl` files (`KWALLET\n\r\0\r\n`).
//!
//! Verified header layout from real KDE 6 `kdewallet.kwl`:
//! - Bytes 0..12: `b"KWALLET\n\r\0\r\n"`
//! - Byte 12: major (`0`)
//! - Byte 13: minor (`0` or `1`)
//! - Byte 14: cipher (`0` = Blowfish-ECB, `2` = GPG, `3` = Blowfish-CBC)
//! - Byte 15: hash (`0` = legacy SHA-1, `2` = PBKDF2-SHA512 using sibling `.salt`)
//! - Bytes 16..20: BE u32 folder-hash count (followed by MD5 folder/entry hash table)
//! - Remaining bytes: encrypted payload (multiple of 8 bytes)
//!
//! GPG-encrypted wallets (`cipher == 2`) are reported gracefully in `unreadable`.
//! Legacy files are never modified or deleted.

use anyhow::{bail, Result};
use blowfish::cipher::{BlockCipherDecrypt, KeyInit};
use blowfish::Blowfish;
use sha2::Sha512;
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroizing;

use super::{push_item_bounded, MigratedItem, MigrationReport};
use crate::format::{MAX_ITEMS, MAX_SECRET_BYTES};

type BfBe = Blowfish;

pub const KWALLET_MAGIC: &[u8; 12] = b"KWALLET\n\r\0\r\n";
const PBKDF2_ITERATIONS: u32 = 50_000;
const SALT_LEN: usize = 56;
const MAX_QSTR_BYTES: usize = 1024 * 1024;
const MAX_MAP_ENTRIES: usize = 1024;

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("offset overflow reading KDE wallet"))?;
        if end > self.data.len() {
            bail!("truncated KDE wallet data");
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_be(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a Qt `QDataStream` UTF-16BE `QString` (`0xFFFFFFFF` = null).
    fn read_qstring(&mut self, max_bytes: usize) -> Result<String> {
        let len = self.read_u32_be()?;
        if len == u32::MAX || len == 0 {
            return Ok(String::new());
        }
        let byte_len = len as usize;
        if byte_len > max_bytes || !byte_len.is_multiple_of(2) {
            bail!("invalid QString byte length {byte_len}");
        }
        let raw = self.take(byte_len)?;
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// Reads a Qt `QDataStream` `QByteArray` (`0xFFFFFFFF` = null).
    fn read_qbytearray(&mut self, max_bytes: usize) -> Result<Vec<u8>> {
        let len = self.read_u32_be()?;
        if len == u32::MAX || len == 0 {
            return Ok(Vec::new());
        }
        let byte_len = len as usize;
        if byte_len > max_bytes {
            bail!("QByteArray length {byte_len} exceeds limit {max_bytes}");
        }
        Ok(self.take(byte_len)?.to_vec())
    }
}

/// KWallet's `sha1.cc` defines `Q_BYTE_ORDER Q_BIG_ENDIAN` unconditionally, so on
/// little-endian x86_64 it loads message words and writes digest words in native
/// little-endian order while keeping the 64-bit bit length in big-endian.
/// Needed to verify real KDE 4/5/6 `.kwl` integrity digests and legacy `hash=0` keys.
fn kwallet_sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let transform = |blk: &[u8; 64], h0: &mut u32, h1: &mut u32, h2: &mut u32, h3: &mut u32, h4: &mut u32| {
        let mut x = [0u32; 80];
        for (i, chunk) in blk.as_chunks::<4>().0.iter().enumerate() {
            x[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            x[i] = (x[i - 3] ^ x[i - 8] ^ x[i - 14] ^ x[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (*h0, *h1, *h2, *h3, *h4);
        for (i, &w) in x.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => (d ^ (b & (c ^ d)), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (d & (b | c)), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        *h0 = h0.wrapping_add(a);
        *h1 = h1.wrapping_add(b);
        *h2 = h2.wrapping_add(c);
        *h3 = h3.wrapping_add(d);
        *h4 = h4.wrapping_add(e);
    };

    let full_blocks = data.len() / 64;
    for i in 0..full_blocks {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[i * 64..(i + 1) * 64]);
        transform(&blk, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    }

    let rem = &data[full_blocks * 64..];
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        transform(&tail, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
        tail = [0u8; 64];
    }
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bits.to_be_bytes());
    transform(&tail, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_le_bytes());
    out[4..8].copy_from_slice(&h1.to_le_bytes());
    out[8..12].copy_from_slice(&h2.to_le_bytes());
    out[12..16].copy_from_slice(&h3.to_le_bytes());
    out[16..20].copy_from_slice(&h4.to_le_bytes());
    out
}

/// Legacy KWallet `password2hash` (2000-round KWallet SHA-1 over 1..3 blocks).
fn kwallet_legacy_sha1_key(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let block_count = if password.len() <= 16 {
        1
    } else if password.len() <= 32 {
        2
    } else {
        3
    };
    let out_len = match block_count {
        1 => 20,
        2 => 40,
        _ => 56,
    };
    let mut full = Zeroizing::new(Vec::with_capacity(block_count * 20));
    for i in 0..block_count {
        let mut input = Zeroizing::new(vec![0u8; i]);
        input.extend_from_slice(password);
        let mut digest = Zeroizing::new(kwallet_sha1(&input));
        for _ in 1..2000 {
            let next = kwallet_sha1(&*digest);
            digest.copy_from_slice(&next);
        }
        full.extend_from_slice(&*digest);
    }
    full.truncate(out_len);
    full
}

fn read_salt_sibling(kwl_path: &Path) -> Result<[u8; SALT_LEN]> {
    let salt_path = kwl_path.with_extension("salt");
    let data = std::fs::read(&salt_path)
        .map_err(|e| anyhow::anyhow!("reading salt file '{}': {e}", salt_path.display()))?;
    if data.len() != SALT_LEN {
        bail!(
            "salt file '{}' has unexpected length {} (expected {SALT_LEN})",
            salt_path.display(),
            data.len()
        );
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data);
    Ok(salt)
}

/// Decrypts KWallet Blowfish-ECB (`cipher=0`) or Blowfish-CBC (`cipher=3`).
/// Uses standard big-endian Blowfish with a zero IV in CBC mode.
fn decrypt_kwallet_blowfish(key: &[u8], cipher: u8, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        bail!("KDE wallet encrypted payload is not a valid 8-byte block multiple");
    }
    let bf = BfBe::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid Blowfish key length {}", key.len()))?;
    let mut out = Zeroizing::new(ciphertext.to_vec());
    let mut prev_ct = [0u8; 8];
    let (blocks, rem) = out.as_chunks_mut::<8>();
    if !rem.is_empty() {
        bail!("KDE wallet encrypted payload is not block-aligned");
    }
    for chunk in blocks.iter_mut() {
        let ct_copy = *chunk;
        bf.decrypt_block(chunk.into());
        if cipher == 3 {
            // CBC: XOR with previous ciphertext block (zero IV for block 0).
            for (b, p) in chunk.iter_mut().zip(prev_ct.iter()) {
                *b ^= *p;
            }
            prev_ct = ct_copy;
        }
    }
    Ok(out)
}

/// Reads a KDE Wallet `.kwl` file without modifying or deleting it.
pub fn read_kwallet(path: &Path, bytes: &[u8], password: &[u8]) -> Result<MigrationReport> {
    let source = path.display().to_string();
    if !bytes.starts_with(KWALLET_MAGIC) {
        bail!("file does not start with KDE wallet magic header");
    }
    let mut cur = Cursor::new(&bytes[KWALLET_MAGIC.len()..]);
    let major = cur.take(1)?[0];
    let minor = cur.take(1)?[0];
    let cipher = cur.take(1)?[0];
    let hash = cur.take(1)?[0];

    if major != 0 || minor > 1 {
        bail!("unsupported KDE wallet version {major}.{minor}");
    }
    // Cipher 2 is GPG: skip gracefully with a clear notice.
    if cipher == 2 {
        return Ok(MigrationReport {
            source,
            format: "kde-gpg".to_string(),
            items: Vec::new(),
            unreadable: vec![
                "KDE wallet uses GPG encryption and cannot be migrated without gpg".to_string(),
            ],
        });
    }
    if cipher != 0 && cipher != 3 {
        bail!("unsupported KDE wallet cipher type {cipher}");
    }
    if password.is_empty() {
        bail!("password is required for KDE wallet");
    }

    // Skip folder/entry MD5 hash table.
    let folder_hash_count = cur.read_u32_be()? as usize;
    if folder_hash_count > MAX_ITEMS {
        bail!("KDE wallet folder hash count {folder_hash_count} exceeds limit {MAX_ITEMS}");
    }
    for _ in 0..folder_hash_count {
        let _folder_md5 = cur.take(16)?;
        let entry_hash_count = cur.read_u32_be()? as usize;
        if entry_hash_count > MAX_ITEMS {
            bail!("KDE wallet entry hash count {entry_hash_count} exceeds limit {MAX_ITEMS}");
        }
        let skip = entry_hash_count
            .checked_mul(16)
            .ok_or_else(|| anyhow::anyhow!("KDE wallet hash table size overflow"))?;
        let _ = cur.take(skip)?;
    }

    let ciphertext = cur.take(cur.remaining())?;

    let key: Zeroizing<Vec<u8>> = match hash {
        2 => {
            let salt = read_salt_sibling(path)?;
            let mut derived = Zeroizing::new(vec![0u8; SALT_LEN]);
            pbkdf2::pbkdf2_hmac::<Sha512>(password, &salt, PBKDF2_ITERATIONS, &mut derived);
            derived
        }
        0 => kwallet_legacy_sha1_key(password),
        other => bail!("unsupported KDE wallet hash type {other}"),
    };

    let decrypted = decrypt_kwallet_blowfish(&key, cipher, ciphertext)?;
    parse_decrypted_payload(&source, &decrypted)
}

fn parse_decrypted_payload(source: &str, buf: &[u8]) -> Result<MigrationReport> {
    // Layout after decryption (KDE `backendpersisthandler.cpp`):
    //   [0..8]                       8 bytes random block
    //   [8..12]                      BE u32 payload_len (fsize)
    //   [12..12 + fsize]             concatenated folders (no outer folder_count)
    //   [12 + fsize..buf.len() - 20] random padding to 8-byte block boundary
    //   [buf.len() - 20..buf.len()]  KWallet SHA-1 digest of payload
    if buf.len() < 8 + 4 + 20 {
        bail!("decrypted KDE wallet buffer is too short");
    }
    let payload_len = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let payload_end = 12usize
        .checked_add(payload_len)
        .ok_or_else(|| anyhow::anyhow!("KDE wallet payload size overflow"))?;
    let sha_start = buf.len() - 20;
    if payload_end > sha_start {
        bail!("wrong password for KDE wallet (invalid payload size)");
    }
    let payload = &buf[12..payload_end];
    let expected_sha1 = &buf[sha_start..];
    let actual_sha1 = kwallet_sha1(payload);
    if actual_sha1.as_slice() != expected_sha1 {
        bail!("wrong password for KDE wallet");
    }

    let mut items = Vec::new();
    let mut unreadable = Vec::new();
    let mut cur = Cursor::new(payload);
    let mut folders_seen = 0usize;
    while cur.remaining() > 0 {
        if folders_seen >= MAX_ITEMS {
            unreadable.push(format!("KDE wallet folder limit ({MAX_ITEMS}) reached"));
            break;
        }
        folders_seen += 1;
        let folder = cur.read_qstring(MAX_QSTR_BYTES)?;
        let entry_count = cur.read_u32_be()? as usize;
        if entry_count > MAX_ITEMS {
            unreadable.push(format!(
                "KDE wallet folder '{folder}' entry count {entry_count} exceeds limit"
            ));
            break;
        }
        for _ in 0..entry_count {
            let key_name = match cur.read_qstring(MAX_QSTR_BYTES) {
                Ok(k) => k,
                Err(e) => {
                    unreadable.push(format!("KDE wallet folder '{folder}' entry key error: {e}"));
                    break;
                }
            };
            let entry_type = match cur.read_u32_be() {
                Ok(t) => t,
                Err(e) => {
                    unreadable.push(format!("KDE wallet '{folder}/{key_name}' type error: {e}"));
                    break;
                }
            };
            let raw_val = match cur.read_qbytearray(MAX_SECRET_BYTES) {
                Ok(v) => v,
                Err(e) => {
                    unreadable.push(format!("KDE wallet '{folder}/{key_name}' value error: {e}"));
                    break;
                }
            };

            let mut attrs = BTreeMap::new();
            attrs.insert("kdewallet_folder".to_string(), folder.clone());
            attrs.insert("kdewallet_key".to_string(), key_name.clone());
            attrs.insert("xdg:schema".to_string(), "org.qt.keychain".to_string());

            let secret = match entry_type {
                // 1 = Password (QDataStream UTF-16BE QString inside raw_val).
                1 => {
                    let mut vcur = Cursor::new(&raw_val);
                    match vcur.read_qstring(MAX_SECRET_BYTES) {
                        Ok(s) => Zeroizing::new(s.into_bytes()),
                        Err(_) => Zeroizing::new(raw_val),
                    }
                }
                // 2 = Stream (raw binary bytes).
                2 => Zeroizing::new(raw_val),
                // 3 = Map (u32 count of (QString, QString) pairs -> JSON).
                3 => {
                    let mut vcur = Cursor::new(&raw_val);
                    let mut map = BTreeMap::new();
                    let ok = (|| -> Result<()> {
                        let cnt = vcur.read_u32_be()? as usize;
                        if cnt > MAX_MAP_ENTRIES {
                            bail!("map entry count {cnt} exceeds limit");
                        }
                        for _ in 0..cnt {
                            let mk = vcur.read_qstring(MAX_QSTR_BYTES)?;
                            let mv = vcur.read_qstring(MAX_SECRET_BYTES)?;
                            map.insert(mk, mv);
                        }
                        Ok(())
                    })();
                    if ok.is_err() {
                        unreadable.push(format!("KDE wallet map '{folder}/{key_name}' unreadable"));
                        continue;
                    }
                    match serde_json::to_vec(&map) {
                        Ok(j) => Zeroizing::new(j),
                        Err(_) => {
                            unreadable.push(format!("KDE wallet map '{folder}/{key_name}' encode failed"));
                            continue;
                        }
                    }
                }
                other => {
                    unreadable.push(format!(
                        "KDE wallet '{folder}/{key_name}' has unknown entry type {other}"
                    ));
                    continue;
                }
            };

            let content_type = if entry_type == 2 {
                "application/octet-stream"
            } else if entry_type == 3 {
                "application/json"
            } else {
                "text/plain"
            };

            push_item_bounded(
                &mut items,
                &mut unreadable,
                MigratedItem {
                    label: format!("{folder}/{key_name}"),
                    item_type: "org.freedesktop.Secret.Generic".to_string(),
                    content_type: content_type.to_string(),
                    attributes: attrs,
                    secret,
                },
            );
        }
    }

    Ok(MigrationReport {
        source: source.to_string(),
        format: "kde".to_string(),
        items,
        unreadable,
    })
}
