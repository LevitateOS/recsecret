use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

use crate::mem::MasterKey;

pub const MAGIC: &[u8; 8] = b"RCSEC\0\0\0";
pub const CURRENT_VERSION: u32 = 1;
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
pub const MAX_SECRET_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_STORE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
pub const MAX_ITEMS: usize = 10_000;

pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_ARGON2_T_COST: u32 = 3; // 3 passes
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// On-disk header (readable without unlocking; bound into payload AAD).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHeader {
    pub version: u32,
    pub counter: u64,
    pub locks: Vec<LockEntry>,
    #[serde(default)]
    pub pending_notices: Vec<String>,
}

/// One wrapped copy of the 256-bit master key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEntry {
    pub id: String,
    #[serde(flatten)]
    pub kind: LockKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockKind {
    Password {
        salt: [u8; 32],
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        nonce: [u8; 24],
        wrapped_key: Vec<u8>,
    },
    Account {
        key_id: String,
        nonce: [u8; 24],
        wrapped_key: Vec<u8>,
    },
}

/// Decrypted store payload. Unknown fields are ignored on read for forward compatibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorePayload {
    pub collections: Vec<CollectionData>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub next_id: u64,
}

impl Default for StorePayload {
    fn default() -> Self {
        let mut aliases = BTreeMap::new();
        aliases.insert("default".to_string(), "login".to_string());
        aliases.insert("login".to_string(), "login".to_string());
        let now = unix_now();
        Self {
            collections: vec![CollectionData {
                id: "login".to_string(),
                label: "Login".to_string(),
                created: now,
                modified: now,
                items: Vec::new(),
            }],
            aliases,
            next_id: 1,
        }
    }
}

impl Zeroize for StorePayload {
    fn zeroize(&mut self) {
        for col in &mut self.collections {
            for item in &mut col.items {
                item.secret.zeroize();
            }
        }
    }
}

impl Drop for StorePayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionData {
    pub id: String,
    pub label: String,
    pub created: u64,
    pub modified: u64,
    pub items: Vec<ItemData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemData {
    pub id: String,
    pub label: String,
    #[serde(default = "default_item_type")]
    pub item_type: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    pub secret: Vec<u8>,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    pub created: u64,
    pub modified: u64,
}

fn default_item_type() -> String {
    "org.freedesktop.Secret.Generic".to_string()
}

fn default_content_type() -> String {
    "text/plain".to_string()
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parsed outer envelope before decrypting the payload.
pub struct ParsedFile {
    pub version: u32,
    pub header: FileHeader,
    pub aad: Vec<u8>,
    pub payload_nonce: [u8; 24],
    pub payload_ciphertext: Vec<u8>,
}

pub enum ParseError {
    NewerVersion(u32),
    Invalid(String),
}

pub fn parse_envelope(bytes: &[u8]) -> std::result::Result<ParsedFile, ParseError> {
    if bytes.len() > MAX_STORE_BYTES {
        return Err(ParseError::Invalid(format!(
            "store file exceeds maximum size of {MAX_STORE_BYTES} bytes"
        )));
    }
    if bytes.len() < 16 {
        return Err(ParseError::Invalid("store file is truncated".to_string()));
    }
    if &bytes[0..8] != MAGIC {
        return Err(ParseError::Invalid("store file magic does not match".to_string()));
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version > CURRENT_VERSION {
        return Err(ParseError::NewerVersion(version));
    }
    if version == 0 {
        return Err(ParseError::Invalid("unsupported format version 0".to_string()));
    }
    let header_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err(ParseError::Invalid("invalid header length".to_string()));
    }
    let header_end = 16usize
        .checked_add(header_len)
        .ok_or_else(|| ParseError::Invalid("header length overflow".to_string()))?;
    let nonce_end = header_end
        .checked_add(24)
        .ok_or_else(|| ParseError::Invalid("nonce offset overflow".to_string()))?;
    if bytes.len() < nonce_end + 16 {
        return Err(ParseError::Invalid("store payload is truncated".to_string()));
    }
    let header_bytes = &bytes[16..header_end];
    let header: FileHeader = serde_json::from_slice(header_bytes)
        .map_err(|e| ParseError::Invalid(format!("invalid header JSON: {e}")))?;
    if header.version != version {
        return Err(ParseError::Invalid("header version mismatch".to_string()));
    }
    let mut payload_nonce = [0u8; 24];
    payload_nonce.copy_from_slice(&bytes[header_end..nonce_end]);
    Ok(ParsedFile {
        version,
        header,
        aad: bytes[0..header_end].to_vec(),
        payload_nonce,
        payload_ciphertext: bytes[nonce_end..].to_vec(),
    })
}

pub fn derive_password_kek(
    password: &[u8],
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    // Bound Argon2 parameters to prevent hostile headers from OOMing or stalling forever.
    if !(1024..=262_144).contains(&m_cost_kib) || !(1..=16).contains(&t_cost) || !(1..=8).contains(&p_cost) {
        bail!("lock Argon2 parameters are outside safe limits");
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid Argon2 parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(out)
}

fn lock_aad(version: u32, kind: &str, id: &str, material: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + id.len() + material.len());
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(kind.as_bytes());
    aad.push(0);
    aad.extend_from_slice(id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(material);
    aad
}

pub fn wrap_password_lock(id: String, master_key: &MasterKey, password: &[u8]) -> Result<LockEntry> {
    if password.is_empty() {
        bail!("password cannot be empty");
    }
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let kek = derive_password_kek(
        password,
        &salt,
        DEFAULT_ARGON2_M_COST_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
    )?;
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let aad = lock_aad(CURRENT_VERSION, "password", &id, &salt);
    let wrapped_key = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: master_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("failed to wrap master key"))?;
    Ok(LockEntry {
        id,
        kind: LockKind::Password {
            salt,
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
            nonce,
            wrapped_key,
        },
    })
}

pub fn wrap_account_lock(id: String, key_id: String, master_key: &MasterKey, account_key: &[u8; 32]) -> Result<LockEntry> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(account_key.into());
    let aad = lock_aad(CURRENT_VERSION, "account", &id, key_id.as_bytes());
    let wrapped_key = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: master_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("failed to wrap master key for account lock"))?;
    Ok(LockEntry {
        id,
        kind: LockKind::Account {
            key_id,
            nonce,
            wrapped_key,
        },
    })
}

pub fn try_unlock_password(header: &FileHeader, password: &[u8]) -> Result<Option<MasterKey>> {
    for lock in &header.locks {
        if let LockKind::Password {
            salt,
            m_cost_kib,
            t_cost,
            p_cost,
            nonce,
            wrapped_key,
        } = &lock.kind
        {
            let kek = derive_password_kek(password, salt, *m_cost_kib, *t_cost, *p_cost)?;
            let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
            let aad = lock_aad(header.version, "password", &lock.id, salt);
            if let Ok(mut plain) = cipher.decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: wrapped_key,
                    aad: &aad,
                },
            ) {
                if plain.len() == 32 {
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(&plain);
                    plain.zeroize();
                    let key = MasterKey::new(raw);
                    raw.zeroize();
                    return Ok(Some(key));
                }
                plain.zeroize();
            }
        }
    }
    Ok(None)
}

pub fn try_unlock_account(header: &FileHeader, account_key: &[u8; 32]) -> Option<MasterKey> {
    for lock in &header.locks {
        if let LockKind::Account {
            key_id,
            nonce,
            wrapped_key,
        } = &lock.kind
        {
            let cipher = XChaCha20Poly1305::new(account_key.into());
            let aad = lock_aad(header.version, "account", &lock.id, key_id.as_bytes());
            if let Ok(mut plain) = cipher.decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: wrapped_key,
                    aad: &aad,
                },
            ) {
                if plain.len() == 32 {
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(&plain);
                    plain.zeroize();
                    let key = MasterKey::new(raw);
                    raw.zeroize();
                    return Some(key);
                }
                plain.zeroize();
            }
        }
    }
    None
}

pub fn decrypt_payload(parsed: &ParsedFile, master_key: &MasterKey) -> Result<StorePayload> {
    let cipher = XChaCha20Poly1305::new(master_key.as_bytes().into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&parsed.payload_nonce),
                Payload {
                    msg: &parsed.payload_ciphertext,
                    aad: &parsed.aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("store integrity check failed"))?,
    );
    let payload: StorePayload =
        serde_json::from_slice(&plain).context("parsing decrypted store payload")?;
    check_payload_limits(&payload)?;
    Ok(payload)
}

pub fn check_payload_limits(payload: &StorePayload) -> Result<()> {
    let mut total_items = 0usize;
    for col in &payload.collections {
        total_items = total_items
            .checked_add(col.items.len())
            .ok_or_else(|| anyhow::anyhow!("item count overflow"))?;
        if total_items > MAX_ITEMS {
            bail!("store exceeds limit of {MAX_ITEMS} items");
        }
        for item in &col.items {
            if item.secret.len() > MAX_SECRET_BYTES {
                bail!("secret exceeds limit of {MAX_SECRET_BYTES} bytes");
            }
        }
    }
    Ok(())
}

pub fn encode_store(
    header: &FileHeader,
    master_key: &MasterKey,
    payload: &StorePayload,
) -> Result<Vec<u8>> {
    check_payload_limits(payload)?;
    let header_bytes = serde_json::to_vec(header).context("encoding store header")?;
    if header_bytes.len() > MAX_HEADER_BYTES {
        bail!("store header exceeds maximum size of {MAX_HEADER_BYTES} bytes");
    }
    let plain = Zeroizing::new(serde_json::to_vec(payload).context("encoding store payload")?);
    let mut aad = Vec::with_capacity(16 + header_bytes.len());
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&header.version.to_le_bytes());
    aad.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(&header_bytes);

    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(master_key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("failed to encrypt store payload"))?;

    let total = aad.len() + 24 + ciphertext.len();
    if total > MAX_STORE_BYTES {
        bail!("store exceeds limit of {MAX_STORE_BYTES} bytes");
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&aad);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}
