use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

use crate::format::{
    decrypt_payload, encode_store, parse_envelope, try_unlock_account, try_unlock_password,
    unix_now, wrap_account_lock, wrap_password_lock, CollectionData, FileHeader, ItemData,
    LockKind, ParseError, StorePayload, CURRENT_VERSION, MAX_ITEMS, MAX_SECRET_BYTES,
};
use crate::mem::MasterKey;
use crate::states::{compute_store_state, StoreFacts, StoreState};

/// Resolves the store directory: `$XDG_DATA_HOME/recsecret` or `~/.local/share/recsecret`.
pub fn default_store_dir() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("recsecret"));
        }
    }
    let home = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".local/share/recsecret"))
}

/// Public, non-secret item metadata.
#[derive(Debug, Clone, Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub collection: String,
    pub label: String,
    pub item_type: String,
    pub attributes: BTreeMap<String, String>,
    pub content_type: String,
    pub created: u64,
    pub modified: u64,
    pub size: usize,
}

/// Summary of the store state without exposing secrets.
#[derive(Debug, Clone, Serialize)]
pub struct StoreStatusInfo {
    pub store_state: StoreState,
    pub store_code: &'static str,
    pub person_text: &'static str,
    pub agent_text: &'static str,
    pub next_actions: &'static [&'static str],
    pub path: Option<String>,
    pub ephemeral: bool,
    pub collections: Vec<String>,
    pub item_count: Option<usize>,
    pub lock_kinds: Vec<String>,
    pub notices: Vec<String>,
    pub broken_file: Option<String>,
}

/// RAII flock guard on `<store_dir>/.lock`.
struct DirLock {
    _file: File,
}

impl DirLock {
    fn acquire(dir: &Path) -> Result<Self> {
        ensure_private_dir(dir)?;
        let lock_path = dir.join(".lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .with_context(|| format!("opening lock file '{}'", lock_path.display()))?;
        // SAFETY: valid file descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("locking store directory");
        }
        Ok(Self { _file: file })
    }
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .with_context(|| format!("creating store directory '{}'", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        bail!("store path '{}' is not a directory", dir.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode & 0o700));
    }
    Ok(())
}

fn fsync_dir(dir: &Path) {
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}

fn read_file_bounded(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("opening '{}'", path.display()))?;
    let mut buf = Vec::new();
    let limit = (crate::format::MAX_STORE_BYTES as u64).saturating_add(1);
    Read::by_ref(&mut f)
        .take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading '{}'", path.display()))?;
    Ok(buf)
}

fn read_account_key(dir: &Path) -> Option<Zeroizing<[u8; 32]>> {
    let path = dir.join("account.key");
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() != 32 {
        return None;
    }
    let data = fs::read(&path).ok()?;
    if data.len() != 32 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&data);
    Some(key)
}

fn ensure_account_key(dir: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(existing) = read_account_key(dir) {
        return Ok(existing);
    }
    ensure_private_dir(dir)?;
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, raw.as_mut());
    let path = dir.join("account.key");
    let tmp = dir.join(format!(".account.key.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .context("creating account key temp file")?;
    f.write_all(raw.as_ref())?;
    f.sync_all()?;
    drop(f);
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).context("installing account key file");
    }
    fsync_dir(dir);
    Ok(raw)
}

/// Manages a password store on disk or purely in memory (guest/ephemeral).
pub struct Store {
    dir: Option<PathBuf>,
    header: Option<FileHeader>,
    master_key: Option<MasterKey>,
    payload: Option<StorePayload>,
    // Observable state flags (never persisted).
    newer_version: bool,
    both_unreadable: bool,
    recovered_from_old: bool,
    save_failed: bool,
    last_save_error: Option<String>,
    login_password_mismatch: bool,
    broken_file: Option<String>,
    ephemeral_notices: Vec<String>,
}

impl Store {
    /// Opens an in-memory-only store (for guest sessions and `session` collection).
    pub fn ephemeral() -> Self {
        Self {
            dir: None,
            header: None,
            master_key: Some(MasterKey::random()),
            payload: Some(StorePayload::default()),
            newer_version: false,
            both_unreadable: false,
            recovered_from_old: false,
            save_failed: false,
            last_save_error: None,
            login_password_mismatch: false,
            broken_file: None,
            ephemeral_notices: Vec::new(),
        }
    }

    /// Inspects the store directory without unlocking. Handles K6 (`newer`),
    /// K4 (`damaged` auto-recovery from `store.old` keeping the broken file),
    /// and K5 (`lost` keeping both files).
    pub fn open(dir: PathBuf) -> Result<Self> {
        let mut store = Self {
            dir: Some(dir),
            header: None,
            master_key: None,
            payload: None,
            newer_version: false,
            both_unreadable: false,
            recovered_from_old: false,
            save_failed: false,
            last_save_error: None,
            login_password_mismatch: false,
            broken_file: None,
            ephemeral_notices: Vec::new(),
        };
        store.refresh_from_disk()?;
        Ok(store)
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    pub fn is_ephemeral(&self) -> bool {
        self.dir.is_none()
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some() && self.payload.is_some()
    }

    pub fn state(&self) -> StoreState {
        let has_store_file = self
            .dir
            .as_ref()
            .is_some_and(|d| d.join("store").exists() || self.header.is_some());
        compute_store_state(StoreFacts {
            has_store_file,
            newer_version: self.newer_version,
            both_unreadable: self.both_unreadable,
            recovered_from_old: self.recovered_from_old,
            save_failed: self.save_failed,
            login_password_mismatch: self.login_password_mismatch,
            key_in_memory: self.master_key.is_some() && self.payload.is_some(),
        })
    }

    pub fn has_account_lock(&self) -> bool {
        self.header
            .as_ref()
            .is_some_and(|h| h.locks.iter().any(|l| matches!(l.kind, LockKind::Account { .. })))
    }

    pub fn has_password_lock(&self) -> bool {
        self.header
            .as_ref()
            .is_some_and(|h| h.locks.iter().any(|l| matches!(l.kind, LockKind::Password { .. })))
    }

    pub fn set_login_password_mismatch(&mut self, mismatch: bool) {
        self.login_password_mismatch = mismatch;
    }

    pub fn add_notice(&mut self, msg: String) {
        if let Some(ref mut h) = self.header {
            if !h.pending_notices.contains(&msg) {
                h.pending_notices.push(msg);
            }
        } else {
            self.ephemeral_notices.push(msg);
        }
    }

    /// Reads envelope metadata from disk. Never modifies a newer-version file.
    pub fn refresh_from_disk(&mut self) -> Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        let store_path = dir.join("store");
        let old_path = dir.join("store.old");

        if !store_path.exists() && !old_path.exists() {
            self.header = None;
            self.newer_version = false;
            self.both_unreadable = false;
            return Ok(());
        }

        // Try primary `store`.
        let primary_err = if store_path.exists() {
            match read_file_bounded(&store_path) {
                Ok(bytes) => match parse_envelope(&bytes) {
                    Ok(parsed) => {
                        self.header = Some(parsed.header);
                        self.newer_version = false;
                        self.both_unreadable = false;
                        return Ok(());
                    }
                    Err(ParseError::NewerVersion(_)) => {
                        self.newer_version = true;
                        self.header = None;
                        return Ok(());
                    }
                    Err(ParseError::Invalid(e)) => Some(e),
                },
                Err(e) => Some(format!("{e:#}")),
            }
        } else {
            Some("primary store file missing".to_string())
        };

        // Primary failed: try `store.old`.
        if old_path.exists() {
            if let Ok(old_bytes) = read_file_bounded(&old_path) {
                match parse_envelope(&old_bytes) {
                    Ok(parsed) => {
                        self.recover_from_old(&dir, &store_path, &old_bytes)?;
                        self.header = Some(parsed.header);
                        self.newer_version = false;
                        self.both_unreadable = false;
                        return Ok(());
                    }
                    Err(ParseError::NewerVersion(_)) => {
                        self.newer_version = true;
                        return Ok(());
                    }
                    Err(ParseError::Invalid(_)) => {}
                }
            }
        }

        // Neither could be parsed: keep both files untouched (K5 lost).
        let _ = primary_err;
        self.both_unreadable = true;
        self.header = None;
        self.payload = Some(StorePayload::default());
        Ok(())
    }

    fn recover_from_old(&mut self, dir: &Path, store_path: &Path, old_bytes: &[u8]) -> Result<()> {
        self.recovered_from_old = true;
        if store_path.exists() {
            let broken_name = format!("store.broken.{}", unix_now());
            let broken_path = dir.join(&broken_name);
            // Best-effort preserve broken file; if disk is read-only mark cannot_save.
            match fs::rename(store_path, &broken_path) {
                Ok(()) => {
                    self.broken_file = Some(broken_name);
                    if let Err(e) = write_atomic_no_backup(dir, store_path, old_bytes) {
                        self.save_failed = true;
                        self.last_save_error = Some(format!("{e:#}"));
                    }
                }
                Err(e) => {
                    self.save_failed = true;
                    self.last_save_error = Some(format!("{e:#}"));
                }
            }
            fsync_dir(dir);
        }
        Ok(())
    }

    /// Initializes a brand-new store file with a password lock (K0 -> K1).
    pub fn initialize_with_password(&mut self, password: &[u8]) -> Result<()> {
        if self.newer_version {
            bail!("store was written by a newer version of recsecret; refusing to overwrite");
        }
        let master = MasterKey::random();
        let lock = wrap_password_lock("pw-1".to_string(), &master, password)?;
        let header = FileHeader {
            version: CURRENT_VERSION,
            counter: 1,
            locks: vec![lock],
            pending_notices: std::mem::take(&mut self.ephemeral_notices),
        };
        let payload = StorePayload::default();
        self.save_inner(&header, &master, &payload)?;
        self.header = Some(header);
        self.master_key = Some(master);
        self.payload = Some(payload);
        self.both_unreadable = false;
        self.recovered_from_old = false;
        self.login_password_mismatch = false;
        Ok(())
    }

    /// Initializes a brand-new store file with an account lock (for autologin).
    pub fn initialize_with_account(&mut self) -> Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        if self.newer_version {
            bail!("store was written by a newer version of recsecret; refusing to overwrite");
        }
        let acct_key = ensure_account_key(&dir)?;
        let master = MasterKey::random();
        let lock = wrap_account_lock("acct-1".to_string(), "default".to_string(), &master, &acct_key)?;
        let header = FileHeader {
            version: CURRENT_VERSION,
            counter: 1,
            locks: vec![lock],
            pending_notices: std::mem::take(&mut self.ephemeral_notices),
        };
        let payload = StorePayload::default();
        self.save_inner(&header, &master, &payload)?;
        self.header = Some(header);
        self.master_key = Some(master);
        self.payload = Some(payload);
        self.both_unreadable = false;
        self.recovered_from_old = false;
        self.login_password_mismatch = false;
        Ok(())
    }

    /// Unlocks an existing store using a password. Returns `Ok(true)` if unlocked,
    /// `Ok(false)` if wrong password. Also handles AEAD failure on `store` falling back
    /// to `store.old` (K4 damaged) or marking K5 lost when both fail.
    pub fn unlock_with_password(&mut self, password: &[u8]) -> Result<bool> {
        let Some(dir) = self.dir.clone() else {
            return Ok(true);
        };
        if self.newer_version {
            bail!("store was written by a newer version of recsecret");
        }
        let store_path = dir.join("store");
        let old_path = dir.join("store.old");
        if !store_path.exists() && !old_path.exists() {
            return Ok(false);
        }

        // Attempt primary store.
        let mut primary_wrong_pw = false;
        if store_path.exists() {
            if let Ok(bytes) = read_file_bounded(&store_path) {
                match parse_envelope(&bytes) {
                    Ok(parsed) => match try_unlock_password(&parsed.header, password)? {
                        Some(master) => match decrypt_payload(&parsed, &master) {
                            Ok(payload) => {
                                self.header = Some(parsed.header);
                                self.master_key = Some(master);
                                self.payload = Some(payload);
                                self.login_password_mismatch = false;
                                return Ok(true);
                            }
                            Err(_) => {
                                // Password unwrapped key, but payload/header AAD failed -> damaged!
                            }
                        },
                        None => {
                            primary_wrong_pw = true;
                        }
                    },
                    Err(ParseError::NewerVersion(_)) => {
                        self.newer_version = true;
                        bail!("store was written by a newer version of recsecret");
                    }
                    Err(ParseError::Invalid(_)) => {}
                }
            }
        }

        // If primary header parsed cleanly and simply rejected the password, do NOT
        // treat it as damaged unless the caller couldn't parse it.
        if primary_wrong_pw {
            return Ok(false);
        }

        // Primary failed integrity check: try `store.old`.
        if old_path.exists() {
            if let Ok(old_bytes) = read_file_bounded(&old_path) {
                if let Ok(parsed) = parse_envelope(&old_bytes) {
                    match try_unlock_password(&parsed.header, password)? {
                        Some(master) => match decrypt_payload(&parsed, &master) {
                            Ok(payload) => {
                                self.recover_from_old(&dir, &store_path, &old_bytes)?;
                                self.header = Some(parsed.header);
                                self.master_key = Some(master);
                                self.payload = Some(payload);
                                self.login_password_mismatch = false;
                                return Ok(true);
                            }
                            Err(_) => {}
                        },
                        None => return Ok(false),
                    }
                }
            }
        }

        self.both_unreadable = true;
        self.payload = Some(StorePayload::default());
        bail!("neither store nor store.old could be decrypted");
    }

    /// Unlocks an existing store using the per-account autologin key file.
    pub fn unlock_with_account(&mut self) -> Result<bool> {
        let Some(dir) = self.dir.clone() else {
            return Ok(true);
        };
        if self.newer_version {
            bail!("store was written by a newer version of recsecret");
        }
        let Some(acct_key) = read_account_key(&dir) else {
            return Ok(false);
        };
        let store_path = dir.join("store");
        if !store_path.exists() {
            return Ok(false);
        }
        let bytes = read_file_bounded(&store_path)?;
        let parsed = match parse_envelope(&bytes) {
            Ok(p) => p,
            Err(ParseError::NewerVersion(_)) => {
                self.newer_version = true;
                bail!("store was written by a newer version of recsecret");
            }
            Err(ParseError::Invalid(e)) => bail!("{e}"),
        };
        let Some(master) = try_unlock_account(&parsed.header, &acct_key) else {
            return Ok(false);
        };
        let payload = decrypt_payload(&parsed, &master)?;
        self.header = Some(parsed.header);
        self.master_key = Some(master);
        self.payload = Some(payload);
        self.login_password_mismatch = false;
        Ok(true)
    }

    /// Locks the store and wipes the master key and decrypted payload from memory.
    pub fn lock(&mut self) {
        if self.dir.is_some() {
            self.master_key = None;
            self.payload = None;
        }
    }

    /// Adds or replaces the `password` lock without re-encrypting secrets with a new master key.
    /// (The payload AAD binds the header, so the payload ciphertext is re-sealed with the same master key.)
    pub fn change_password(&mut self, old_password: &[u8], new_password: &[u8]) -> Result<bool> {
        if !self.is_unlocked() {
            if !self.unlock_with_password(old_password)? {
                return Ok(false);
            }
        }
        let master = self.master_key.clone().context("store is locked")?;
        let mut header = self.header.clone().context("no store header")?;
        let payload = self.payload.clone().context("store payload unavailable")?;
        let new_lock = wrap_password_lock(format!("pw-{}", header.counter + 1), &master, new_password)?;
        header.locks.retain(|l| !matches!(l.kind, LockKind::Password { .. }));
        header.locks.push(new_lock);
        header.counter = header.counter.saturating_add(1);
        self.save_inner(&header, &master, &payload)?;
        self.header = Some(header);
        self.login_password_mismatch = false;
        Ok(true)
    }

    /// Adds an `account` lock (autologin) so the store opens without asking.
    pub fn enable_account_lock(&mut self) -> Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        let master = self.master_key.clone().context("store is locked")?;
        let mut header = self.header.clone().context("no store header")?;
        let payload = self.payload.clone().context("store payload unavailable")?;
        let acct_key = ensure_account_key(&dir)?;
        let lock = wrap_account_lock("acct-1".to_string(), "default".to_string(), &master, &acct_key)?;
        header.locks.retain(|l| !matches!(l.kind, LockKind::Account { .. }));
        header.locks.push(lock);
        header.counter = header.counter.saturating_add(1);
        self.save_inner(&header, &master, &payload)?;
        self.header = Some(header);
        Ok(())
    }

    /// Archives existing unreadable or K3 store files aside (never deletes) and creates a new store.
    pub fn start_new(&mut self, password: &[u8]) -> Result<Vec<String>> {
        let mut archived = Vec::new();
        if let Some(dir) = self.dir.clone() {
            if self.newer_version {
                bail!("store was written by a newer version of recsecret; refusing to replace");
            }
            let _lock = DirLock::acquire(&dir)?;
            let ts = unix_now();
            for name in ["store", "store.old"] {
                let p = dir.join(name);
                if p.exists() {
                    let target = format!("{name}.replaced.{ts}");
                    fs::rename(&p, dir.join(&target))
                        .with_context(|| format!("archiving '{name}' to '{target}'"))?;
                    archived.push(target);
                }
            }
            fsync_dir(&dir);
        }
        self.both_unreadable = false;
        self.recovered_from_old = false;
        self.save_failed = false;
        self.last_save_error = None;
        self.initialize_with_password(password)?;
        Ok(archived)
    }

    /// Returns store status. Calling this reports and clears the one-shot K4 recovery notice.
    pub fn status(&mut self, consume_recovery_notice: bool) -> StoreStatusInfo {
        let st = self.state();
        let lock_kinds = self
            .header
            .as_ref()
            .map(|h| {
                h.locks
                    .iter()
                    .map(|l| match l.kind {
                        LockKind::Password { .. } => "password".to_string(),
                        LockKind::Account { .. } => "account".to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let collections = self
            .payload
            .as_ref()
            .map(|p| p.collections.iter().map(|c| c.id.clone()).collect())
            .unwrap_or_default();
        let item_count = self
            .payload
            .as_ref()
            .map(|p| p.collections.iter().map(|c| c.items.len()).sum());
        let mut notices = self
            .header
            .as_ref()
            .map(|h| h.pending_notices.clone())
            .unwrap_or_default();
        notices.extend(self.ephemeral_notices.iter().cloned());
        if let Some(ref err) = self.last_save_error {
            notices.push(format!("save failed: {err}"));
        }
        if consume_recovery_notice && self.recovered_from_old {
            self.recovered_from_old = false;
        }
        StoreStatusInfo {
            store_state: st,
            store_code: st.code(),
            person_text: st.person_text(),
            agent_text: st.agent_text(),
            next_actions: st.next_actions(),
            path: self.dir.as_ref().map(|d| d.join("store").display().to_string()),
            ephemeral: self.is_ephemeral(),
            collections,
            item_count,
            lock_kinds,
            notices,
            broken_file: self.broken_file.clone(),
        }
    }

    pub fn list_items(
        &self,
        collection: Option<&str>,
        attrs: &BTreeMap<String, String>,
    ) -> Result<Vec<ItemSummary>> {
        let payload = self.payload.as_ref().context("store is locked")?;
        let col_filter = collection.map(|c| resolve_alias(payload, c));
        let mut out = Vec::new();
        for col in &payload.collections {
            if let Some(ref target) = col_filter {
                if &col.id != target {
                    continue;
                }
            }
            for item in &col.items {
                if attrs
                    .iter()
                    .all(|(k, v)| item.attributes.get(k).is_some_and(|iv| iv == v))
                {
                    out.push(ItemSummary {
                        id: item.id.clone(),
                        collection: col.id.clone(),
                        label: item.label.clone(),
                        item_type: item.item_type.clone(),
                        attributes: item.attributes.clone(),
                        content_type: item.content_type.clone(),
                        created: item.created,
                        modified: item.modified,
                        size: item.secret.len(),
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn get_item(
        &self,
        name_or_id: &str,
        attrs: &BTreeMap<String, String>,
    ) -> Result<Option<(ItemSummary, Zeroizing<Vec<u8>>)>> {
        let payload = self.payload.as_ref().context("store is locked")?;
        for col in &payload.collections {
            for item in &col.items {
                let name_ok = item.id == name_or_id || item.label == name_or_id;
                let attrs_ok = attrs
                    .iter()
                    .all(|(k, v)| item.attributes.get(k).is_some_and(|iv| iv == v));
                if name_ok && attrs_ok {
                    let summary = ItemSummary {
                        id: item.id.clone(),
                        collection: col.id.clone(),
                        label: item.label.clone(),
                        item_type: item.item_type.clone(),
                        attributes: item.attributes.clone(),
                        content_type: item.content_type.clone(),
                        created: item.created,
                        modified: item.modified,
                        size: item.secret.len(),
                    };
                    return Ok(Some((summary, Zeroizing::new(item.secret.clone()))));
                }
            }
        }
        Ok(None)
    }

    pub fn set_item(
        &mut self,
        collection: &str,
        label: &str,
        item_type: &str,
        content_type: &str,
        attributes: BTreeMap<String, String>,
        secret: &[u8],
        replace: bool,
    ) -> Result<ItemSummary> {
        if self.newer_version {
            bail!("store was written by a newer version of recsecret; refusing to save");
        }
        if secret.len() > MAX_SECRET_BYTES {
            bail!("secret exceeds limit of {MAX_SECRET_BYTES} bytes");
        }
        let mut payload = self.payload.clone().context("store is locked")?;
        let col_id = resolve_alias(&payload, collection);
        let now = unix_now();
        let col_idx = match payload.collections.iter().position(|c| c.id == col_id) {
            Some(i) => i,
            None => {
                payload.collections.push(CollectionData {
                    id: col_id.clone(),
                    label: collection.to_string(),
                    created: now,
                    modified: now,
                    items: Vec::new(),
                });
                payload.collections.len() - 1
            }
        };

        let existing_idx = if replace {
            payload.collections[col_idx]
                .items
                .iter()
                .position(|it| it.label == label && it.attributes == attributes)
        } else {
            None
        };

        let summary = if let Some(idx) = existing_idx {
            let item = &mut payload.collections[col_idx].items[idx];
            item.secret.zeroize();
            item.secret = secret.to_vec();
            item.item_type = item_type.to_string();
            item.content_type = content_type.to_string();
            item.modified = now;
            ItemSummary {
                id: item.id.clone(),
                collection: col_id.clone(),
                label: item.label.clone(),
                item_type: item.item_type.clone(),
                attributes: item.attributes.clone(),
                content_type: item.content_type.clone(),
                created: item.created,
                modified: item.modified,
                size: item.secret.len(),
            }
        } else {
            let total: usize = payload.collections.iter().map(|c| c.items.len()).sum();
            if total >= MAX_ITEMS {
                bail!("store exceeds limit of {MAX_ITEMS} items");
            }
            let id = format!("i{}", payload.next_id);
            payload.next_id = payload.next_id.saturating_add(1);
            let item = ItemData {
                id: id.clone(),
                label: label.to_string(),
                item_type: item_type.to_string(),
                attributes: attributes.clone(),
                secret: secret.to_vec(),
                content_type: content_type.to_string(),
                created: now,
                modified: now,
            };
            payload.collections[col_idx].items.push(item);
            ItemSummary {
                id,
                collection: col_id.clone(),
                label: label.to_string(),
                item_type: item_type.to_string(),
                attributes,
                content_type: content_type.to_string(),
                created: now,
                modified: now,
                size: secret.len(),
            }
        };
        payload.collections[col_idx].modified = now;

        if self.dir.is_some() {
            let master = self.master_key.clone().context("store is locked")?;
            let mut header = self.header.clone().context("no store header")?;
            header.counter = header.counter.saturating_add(1);
            self.save_inner(&header, &master, &payload)?;
            self.header = Some(header);
        }
        self.payload = Some(payload);
        Ok(summary)
    }

    pub fn remove_item(&mut self, name_or_id: &str, attrs: &BTreeMap<String, String>) -> Result<usize> {
        if self.newer_version {
            bail!("store was written by a newer version of recsecret; refusing to save");
        }
        let mut payload = self.payload.clone().context("store is locked")?;
        let mut removed = 0usize;
        let now = unix_now();
        for col in &mut payload.collections {
            let before = col.items.len();
            col.items.retain_mut(|item| {
                let name_ok = item.id == name_or_id || item.label == name_or_id;
                let attrs_ok = attrs
                    .iter()
                    .all(|(k, v)| item.attributes.get(k).is_some_and(|iv| iv == v));
                if name_ok && attrs_ok {
                    item.secret.zeroize();
                    false
                } else {
                    true
                }
            });
            if col.items.len() != before {
                removed += before - col.items.len();
                col.modified = now;
            }
        }
        if removed > 0 {
            if self.dir.is_some() {
                let master = self.master_key.clone().context("store is locked")?;
                let mut header = self.header.clone().context("no store header")?;
                header.counter = header.counter.saturating_add(1);
                self.save_inner(&header, &master, &payload)?;
                self.header = Some(header);
            }
            self.payload = Some(payload);
        }
        Ok(removed)
    }

    /// Exposes a mutable reference to payload and commits atomically (used by D-Bus/migration).
    pub fn with_payload_mut<T>(
        &mut self,
        f: impl FnOnce(&mut StorePayload) -> Result<T>,
    ) -> Result<T> {
        if self.newer_version {
            bail!("store was written by a newer version of recsecret; refusing to save");
        }
        let mut payload = self.payload.clone().context("store is locked")?;
        let result = f(&mut payload)?;
        if self.dir.is_some() {
            let master = self.master_key.clone().context("store is locked")?;
            let mut header = self.header.clone().context("no store header")?;
            header.counter = header.counter.saturating_add(1);
            self.save_inner(&header, &master, &payload)?;
            self.header = Some(header);
        }
        self.payload = Some(payload);
        Ok(result)
    }

    pub fn payload(&self) -> Option<&StorePayload> {
        self.payload.as_ref()
    }

    fn save_inner(
        &mut self,
        header: &FileHeader,
        master_key: &MasterKey,
        payload: &StorePayload,
    ) -> Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        let encoded = encode_store(header, master_key, payload)?;
        let res = write_atomic_with_backup(&dir, &encoded);
        match res {
            Ok(()) => {
                self.save_failed = false;
                self.last_save_error = None;
                Ok(())
            }
            Err(e) => {
                self.save_failed = true;
                self.last_save_error = Some(format!("{e:#}"));
                Err(e)
            }
        }
    }
}

fn resolve_alias(payload: &StorePayload, name: &str) -> String {
    payload
        .aliases
        .get(name)
        .cloned()
        .unwrap_or_else(|| name.to_string())
}

fn write_atomic_no_backup(dir: &Path, target: &Path, bytes: &[u8]) -> Result<()> {
    let tmp_name = format!(".{}.tmp.{}", target.file_name().unwrap_or_default().to_string_lossy(), std::process::id());
    let tmp_path = dir.join(&tmp_name);
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .with_context(|| format!("creating temp file '{}'", tmp_path.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).context("writing temp store file");
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).context("renaming temp store file into place");
    }
    fsync_dir(dir);
    Ok(())
}

/// Crash-safe atomic write with backup:
/// 1. flock(dir/.lock)
/// 2. Refuse if existing `store` has a newer format version (K6).
/// 3. Write new bytes to `.store.tmp.<pid>`, fsync.
/// 4. If existing `store` exists and is readable, copy it to `.store.old.tmp.<pid>`, fsync, rename to `store.old`, fsync dir.
/// 5. Rename `.store.tmp.<pid>` over `store`, fsync dir.
fn write_atomic_with_backup(dir: &Path, bytes: &[u8]) -> Result<()> {
    let _lock = DirLock::acquire(dir)?;
    let store_path = dir.join("store");
    let old_path = dir.join("store.old");

    if store_path.exists() {
        if let Ok(existing) = read_file_bounded(&store_path) {
            if let Err(ParseError::NewerVersion(v)) = parse_envelope(&existing) {
                bail!("store file uses newer format version {v}; refusing to overwrite");
            }
        }
    }

    let tmp_path = dir.join(format!(".store.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .with_context(|| format!("creating temp file '{}'", tmp_path.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e).context("cannot save store");
    }
    drop(f);

    if store_path.exists() {
        let old_tmp = dir.join(format!(".store.old.tmp.{}", std::process::id()));
        let copy_res = (|| -> Result<()> {
            let existing = fs::read(&store_path)?;
            let mut of = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&old_tmp)?;
            of.write_all(&existing)?;
            of.sync_all()?;
            drop(of);
            fs::rename(&old_tmp, &old_path)?;
            Ok(())
        })();
        if let Err(e) = copy_res {
            let _ = fs::remove_file(&old_tmp);
            let _ = fs::remove_file(&tmp_path);
            return Err(e).context("cannot save backup store.old");
        }
        fsync_dir(dir);
    }

    if let Err(e) = fs::rename(&tmp_path, &store_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).context("cannot replace store file");
    }
    let _ = fs::set_permissions(&store_path, fs::Permissions::from_mode(0o600));
    fsync_dir(dir);
    Ok(())
}
