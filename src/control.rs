use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum concurrent client threads handling control socket requests.
const MAX_CONTROL_CLIENTS: usize = 32;
/// Maximum request or response line size on the control socket (2 MiB).
const MAX_CONTROL_LINE_BYTES: u64 = 2 * 1024 * 1024;
/// Socket read/write timeout for control connections.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

mod zeroizing_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        val.as_str().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }

    pub mod opt {
        use super::*;

        pub fn serialize<S: Serializer>(
            val: &Option<Zeroizing<String>>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            val.as_deref().map(String::as_str).serialize(s)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Zeroizing<String>>, D::Error> {
            Option::<String>::deserialize(d).map(|o| o.map(Zeroizing::new))
        }
    }
}

fn read_bounded_line(stream: UnixStream, buf: &mut Zeroizing<String>) -> Result<usize> {
    let mut reader = BufReader::new(stream.take(MAX_CONTROL_LINE_BYTES + 1));
    let n = reader.read_line(buf)?;
    if n as u64 > MAX_CONTROL_LINE_BYTES || buf.len() as u64 > MAX_CONTROL_LINE_BYTES {
        bail!("control message exceeds limit of {MAX_CONTROL_LINE_BYTES} bytes");
    }
    Ok(n)
}

use crate::daemon::DaemonState;
use crate::format::{parse_envelope, try_unlock_password, decrypt_payload, ParseError};
use crate::states::{QuestionState, StoreState};

/// Directory under `$XDG_RUNTIME_DIR/recsecret`.
pub fn runtime_dir() -> Result<PathBuf> {
    let runtime = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("/run/user/{}", unsafe { libc::geteuid() }));
    Ok(PathBuf::from(runtime).join("recsecret"))
}

/// Path of the per-user control socket: `$XDG_RUNTIME_DIR/recsecret/control`.
pub fn control_socket_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join("control"))
}

/// Exclusive instance lock held for the lifetime of `recsecret serve` (review item 6).
pub struct ServeLock {
    _file: File,
    pub socket_path: PathBuf,
}

impl Drop for ServeLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum ControlRequest {
    Status,
    List {
        collection: Option<String>,
        attrs: BTreeMap<String, String>,
    },
    Get {
        name: String,
        attrs: BTreeMap<String, String>,
    },
    Set {
        collection: String,
        label: String,
        item_type: String,
        content_type: String,
        attrs: BTreeMap<String, String>,
        #[serde(with = "zeroizing_serde")]
        secret_b64: Zeroizing<String>,
        replace: bool,
        account_lock: bool,
        #[serde(default, with = "zeroizing_serde::opt")]
        new_store_password: Option<Zeroizing<String>>,
    },
    Remove {
        name: String,
        attrs: BTreeMap<String, String>,
    },
    Unlock {
        account: bool,
        #[serde(default, with = "zeroizing_serde::opt")]
        password: Option<Zeroizing<String>>,
    },
    Lock,
    Import {
        file: String,
        format: String,
        #[serde(default, with = "zeroizing_serde::opt")]
        password: Option<Zeroizing<String>>,
    },
    StartNew {
        #[serde(with = "zeroizing_serde")]
        password: Zeroizing<String>,
    },
    PamUnlockPassword {
        #[serde(with = "zeroizing_serde")]
        password: Zeroizing<String>,
        track_session: bool,
    },
    PamUnlockAccount {
        track_session: bool,
    },
    PamChangePassword {
        #[serde(with = "zeroizing_serde")]
        old_password: Zeroizing<String>,
        #[serde(with = "zeroizing_serde")]
        new_password: Zeroizing<String>,
    },
    PamSessionOpen,
    PamSessionClose,
    /// The session bus of a desktop, from the `recsecret serve` that the bus started.
    JoinBus {
        env: BTreeMap<String, String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// Verifies peer UID via `SO_PEERCRED` matches our own effective UID.
fn verify_peer_uid(stream: &UnixStream) -> Result<()> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        bail!("failed to read peer credentials");
    }
    let my_uid = unsafe { libc::geteuid() };
    if cred.uid != my_uid {
        bail!("refusing control connection from uid {} (expected {my_uid})", cred.uid);
    }
    Ok(())
}

/// Sends a single request to the running control socket, returning `None` if no daemon listens.
pub fn try_send(req: &ControlRequest) -> Option<Result<ControlResponse>> {
    let path = control_socket_path().ok()?;
    let mut stream = UnixStream::connect(&path).ok()?;
    if let Err(e) = verify_peer_uid(&stream) {
        return Some(Err(e));
    }
    let res = (|| -> Result<ControlResponse> {
        let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONTROL_TIMEOUT));
        let line = Zeroizing::new(serde_json::to_string(req)?);
        writeln!(stream, "{}", line.as_str())?;
        stream.flush()?;
        let mut resp = Zeroizing::new(String::new());
        read_bounded_line(stream, &mut resp)?;
        let parsed: ControlResponse =
            serde_json::from_str(&resp).context("parsing control socket response")?;
        Ok(parsed)
    })();
    Some(res)
}

/// Acquires the exclusive `serve.lock` and binds the control socket WITHOUT spawning threads,
/// so the caller can install the seccomp filter across the entire process BEFORE any worker
/// thread starts (review items 6 and 18). `None` when another `recsecret serve` runs.
pub fn bind_control_server() -> Result<Option<(ServeLock, UnixListener)>> {
    let dir = runtime_dir()?;
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("creating '{}'", dir.display()))?;
    }
    let meta = fs::symlink_metadata(&dir)
        .with_context(|| format!("inspecting '{}'", dir.display()))?;
    if !meta.file_type().is_dir() {
        bail!("control directory '{}' is not a directory", dir.display());
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        bail!(
            "control directory '{}' is owned by uid {} (expected {my_uid})",
            dir.display(),
            meta.uid()
        );
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("restricting '{}'", dir.display()))?;

    let lock_path = dir.join("serve.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("opening '{}'", lock_path.display()))?;
    // Non-blocking exclusive lock: at most one `recsecret serve` of an account runs.
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Ok(None);
    }

    let sock_path = dir.join("control");
    if sock_path.exists() {
        // Safe to unlink now that we hold the exclusive serve.lock.
        let _ = fs::remove_file(&sock_path);
    }
    // Create the socket with mode 0600 from birth (restoring umask immediately).
    let old_umask = unsafe { libc::umask(0o077) };
    let bound = UnixListener::bind(&sock_path);
    unsafe { libc::umask(old_umask) };
    let listener = bound
        .with_context(|| format!("binding control socket '{}'", sock_path.display()))?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));

    Ok(Some((
        ServeLock {
            _file: lock_file,
            socket_path: sock_path,
        },
        listener,
    )))
}

struct ActiveClientGuard(Arc<AtomicUsize>);

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Starts accepting connections on the already-bound control socket listener.
pub fn spawn_control_accept_loop(listener: UnixListener, state: Arc<DaemonState>) {
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { continue };
            if verify_peer_uid(&stream).is_err() {
                continue;
            }
            let prev = active.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_CONTROL_CLIENTS {
                active.fetch_sub(1, Ordering::Release);
                let resp = ControlResponse {
                    ok: false,
                    error: Some("server busy: too many concurrent control connections".to_string()),
                    data: None,
                };
                if let Ok(out) = serde_json::to_string(&resp) {
                    let _ = writeln!(stream, "{out}");
                    let _ = stream.flush();
                }
                continue;
            }
            let guard = ActiveClientGuard(Arc::clone(&active));
            let st = Arc::clone(&state);
            std::thread::spawn(move || {
                let _guard = guard;
                let _ = handle_client(stream, st);
            });
        }
    });
}

fn handle_client(mut stream: UnixStream, state: Arc<DaemonState>) -> Result<()> {
    let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONTROL_TIMEOUT));
    let reader_stream = stream.try_clone()?;
    let mut line = Zeroizing::new(String::new());
    if let Err(e) = read_bounded_line(reader_stream, &mut line) {
        let resp = ControlResponse {
            ok: false,
            error: Some(format!("invalid request: {e}")),
            data: None,
        };
        let out = Zeroizing::new(serde_json::to_string(&resp)?);
        let _ = writeln!(stream, "{}", out.as_str());
        let _ = stream.flush();
        return Ok(());
    }
    let req: ControlRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let resp = ControlResponse {
                ok: false,
                error: Some(format!("invalid request: {e}")),
                data: None,
            };
            let out = Zeroizing::new(serde_json::to_string(&resp)?);
            writeln!(stream, "{}", out.as_str())?;
            return Ok(());
        }
    };
    let resp = dispatch(&state, req);
    if resp.ok {
        state.notify_sync();
    }
    let out = Zeroizing::new(serde_json::to_string(&resp)?);
    writeln!(stream, "{}", out.as_str())?;
    stream.flush()?;
    Ok(())
}

fn dispatch(state: &Arc<DaemonState>, req: ControlRequest) -> ControlResponse {
    let err = |msg: String| ControlResponse {
        ok: false,
        error: Some(msg),
        data: None,
    };
    let ok_val = |data: serde_json::Value| ControlResponse {
        ok: true,
        error: None,
        data: Some(data),
    };

    match req {
        ControlRequest::Status => {
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let info = g.store.status(true);
            let q = if g.unlock_in_flight {
                QuestionState::None
            } else {
                g.question_state
            };
            ok_val(serde_json::json!({
                "store_state": info.store_state,
                "store_code": info.store_code,
                "question_state": q,
                "question_code": q.code(),
                "person_text": info.person_text,
                "agent_text": info.agent_text,
                "next_actions": info.next_actions,
                "path": info.path,
                "ephemeral": info.ephemeral,
                "collections": info.collections,
                "item_count": info.item_count,
                "lock_kinds": info.lock_kinds,
                "notices": info.notices,
                "broken_file": info.broken_file,
                "unlock_in_flight": g.unlock_in_flight,
                "pam_sessions": g.pam_sessions,
            }))
        }
        ControlRequest::List { collection, attrs } => {
            state.wait_for_unlock();
            let g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.store.is_unlocked() {
                return err("store is locked".to_string());
            }
            match g.store.list_items(collection.as_deref(), &attrs) {
                Ok(items) => ok_val(serde_json::to_value(items).unwrap_or_default()),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::Get { name, attrs } => {
            state.wait_for_unlock();
            let g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.store.is_unlocked() {
                return err("store is locked".to_string());
            }
            match g.store.get_item(&name, &attrs) {
                Ok(Some((summary, secret))) => {
                    use base64::Engine;
                    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*secret));
                    ok_val(serde_json::json!({
                        "item": summary,
                        "secret_b64": b64.as_str(),
                    }))
                }
                Ok(None) => err(format!("item '{name}' not found")),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::Set {
            collection,
            label,
            item_type,
            content_type,
            attrs,
            secret_b64,
            replace,
            account_lock,
            new_store_password,
        } => {
            state.wait_for_unlock();
            use base64::Engine;
            let Ok(secret) = base64::engine::general_purpose::STANDARD.decode(secret_b64.as_str()) else {
                return err("invalid base64 secret".to_string());
            };
            let secret = Zeroizing::new(secret);
            let new_pw = new_store_password;
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.store.state() == StoreState::NoneYet {
                if account_lock {
                    if let Err(e) = g.store.initialize_with_account() {
                        return err(format!("{e:#}"));
                    }
                } else if let Some(ref pw) = new_pw {
                    if let Err(e) = g.store.initialize_with_password(pw.as_bytes()) {
                        return err(format!("{e:#}"));
                    }
                } else {
                    return err("store does not exist yet; supply a password or --account-lock".to_string());
                }
            }
            if !g.store.is_unlocked() {
                return err("store is locked".to_string());
            }
            match g
                .store
                .set_item(&collection, &label, &item_type, &content_type, attrs, &secret, replace)
            {
                Ok(summary) => {
                    if account_lock && !g.store.has_account_lock() {
                        if let Err(e) = g.store.enable_account_lock() {
                            return err(format!("{e:#}"));
                        }
                    }
                    ok_val(serde_json::to_value(summary).unwrap_or_default())
                }
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::Remove { name, attrs } => {
            state.wait_for_unlock();
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.store.is_unlocked() {
                return err("store is locked".to_string());
            }
            match g.store.remove_item(&name, &attrs) {
                Ok(n) => ok_val(serde_json::json!({ "removed": n })),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::Unlock { account, password } => {
            state.wait_for_unlock();
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let res = if account {
                g.store.unlock_with_account()
            } else if let Some(pw) = password {
                if pw.is_empty() {
                    return err("password cannot be empty".to_string());
                }
                g.store.unlock_with_password(pw.as_bytes())
            } else {
                return err("missing password".to_string());
            };
            match res {
                Ok(true) => {
                    g.question_state = QuestionState::None;
                    let info = g.store.status(true);
                    ok_val(serde_json::to_value(info).unwrap_or_default())
                }
                Ok(false) => err("wrong password or missing account lock".to_string()),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::Lock => {
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.store.lock();
            ok_val(serde_json::json!({ "locked": true }))
        }
        ControlRequest::Import {
            file,
            format,
            password,
        } => {
            state.wait_for_unlock();
            let pw = password;
            let path = std::path::Path::new(&file);
            let bytes = match crate::migrate::read_bounded(path) {
                Ok(b) => b,
                Err(e) => return err(format!("{e:#}")),
            };
            let detected = if format == "auto" {
                crate::migrate::detect_format(&bytes)
            } else if format == "gnome" {
                if bytes.starts_with(crate::migrate::gnome::BINARY_MAGIC) {
                    "gnome-binary"
                } else {
                    "gnome-plaintext"
                }
            } else {
                format.as_str()
            };

            if detected == "recsecret" {
                let parsed = match parse_envelope(&bytes) {
                    Ok(p) => p,
                    Err(ParseError::NewerVersion(v)) => {
                        return err(format!("import file uses newer format version {v}"));
                    }
                    Err(ParseError::Invalid(e)) => return err(e),
                };
                let Some(ref pw) = pw else {
                    return err("missing import file password".to_string());
                };
                if pw.is_empty() {
                    return err("password cannot be empty".to_string());
                }
                let key = match try_unlock_password(&parsed.header, pw.as_bytes()) {
                    Ok(Some(k)) => k,
                    Ok(None) => return err("wrong password for import file".to_string()),
                    Err(e) => return err(format!("{e:#}")),
                };
                let imported = match decrypt_payload(&parsed, &key) {
                    Ok(p) => p,
                    Err(e) => return err(format!("{e:#}")),
                };

                let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.store.is_lost() {
                    let _ = g.store.archive_lost_files();
                    if let Err(e) = g.store.initialize_with_password(pw.as_bytes()) {
                        return err(format!("{e:#}"));
                    }
                } else if g.store.state() == StoreState::NoneYet {
                    if let Err(e) = g.store.initialize_with_password(pw.as_bytes()) {
                        return err(format!("{e:#}"));
                    }
                }
                if !g.store.is_unlocked() {
                    return err("store is locked".to_string());
                }
                let mut count = 0usize;
                for col in &imported.collections {
                    for it in &col.items {
                        if let Err(e) = g.store.set_item(
                            &col.id,
                            &it.label,
                            &it.item_type,
                            &it.content_type,
                            it.attributes.clone(),
                            &it.secret,
                            true,
                        ) {
                            return err(format!("{e:#}"));
                        }
                        count += 1;
                    }
                }
                return ok_val(serde_json::json!({
                    "imported": count,
                    "format": "recsecret",
                    "unreadable": [],
                }));
            }

            let pw_bytes: &[u8] = pw.as_deref().map(|s| s.as_bytes()).unwrap_or(&[]);
            let report = match crate::migrate::read_external(path, &bytes, detected, pw_bytes) {
                Ok(r) => r,
                Err(e) => return err(format!("{e:#}")),
            };
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.store.is_lost() {
                let Some(ref pw) = pw else {
                    return err("store is lost; password is required to initialize a new store".to_string());
                };
                if pw.is_empty() {
                    return err("password cannot be empty".to_string());
                }
                let _ = g.store.archive_lost_files();
                if let Err(e) = g.store.initialize_with_password(pw.as_bytes()) {
                    return err(format!("{e:#}"));
                }
            } else if g.store.state() == StoreState::NoneYet {
                let Some(ref pw) = pw else {
                    return err("store does not exist yet; password is required".to_string());
                };
                if pw.is_empty() {
                    return err("password cannot be empty".to_string());
                }
                if let Err(e) = g.store.initialize_with_password(pw.as_bytes()) {
                    return err(format!("{e:#}"));
                }
            }
            if !g.store.is_unlocked() {
                return err("store is locked".to_string());
            }
            let mut count = 0usize;
            for it in &report.items {
                if let Err(e) = g.store.set_item(
                    "login",
                    &it.label,
                    &it.item_type,
                    &it.content_type,
                    it.attributes.clone(),
                    &it.secret,
                    true,
                ) {
                    return err(format!("{e:#}"));
                }
                count += 1;
            }
            for u in &report.unreadable {
                g.store.add_notice(u.clone());
            }
            ok_val(serde_json::json!({
                "imported": count,
                "format": report.format,
                "unreadable": report.unreadable,
            }))
        }
        ControlRequest::StartNew { password } => {
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            match g.store.start_new(password.as_bytes()) {
                Ok(archived) => ok_val(serde_json::json!({ "started_new": true, "archived": archived })),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::PamUnlockPassword {
            password,
            track_session,
        } => {
            let pw = Zeroizing::new(password.as_bytes().to_vec());
            state.start_pam_password_unlock(pw, track_session);
            ok_val(serde_json::json!({ "accepted": true }))
        }
        ControlRequest::PamUnlockAccount { track_session } => {
            match state.pam_account_unlock(track_session) {
                Ok(opened) => ok_val(serde_json::json!({ "opened": opened })),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::PamChangePassword {
            old_password,
            new_password,
        } => {
            state.wait_for_unlock();
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            match g
                .store
                .change_password(old_password.as_bytes(), new_password.as_bytes())
            {
                Ok(changed) => ok_val(serde_json::json!({ "changed": changed })),
                Err(e) => err(format!("{e:#}")),
            }
        }
        ControlRequest::PamSessionOpen => {
            let count = state.pam_session_open();
            ok_val(serde_json::json!({ "pam_sessions": count }))
        }
        ControlRequest::PamSessionClose => {
            let exiting = state.pam_session_close();
            ok_val(serde_json::json!({ "exiting": exiting }))
        }
        ControlRequest::JoinBus { env } => match state.offer_bus(env) {
            Ok(()) => ok_val(serde_json::json!({ "joined": true })),
            Err(e) => err(e),
        },
    }
}
