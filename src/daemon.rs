use anyhow::{bail, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};
use std::task::Waker;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::dh::SessionCipher;
use crate::format::{unix_now, CollectionData, ItemData};
use crate::states::{QuestionState, StoreState};
use crate::store::Store;

/// Cooldown after a user cancels a password prompt, per calling program (`Q3`).
pub const CANCEL_COOLDOWN: Duration = Duration::from_secs(60);

/// One active D-Bus Secret Service session.
pub struct ActiveSession {
    pub id: String,
    pub path: String,
    pub owner: String,
    pub cipher: SessionCipher,
}

/// Action to execute once a caller's own password prompt succeeds.
#[derive(Clone)]
pub enum PromptAction {
    Unlock,
    CreateCollection {
        label: String,
        alias: String,
    },
    CreateItem {
        collection_id: String,
        label: String,
        item_type: String,
        content_type: String,
        attributes: BTreeMap<String, String>,
        secret: Zeroizing<Vec<u8>>,
        replace: bool,
    },
    UnlockObjects {
        paths: Vec<String>,
    },
}

/// One pending prompt object registered on D-Bus (each caller gets its own object path,
/// action, and result signature — review item 4 & 15).
pub struct PendingPrompt {
    pub path: String,
    pub caller: String,
    pub owner: String,
    pub action: PromptAction,
    pub started: bool,
}

/// One shared `recsecret-ask` dialog serving all waiting prompts (`Q1 asking`).
pub struct ActiveDialog {
    pub pid: Option<u32>,
    pub mode: PromptMode,
    pub waiting_paths: Vec<String>,
}

/// Temporary placeholder returned by `SearchItems` while the disk store is locked
/// (review item 10: attributes are encrypted on disk).
pub struct LockedSearch {
    pub path: String,
    pub owner: String,
    pub attributes: HashMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PromptMode {
    Unlock,
    OtherPassword,
    CreateStore,
}

pub struct InnerState {
    pub store: Store,
    /// In-memory `session` collection (never persisted).
    pub session_collection: CollectionData,
    pub next_session_id: u64,
    pub next_prompt_id: u64,
    pub next_locked_search_id: u64,
    pub next_ephemeral_item_id: u64,
    pub sessions: HashMap<String, ActiveSession>,
    /// Per-caller prompt objects indexed by object path.
    pub prompts: HashMap<String, PendingPrompt>,
    /// At most one `recsecret-ask` window open at a time.
    pub active_dialog: Option<ActiveDialog>,
    /// Locked search placeholders waiting for `Unlock`.
    pub locked_searches: HashMap<String, LockedSearch>,
    /// Currently registered D-Bus collection and item object paths (for two-way sync).
    pub registered_collections: HashSet<String>,
    pub registered_items: HashSet<String>,
    pub question_state: QuestionState,
    /// Map of caller process name -> last time that caller was cancelled (`Q3`).
    pub cancel_times: HashMap<String, Instant>,
    /// Active PAM sessions tracked via `pam_recsecret`.
    pub pam_sessions: usize,
    /// True while a background Argon2 unlock started by PAM is running.
    pub unlock_in_flight: bool,
    /// Cached login password from PAM when `K3 other_password` happens.
    pub pending_login_password: Option<Zeroizing<Vec<u8>>>,
    /// True when the daemon should exit cleanly (last PAM session closed or shutdown requested).
    pub shutdown: bool,
    pub shutdown_waker: Option<Waker>,
    /// Generation bumped whenever store state changes outside D-Bus (control socket / PAM).
    pub sync_gen: u64,
    /// A session bus that a second `recsecret serve` hands over ([`BusOffer`]).
    pub bus_offer: Option<BusOffer>,
    /// The desktop's variables that came with that bus, for `recsecret-ask`.
    pub desktop_env: BTreeMap<String, String>,
    pub sync_waker: Option<Waker>,
}

/// The variables that say where the desktop of a session is.
pub const DESKTOP_VARS: [&str; 5] =
    ["DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_CURRENT_DESKTOP"];

/// The session bus of a desktop that started after the login did: on OpenRC the login
/// starts `recsecret serve` before there is a bus, and the bus starts a second one when a
/// program asks for its passwords. That one hands its bus to the first and ends.
pub struct BusOffer {
    /// Its [`DESKTOP_VARS`], the bus's address among them.
    pub env: BTreeMap<String, String>,
    /// Whether the store is on that bus now, or why not.
    pub answer: std::sync::mpsc::Sender<Result<(), String>>,
}

pub struct DaemonState {
    pub inner: Mutex<InnerState>,
    unlock_cv: Condvar,
    shutdown_cv: Condvar,
}

impl DaemonState {
    pub fn new(store: Store) -> Arc<Self> {
        let now = unix_now();
        Arc::new(Self {
            inner: Mutex::new(InnerState {
                store,
                session_collection: CollectionData {
                    id: "session".to_string(),
                    label: "Session".to_string(),
                    created: now,
                    modified: now,
                    items: Vec::new(),
                },
                next_session_id: 1,
                next_prompt_id: 1,
                next_locked_search_id: 1,
                next_ephemeral_item_id: 1,
                sessions: HashMap::new(),
                prompts: HashMap::new(),
                active_dialog: None,
                locked_searches: HashMap::new(),
                registered_collections: HashSet::new(),
                registered_items: HashSet::new(),
                question_state: QuestionState::None,
                cancel_times: HashMap::new(),
                pam_sessions: 0,
                unlock_in_flight: false,
                pending_login_password: None,
                shutdown: false,
                shutdown_waker: None,
                sync_gen: 0,
                bus_offer: None,
                desktop_env: BTreeMap::new(),
                sync_waker: None,
            }),
            unlock_cv: Condvar::new(),
            shutdown_cv: Condvar::new(),
        })
    }

    /// Blocks until any in-flight PAM async Argon2 unlock completes (§7.2).
    pub fn wait_for_unlock(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while guard.unlock_in_flight {
            guard = self.unlock_cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Starts an asynchronous Argon2 unlock with the login password delivered by PAM.
    /// If the store was created by an earlier autologin (account lock only), opens it
    /// without asking and adds the password lock automatically (review item 7).
    pub fn start_pam_password_unlock(self: &Arc<Self>, password: Zeroizing<Vec<u8>>, track_session: bool) {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if track_session {
                guard.pam_sessions = guard.pam_sessions.saturating_add(1);
            }
            if guard.store.is_ephemeral() {
                return;
            }
            if guard.unlock_in_flight {
                return;
            }
            guard.unlock_in_flight = true;
        }
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            let mut opened_store = None;
            let mut init_new = false;
            {
                let mut guard = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                let st = guard.store.state();
                if st == StoreState::NoneYet {
                    init_new = true;
                } else if st == StoreState::Newer || st == StoreState::Lost {
                    guard.unlock_in_flight = false;
                    me.unlock_cv.notify_all();
                    return;
                } else if guard.store.is_unlocked() {
                    if !guard.store.has_password_lock() && !password.is_empty() {
                        let _ = guard.store.ensure_password_lock(&password);
                    }
                    guard.unlock_in_flight = false;
                    me.unlock_cv.notify_all();
                    return;
                } else if let Some(dir) = guard.store.dir() {
                    if let Ok(s) = Store::open(dir.to_path_buf()) {
                        opened_store = Some(s);
                    }
                }
            }

            if init_new {
                let mut guard = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !password.is_empty() && guard.store.initialize_with_password(&password).is_ok() {
                    // Auto-migrate legacy GNOME/KDE stores on first password login (K0, §9).
                    // Source files are opened read-only and never modified or deleted.
                    if let Ok(home) = std::env::var("HOME") {
                        for (legacy_path, fmt) in crate::migrate::auto_migrate_paths(std::path::Path::new(&home)) {
                            let bytes = match crate::migrate::read_bounded(&legacy_path) {
                                Ok(b) => b,
                                Err(e) => {
                                    guard.store.add_notice(format!(
                                        "could not read legacy store '{}': {e}",
                                        legacy_path.display()
                                    ));
                                    continue;
                                }
                            };
                            match crate::migrate::read_external(&legacy_path, &bytes, fmt, &password) {
                                Ok(report) => {
                                    for it in &report.items {
                                        if let Err(e) = guard.store.set_item(
                                            "login",
                                            &it.label,
                                            &it.item_type,
                                            &it.content_type,
                                            it.attributes.clone(),
                                            &it.secret,
                                            true,
                                        ) {
                                            guard.store.add_notice(format!(
                                                "could not import '{}' from '{}': {e}",
                                                it.label,
                                                legacy_path.display()
                                            ));
                                        }
                                    }
                                    for u in report.unreadable {
                                        guard.store.add_notice(u);
                                    }
                                }
                                Err(e) => {
                                    guard.store.add_notice(format!(
                                        "could not migrate '{}': {e}",
                                        legacy_path.display()
                                    ));
                                }
                            }
                        }
                    }
                }
                guard.unlock_in_flight = false;
                me.wake_sync_locked(&mut guard);
                me.unlock_cv.notify_all();
                return;
            }

            if let Some(mut s) = opened_store {
                // If store has only an account lock (from an earlier autologin), open it
                // and attach the login password lock cleanly instead of reporting K3.
                if s.has_account_lock()
                    && !s.has_password_lock()
                    && matches!(s.unlock_with_account(), Ok(true))
                {
                    if !password.is_empty() {
                        let _ = s.ensure_password_lock(&password);
                    }
                    let mut guard = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.store = s;
                    guard.pending_login_password = None;
                    guard.unlock_in_flight = false;
                    me.wake_sync_locked(&mut guard);
                    me.unlock_cv.notify_all();
                    return;
                }

                let mut state_mismatch = false;
                match s.unlock_with_password(&password) {
                    Ok(true) => {
                        let mut guard = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                        guard.store = s;
                        guard.pending_login_password = None;
                        guard.unlock_in_flight = false;
                        me.wake_sync_locked(&mut guard);
                        me.unlock_cv.notify_all();
                        return;
                    }
                    Ok(false) => {
                        state_mismatch = true;
                    }
                    Err(_) => {}
                }
                let mut guard = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.store = s;
                if state_mismatch {
                    guard.store.set_login_password_mismatch(true);
                    guard.pending_login_password = Some(password);
                }
                guard.unlock_in_flight = false;
                me.wake_sync_locked(&mut guard);
                me.unlock_cv.notify_all();
            } else {
                let mut guard = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.unlock_in_flight = false;
                me.unlock_cv.notify_all();
            }
        });
    }

    pub fn pam_account_unlock(&self, track_session: bool) -> Result<bool> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if track_session {
            guard.pam_sessions = guard.pam_sessions.saturating_add(1);
        }
        if guard.store.is_ephemeral() || guard.store.is_unlocked() {
            return Ok(true);
        }
        if guard.store.state() == StoreState::NoneYet {
            guard.store.initialize_with_account()?;
            self.wake_sync_locked(&mut guard);
            return Ok(true);
        }
        let ok = guard.store.unlock_with_account()?;
        if ok {
            self.wake_sync_locked(&mut guard);
        }
        Ok(ok)
    }

    pub fn pam_session_open(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pam_sessions = guard.pam_sessions.saturating_add(1);
        guard.pam_sessions
    }

    /// Decrements PAM session count; returns true if the daemon should now lock and exit.
    pub fn pam_session_close(&self) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pam_sessions > 0 {
            guard.pam_sessions -= 1;
        }
        if guard.pam_sessions == 0 {
            guard.store.lock();
            guard.pending_login_password = None;
            guard.shutdown = true;
            if let Some(w) = guard.shutdown_waker.take() {
                w.wake();
            }
            self.shutdown_cv.notify_all();
            return true;
        }
        false
    }

    /// Hands a session bus to the thread that serves the store, and waits until it is on it.
    pub fn offer_bus(&self, env: BTreeMap<String, String>) -> Result<(), String> {
        let (answer, answered) = std::sync::mpsc::channel();
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.bus_offer = Some(BusOffer { env, answer });
            self.wake_sync_locked(&mut guard);
        }
        answered
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| Err("the running recsecret did not take the session bus".to_string()))
    }

    /// The offered bus, when there is one. What was registered on the bus before it is forgotten.
    pub fn take_bus_offer(&self) -> Option<BusOffer> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let offer = guard.bus_offer.take()?;
        guard.desktop_env = offer.env.clone();
        guard.registered_collections.clear();
        guard.registered_items.clear();
        guard.sessions.clear();
        guard.prompts.clear();
        guard.locked_searches.clear();
        Some(offer)
    }

    pub fn has_display(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if ["WAYLAND_DISPLAY", "DISPLAY"].iter().any(|k| guard.desktop_env.contains_key(*k)) {
            return true;
        }
        let has_env = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        has_env("WAYLAND_DISPLAY") || has_env("DISPLAY")
    }

    pub fn is_rate_limited(&self, caller: &str) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .cancel_times
            .get(caller)
            .is_some_and(|t| t.elapsed() < CANCEL_COOLDOWN)
    }

    pub fn record_cancel(&self, caller: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.cancel_times.insert(caller.to_string(), Instant::now());
        guard.question_state = QuestionState::Cancelled;
    }

    pub fn create_session_item(
        &self,
        label: String,
        item_type: String,
        content_type: String,
        attributes: BTreeMap<String, String>,
        secret: Vec<u8>,
        replace: bool,
    ) -> Result<ItemData> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if secret.len() > crate::format::MAX_SECRET_BYTES {
            bail!("secret exceeds limit of {} bytes", crate::format::MAX_SECRET_BYTES);
        }
        let now = unix_now();
        if replace {
            if let Some(existing) = guard
                .session_collection
                .items
                .iter_mut()
                .find(|it| it.attributes == attributes)
            {
                existing.label = label;
                existing.item_type = item_type;
                existing.content_type = content_type;
                existing.secret = secret;
                existing.modified = now;
                return Ok(existing.clone());
            }
        }
        let id = format!("s{}", guard.next_ephemeral_item_id);
        guard.next_ephemeral_item_id = guard.next_ephemeral_item_id.saturating_add(1);
        let item = ItemData {
            id,
            label,
            item_type,
            attributes,
            secret,
            content_type,
            created: now,
            modified: now,
        };
        guard.session_collection.items.push(item.clone());
        guard.session_collection.modified = now;
        Ok(item)
    }

    fn wake_sync_locked(&self, guard: &mut InnerState) {
        guard.sync_gen = guard.sync_gen.wrapping_add(1);
        if let Some(w) = guard.sync_waker.take() {
            w.wake();
        }
    }

    pub fn notify_sync(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.wake_sync_locked(&mut guard);
    }

    pub fn sync_gen(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).sync_gen
    }

    pub fn wait_shutdown_or_sync(&self, last_gen: u64) -> impl std::future::Future<Output = Option<u64>> + '_ {
        std::future::poll_fn(move |cx| {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.shutdown {
                return std::task::Poll::Ready(None);
            }
            if g.sync_gen != last_gen {
                return std::task::Poll::Ready(Some(g.sync_gen));
            }
            g.shutdown_waker = Some(cx.waker().clone());
            g.sync_waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        })
    }

    pub fn signal_shutdown(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.store.lock();
        guard.pending_login_password = None;
        guard.shutdown = true;
        if let Some(w) = guard.shutdown_waker.take() {
            w.wake();
        }
        self.shutdown_cv.notify_all();
    }
}

/// Reads `/proc/<pid>/comm` and sanitizes it to plain printable text for display.
pub fn process_comm(pid: u32) -> String {
    let path = format!("/proc/{pid}/comm");
    std::fs::read_to_string(path)
        .ok()
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
