use anyhow::Context;
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use zbus::connection::Builder;
use zbus::interface;
use zbus::message::Header;
use zbus::names::UniqueName;
use zbus::object_server::SignalEmitter;
use zbus::wire::{Array, OwnedObjectPath, OwnedVariant, Str, Type, Variant};
use zbus::{Connection, DBusError, ObjectServer};
use zeroize::Zeroizing;

use crate::daemon::{
    process_comm, ActiveDialog, ActiveSession, DaemonState, LockedSearch, PendingPrompt,
    PromptAction, PromptMode,
};
use crate::dh::SessionCipher;
use crate::format::{unix_now, CollectionData, ItemData, MAX_ITEMS, MAX_SECRET_BYTES};
use crate::states::{QuestionState, StoreState};

pub const BUS_NAME: &str = "org.freedesktop.secrets";
pub const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const ALIAS_PREFIX: &str = "/org/freedesktop/secrets/aliases/";
const COL_PREFIX: &str = "/org/freedesktop/secrets/collection/";
const SESSION_PREFIX: &str = "/org/freedesktop/secrets/session/";
const PROMPT_PREFIX: &str = "/org/freedesktop/secrets/prompt/";
const LOCKED_SEARCH_PREFIX: &str = "_locked_";

/// Secret Service specification D-Bus errors (review item 22).
#[derive(DBusError, Debug)]
#[zbus(prefix = "org.freedesktop.Secret.Error")]
pub enum SecretError {
    #[zbus(error)]
    ZBus(zbus::Error),
    IsLocked(String),
    NoSession(String),
    NoSuchObject(String),
}

type Result<T> = std::result::Result<T, SecretError>;

/// Secret Service wire struct: `(oayays)` = `(session_path, parameters, value, content_type)`.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct SecretStruct {
    pub session: OwnedObjectPath,
    pub parameters: Vec<u8>,
    pub value: Vec<u8>,
    pub content_type: String,
}

fn obj_path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s.to_string())
        .unwrap_or_else(|_| OwnedObjectPath::try_from("/".to_string()).unwrap())
}

fn root_path() -> OwnedObjectPath {
    obj_path("/")
}

fn col_path(id: &str) -> String {
    format!("{COL_PREFIX}{id}")
}

fn item_path(col_id: &str, item_id: &str) -> String {
    format!("{COL_PREFIX}{col_id}/{item_id}")
}

fn sanitize_id(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if s.is_empty() { "collection".to_string() } else { s }
}

fn err_locked(msg: impl Into<String>) -> SecretError {
    SecretError::IsLocked(msg.into())
}

fn err_no_session(msg: impl Into<String>) -> SecretError {
    SecretError::NoSession(msg.into())
}

fn err_no_obj(msg: impl Into<String>) -> SecretError {
    SecretError::NoSuchObject(msg.into())
}

fn err_failed(msg: impl Into<String>) -> SecretError {
    SecretError::ZBus(zbus::Error::FDO(Box::new(zbus::fdo::Error::Failed(msg.into()))))
}

fn ov_str(s: String) -> OwnedVariant {
    OwnedVariant::from(Str::from(s))
}

fn ov_bytes(b: Vec<u8>) -> OwnedVariant {
    OwnedVariant::try_from(Array::from(b)).expect("valid byte array")
}

fn ov_paths(paths: Vec<OwnedObjectPath>) -> OwnedVariant {
    let arr = Array::from(paths);
    OwnedVariant::try_from(arr).expect("valid object path array")
}

fn ov_path(p: OwnedObjectPath) -> OwnedVariant {
    OwnedVariant::from(p.into_inner())
}

fn empty_result_for(action: &PromptAction) -> OwnedVariant {
    match action {
        PromptAction::Unlock | PromptAction::UnlockObjects { .. } => ov_paths(Vec::new()),
        PromptAction::CreateCollection { .. } | PromptAction::CreateItem { .. } => ov_path(root_path()),
    }
}

fn extract_str_prop(props: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    let v = props.get(key)?;
    Variant::try_from(v).ok()?.downcast::<String>().ok()
}

fn extract_dict_prop(props: &HashMap<String, OwnedVariant>, key: &str) -> Option<BTreeMap<String, String>> {
    let v = props.get(key)?;
    Variant::try_from(v).ok()?.downcast::<BTreeMap<String, String>>().ok()
}

fn parse_col_from_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix(COL_PREFIX)?;
    if rest.contains('/') {
        return None;
    }
    Some(rest.to_string())
}

fn parse_item_from_path(path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix(COL_PREFIX)?;
    let (c, i) = rest.split_once('/')?;
    if i.contains('/') {
        return None;
    }
    Some((c.to_string(), i.to_string()))
}

fn sender_str(header: &Header<'_>) -> String {
    header
        .sender()
        .map(UniqueName::to_string)
        .unwrap_or_default()
}

async fn resolve_caller_comm(conn: &Connection, header: &Header<'_>) -> String {
    let Some(sender) = header.sender() else {
        return "unknown".to_string();
    };
    let reply = conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetConnectionUnixProcessID",
            &(sender.as_str(),),
        )
        .await;
    match reply {
        Ok(msg) => msg
            .body()
            .deserialize::<u32>()
            .map(process_comm)
            .unwrap_or_else(|_| "unknown".to_string()),
        Err(_) => "unknown".to_string(),
    }
}

/// True when the persistent store requires an unlock before reading or writing (review item 11).
fn disk_store_needs_unlock(g: &crate::daemon::InnerState) -> bool {
    let st = g.store.state();
    if st == StoreState::Newer || st == StoreState::Lost || st == StoreState::NoneYet {
        return false;
    }
    !g.store.is_unlocked()
}

/// True if the caller holds a valid session owned by `sender` (review item 21).
fn check_session_owner<'a>(
    g: &'a crate::daemon::InnerState,
    session_path: &str,
    sender: &str,
) -> Result<&'a ActiveSession> {
    let sess = g
        .sessions
        .get(session_path)
        .ok_or_else(|| err_no_session("session not found"))?;
    if !sess.owner.is_empty() && !sender.is_empty() && sess.owner != sender {
        return Err(err_no_session("session belongs to another client"));
    }
    Ok(sess)
}

/// Resolves the live target collection id for a collection or alias path (review item 16).
fn resolve_collection_target(g: &crate::daemon::InnerState, id_or_alias: &str, is_alias: bool) -> String {
    if !is_alias {
        return id_or_alias.to_string();
    }
    if id_or_alias == "session" {
        return "session".to_string();
    }
    g.store
        .payload()
        .and_then(|pl| pl.aliases.get(id_or_alias).cloned())
        .unwrap_or_else(|| "login".to_string())
}

// =========================================================================
// org.freedesktop.Secret.Service
// =========================================================================

pub struct ServiceIface {
    pub state: Arc<DaemonState>,
    pub conn: Connection,
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl ServiceIface {
    async fn open_session(
        &self,
        algorithm: String,
        input: Variant<'_>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedVariant, OwnedObjectPath)> {
        let owner = sender_str(&header);

        let (output_var, cipher) = match algorithm.as_str() {
            "plain" => (ov_str(String::new()), SessionCipher::Plain),
            "dh-ietf1024-sha256-aes128-cbc-pkcs7" => {
                let client_bytes: Vec<u8> = input
                    .downcast::<Vec<u8>>()
                    .map_err(|_| err_failed("expected byte array for DH public key"))?;
                let (server_pub, cipher) =
                    SessionCipher::negotiate_dh(&client_bytes).map_err(|e| err_failed(format!("{e:#}")))?;
                (ov_bytes(server_pub), cipher)
            }
            other => {
                return Err(SecretError::ZBus(zbus::Error::FDO(Box::new(
                    zbus::fdo::Error::NotSupported(format!("unsupported session algorithm '{other}'")),
                ))));
            }
        };

        let path = {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let id = format!("s{}", g.next_session_id);
            g.next_session_id = g.next_session_id.saturating_add(1);
            let path = format!("{SESSION_PREFIX}{id}");
            g.sessions.insert(
                path.clone(),
                ActiveSession {
                    id,
                    path: path.clone(),
                    owner: owner.clone(),
                    cipher,
                },
            );
            path
        };

        let sess_iface = SessionIface {
            state: Arc::clone(&self.state),
            path: path.clone(),
            owner,
        };
        self.conn
            .object_server()
            .at(path.as_str(), sess_iface)
            .await
            .map_err(|e| err_failed(format!("registering session: {e}")))?;

        Ok((output_var, obj_path(&path)))
    }

    async fn create_collection(
        &self,
        properties: HashMap<String, OwnedVariant>,
        alias: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath)> {
        self.state.wait_for_unlock();
        let owner = sender_str(&header);
        let caller = resolve_caller_comm(&self.conn, &header).await;
        let label = extract_str_prop(&properties, "org.freedesktop.Secret.Collection.Label")
            .unwrap_or_else(|| if alias.is_empty() { "Collection".to_string() } else { alias.clone() });

        let (st, need_unlock, existing_alias) = {
            let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let existing = if !alias.is_empty() {
                if alias == "session" {
                    Some(col_path("session"))
                } else {
                    g.store
                        .payload()
                        .and_then(|pl| pl.aliases.get(&alias).map(|id| col_path(id)))
                        .or_else(|| {
                            if (alias == "default" || alias == "login") && g.store.has_disk_store() {
                                Some(col_path("login"))
                            } else {
                                None
                            }
                        })
                }
            } else {
                None
            };
            (g.store.state(), disk_store_needs_unlock(&g), existing)
        };
        if st == StoreState::Newer {
            return Err(err_failed(st.person_text()));
        }
        // Spec requirement (review item 16): if alias already exists, return it.
        if let Some(existing) = existing_alias {
            return Ok((obj_path(&existing), root_path()));
        }
        if need_unlock {
            let prompt_path = create_prompt_object(
                &self.state,
                &self.conn,
                caller,
                owner,
                PromptAction::CreateCollection { label, alias },
            )
            .await?;
            return Ok((root_path(), obj_path(&prompt_path)));
        }
        if st == StoreState::NoneYet {
            let prompt_path = create_prompt_object(
                &self.state,
                &self.conn,
                caller,
                owner,
                PromptAction::CreateCollection { label, alias },
            )
            .await?;
            return Ok((root_path(), obj_path(&prompt_path)));
        }

        let created_path = create_collection_now(&self.state, &self.conn, &label, &alias).await?;
        Ok((obj_path(&created_path), root_path()))
    }

    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        self.state.wait_for_unlock();
        sync_disk_objects(&self.state, &self.conn).await;
        let owner = sender_str(&header);
        let mut unlocked = Vec::new();
        let mut locked = Vec::new();
        let placeholder_to_reg: Option<String>;
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let match_attrs = |it: &ItemData| {
                attributes
                    .iter()
                    .all(|(k, v)| it.attributes.get(k).is_some_and(|iv| iv == v))
            };

            // Always search in-memory `session` collection (always unlocked).
            for it in &g.session_collection.items {
                if match_attrs(it) {
                    unlocked.push(obj_path(&item_path("session", &it.id)));
                }
            }
            if let Some(payload) = g.store.payload() {
                for col in &payload.collections {
                    for it in &col.items {
                        if match_attrs(it) {
                            unlocked.push(obj_path(&item_path(&col.id, &it.id)));
                        }
                    }
                }
                placeholder_to_reg = None;
            } else if disk_store_needs_unlock(&g) {
                // Review item 10: attributes are encrypted on disk, so return a temporary
                // locked placeholder item that resolves to real matches after Unlock.
                let lid = format!("{LOCKED_SEARCH_PREFIX}{}", g.next_locked_search_id);
                g.next_locked_search_id = g.next_locked_search_id.saturating_add(1);
                let lpath = item_path("login", &lid);
                g.locked_searches.insert(
                    lpath.clone(),
                    LockedSearch {
                        path: lpath.clone(),
                        owner,
                        attributes,
                    },
                );
                locked.push(obj_path(&lpath));
                placeholder_to_reg = Some(lpath);
            } else {
                placeholder_to_reg = None;
            }
        }
        if let Some(lpath) = placeholder_to_reg {
            let iface = LockedPlaceholderItemIface {
                state: Arc::clone(&self.state),
            };
            let _ = self.conn.object_server().at(lpath.as_str(), iface).await;
        }
        Ok((unlocked, locked))
    }

    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        self.state.wait_for_unlock();
        let owner = sender_str(&header);
        let caller = resolve_caller_comm(&self.conn, &header).await;
        let (st, need_unlock) = {
            let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let st = g.store.state();
            let wants_disk = objects
                .iter()
                .any(|p| !p.as_str().starts_with("/org/freedesktop/secrets/collection/session"));
            (st, wants_disk && disk_store_needs_unlock(&g))
        };
        if st == StoreState::Newer {
            return Err(err_failed(st.person_text()));
        }
        if !need_unlock {
            return Ok((objects, root_path()));
        }
        let paths: Vec<String> = objects.iter().map(|p| p.as_str().to_string()).collect();
        let prompt_path = create_prompt_object(
            &self.state,
            &self.conn,
            caller,
            owner,
            PromptAction::UnlockObjects { paths },
        )
        .await?;
        Ok((Vec::new(), obj_path(&prompt_path)))
    }

    async fn lock(
        &self,
        objects: Vec<OwnedObjectPath>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        self.state.wait_for_unlock();
        let mut locked = Vec::new();
        let mut lock_disk = false;
        for p in &objects {
            if p.as_str().starts_with("/org/freedesktop/secrets/collection/session") {
                continue;
            }
            lock_disk = true;
            locked.push(p.clone());
        }
        if lock_disk {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.store.lock();
        }
        sync_disk_objects(&self.state, &self.conn).await;
        Ok((locked, root_path()))
    }

    async fn get_secrets(
        &self,
        items: Vec<OwnedObjectPath>,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<HashMap<OwnedObjectPath, SecretStruct>> {
        self.state.wait_for_unlock();
        let sender = sender_str(&header);
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sess = check_session_owner(&g, session.as_str(), &sender)?;
        let mut out = HashMap::new();
        for p in items {
            let Some((col_id, item_id)) = parse_item_from_path(p.as_str()) else {
                continue;
            };
            let item = if col_id == "session" {
                g.session_collection.items.iter().find(|it| it.id == item_id)
            } else {
                g.store.payload().and_then(|pl| {
                    pl.collections
                        .iter()
                        .find(|c| c.id == col_id)
                        .and_then(|c| c.items.iter().find(|it| it.id == item_id))
                })
            };
            if let Some(it) = item {
                let (params, val) = sess
                    .cipher
                    .encrypt(&it.secret)
                    .map_err(|e| err_failed(format!("{e:#}")))?;
                out.insert(
                    p,
                    SecretStruct {
                        session: session.clone(),
                        parameters: params,
                        value: val,
                        content_type: it.content_type.clone(),
                    },
                );
            }
        }
        Ok(out)
    }

    async fn read_alias(&self, name: String) -> Result<OwnedObjectPath> {
        self.state.wait_for_unlock();
        if name == "session" {
            return Ok(obj_path(&col_path("session")));
        }
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pl) = g.store.payload() {
            if let Some(target) = pl.aliases.get(&name) {
                return Ok(obj_path(&col_path(target)));
            }
        } else if name == "default" || name == "login" {
            return Ok(obj_path(&col_path("login")));
        }
        Ok(root_path())
    }

    async fn set_alias(&self, name: String, collection: OwnedObjectPath) -> Result<()> {
        self.state.wait_for_unlock();
        if name == "session" {
            return Err(err_failed("cannot reassign session alias"));
        }
        let target_id = if collection.as_str() == "/" {
            None
        } else {
            Some(
                parse_col_from_path(collection.as_str())
                    .ok_or_else(|| err_no_obj("invalid collection object path"))?,
            )
        };
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.store.is_unlocked() {
                return Err(err_locked("store is locked"));
            }
            g.store
                .with_payload_mut(|pl| {
                    if let Some(id) = target_id.clone() {
                        pl.aliases.insert(name.clone(), id);
                    } else {
                        pl.aliases.remove(&name);
                    }
                    Ok(())
                })
                .map_err(|e| err_failed(format!("{e:#}")))?;
        }
        let alias_path = format!("{ALIAS_PREFIX}{name}");
        if target_id.is_some() {
            let _ = self
                .conn
                .object_server()
                .at(
                    alias_path.as_str(),
                    CollectionIface {
                        state: Arc::clone(&self.state),
                        conn: self.conn.clone(),
                        id: name,
                        is_alias: true,
                    },
                )
                .await;
        } else {
            let _ = self
                .conn
                .object_server()
                .remove::<CollectionIface, _>(alias_path.as_str())
                .await;
        }
        Ok(())
    }

    #[zbus(property)]
    async fn collections(&self) -> Vec<OwnedObjectPath> {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = vec![obj_path(&col_path("session"))];
        if let Some(pl) = g.store.payload() {
            for col in &pl.collections {
                out.push(obj_path(&col_path(&col.id)));
            }
        } else {
            out.push(obj_path(&col_path("login")));
        }
        out
    }

    #[zbus(signal)]
    async fn collection_created(
        emitter: &SignalEmitter<'_>,
        collection: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_deleted(
        emitter: &SignalEmitter<'_>,
        collection: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_changed(
        emitter: &SignalEmitter<'_>,
        collection: OwnedObjectPath,
    ) -> zbus::Result<()>;
}

/// Creates a dedicated Prompt object for a single caller & action (review item 4).
async fn create_prompt_object(
    state: &Arc<DaemonState>,
    conn: &Connection,
    caller: String,
    owner: String,
    action: PromptAction,
) -> Result<String> {
    let prompt_path = {
        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = format!("p{}", g.next_prompt_id);
        g.next_prompt_id = g.next_prompt_id.saturating_add(1);
        let path = format!("{PROMPT_PREFIX}{id}");
        g.prompts.insert(
            path.clone(),
            PendingPrompt {
                path: path.clone(),
                caller,
                owner,
                action,
                started: false,
            },
        );
        path
    };
    let iface = PromptIface {
        state: Arc::clone(state),
        conn: conn.clone(),
        path: prompt_path.clone(),
    };
    conn.object_server()
        .at(prompt_path.as_str(), iface)
        .await
        .map_err(|e| err_failed(format!("registering prompt: {e}")))?;
    Ok(prompt_path)
}

// =========================================================================
// org.freedesktop.Secret.Collection (supports dynamic alias resolution)
// =========================================================================

pub struct CollectionIface {
    pub state: Arc<DaemonState>,
    pub conn: Connection,
    pub id: String,
    pub is_alias: bool,
}

impl CollectionIface {
    fn target_id(&self) -> String {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        resolve_collection_target(&g, &self.id, self.is_alias)
    }
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl CollectionIface {
    async fn delete(&self) -> Result<OwnedObjectPath> {
        self.state.wait_for_unlock();
        let target = self.target_id();
        if target == "session" || target == "login" {
            return Err(err_failed("cannot delete built-in collection"));
        }
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.store.is_unlocked() {
                return Err(err_locked("store is locked"));
            }
            g.store
                .with_payload_mut(|pl| {
                    pl.collections.retain(|c| c.id != target);
                    pl.aliases.retain(|_, v| v != &target);
                    Ok(())
                })
                .map_err(|e| err_failed(format!("{e:#}")))?;
        }
        sync_disk_objects(&self.state, &self.conn).await;
        let _ = self
            .conn
            .emit_signal(
                Option::<&str>::None,
                SERVICE_PATH,
                "org.freedesktop.Secret.Service",
                "CollectionDeleted",
                &(obj_path(&col_path(&target)),),
            )
            .await;
        Ok(root_path())
    }

    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<OwnedObjectPath>> {
        self.state.wait_for_unlock();
        sync_disk_objects(&self.state, &self.conn).await;
        let target = self.target_id();
        let owner = sender_str(&header);
        let mut out = Vec::new();
        let placeholder_to_reg: Option<String>;
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let col = if target == "session" {
                Some(&g.session_collection)
            } else {
                g.store
                    .payload()
                    .and_then(|pl| pl.collections.iter().find(|c| c.id == target))
            };
            if let Some(c) = col {
                for it in &c.items {
                    if attributes
                        .iter()
                        .all(|(k, v)| it.attributes.get(k).is_some_and(|iv| iv == v))
                    {
                        out.push(obj_path(&item_path(&target, &it.id)));
                    }
                }
                placeholder_to_reg = None;
            } else if target != "session" && disk_store_needs_unlock(&g) {
                let lid = format!("{LOCKED_SEARCH_PREFIX}{}", g.next_locked_search_id);
                g.next_locked_search_id = g.next_locked_search_id.saturating_add(1);
                let lpath = item_path(&target, &lid);
                g.locked_searches.insert(
                    lpath.clone(),
                    LockedSearch {
                        path: lpath.clone(),
                        owner,
                        attributes,
                    },
                );
                out.push(obj_path(&lpath));
                placeholder_to_reg = Some(lpath);
            } else {
                placeholder_to_reg = None;
            }
        }
        if let Some(lpath) = placeholder_to_reg {
            let _ = self
                .conn
                .object_server()
                .at(lpath.as_str(), LockedPlaceholderItemIface { state: Arc::clone(&self.state) })
                .await;
        }
        Ok(out)
    }

    async fn create_item(
        &self,
        properties: HashMap<String, OwnedVariant>,
        secret: SecretStruct,
        replace: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath)> {
        self.state.wait_for_unlock();
        let target = self.target_id();
        let sender = sender_str(&header);
        let label = extract_str_prop(&properties, "org.freedesktop.Secret.Item.Label")
            .unwrap_or_else(|| "Secret".to_string());
        let item_type = extract_str_prop(&properties, "org.freedesktop.Secret.Item.Type")
            .unwrap_or_else(|| "org.freedesktop.Secret.Generic".to_string());
        let attributes = extract_dict_prop(&properties, "org.freedesktop.Secret.Item.Attributes")
            .unwrap_or_default();

        // Decrypt secret from caller's session cipher (verifying session owner — item 21).
        let plaintext = {
            let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let sess = check_session_owner(&g, secret.session.as_str(), &sender)?;
            Zeroizing::new(
                sess.cipher
                    .decrypt(&secret.parameters, &secret.value)
                    .map_err(|e| err_failed(format!("{e:#}")))?,
            )
        };
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(err_failed(format!("secret exceeds limit of {MAX_SECRET_BYTES} bytes")));
        }

        if target == "session" {
            let item = self
                .state
                .create_session_item(
                    label,
                    item_type,
                    secret.content_type,
                    attributes,
                    plaintext.to_vec(),
                    replace,
                )
                .map_err(|e| err_failed(format!("{e:#}")))?;
            let path = item_path("session", &item.id);
            register_item_iface(&self.state, &self.conn, "session", &item.id).await?;
            emit_item_signal(&self.conn, "session", "ItemCreated", &path).await;
            return Ok((obj_path(&path), root_path()));
        }

        let caller = resolve_caller_comm(&self.conn, &header).await;
        let (st, need_unlock) = {
            let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.store.state(), disk_store_needs_unlock(&g))
        };
        if st == StoreState::Newer {
            return Err(err_failed(st.person_text()));
        }
        // Review item 7: NEVER call initialize_with_account() on D-Bus CreateItem!
        // Prompt to create/unlock a password-protected store instead.
        if st == StoreState::NoneYet || need_unlock {
            let prompt_path = create_prompt_object(
                &self.state,
                &self.conn,
                caller,
                sender,
                PromptAction::CreateItem {
                    collection_id: target,
                    label,
                    item_type,
                    content_type: secret.content_type,
                    attributes,
                    secret: plaintext,
                    replace,
                },
            )
            .await?;
            return Ok((root_path(), obj_path(&prompt_path)));
        }

        let (item_id, replaced) = save_disk_item(
            &self.state,
            &target,
            label,
            item_type,
            secret.content_type,
            attributes,
            &plaintext,
            replace,
        )?;
        let path = item_path(&target, &item_id);
        register_item_iface(&self.state, &self.conn, &target, &item_id).await?;
        let sig = if replaced { "ItemChanged" } else { "ItemCreated" };
        emit_item_signal(&self.conn, &target, sig, &path).await;
        Ok((obj_path(&path), root_path()))
    }

    #[zbus(property)]
    async fn items(&self) -> Vec<OwnedObjectPath> {
        let target = self.target_id();
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let col = if target == "session" {
            Some(&g.session_collection)
        } else {
            g.store
                .payload()
                .and_then(|pl| pl.collections.iter().find(|c| c.id == target))
        };
        col.map(|c| {
            c.items
                .iter()
                .map(|it| obj_path(&item_path(&target, &it.id)))
                .collect()
        })
        .unwrap_or_default()
    }

    #[zbus(property)]
    async fn label(&self) -> String {
        let target = self.target_id();
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        if target == "session" {
            return g.session_collection.label.clone();
        }
        g.store
            .payload()
            .and_then(|pl| pl.collections.iter().find(|c| c.id == target).map(|c| c.label.clone()))
            .unwrap_or_else(|| "Login".to_string())
    }

    #[zbus(property)]
    async fn set_label(&self, value: String) -> Result<()> {
        let target = self.target_id();
        if target == "session" {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.session_collection.label = value;
            g.session_collection.modified = unix_now();
            return Ok(());
        }
        let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.store.is_unlocked() {
            return Err(err_locked("store is locked"));
        }
        g.store
            .with_payload_mut(|pl| {
                if let Some(c) = pl.collections.iter_mut().find(|c| c.id == target) {
                    c.label = value;
                    c.modified = unix_now();
                }
                Ok(())
            })
            .map_err(|e| err_failed(format!("{e:#}")))
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        let target = self.target_id();
        if target == "session" {
            return false;
        }
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        disk_store_needs_unlock(&g)
    }

    #[zbus(property)]
    async fn created(&self) -> u64 {
        let target = self.target_id();
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        if target == "session" {
            return g.session_collection.created;
        }
        g.store
            .payload()
            .and_then(|pl| pl.collections.iter().find(|c| c.id == target).map(|c| c.created))
            .unwrap_or(0)
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        let target = self.target_id();
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        if target == "session" {
            return g.session_collection.modified;
        }
        g.store
            .payload()
            .and_then(|pl| pl.collections.iter().find(|c| c.id == target).map(|c| c.modified))
            .unwrap_or(0)
    }

    #[zbus(signal)]
    async fn item_created(emitter: &SignalEmitter<'_>, item: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_deleted(emitter: &SignalEmitter<'_>, item: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_changed(emitter: &SignalEmitter<'_>, item: OwnedObjectPath) -> zbus::Result<()>;
}

// =========================================================================
// org.freedesktop.Secret.Item
// =========================================================================

pub struct LockedPlaceholderItemIface {
    pub state: Arc<DaemonState>,
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl LockedPlaceholderItemIface {
    async fn delete(&self) -> Result<OwnedObjectPath> {
        Err(err_locked("store is locked"))
    }
    async fn get_secret(&self, _session: OwnedObjectPath) -> Result<(SecretStruct,)> {
        Err(err_locked("store is locked"))
    }
    async fn set_secret(&self, _secret: SecretStruct) -> Result<()> {
        Err(err_locked("store is locked"))
    }
    #[zbus(property)]
    async fn locked(&self) -> bool {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        disk_store_needs_unlock(&g)
    }
    #[zbus(property)]
    async fn attributes(&self) -> HashMap<String, String> {
        HashMap::new()
    }
    #[zbus(property)]
    async fn label(&self) -> String {
        "Locked item".to_string()
    }
    #[zbus(property, name = "Type")]
    async fn item_type(&self) -> String {
        "org.freedesktop.Secret.Generic".to_string()
    }
    #[zbus(property)]
    async fn created(&self) -> u64 {
        0
    }
    #[zbus(property)]
    async fn modified(&self) -> u64 {
        0
    }
}

pub struct ItemIface {
    pub state: Arc<DaemonState>,
    pub conn: Connection,
    pub col_id: String,
    pub item_id: String,
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl ItemIface {
    async fn delete(&self) -> Result<OwnedObjectPath> {
        self.state.wait_for_unlock();
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if self.col_id == "session" {
                g.session_collection.items.retain(|it| it.id != self.item_id);
                g.session_collection.modified = unix_now();
            } else {
                if !g.store.is_unlocked() {
                    return Err(err_locked("store is locked"));
                }
                g.store
                    .with_payload_mut(|pl| {
                        if let Some(c) = pl.collections.iter_mut().find(|c| c.id == self.col_id) {
                            c.items.retain(|it| it.id != self.item_id);
                            c.modified = unix_now();
                        }
                        Ok(())
                    })
                    .map_err(|e| err_failed(format!("{e:#}")))?;
            }
        }
        let path = item_path(&self.col_id, &self.item_id);
        let _ = self.conn.object_server().remove::<ItemIface, _>(path.as_str()).await;
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.registered_items.remove(&path);
        }
        emit_item_signal(&self.conn, &self.col_id, "ItemDeleted", &path).await;
        Ok(root_path())
    }

    /// Review item 3: returns `((oayays))` (one-element tuple wrapping SecretStruct).
    async fn get_secret(
        &self,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(SecretStruct,)> {
        self.state.wait_for_unlock();
        let sender = sender_str(&header);
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sess = check_session_owner(&g, session.as_str(), &sender)?;
        if self.col_id != "session" && !g.store.is_unlocked() {
            return Err(err_locked("store is locked"));
        }
        let item = find_item(&g, &self.col_id, &self.item_id)
            .ok_or_else(|| err_no_obj("item not found"))?;
        let (params, val) = sess
            .cipher
            .encrypt(&item.secret)
            .map_err(|e| err_failed(format!("{e:#}")))?;
        Ok((SecretStruct {
            session,
            parameters: params,
            value: val,
            content_type: item.content_type.clone(),
        },))
    }

    async fn set_secret(
        &self,
        secret: SecretStruct,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<()> {
        self.state.wait_for_unlock();
        let sender = sender_str(&header);
        let plaintext = {
            let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let sess = check_session_owner(&g, secret.session.as_str(), &sender)?;
            Zeroizing::new(
                sess.cipher
                    .decrypt(&secret.parameters, &secret.value)
                    .map_err(|e| err_failed(format!("{e:#}")))?,
            )
        };
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(err_failed(format!("secret exceeds limit of {MAX_SECRET_BYTES} bytes")));
        }
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if self.col_id == "session" {
                let it = g
                    .session_collection
                    .items
                    .iter_mut()
                    .find(|it| it.id == self.item_id)
                    .ok_or_else(|| err_no_obj("item not found"))?;
                it.secret = plaintext.to_vec();
                it.content_type = secret.content_type;
                it.modified = unix_now();
            } else {
                if !g.store.is_unlocked() {
                    return Err(err_locked("store is locked"));
                }
                g.store
                    .with_payload_mut(|pl| {
                        let it = pl
                            .collections
                            .iter_mut()
                            .find(|c| c.id == self.col_id)
                            .and_then(|c| c.items.iter_mut().find(|it| it.id == self.item_id))
                            .ok_or_else(|| anyhow::anyhow!("item not found"))?;
                        it.secret = plaintext.to_vec();
                        it.content_type = secret.content_type;
                        it.modified = unix_now();
                        Ok(())
                    })
                    .map_err(|e| err_failed(format!("{e:#}")))?;
            }
        }
        emit_item_signal(&self.conn, &self.col_id, "ItemChanged", &item_path(&self.col_id, &self.item_id)).await;
        Ok(())
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        if self.col_id == "session" {
            return false;
        }
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        disk_store_needs_unlock(&g)
    }

    #[zbus(property)]
    async fn attributes(&self) -> HashMap<String, String> {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        find_item(&g, &self.col_id, &self.item_id)
            .map(|it| it.attributes.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn set_attributes(&self, value: HashMap<String, String>) -> Result<()> {
        let attrs: BTreeMap<String, String> = value.into_iter().collect();
        mutate_item(&self.state, &self.col_id, &self.item_id, |it| {
            it.attributes = attrs;
            it.modified = unix_now();
        })?;
        emit_item_signal(&self.conn, &self.col_id, "ItemChanged", &item_path(&self.col_id, &self.item_id)).await;
        Ok(())
    }

    #[zbus(property)]
    async fn label(&self) -> String {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        find_item(&g, &self.col_id, &self.item_id)
            .map(|it| it.label.clone())
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn set_label(&self, value: String) -> Result<()> {
        mutate_item(&self.state, &self.col_id, &self.item_id, |it| {
            it.label = value;
            it.modified = unix_now();
        })?;
        emit_item_signal(&self.conn, &self.col_id, "ItemChanged", &item_path(&self.col_id, &self.item_id)).await;
        Ok(())
    }

    #[zbus(property, name = "Type")]
    async fn item_type(&self) -> String {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        find_item(&g, &self.col_id, &self.item_id)
            .map(|it| it.item_type.clone())
            .unwrap_or_else(|| "org.freedesktop.Secret.Generic".to_string())
    }

    #[zbus(property, name = "Type")]
    async fn set_item_type(&self, value: String) -> Result<()> {
        mutate_item(&self.state, &self.col_id, &self.item_id, |it| {
            it.item_type = value;
            it.modified = unix_now();
        })?;
        emit_item_signal(&self.conn, &self.col_id, "ItemChanged", &item_path(&self.col_id, &self.item_id)).await;
        Ok(())
    }

    #[zbus(property)]
    async fn created(&self) -> u64 {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        find_item(&g, &self.col_id, &self.item_id).map(|it| it.created).unwrap_or(0)
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        let g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        find_item(&g, &self.col_id, &self.item_id).map(|it| it.modified).unwrap_or(0)
    }
}

// =========================================================================
// org.freedesktop.Secret.Session
// =========================================================================

pub struct SessionIface {
    pub state: Arc<DaemonState>,
    pub path: String,
    pub owner: String,
}

#[interface(name = "org.freedesktop.Secret.Session")]
impl SessionIface {
    async fn close(
        &self,
        #[zbus(object_server)] server: &ObjectServer,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<()> {
        let sender = sender_str(&header);
        if !self.owner.is_empty() && !sender.is_empty() && self.owner != sender {
            return Err(err_no_session("session belongs to another client"));
        }
        {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.sessions.remove(&self.path);
        }
        let _ = server.remove::<SessionIface, _>(self.path.as_str()).await;
        Ok(())
    }
}

// =========================================================================
// org.freedesktop.Secret.Prompt (one object per caller, ONE shared window!)
// =========================================================================

pub struct PromptIface {
    pub state: Arc<DaemonState>,
    pub conn: Connection,
    pub path: String,
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl PromptIface {
    async fn prompt(&self, _window_id: String) -> Result<()> {
        let (caller, action) = {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(p) = g.prompts.get_mut(&self.path) else {
                return Err(err_no_obj("prompt is no longer active"));
            };
            if p.started {
                return Ok(());
            }
            p.started = true;
            (p.caller.clone(), p.action.clone())
        };

        // Q4: nobody can answer when there is no graphical display.
        if !self.state.has_display() {
            {
                let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.question_state = QuestionState::NobodyCanAnswer;
                g.prompts.remove(&self.path);
            }
            emit_prompt_completed(&self.conn, &self.path, true, empty_result_for(&action)).await;
            let _ = self.conn.object_server().remove::<PromptIface, _>(self.path.as_str()).await;
            return Ok(());
        }

        // Q3: rate-limit repeated prompts for a program that was just cancelled.
        if self.state.is_rate_limited(&caller) {
            {
                let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.prompts.remove(&self.path);
            }
            emit_prompt_completed(&self.conn, &self.path, true, empty_result_for(&action)).await;
            let _ = self.conn.object_server().remove::<PromptIface, _>(self.path.as_str()).await;
            return Ok(());
        }

        // Review item 4: attach to the open dialog if one is already running (ONE window!).
        let spawn_dialog = {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut dlg) = g.active_dialog {
                dlg.waiting_paths.push(self.path.clone());
                None
            } else {
                let mode = match g.store.state() {
                    StoreState::OtherPassword => PromptMode::OtherPassword,
                    StoreState::NoneYet => PromptMode::CreateStore,
                    _ => PromptMode::Unlock,
                };
                g.active_dialog = Some(ActiveDialog {
                    pid: None,
                    mode,
                    waiting_paths: vec![self.path.clone()],
                });
                g.question_state = QuestionState::Asking;
                Some((caller, mode))
            }
        };

        if let Some((primary_caller, mode)) = spawn_dialog {
            let state_bg = Arc::clone(&self.state);
            let conn_bg = self.conn.clone();
            std::thread::spawn(move || {
                let unlocked = run_prompt_dialog(&state_bg, &primary_caller, mode);
                zbus::block_on(async move {
                    complete_all_waiting_prompts(&state_bg, &conn_bg, unlocked, &primary_caller).await;
                });
            });
        }
        Ok(())
    }

    async fn dismiss(&self) -> Result<()> {
        let (caller, action, kill_pid) = {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(p) = g.prompts.remove(&self.path) else {
                return Ok(());
            };
            let mut pid_to_kill = None;
            if let Some(ref mut dlg) = g.active_dialog {
                dlg.waiting_paths.retain(|w| w != &self.path);
                if dlg.waiting_paths.is_empty() {
                    pid_to_kill = dlg.pid;
                    g.active_dialog = None;
                }
            }
            (p.caller, p.action, pid_to_kill)
        };
        // Review item 22: kill the running recsecret-ask window when the last waiter dismisses.
        if let Some(pid) = kill_pid {
            unsafe {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        self.state.record_cancel(&caller);
        emit_prompt_completed(&self.conn, &self.path, true, empty_result_for(&action)).await;
        let _ = self.conn.object_server().remove::<PromptIface, _>(self.path.as_str()).await;
        Ok(())
    }

    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: OwnedVariant,
    ) -> zbus::Result<()>;
}

async fn complete_all_waiting_prompts(
    state: &Arc<DaemonState>,
    conn: &Connection,
    unlocked: bool,
    primary_caller: &str,
) {
    let waiters: Vec<PendingPrompt> = {
        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let paths = g
            .active_dialog
            .take()
            .map(|d| d.waiting_paths)
            .unwrap_or_default();
        if unlocked {
            g.question_state = QuestionState::None;
        }
        paths
            .into_iter()
            .filter_map(|p| g.prompts.remove(&p))
            .collect()
    };

    if !unlocked {
        state.record_cancel(primary_caller);
        for w in waiters {
            state.record_cancel(&w.caller);
            emit_prompt_completed(conn, &w.path, true, empty_result_for(&w.action)).await;
            let _ = conn.object_server().remove::<PromptIface, _>(w.path.as_str()).await;
        }
        return;
    }

    // Store is now unlocked: synchronize all disk collections/items onto the bus.
    sync_disk_objects(state, conn).await;

    for w in waiters {
        let (dismissed, result_val) = match w.action {
            PromptAction::Unlock => (false, ov_paths(Vec::new())),
            PromptAction::UnlockObjects { paths } => {
                let mut resolved = Vec::new();
                for p in paths {
                    let ls_opt = {
                        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.locked_searches.remove(&p)
                    };
                    if let Some(ls) = ls_opt {
                        let _ = conn
                            .object_server()
                            .remove::<LockedPlaceholderItemIface, _>(p.as_str())
                            .await;
                        let g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(pl) = g.store.payload() {
                            for col in &pl.collections {
                                for it in &col.items {
                                    if ls
                                        .attributes
                                        .iter()
                                        .all(|(k, v)| it.attributes.get(k).is_some_and(|iv| iv == v))
                                    {
                                        resolved.push(obj_path(&item_path(&col.id, &it.id)));
                                    }
                                }
                            }
                        }
                    } else {
                        resolved.push(obj_path(&p));
                    }
                }
                (false, ov_paths(resolved))
            }
            PromptAction::CreateCollection { label, alias } => {
                match create_collection_now(state, conn, &label, &alias).await {
                    Ok(p) => (false, ov_path(obj_path(&p))),
                    Err(_) => (true, ov_path(root_path())),
                }
            }
            PromptAction::CreateItem {
                collection_id,
                label,
                item_type,
                content_type,
                attributes,
                secret,
                replace,
            } => match save_disk_item(
                state,
                &collection_id,
                label,
                item_type,
                content_type,
                attributes,
                &secret,
                replace,
            ) {
                Ok((item_id, replaced)) => {
                    let ip = item_path(&collection_id, &item_id);
                    let _ = register_item_iface(state, conn, &collection_id, &item_id).await;
                    emit_item_signal(
                        conn,
                        &collection_id,
                        if replaced { "ItemChanged" } else { "ItemCreated" },
                        &ip,
                    )
                    .await;
                    (false, ov_path(obj_path(&ip)))
                }
                Err(_) => (true, ov_path(root_path())),
            },
        };
        emit_prompt_completed(conn, &w.path, dismissed, result_val).await;
        let _ = conn.object_server().remove::<PromptIface, _>(w.path.as_str()).await;
    }
}

/// Spawns `recsecret-ask` with stdin/stdout pipes so wrong passwords keep the same window
/// open (`Q2 wrong_password`). Returns `true` when store is unlocked or created.
fn run_prompt_dialog(state: &Arc<DaemonState>, caller: &str, mode: PromptMode) -> bool {
    let ask_bin = std::env::var("RECSECRET_ASK")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/bin/recsecret-ask".to_string());
    let mode_arg = match mode {
        PromptMode::Unlock | PromptMode::CreateStore => "unlock",
        PromptMode::OtherPassword => "other-password",
    };
    let desktop_env = state.inner.lock().unwrap_or_else(|e| e.into_inner()).desktop_env.clone();
    let mut child = match Command::new(&ask_bin)
        .envs(desktop_env)
        .args(["--caller", caller, "--store", "Login", "--mode", mode_arg])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    {
        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut dlg) = g.active_dialog {
            dlg.pid = Some(child.id());
        }
    }

    let Some(mut child_in) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    };
    let Some(child_out) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    };
    let mut reader = BufReader::new(child_out);
    let mut line = Zeroizing::new(String::new());

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => {
                let _ = child.wait();
                return false;
            }
            Ok(_) => {}
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        if line.is_empty() {
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.question_state = QuestionState::WrongPassword;
            if writeln!(child_in, "wrong").is_err() || child_in.flush().is_err() {
                let _ = child.wait();
                return false;
            }
            continue;
        }
        let ok = {
            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            match mode {
                PromptMode::CreateStore => g.store.initialize_with_password(line.as_bytes()).is_ok(),
                PromptMode::Unlock => matches!(g.store.unlock_with_password(line.as_bytes()), Ok(true)),
                PromptMode::OtherPassword => match g.store.unlock_with_password(line.as_bytes()) {
                    Ok(true) => {
                        if let Some(new_pw) = g.pending_login_password.take() {
                            let _ = g.store.change_password(line.as_bytes(), &new_pw);
                        }
                        true
                    }
                    _ => false,
                },
            }
        };
        if ok {
            let _ = writeln!(child_in, "ok");
            let _ = child_in.flush();
            let _ = child.wait();
            return true;
        } else {
            {
                let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.question_state = QuestionState::WrongPassword;
            }
            if writeln!(child_in, "wrong").is_err() || child_in.flush().is_err() {
                let _ = child.wait();
                return false;
            }
        }
    }
}

// =========================================================================
// Helpers & two-way object synchronization
// =========================================================================

fn find_item<'a>(g: &'a crate::daemon::InnerState, col_id: &str, item_id: &str) -> Option<&'a ItemData> {
    if col_id == "session" {
        g.session_collection.items.iter().find(|it| it.id == item_id)
    } else {
        g.store.payload().and_then(|pl| {
            pl.collections
                .iter()
                .find(|c| c.id == col_id)
                .and_then(|c| c.items.iter().find(|it| it.id == item_id))
        })
    }
}

fn mutate_item(
    state: &Arc<DaemonState>,
    col_id: &str,
    item_id: &str,
    f: impl FnOnce(&mut ItemData),
) -> Result<()> {
    let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    if col_id == "session" {
        let it = g
            .session_collection
            .items
            .iter_mut()
            .find(|it| it.id == item_id)
            .ok_or_else(|| err_no_obj("item not found"))?;
        f(it);
        g.session_collection.modified = unix_now();
        return Ok(());
    }
    if !g.store.is_unlocked() {
        return Err(err_locked("store is locked"));
    }
    g.store
        .with_payload_mut(|pl| {
            let it = pl
                .collections
                .iter_mut()
                .find(|c| c.id == col_id)
                .and_then(|c| c.items.iter_mut().find(|it| it.id == item_id))
                .ok_or_else(|| anyhow::anyhow!("item not found"))?;
            f(it);
            Ok(())
        })
        .map_err(|e| err_failed(format!("{e:#}")))
}

#[allow(clippy::too_many_arguments)]
fn save_disk_item(
    state: &Arc<DaemonState>,
    col_id: &str,
    label: String,
    item_type: String,
    content_type: String,
    attributes: BTreeMap<String, String>,
    secret: &[u8],
    replace: bool,
) -> Result<(String, bool)> {
    let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    g.store
        .with_payload_mut(|pl| {
            let now = unix_now();
            let col_idx = match pl.collections.iter().position(|c| c.id == col_id) {
                Some(i) => i,
                None => {
                    pl.collections.push(CollectionData {
                        id: col_id.to_string(),
                        label: col_id.to_string(),
                        created: now,
                        modified: now,
                        items: Vec::new(),
                    });
                    pl.collections.len() - 1
                }
            };
            if replace {
                if let Some(existing) = pl.collections[col_idx]
                    .items
                    .iter_mut()
                    .find(|it| it.attributes == attributes)
                {
                    existing.label = label;
                    existing.item_type = item_type;
                    existing.content_type = content_type;
                    existing.secret = secret.to_vec();
                    existing.modified = now;
                    let id = existing.id.clone();
                    pl.collections[col_idx].modified = now;
                    return Ok((id, true));
                }
            }
            let total: usize = pl.collections.iter().map(|c| c.items.len()).sum();
            if total >= MAX_ITEMS {
                anyhow::bail!("store exceeds limit of {MAX_ITEMS} items");
            }
            let id = format!("i{}", pl.next_id);
            pl.next_id = pl.next_id.saturating_add(1);
            pl.collections[col_idx].items.push(ItemData {
                id: id.clone(),
                label,
                item_type,
                attributes,
                secret: secret.to_vec(),
                content_type,
                created: now,
                modified: now,
            });
            pl.collections[col_idx].modified = now;
            Ok((id, false))
        })
        .map_err(|e| err_failed(format!("{e:#}")))
}

async fn create_collection_now(
    state: &Arc<DaemonState>,
    conn: &Connection,
    label: &str,
    alias: &str,
) -> Result<String> {
    let (col_id, created) = {
        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let base = sanitize_id(&if !alias.is_empty() { alias.to_string() } else { label.to_lowercase() });
        g.store
            .with_payload_mut(|pl| {
                if !alias.is_empty() {
                    if let Some(existing) = pl.aliases.get(alias) {
                        return Ok((existing.clone(), false));
                    }
                }
                let mut id = base.clone();
                let mut n = 1usize;
                while id == "session" || pl.collections.iter().any(|c| c.id == id) {
                    n += 1;
                    id = format!("{base}_{n}");
                }
                let now = unix_now();
                pl.collections.push(CollectionData {
                    id: id.clone(),
                    label: label.to_string(),
                    created: now,
                    modified: now,
                    items: Vec::new(),
                });
                if !alias.is_empty() {
                    pl.aliases.insert(alias.to_string(), id.clone());
                }
                Ok((id, true))
            })
            .map_err(|e| err_failed(format!("{e:#}")))?
    };
    let p = col_path(&col_id);
    if created {
        sync_disk_objects(state, conn).await;
        let _ = conn
            .emit_signal(
                Option::<&str>::None,
                SERVICE_PATH,
                "org.freedesktop.Secret.Service",
                "CollectionCreated",
                &(obj_path(&p),),
            )
            .await;
    }
    Ok(p)
}

async fn register_item_iface(
    state: &Arc<DaemonState>,
    conn: &Connection,
    col_id: &str,
    item_id: &str,
) -> Result<()> {
    let p = item_path(col_id, item_id);
    let iface = ItemIface {
        state: Arc::clone(state),
        conn: conn.clone(),
        col_id: col_id.to_string(),
        item_id: item_id.to_string(),
    };
    let _ = conn.object_server().at(p.as_str(), iface).await;
    if col_id != "session" {
        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.registered_items.insert(p);
    }
    Ok(())
}

async fn emit_item_signal(conn: &Connection, col_id: &str, signal: &str, item: &str) {
    let p = col_path(col_id);
    let _ = conn
        .emit_signal(
            Option::<&str>::None,
            p.as_str(),
            "org.freedesktop.Secret.Collection",
            signal,
            &(obj_path(item),),
        )
        .await;
}

async fn emit_prompt_completed(conn: &Connection, prompt_path: &str, dismissed: bool, result: OwnedVariant) {
    let _ = conn
        .emit_signal(
            Option::<&str>::None,
            prompt_path,
            "org.freedesktop.Secret.Prompt",
            "Completed",
            &(dismissed, result),
        )
        .await;
}

/// Two-way sync of disk collections and items onto the D-Bus `ObjectServer` (review item 9).
/// Registers any newly unlocked/added objects and removes deleted or locked objects.
pub async fn sync_disk_objects(state: &Arc<DaemonState>, conn: &Connection) {
    let (new_cols, new_items, stale_cols, stale_items) = {
        let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut w_cols = HashSet::new();
        let mut w_items = HashSet::new();
        let mut n_cols = Vec::new();
        let mut n_items = Vec::new();
        if let Some(pl) = g.store.payload() {
            for col in &pl.collections {
                w_cols.insert(col.id.clone());
                if col.id != "login" && col.id != "session" && !g.registered_collections.contains(&col.id) {
                    n_cols.push(col.id.clone());
                }
                for it in &col.items {
                    let ip = item_path(&col.id, &it.id);
                    w_items.insert(ip.clone());
                    if !g.registered_items.contains(&ip) {
                        n_items.push((col.id.clone(), it.id.clone(), ip));
                    }
                }
            }
        }
        let s_cols: Vec<String> = g
            .registered_collections
            .difference(&w_cols)
            .filter(|c| c.as_str() != "login" && c.as_str() != "session")
            .cloned()
            .collect();
        let s_items: Vec<String> = g.registered_items.difference(&w_items).cloned().collect();
        g.registered_collections = w_cols;
        g.registered_items = w_items;
        (n_cols, n_items, s_cols, s_items)
    };

    let srv = conn.object_server();
    for p in stale_items {
        let _ = srv.remove::<ItemIface, _>(p.as_str()).await;
    }
    for cid in stale_cols {
        let _ = srv.remove::<CollectionIface, _>(col_path(&cid).as_str()).await;
    }
    for cid in new_cols {
        let _ = srv
            .at(
                col_path(&cid).as_str(),
                CollectionIface {
                    state: Arc::clone(state),
                    conn: conn.clone(),
                    id: cid,
                    is_alias: false,
                },
            )
            .await;
    }
    for (cid, iid, ip) in new_items {
        let _ = srv
            .at(
                ip.as_str(),
                ItemIface {
                    state: Arc::clone(state),
                    conn: conn.clone(),
                    col_id: cid,
                    item_id: iid,
                },
            )
            .await;
    }
}

fn has_session_bus_endpoint() -> bool {
    if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        if !addr.is_empty() {
            return true;
        }
    }
    let rdir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("/run/user/{}", unsafe { libc::geteuid() }));
    std::path::Path::new(&rdir).join("bus").exists()
}

/// Starts the Secret Service on the session D-Bus without replacing an existing owner
/// (review item 6) and waits asynchronously for shutdown or sync wakeups (review item 1).
/// Where no session bus exists yet (a text login, or a login that starts its desktop's bus
/// later), it serves the control socket alone, until another `recsecret serve` hands over
/// a bus ([`crate::daemon::BusOffer`]). The bus handed over last is the one it is on.
pub async fn run_dbus_service(state: Arc<DaemonState>) -> anyhow::Result<()> {
    let mut last_gen = state.sync_gen();
    let mut bus = if has_session_bus_endpoint() {
        Some(join_bus(&state, Builder::session()).await?)
    } else {
        None
    };
    loop {
        if let Some(offer) = state.take_bus_offer() {
            if let Some(before) = bus.take() {
                let _ = before.release_name(BUS_NAME).await;
                let _ = before.close().await;
            }
            let address = offer.env.get("DBUS_SESSION_BUS_ADDRESS").map(String::as_str).unwrap_or_default();
            let joined = join_bus(&state, Builder::address(address)).await;
            let _ = offer.answer.send(joined.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")));
            bus = joined.ok();
        }
        if let Some(conn) = &bus {
            sync_disk_objects(&state, conn).await;
        }
        match state.wait_shutdown_or_sync(last_gen).await {
            Some(new_gen) => last_gen = new_gen,
            None => return Ok(()),
        }
    }
}

/// Claims the name of the Secret Service on a session bus and puts its objects there.
async fn join_bus(state: &Arc<DaemonState>, builder: Builder<'_>) -> anyhow::Result<Connection> {
    let conn = builder
        .name(BUS_NAME)
        .allow_name_replacements(false)
        .replace_existing_names(false)
        .build()
        .await
        .context("connecting to session D-Bus and claiming org.freedesktop.secrets (is another instance running?)")?;

    conn.object_server()
        .at(
            SERVICE_PATH,
            ServiceIface {
                state: Arc::clone(state),
                conn: conn.clone(),
            },
        )
        .await
        .context("registering Secret Service object")?;

    // Register built-in `session` and `login` collections + dynamic aliases.
    for id in ["session", "login"] {
        conn.object_server()
            .at(
                col_path(id).as_str(),
                CollectionIface {
                    state: Arc::clone(state),
                    conn: conn.clone(),
                    id: id.to_string(),
                    is_alias: false,
                },
            )
            .await?;
    }
    for alias in ["default", "login"] {
        conn.object_server()
            .at(
                format!("{ALIAS_PREFIX}{alias}").as_str(),
                CollectionIface {
                    state: Arc::clone(state),
                    conn: conn.clone(),
                    id: alias.to_string(),
                    is_alias: true,
                },
            )
            .await?;
    }
    sync_disk_objects(state, &conn).await;

    // Watch for client disconnects (`NameOwnerChanged`) to clean up sessions and placeholders.
    let conn_watch = conn.clone();
    let state_watch = Arc::clone(state);
    std::thread::spawn(move || {
        zbus::block_on(async move {
            let Ok(proxy) = zbus::fdo::DBusProxy::new(&conn_watch).await else {
                return;
            };
            let Ok(mut stream) = proxy.receive_name_owner_changed().await else {
                return;
            };
            while let Some(sig) = next_stream(&mut stream).await {
                if let Ok(args) = sig.args() {
                    if args.new_owner().is_none() {
                        let gone = args.name().to_string();
                        let (dead_sessions, dead_placeholders): (Vec<String>, Vec<String>) = {
                            let mut g = state_watch.inner.lock().unwrap_or_else(|e| e.into_inner());
                            let ds: Vec<String> = g
                                .sessions
                                .iter()
                                .filter(|(_, s)| s.owner == gone)
                                .map(|(p, _)| p.clone())
                                .collect();
                            for p in &ds {
                                g.sessions.remove(p);
                            }
                            let dp: Vec<String> = g
                                .locked_searches
                                .iter()
                                .filter(|(_, ls)| ls.owner == gone)
                                .map(|(p, _)| p.clone())
                                .collect();
                            for p in &dp {
                                g.locked_searches.remove(p);
                            }
                            (ds, dp)
                        };
                        let srv = conn_watch.object_server();
                        for p in dead_sessions {
                            let _ = srv.remove::<SessionIface, _>(p.as_str()).await;
                        }
                        for p in dead_placeholders {
                            let _ = srv.remove::<LockedPlaceholderItemIface, _>(p.as_str()).await;
                        }
                    }
                }
            }
        });
    });

    Ok(conn)
}

async fn next_stream<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_next(cx)).await
}
