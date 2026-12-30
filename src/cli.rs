use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

use crate::control::{bind_control_server, spawn_control_accept_loop, try_send, ControlRequest};
use crate::daemon::{DaemonState, DESKTOP_VARS};
use crate::dbus_service::run_dbus_service;
use crate::format::{parse_envelope, ParseError, MAX_SECRET_BYTES};
use crate::mem::{read_password, read_password_tty, read_secret_bytes};
use crate::sandbox::apply_openrc_sandbox;
use crate::states::{QuestionState, StoreState};
use crate::store::{default_store_dir, Store};

#[derive(Parser, Debug)]
#[command(name = "recsecret", version, about = "LevitateOS and AcornOS password store")]
pub struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Show the store state and question state.
    Status,
    /// List stored item names and attributes (never secrets).
    List {
        /// Restrict to one collection or alias.
        #[arg(long)]
        collection: Option<String>,
        /// Filter by attribute KEY=VALUE (repeatable).
        #[arg(long = "attr")]
        attrs: Vec<String>,
    },
    /// Read a secret (prints the secret only when piped or with --show).
    Get {
        /// Item label or id.
        name: String,
        /// Match attribute KEY=VALUE (repeatable).
        #[arg(long = "attr")]
        attrs: Vec<String>,
        /// Print the secret even on an interactive terminal.
        #[arg(long)]
        show: bool,
    },
    /// Save a secret read from stdin or a hidden prompt (never as an argument).
    Set {
        /// Item label.
        label: String,
        /// Target collection or alias.
        #[arg(long, default_value = "default")]
        collection: String,
        /// Attribute KEY=VALUE (repeatable).
        #[arg(long = "attr")]
        attrs: Vec<String>,
        /// Secret Service item type.
        #[arg(long = "type", default_value = "org.freedesktop.Secret.Generic")]
        item_type: String,
        /// Content type of the secret.
        #[arg(long, default_value = "text/plain")]
        content_type: String,
        /// Replace an existing item with the same label and attributes.
        #[arg(long)]
        replace: bool,
        /// Also add an account lock so automatic login opens the store without asking.
        #[arg(long)]
        account_lock: bool,
    },
    /// Remove matching item(s).
    Remove {
        /// Item label or id.
        name: String,
        /// Match attribute KEY=VALUE (repeatable).
        #[arg(long = "attr")]
        attrs: Vec<String>,
    },
    /// Verify the password (or account lock) can open the store.
    Unlock {
        /// Use the per-account autologin key file instead of a password.
        #[arg(long)]
        account: bool,
    },
    /// Lock the running store and clear its key from memory.
    Lock,
    /// Import items from a file (recsecret, gnome, or kde format).
    Import {
        /// Path to the file to import.
        file: PathBuf,
        /// Source format.
        #[arg(long, default_value = "auto")]
        format: String,
    },
    /// Archive an unreadable or K3 store aside and start a fresh store.
    StartNew,
    /// Run the Secret Service D-Bus daemon and control socket.
    Serve {
        /// Run purely in memory (guest sessions). Nothing is read or written to disk.
        #[arg(long)]
        ephemeral: bool,
    },
}

fn parse_attrs(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in raw {
        let (k, v) = entry
            .split_once('=')
            .with_context(|| format!("invalid attribute '{entry}', expected KEY=VALUE"))?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

/// `recsecret serve` while another one runs: the login started that one, maybe before the
/// desktop had its bus. It gets the bus this one was started on, and this one ends when the
/// store is there.
fn hand_over_bus() -> Result<()> {
    let env: BTreeMap<String, String> = DESKTOP_VARS
        .iter()
        .filter_map(|k| Some((k.to_string(), std::env::var(k).ok().filter(|v| !v.is_empty())?)))
        .collect();
    if !env.contains_key("DBUS_SESSION_BUS_ADDRESS") {
        bail!("another recsecret serve process is already running");
    }
    let request = ControlRequest::JoinBus { env };
    // It holds the lock a moment before its socket is there.
    for _ in 0..50 {
        if let Some(response) = try_send(&request) {
            let response = response?;
            if !response.ok {
                bail!("{}", response.error.unwrap_or_default());
            }
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    bail!("another recsecret serve process is already running and does not answer")
}

pub fn run(cli: Cli) -> Result<()> {
    if let Command::Serve { ephemeral } = cli.command {
        // Review item 6: acquire exclusive serve.lock and bind control socket before
        // touching anything or spawning threads.
        let Some((_serve_lock, listener)) = bind_control_server()? else {
            return hand_over_bus();
        };
        // Review item 18: install seccomp with SECCOMP_FILTER_FLAG_TSYNC BEFORE spawning
        // any worker thread, and fail loudly if it cannot be applied.
        apply_openrc_sandbox().context("applying OpenRC seccomp sandbox")?;
        let store = if ephemeral {
            Store::ephemeral()
        } else {
            Store::open(default_store_dir()?)?
        };
        let state = DaemonState::new(store);
        spawn_control_accept_loop(listener, state.clone());
        return zbus::block_on(run_dbus_service(state));
    }

    // Route through running `recsecret serve` over control socket (including `import`).
    if let Some(handled) = try_cli_via_daemon(&cli)? {
        return Ok(handled);
    }

    let dir = default_store_dir()?;
    let mut store = Store::open(dir)?;

    match cli.command {
        Command::Status => {
            let info = store.status(true);
            let q = QuestionState::None;
            if cli.json {
                let val = json!({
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
                });
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("store: {} ({})", info.store_state.as_str(), info.store_code);
                println!("question: {} ({})", q.as_str(), q.code());
                println!("{}", info.person_text);
                if let Some(p) = &info.path {
                    println!("path: {p}");
                }
                if !info.lock_kinds.is_empty() {
                    println!("locks: {}", info.lock_kinds.join(", "));
                }
                if let Some(bf) = &info.broken_file {
                    println!("broken file kept: {bf}");
                }
                for n in &info.notices {
                    println!("notice: {n}");
                }
            }
        }
        Command::List { collection, attrs } => {
            let attrs = parse_attrs(&attrs)?;
            unlock_store_for_cli(&mut store, false, false)?;
            let items = store.list_items(collection.as_deref(), &attrs)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("no items");
            } else {
                for it in items {
                    println!("{}  [{}]  {} ({} bytes)", it.id, it.collection, it.label, it.size);
                }
            }
        }
        Command::Get { name, attrs, show } => {
            let attrs = parse_attrs(&attrs)?;
            unlock_store_for_cli(&mut store, false, false)?;
            let Some((summary, secret)) = store.get_item(&name, &attrs)? else {
                bail!("item '{name}' not found");
            };
            let is_tty = io::stdout().is_terminal();
            if cli.json {
                if show || !is_tty {
                    let s = std::str::from_utf8(&secret)
                        .map(|t| json!(t))
                        .unwrap_or_else(|_| {
                            json!(base64::engine::general_purpose::STANDARD.encode(&*secret))
                        });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "item": summary,
                            "secret": s,
                            "base64": std::str::from_utf8(&secret).is_err(),
                        }))?
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "item": summary,
                            "secret_hidden": true,
                            "note": "pipe stdout or pass --show to print the secret",
                        }))?
                    );
                }
            } else if show || !is_tty {
                let mut stdout = io::stdout().lock();
                stdout.write_all(&secret)?;
                if is_tty && !secret.ends_with(b"\n") {
                    stdout.write_all(b"\n")?;
                }
                stdout.flush()?;
            } else {
                println!("{}  [{}]  {} ({} bytes)", summary.id, summary.collection, summary.label, summary.size);
                println!("secret hidden on terminal; pipe stdout or pass --show");
            }
        }
        Command::Set {
            label,
            collection,
            attrs,
            item_type,
            content_type,
            replace,
            account_lock,
        } => {
            let attrs = parse_attrs(&attrs)?;
            let stdin_was_pipe = !io::stdin().is_terminal();
            let secret = read_secret_bytes("Secret: ", MAX_SECRET_BYTES)?;
            if store.state() == StoreState::Newer {
                bail!("{}", store.state().person_text());
            }
            // Review item 5: hold folder lock across read -> unlock/reload -> mutate -> write
            // so concurrent standalone `recsecret set` commands never clobber each other.
            let summary = store.with_dir_lock(|s| {
                s.reload_if_changed()?;
                if !s.is_unlocked() {
                    if s.has_disk_store() {
                        unlock_store_for_cli(s, account_lock, stdin_was_pipe)?;
                    } else if account_lock {
                        s.initialize_with_account()?;
                    } else {
                        let pw = if stdin_was_pipe {
                            read_password_tty("New store password: ")?
                        } else {
                            read_password("New store password: ")?
                        };
                        s.initialize_with_password(pw.as_bytes())?;
                    }
                }
                let sum = s.set_item(
                    &collection,
                    &label,
                    &item_type,
                    &content_type,
                    attrs,
                    secret.as_slice(),
                    replace,
                )?;
                if account_lock && !s.has_account_lock() {
                    s.enable_account_lock()?;
                }
                Ok(sum)
            })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("saved {} ({})", summary.label, summary.id);
            }
        }
        Command::Remove { name, attrs } => {
            let attrs = parse_attrs(&attrs)?;
            let removed = store.with_dir_lock(|s| {
                s.reload_if_changed()?;
                unlock_store_for_cli(s, false, false)?;
                s.remove_item(&name, &attrs)
            })?;
            if cli.json {
                println!("{}", json!({ "removed": removed }));
            } else {
                println!("removed {removed} item(s)");
            }
        }
        Command::Unlock { account } => {
            let ok = if account {
                store.unlock_with_account()?
            } else {
                let pw = read_password("Password: ")?;
                store.unlock_with_password(pw.as_bytes())?
            };
            if !ok {
                bail!("wrong password or missing account lock");
            }
            let info = store.status(true);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("unlocked ({} item(s))", info.item_count.unwrap_or(0));
            }
        }
        Command::Lock => {
            store.lock();
            if cli.json {
                println!("{}", json!({ "locked": true }));
            } else {
                println!("no running recsecret service to lock (CLI commands lock on exit)");
            }
        }
        Command::Import { file, format } => {
            let bytes = crate::migrate::read_bounded(&file)?;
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
            match detected {
                "recsecret" => {
                    let parsed = match parse_envelope(&bytes) {
                        Ok(p) => p,
                        Err(ParseError::NewerVersion(v)) => {
                            bail!("import file uses newer format version {v}");
                        }
                        Err(ParseError::Invalid(e)) => bail!("{e}"),
                    };
                    let pw = read_password("Import file password: ")?;
                    let key = crate::format::try_unlock_password(&parsed.header, pw.as_bytes())?
                        .context("wrong password for import file")?;
                    let imported = crate::format::decrypt_payload(&parsed, &key)?;
                    let count = store.with_dir_lock(|s| {
                        s.reload_if_changed()?;
                        if s.is_lost() {
                            let _ = s.archive_lost_files()?;
                            s.initialize_with_password(pw.as_bytes())?;
                        } else if !s.has_disk_store() {
                            s.initialize_with_password(pw.as_bytes())?;
                        } else if !s.is_unlocked() {
                            unlock_store_for_cli(s, false, false)?;
                        }
                        let mut n = 0usize;
                        for col in &imported.collections {
                            for it in &col.items {
                                s.set_item(
                                    &col.id,
                                    &it.label,
                                    &it.item_type,
                                    &it.content_type,
                                    it.attributes.clone(),
                                    &it.secret,
                                    true,
                                )?;
                                n += 1;
                            }
                        }
                        Ok(n)
                    })?;
                    if cli.json {
                        println!("{}", json!({ "imported": count, "format": "recsecret", "unreadable": [] }));
                    } else {
                        println!("imported {count} item(s)");
                    }
                }
                "gnome-plaintext" | "gnome-binary" | "kde" => {
                    let pw = if detected == "gnome-plaintext" {
                        None
                    } else {
                        Some(read_password("Import file password: ")?)
                    };
                    let pw_bytes: &[u8] = pw.as_deref().map(|s| s.as_bytes()).unwrap_or(&[]);
                    let report = crate::migrate::read_external(&file, &bytes, detected, pw_bytes)?;
                    let count = store.with_dir_lock(|s| {
                        s.reload_if_changed()?;
                        if s.is_lost() {
                            let _ = s.archive_lost_files()?;
                            let init_pw = match pw.as_ref() {
                                Some(p) => p.clone(),
                                None => read_password("New store password: ")?,
                            };
                            s.initialize_with_password(init_pw.as_bytes())?;
                        } else if !s.has_disk_store() {
                            let init_pw = match pw.as_ref() {
                                Some(p) => p.clone(),
                                None => read_password("New store password: ")?,
                            };
                            s.initialize_with_password(init_pw.as_bytes())?;
                        } else if !s.is_unlocked() {
                            unlock_store_for_cli(s, false, false)?;
                        }
                        let mut n = 0usize;
                        for it in &report.items {
                            s.set_item(
                                "login",
                                &it.label,
                                &it.item_type,
                                &it.content_type,
                                it.attributes.clone(),
                                &it.secret,
                                true,
                            )?;
                            n += 1;
                        }
                        for u in &report.unreadable {
                            s.add_notice(u.clone());
                        }
                        Ok(n)
                    })?;
                    if cli.json {
                        println!("{}", json!({
                            "imported": count,
                            "format": report.format,
                            "unreadable": report.unreadable,
                        }));
                    } else {
                        println!("imported {count} item(s) ({})", report.format);
                        for u in &report.unreadable {
                            println!("unreadable: {u}");
                        }
                    }
                }
                other => {
                    bail!("unsupported import format '{other}'");
                }
            }
        }
        Command::StartNew => {
            let pw = read_password("New store password: ")?;
            let archived = store.start_new(pw.as_bytes())?;
            if cli.json {
                println!("{}", json!({ "started_new": true, "archived": archived }));
            } else {
                println!("started new store");
                for a in archived {
                    println!("kept previous file as {a}");
                }
            }
        }
        Command::Serve { .. } => unreachable!(),
    }
    Ok(())
}

fn try_cli_via_daemon(cli: &Cli) -> Result<Option<()>> {
    match &cli.command {
        Command::Status => {
            let Some(res) = try_send(&ControlRequest::Status) else { return Ok(None) };
            let resp = res?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let st = data.get("store_state").and_then(|v| v.as_str()).unwrap_or("unknown");
                let sc = data.get("store_code").and_then(|v| v.as_str()).unwrap_or("?");
                let qt = data.get("question_state").and_then(|v| v.as_str()).unwrap_or("unknown");
                let qc = data.get("question_code").and_then(|v| v.as_str()).unwrap_or("?");
                println!("store: {st} ({sc})");
                println!("question: {qt} ({qc})");
                if let Some(p) = data.get("person_text").and_then(|v| v.as_str()) {
                    println!("{p}");
                }
            }
            Ok(Some(()))
        }
        Command::List { collection, attrs } => {
            let req = ControlRequest::List {
                collection: collection.clone(),
                attrs: parse_attrs(attrs)?,
            };
            let Some(res) = try_send(&req) else { return Ok(None) };
            let resp = res?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_else(|| json!([]));
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(arr) = data.as_array() {
                if arr.is_empty() {
                    println!("no items");
                } else {
                    for it in arr {
                        println!(
                            "{}  [{}]  {} ({} bytes)",
                            it.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                            it.get("collection").and_then(|v| v.as_str()).unwrap_or(""),
                            it.get("label").and_then(|v| v.as_str()).unwrap_or(""),
                            it.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                        );
                    }
                }
            }
            Ok(Some(()))
        }
        Command::Get { name, attrs, show } => {
            let req = ControlRequest::Get {
                name: name.clone(),
                attrs: parse_attrs(attrs)?,
            };
            let Some(res) = try_send(&req) else { return Ok(None) };
            let resp = res?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            let summary = data.get("item").cloned().unwrap_or_default();
            let b64 = Zeroizing::new(data.get("secret_b64").and_then(|v| v.as_str()).unwrap_or("").to_string());
            let secret = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(b64.as_str())?);
            let is_tty = io::stdout().is_terminal();
            if cli.json {
                if *show || !is_tty {
                    let is_utf8 = std::str::from_utf8(&secret).is_ok();
                    let s = std::str::from_utf8(&secret)
                        .map(|t| json!(t))
                        .unwrap_or_else(|_| json!(b64.as_str()));
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "item": summary,
                            "secret": s,
                            "base64": !is_utf8,
                        }))?
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "item": summary,
                            "secret_hidden": true,
                            "note": "pipe stdout or pass --show to print the secret",
                        }))?
                    );
                }
            } else if *show || !is_tty {
                let mut stdout = io::stdout().lock();
                stdout.write_all(&secret)?;
                if is_tty && !secret.ends_with(b"\n") {
                    stdout.write_all(b"\n")?;
                }
                stdout.flush()?;
            } else {
                println!(
                    "{}  [{}]  {} ({} bytes)",
                    summary.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                    summary.get("collection").and_then(|v| v.as_str()).unwrap_or(""),
                    summary.get("label").and_then(|v| v.as_str()).unwrap_or(""),
                    summary.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                );
                println!("secret hidden on terminal; pipe stdout or pass --show");
            }
            Ok(Some(()))
        }
        Command::Set {
            label,
            collection,
            attrs,
            item_type,
            content_type,
            replace,
            account_lock,
        } => {
            let Some(status_res) = try_send(&ControlRequest::Status) else {
                return Ok(None);
            };
            let st_resp = status_res?;
            let is_none_yet = st_resp
                .data
                .as_ref()
                .and_then(|d| d.get("store_state"))
                .and_then(|v| v.as_str())
                == Some("none_yet");
            let stdin_was_pipe = !io::stdin().is_terminal();
            let secret = read_secret_bytes("Secret: ", MAX_SECRET_BYTES)?;
            // Review item 14: when running daemon is in K0 none_yet, prompt for new password
            // from /dev/tty so the daemon initializes the store instead of failing "store is locked".
            let new_store_password = if is_none_yet && !*account_lock {
                let pw = if stdin_was_pipe {
                    read_password_tty("New store password: ")?
                } else {
                    read_password("New store password: ")?
                };
                Some(pw.to_string())
            } else {
                None
            };
            let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(secret.as_slice()));
            let req = ControlRequest::Set {
                collection: collection.clone(),
                label: label.clone(),
                item_type: item_type.clone(),
                content_type: content_type.clone(),
                attrs: parse_attrs(attrs)?,
                secret_b64: b64.to_string(),
                replace: *replace,
                account_lock: *account_lock,
                new_store_password,
            };
            let resp = try_send(&req).context("control socket disappeared")??;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "saved {} ({})",
                    data.get("label").and_then(|v| v.as_str()).unwrap_or(""),
                    data.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                );
            }
            Ok(Some(()))
        }
        Command::Remove { name, attrs } => {
            let req = ControlRequest::Remove {
                name: name.clone(),
                attrs: parse_attrs(attrs)?,
            };
            let Some(res) = try_send(&req) else { return Ok(None) };
            let resp = res?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("removed {} item(s)", data.get("removed").and_then(|v| v.as_u64()).unwrap_or(0));
            }
            Ok(Some(()))
        }
        Command::Unlock { account } => {
            let Some(status_res) = try_send(&ControlRequest::Status) else {
                return Ok(None);
            };
            let _ = status_res?;
            let pw = if *account {
                None
            } else {
                Some(read_password("Password: ")?.to_string())
            };
            let req = ControlRequest::Unlock {
                account: *account,
                password: pw,
            };
            let resp = try_send(&req).context("control socket disappeared")??;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "unlocked ({} item(s))",
                    data.get("item_count").and_then(|v| v.as_u64()).unwrap_or(0)
                );
            }
            Ok(Some(()))
        }
        Command::Lock => {
            let Some(res) = try_send(&ControlRequest::Lock) else { return Ok(None) };
            let resp = res?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            if cli.json {
                println!("{}", json!({ "locked": true }));
            } else {
                println!("locked");
            }
            Ok(Some(()))
        }
        Command::Import { file, format } => {
            // Review item 5: route `import` through the running daemon so it never bypasses serve.
            let Some(status_res) = try_send(&ControlRequest::Status) else {
                return Ok(None);
            };
            let _ = status_res?;
            let abs = std::fs::canonicalize(file)
                .with_context(|| format!("resolving '{}'", file.display()))?;
            let probe = crate::migrate::read_bounded(&abs)?;
            let detected = if format == "auto" {
                crate::migrate::detect_format(&probe)
            } else if format == "gnome" {
                if probe.starts_with(crate::migrate::gnome::BINARY_MAGIC) {
                    "gnome-binary"
                } else {
                    "gnome-plaintext"
                }
            } else {
                format.as_str()
            };
            let pw = if detected == "gnome-plaintext" {
                None
            } else {
                Some(read_password("Import file password: ")?.to_string())
            };
            let req = ControlRequest::Import {
                file: abs.display().to_string(),
                format: format.clone(),
                password: pw,
            };
            let resp = try_send(&req).context("control socket disappeared")??;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "imported {} item(s)",
                    data.get("imported").and_then(|v| v.as_u64()).unwrap_or(0)
                );
                if let Some(arr) = data.get("unreadable").and_then(|v| v.as_array()) {
                    for u in arr {
                        if let Some(s) = u.as_str() {
                            println!("unreadable: {s}");
                        }
                    }
                }
            }
            Ok(Some(()))
        }
        Command::StartNew => {
            let Some(status_res) = try_send(&ControlRequest::Status) else {
                return Ok(None);
            };
            let _ = status_res?;
            let pw = read_password("New store password: ")?.to_string();
            let resp = try_send(&ControlRequest::StartNew { password: pw })
                .context("control socket disappeared")??;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "daemon error".into()));
            }
            let data = resp.data.unwrap_or_default();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("started new store");
            }
            Ok(Some(()))
        }
        Command::Serve { .. } => Ok(None),
    }
}

fn unlock_store_for_cli(store: &mut Store, prefer_account: bool, force_tty: bool) -> Result<()> {
    if store.is_unlocked() {
        return Ok(());
    }
    let st = store.state();
    if st == StoreState::Newer || st == StoreState::NoneYet {
        bail!("{}", st.person_text());
    }
    if (prefer_account || store.has_account_lock()) && store.unlock_with_account()? {
        return Ok(());
    }
    let pw = if force_tty {
        read_password_tty("Password: ")?
    } else {
        read_password("Password: ")?
    };
    if !store.unlock_with_password(pw.as_bytes())? {
        bail!("wrong password");
    }
    Ok(())
}
