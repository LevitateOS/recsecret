use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use crate::format::{parse_envelope, ParseError, MAX_SECRET_BYTES};
use crate::mem::{read_password, read_secret_bytes};
use crate::states::QuestionState;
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

pub fn run(cli: Cli) -> Result<()> {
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
            unlock_store_for_cli(&mut store, false)?;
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
            unlock_store_for_cli(&mut store, false)?;
            let Some((summary, secret)) = store.get_item(&name, &attrs)? else {
                bail!("item '{name}' not found");
            };
            let is_tty = io::stdout().is_terminal();
            if cli.json {
                if show || !is_tty {
                    let s = std::str::from_utf8(&secret)
                        .map(|t| json!(t))
                        .unwrap_or_else(|_| {
                            use base64::Engine;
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
            let secret = read_secret_bytes("Secret: ", MAX_SECRET_BYTES)?;
            if store.state() == crate::states::StoreState::Newer {
                bail!("{}", store.state().person_text());
            }
            if !store.is_unlocked() {
                if store.dir().is_some_and(|d| d.join("store").exists()) {
                    unlock_store_for_cli(&mut store, account_lock)?;
                } else if account_lock {
                    store.initialize_with_account()?;
                } else {
                    let pw = read_password("New store password: ")?;
                    store.initialize_with_password(pw.as_bytes())?;
                }
            }
            let summary = store.set_item(
                &collection,
                &label,
                &item_type,
                &content_type,
                attrs,
                secret.as_slice(),
                replace,
            )?;
            if account_lock && !store.has_account_lock() {
                store.enable_account_lock()?;
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("saved {} ({})", summary.label, summary.id);
            }
        }
        Command::Remove { name, attrs } => {
            let attrs = parse_attrs(&attrs)?;
            unlock_store_for_cli(&mut store, false)?;
            let removed = store.remove_item(&name, &attrs)?;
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
            let bytes = std::fs::read(&file)
                .with_context(|| format!("reading '{}'", file.display()))?;
            let detected = if format == "auto" {
                if bytes.starts_with(crate::format::MAGIC) {
                    "recsecret"
                } else {
                    "unknown"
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
                    if !store.is_unlocked() {
                        if store.dir().is_some_and(|d| d.join("store").exists()) {
                            unlock_store_for_cli(&mut store, false)?;
                        } else {
                            store.initialize_with_password(pw.as_bytes())?;
                        }
                    }
                    let mut count = 0usize;
                    for col in &imported.collections {
                        for it in &col.items {
                            store.set_item(
                                &col.id,
                                &it.label,
                                &it.item_type,
                                &it.content_type,
                                it.attributes.clone(),
                                &it.secret,
                                true,
                            )?;
                            count += 1;
                        }
                    }
                    if cli.json {
                        println!("{}", json!({ "imported": count, "format": "recsecret" }));
                    } else {
                        println!("imported {count} item(s)");
                    }
                }
                "gnome" | "kde" => {
                    bail!("{detected} import reader is added in step 5");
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
    }
    Ok(())
}

fn unlock_store_for_cli(store: &mut Store, prefer_account: bool) -> Result<()> {
    if store.is_unlocked() {
        return Ok(());
    }
    if store.state() == crate::states::StoreState::Newer {
        bail!("{}", store.state().person_text());
    }
    if store.state() == crate::states::StoreState::NoneYet {
        bail!("{}", store.state().person_text());
    }
    if prefer_account || store.has_account_lock() {
        if store.unlock_with_account()? {
            return Ok(());
        }
    }
    let pw = read_password("Password: ")?;
    if !store.unlock_with_password(pw.as_bytes())? {
        bail!("wrong password");
    }
    Ok(())
}
