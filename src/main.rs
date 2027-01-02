use clap::{error::ErrorKind, Parser};
use recsecret::{cli, mem};
use std::process::ExitCode;

fn exit_code_for_error(message: &str) -> u8 {
    let lower = message.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("store is locked") {
        13
    } else if lower.contains("wrong password")
        || lower.contains("password cannot be empty")
        || lower.contains("missing password")
        || lower.contains("refusing")
    {
        21
    } else {
        1
    }
}

fn wants_json() -> bool {
    let mut skip = false;
    for arg in std::env::args_os().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        if arg == "--json" {
            return true;
        }
        if matches!(
            arg.to_str(),
            Some("--collection" | "--attr" | "--type" | "--content-type" | "--format")
        ) {
            skip = true;
        }
    }
    false
}

fn main() -> ExitCode {
    mem::harden_process();
    let json = wants_json();
    let args = match cli::Cli::try_parse() {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            print!("{error}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            if json {
                let first = error.to_string();
                let msg = first.lines().next().unwrap_or_default().trim_start_matches("error: ");
                eprintln!(
                    "{}",
                    serde_json::json!({ "error": msg, "code": 2 })
                );
            } else {
                eprint!("{error}");
            }
            return ExitCode::from(2);
        }
    };
    let json = args.json;
    match cli::run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let msg = format!("{error:#}");
            let code = exit_code_for_error(&msg);
            if json {
                eprintln!("{}", serde_json::json!({ "error": msg, "code": code }));
            } else {
                eprintln!("Error: {msg}");
            }
            ExitCode::from(code)
        }
    }
}
