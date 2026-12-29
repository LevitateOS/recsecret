use anyhow::Result;
use clap::Parser;
use recsecret::{cli, mem};

fn main() -> Result<()> {
    mem::harden_process();
    let args = cli::Cli::parse();
    cli::run(args)
}
