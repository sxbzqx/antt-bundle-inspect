mod sha256;
mod bundle;
mod cli;

use std::fs;

fn main() -> Result<(), String> {
    let cli = cli::parse_args()?;
    let data = fs::read(&cli.path).map_err(|e| format!("{}: {e}", cli.path))?;
    let git_rev = option_env!("ANTT_GIT_REV");
    let _ = bundle::inspect_bundle(&data, &cli, true, git_rev)?;
    Ok(())
}
