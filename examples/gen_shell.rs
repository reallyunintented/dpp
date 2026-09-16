//! One-shot generator for shell completions and man pages.
//!
//! Usage: `cargo run --offline --example gen_shell` (from the repo root).
//! Writes `completions/{bash,zsh,fish}/` and `man/*.1` in place. CI fails
//! if the committed files drift from generator output.

use clap::CommandFactory;
use clap_complete::{generate_to, Shell};
use std::io::Write;

fn main() {
    let mut cmd = dpp::cli::Cli::command();
    for (shell, dir) in [
        (Shell::Bash, "completions/bash"),
        (Shell::Zsh, "completions/zsh"),
        (Shell::Fish, "completions/fish"),
    ] {
        std::fs::create_dir_all(dir).unwrap();
        generate_to(shell, &mut cmd, "dpp", dir).unwrap();
    }
    std::fs::create_dir_all("man").unwrap();
    let mut buf = Vec::new();
    clap_mangen::Man::new(cmd.clone())
        .title("dpp".to_string())
        .section("1".to_string())
        .source("dpp reference implementation".to_string())
        .manual("DPP Manual".to_string())
        .render(&mut buf)
        .unwrap();
    std::fs::write("man/dpp.1", &buf).unwrap();
    for sub in cmd.get_subcommands() {
        let name = format!("dpp-{}", sub.get_name());
        let mut buf = Vec::new();
        clap_mangen::Man::new(sub.clone())
            .title(name.clone())
            .section("1".to_string())
            .source("dpp reference implementation".to_string())
            .manual("DPP Manual".to_string())
            .render(&mut buf)
            .unwrap();
        std::fs::write(format!("man/{name}.1"), &buf).unwrap();
        let _ = writeln!(std::io::stderr(), "wrote man/{name}.1");
    }
}
