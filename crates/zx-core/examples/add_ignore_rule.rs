//! One-shot configuration helper: appends rules to a workspace's persistent
//! ignore configuration through `WorkspaceSession::replace_workspace_configuration`,
//! the only supported configuration write path (it keeps `.zx/config.zxc` and
//! `.zx/manifest.zxm` hash-consistent while preserving workspace identity).
//!
//! Idempotent: rules already present leave the persisted files untouched.
//!
//! Usage: `cargo run -p zx-core --example add_ignore_rule -- [workspace] <rule>...`

use std::path::PathBuf;

use zx_core::ZXEngine;

fn main() {
    let mut arguments = std::env::args().skip(1);
    let workspace = arguments
        .next()
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let rules: Vec<String> = arguments.collect();
    if rules.is_empty() {
        eprintln!("usage: add_ignore_rule [workspace] <rule>...");
        std::process::exit(2);
    }
    let engine = ZXEngine::default();
    let mut session = match engine.open_workspace(&workspace) {
        Ok(session) => session,
        Err(error) => {
            eprintln!(
                "opening workspace {} failed: {} ({:?})",
                workspace.display(),
                error.message,
                error.code
            );
            std::process::exit(1);
        }
    };
    let mut configuration = session.configuration().clone();
    let mut appended = Vec::new();
    for rule in rules {
        if !configuration.ignore_rules.contains(&rule) {
            configuration.ignore_rules.push(rule.clone());
            appended.push(rule);
        }
    }
    if appended.is_empty() {
        println!("no changes; active rules: {:?}", configuration.ignore_rules);
    } else if let Err(error) = session.replace_workspace_configuration(configuration) {
        eprintln!(
            "configuration replacement failed: {} ({:?})",
            error.message, error.code
        );
        std::process::exit(1);
    } else {
        println!("appended rules: {appended:?}");
        println!("active rules: {:?}", session.configuration().ignore_rules);
    }
    engine.shutdown();
}
