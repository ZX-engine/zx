//! Unix-side parent image identity, implemented with `/proc` reads only.
use std::fs;
use std::path::Path;

/// Reports whether the immediate parent process runs the same executable image
/// as this process. Linux reports the parent PID in `/proc/self/stat` and the
/// parent's (possibly truncated, 15-character) command name in
/// `/proc/<pid>/comm`, so the comparison is made on executable file stems.
///
/// This is fail-closed: a missing or malformed `/proc` record, an exited
/// parent, or an unresolvable own executable reports a mismatch.
pub fn parent_image_matches_current() -> bool {
    let Some(parent_pid) = parent_process_id() else {
        return false;
    };
    let Ok(own_image) = std::env::current_exe() else {
        return false;
    };
    let Ok(parent_comm) = fs::read_to_string(format!("/proc/{parent_pid}/comm")) else {
        return false;
    };
    executable_names_equal(parent_comm.trim(), &own_image)
}

fn parent_process_id() -> Option<u32> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    // The comm field can contain spaces and parentheses; everything after the
    // final ')' is a stable token list where the first two tokens are the
    // state and the parent PID.
    let after_comm = stat.rsplit(')').next()?;
    let mut tokens = after_comm.split_whitespace();
    let state = tokens.next()?;
    if state.is_empty() {
        return None;
    }
    tokens.next()?.parse::<u32>().ok()
}

fn executable_names_equal(parent_comm: &str, own_image: &Path) -> bool {
    // Kernel comm truncates to 15 characters, so compare file stems only.
    let own_stem = own_image
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_lowercase());
    match own_stem {
        Some(own) => parent_comm == own,
        None => false,
    }
}
