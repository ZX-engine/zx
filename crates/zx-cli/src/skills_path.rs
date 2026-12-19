//! `zx skills`: prints exactly one line on stdout — the absolute path of the
//! canonical Skills directory. Nothing else: no JSON, no status, no labels,
//! no side effects. The path is resolved from the persistent state file and
//! the environment; it is never created, written, scanned, or registered.

use std::io::Write as _;

use zx_types::{ErrorCode, Recoverability, ZxError};

/// Print the effective Skills directory path to stdout.
///
/// # Errors
///
/// Returns a `ZxError` when the directory cannot be determined (no
/// application-data base, or an unreadable persistent state file). Nothing is
/// ever created, written, deleted, or scanned.
pub fn print_skills_path() -> Result<(), ZxError> {
    let directory = zx_skills::skills_directory().map_err(|error| {
        ZxError::new(
            ErrorCode::InvalidOperation,
            format!("cannot resolve the ZX skills directory: {error}"),
            Recoverability::Replan,
        )
    })?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{}", directory.display()).map_err(|error| {
        ZxError::new(
            ErrorCode::InvalidOperation,
            format!("write skills directory: {error}"),
            Recoverability::Replan,
        )
    })?;
    Ok(())
}
