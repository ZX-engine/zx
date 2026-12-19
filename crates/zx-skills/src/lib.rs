//! ZX agent skills: resolves the single canonical Skills directory and
//! nothing more.
//!
//! ZX recognizes exactly one skill, `zx-expert`, which the user keeps at
//! `<skills-directory>\zx-expert\SKILL.md` inside a user-level persistent
//! location (default `%LOCALAPPDATA%\ZX\skills`; `ZX_APP_DATA` overrides the
//! base for tests). The directory is registered once with the user's AI
//! client for discovery; ZX itself only ever *reports* the path.
//!
//! There are deliberately no management operations here — no install,
//! update, remove, enable, disable, validate, register, or move. The user
//! manages the skill (and may edit or delete it) directly on the filesystem;
//! `zx skills` never recreates, rewrites, or restores anything.

pub mod settings;

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

pub use settings::{SkillSettings, app_data_base, skills_state_path};

/// The only skill directory name ZX recognizes inside the skills root.
pub const MANAGED_SKILL: &str = "zx-expert";

/// The markdown document name inside a skill directory.
pub const MARKDOWN_NAME: &str = "SKILL.md";

/// Errors while resolving the Skills directory.
#[derive(Debug)]
pub enum SkillsPathError {
    /// Neither `ZX_APP_DATA` nor `LOCALAPPDATA` is available, so the base
    /// directory cannot be determined.
    UnresolvableBase(String),
    /// The persistent state file exists but cannot be read or parsed.
    InvalidState(String),
    /// The configured folder cannot be resolved to an absolute path.
    InvalidFolder(String),
}

impl fmt::Display for SkillsPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnresolvableBase(message)
            | Self::InvalidState(message)
            | Self::InvalidFolder(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for SkillsPathError {}

/// Resolve the effective absolute Skills directory (strictly read-only).
///
/// Resolution order:
///
/// 1. the folder configured in the persistent state file, when present;
/// 2. otherwise the canonical default `<base>\skills`, where the base is
///    `ZX_APP_DATA` or `%LOCALAPPDATA%\ZX`.
///
/// The function never creates, writes, deletes, scans, or registers
/// anything. A missing directory is still reported as the configured root —
/// reporting the path is not a claim that the skill exists. An
/// unresolvable base or an unreadable state file is an error instead of a
/// guessed path.
///
/// # Errors
///
/// Returns [`SkillsPathError`] when the base cannot be determined or the
/// state file cannot be parsed.
pub fn skills_directory() -> Result<PathBuf, SkillsPathError> {
    let base = app_data_base()?;
    let state_path = skills_state_path(&base);
    resolve(&base, &state_path)
}

/// Pure resolution core: base + state-file location to effective directory.
fn resolve(base: &Path, state_path: &Path) -> Result<PathBuf, SkillsPathError> {
    let state = settings::load(state_path)?;
    match state.folder {
        Some(folder) => absolute_folder(&folder),
        None => Ok(base.join("skills")),
    }
}

/// Normalize a configured folder to an absolute path without touching the
/// filesystem (no symlink resolution, no existence requirement).
fn absolute_folder(folder: &str) -> Result<PathBuf, SkillsPathError> {
    std::path::absolute(folder).map_err(|error| {
        SkillsPathError::InvalidFolder(format!(
            "the configured skills folder '{folder}' cannot be resolved: {error}"
        ))
    })
}

/// Pure base resolution used by [`app_data_base`]; the override wins, then
/// `%LOCALAPPDATA%\ZX`, otherwise the base is unresolvable.
///
/// # Errors
///
/// Returns [`SkillsPathError::UnresolvableBase`] when neither variable is
/// set or both are empty.
pub fn base_from(
    zx_app_data: Option<&OsStr>,
    local_app_data: Option<&OsStr>,
) -> Result<PathBuf, SkillsPathError> {
    if let Some(value) = zx_app_data.filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(value));
    }
    if let Some(value) = local_app_data.filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(value).join("ZX"));
    }
    Err(SkillsPathError::UnresolvableBase(String::from(
        "neither ZX_APP_DATA nor LOCALAPPDATA is set; cannot resolve the ZX skills directory",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.filter_map(std::result::Result::ok) {
                let path = entry.path();
                let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
                if path.is_dir() {
                    walk(&path, &format!("{name}\\"), out);
                } else if let Ok(bytes) = fs::read(&path) {
                    out.push((name, bytes));
                }
            }
        }
        let mut out = Vec::new();
        walk(root, "", &mut out);
        out.sort();
        out
    }

    #[test]
    fn base_resolution_prefers_override_then_local_app_data() {
        let override_path = base_from(
            Some(OsStr::new("D:\\zx-base")),
            Some(OsStr::new("C:\\u\\a")),
        );
        assert_eq!(
            override_path.expect("override wins"),
            PathBuf::from("D:\\zx-base")
        );

        let local = base_from(
            None,
            Some(OsStr::new("D:\\profiles\\example\\AppData\\Local")),
        );
        assert_eq!(
            local.expect("local wins when no override"),
            PathBuf::from("D:\\profiles\\example\\AppData\\Local").join("ZX")
        );

        // Empty strings count as unset, and no variable at all is an error.
        assert!(base_from(Some(OsStr::new("")), Some(OsStr::new("C:\\x"))).is_ok());
        assert!(base_from(None, None).is_err());
        assert!(base_from(Some(OsStr::new("")), None).is_err());
    }

    #[test]
    fn default_directory_is_base_skills_without_state_file() {
        let dir = TempDir::new().expect("tempdir");
        let resolved =
            resolve(dir.path(), &dir.path().join("skills-state.json")).expect("default resolution");
        assert_eq!(resolved, dir.path().join("skills"));
        // Reporting the path must not have created anything.
        assert!(!dir.path().join("skills").exists());
    }

    #[test]
    fn configured_folder_wins_and_becomes_absolute() {
        let dir = TempDir::new().expect("tempdir");
        let state_path = dir.path().join("skills-state.json");
        let configured = dir.path().join("chosen").display().to_string();
        let configured_json = configured.replace('\\', "\\\\");
        fs::write(
            &state_path,
            format!("{{\"format\":3,\"folder\":\"{configured_json}\"}}"),
        )
        .expect("write state");
        let resolved = resolve(dir.path(), &state_path).expect("configured folder resolves");
        assert_eq!(resolved, dir.path().join("chosen"));
    }

    #[test]
    fn management_era_state_fields_are_ignored() {
        let dir = TempDir::new().expect("tempdir");
        let state_path = dir.path().join("skills-state.json");
        fs::write(
            &state_path,
            concat!(
                "{\"format\":3,\"folder\":null,\"enabled\":false,\"removed\":true,\n",
                "\"installedVersion\":\"9\",\"installedHash\":\"deadbeef\",\n",
                "\"registeredFolder\":\"C:\\\\elsewhere\"}"
            ),
        )
        .expect("write state");
        let state = settings::load(&state_path).expect("legacy state parses");
        assert_eq!(
            state,
            SkillSettings {
                format: 3,
                folder: None
            }
        );
        assert_eq!(
            resolve(dir.path(), &state_path).expect("resolution ignores legacy fields"),
            dir.path().join("skills")
        );
    }

    #[test]
    fn corrupt_state_fails_closed_without_touching_the_file() {
        let dir = TempDir::new().expect("tempdir");
        let state_path = dir.path().join("skills-state.json");
        fs::write(&state_path, "{ not json ").expect("write corrupt state");
        let before = fs::read(&state_path).expect("read before");
        let error = resolve(dir.path(), &state_path).expect_err("corrupt state is an error");
        assert!(error.to_string().contains("unreadable"));
        assert_eq!(fs::read(&state_path).expect("read after"), before);
    }

    #[test]
    fn resolution_never_writes_creates_or_scans() {
        let dir = TempDir::new().expect("tempdir");
        let skills = dir.path().join("skills");
        fs::create_dir_all(skills.join(MANAGED_SKILL)).expect("seed skills tree");
        fs::write(skills.join(MANAGED_SKILL).join(MARKDOWN_NAME), "# skill\n").expect("seed file");
        fs::write(
            dir.path().join("skills-state.json"),
            "{\"format\":3,\"folder\":null,\"enabled\":true,\"removed\":false}",
        )
        .expect("seed state");

        let before = snapshot(dir.path());
        let resolved = resolve(dir.path(), &dir.path().join("skills-state.json"))
            .expect("resolution succeeds");
        assert_eq!(resolved, skills);
        assert_eq!(snapshot(dir.path()), before, "nothing may change on disk");
    }

    #[test]
    fn configured_relative_folder_is_made_absolute_deterministically() {
        let dir = TempDir::new().expect("tempdir");
        let state_path = dir.path().join("skills-state.json");
        fs::write(&state_path, "{\"format\":3,\"folder\":\"skills-root\"}").expect("write state");
        let resolved = resolve(dir.path(), &state_path).expect("relative folder resolves");
        assert!(
            resolved.is_absolute(),
            "output must be absolute: {resolved:?}"
        );
        assert!(resolved.ends_with("skills-root"));
    }
}
