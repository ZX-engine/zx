//! Read-only access to the persistent skills state file.
//!
//! The state file (`<base>\skills-state.json`) predates the path-only
//! interface and may still hold management-era fields (`enabled`, `removed`,
//! installed hashes, registered folder). Those fields are parsed and ignored:
//! ZX never writes this file anymore, and only the configured `folder`
//! influences path resolution. The file remains user state — repairing or
//! deleting it is the user's decision, never ZX's.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::SkillsPathError;

/// The persistent state file location under the application-data base.
#[must_use]
pub fn skills_state_path(base: &Path) -> PathBuf {
    base.join("skills-state.json")
}

/// The fields of the state file that matter for path resolution.
///
/// Unknown fields (management-era state) are ignored on purpose so existing
/// files keep working without ZX reinterpreting or rewriting them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SkillSettings {
    /// State-file layout version; parsed but not enforced (read-only).
    pub format: u32,
    /// The skills folder the user chose, when one was configured.
    pub folder: Option<String>,
}

/// Load the state file, or defaults when it does not exist.
///
/// # Errors
///
/// Returns [`SkillsPathError::InvalidState`] when the file exists but cannot
/// be read or parsed, so a corrupt state fails closed instead of producing a
/// guessed path.
pub fn load(path: &Path) -> Result<SkillSettings, SkillsPathError> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|error| {
            SkillsPathError::InvalidState(format!(
                "{} is unreadable: {error}; repair or delete the file to continue",
                path.display()
            ))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(SkillSettings::default()),
        Err(error) => Err(SkillsPathError::InvalidState(format!(
            "{} cannot be read: {error}",
            path.display()
        ))),
    }
}

/// Resolve the application-data base: `ZX_APP_DATA` when set, otherwise
/// `%LOCALAPPDATA%\ZX`. Never creates the directory.
///
/// # Errors
///
/// Returns [`SkillsPathError::UnresolvableBase`] when neither variable is
/// available.
pub fn app_data_base() -> Result<PathBuf, SkillsPathError> {
    crate::base_from(
        std::env::var_os("ZX_APP_DATA").as_deref(),
        std::env::var_os("LOCALAPPDATA").as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn missing_state_file_loads_defaults() {
        let dir = TempDir::new().expect("tempdir");
        let unit = load(&skills_state_path(dir.path())).expect("missing state loads defaults");
        assert_eq!(unit, SkillSettings::default());
    }

    #[test]
    fn real_shaped_state_file_parses_with_folder_extracted() {
        let dir = TempDir::new().expect("tempdir");
        let path = skills_state_path(dir.path());
        std::fs::write(
            &path,
            concat!(
                "{\n  \"format\": 3,\n  \"folder\": null,\n  \"enabled\": true,\n",
                "  \"removed\": false,\n  \"installedVersion\": \"9\",\n",
                "  \"installedHash\": \"63883c4e\",\n",
                "  \"registeredFolder\": \"D:\\\\profiles\\\\example\\\\AppData\\\\Local\\\\ZX\\\\skills\"\n}"
            ),
        )
        .expect("write real-shaped state");
        let unit = load(&path).expect("real-shaped state parses");
        assert_eq!(unit.format, 3);
        assert_eq!(unit.folder, None);
    }
}
