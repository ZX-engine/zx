//! Release tooling for the ZX workspace.
//!
//! Two commands only, because release discipline thrives on a narrow surface:
//!
//! * `xtask bump --to <X.Y.Z>` — advance the workspace version exactly once;
//!   refuses duplicates (history) and no-advance/regression attempts.
//! * `xtask release [--root] [--notes]` — run the full strictness gates
//!   (`CARGO_INCREMENTAL=0`, fmt, fmt-check, check, clippy `-D warnings`,
//!   tests), build the release executable, and assemble `dist\` with the
//!   artifact, its SHA-256, a bind-manifest, notes, the packaged skill
//!   payloads (the managed `zx-expert` plus the focused ZX skills), a
//!   changelog and the history record.
//!
//! xtask itself never auto-publishes and refuses to rewrite history.

mod sha256;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

const HISTORY_FILE: &str = "release-history.json";
const CHANGELOG_FILE: &str = "dist\\CHANGELOG.txt";
const DIST_DIR: &str = "dist";
const EXE_RELATIVE: &str = "target\\release\\zx.exe";

/// Workspace release tooling.
#[derive(Debug, Parser)]
#[command(name = "xtask", about = "ZX workspace release tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Advance the workspace version to the given semver (exactly once).
    Bump {
        /// The new version, plain `MAJOR.MINOR.PATCH`.
        #[arg(long)]
        to: String,
        /// Workspace root (defaults to the current directory).
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Run all gates, build the release, and assemble dist.
    Release {
        /// Workspace root (defaults to the current directory).
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Release notes to bake into the manifest and changelog.
        #[arg(long, default_value = "(no notes provided)")]
        notes: String,
        /// Replace an existing dist directory (explicit intent required).
        #[arg(long)]
        force_dist: bool,
    },
}

fn main() -> std::process::ExitCode {
    match real_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Bump { to, root } => bump(&to, &root),
        Command::Release {
            root,
            notes,
            force_dist,
        } => release(&root, &notes, force_dist),
    }
}

// ---------------------------------------------------------------- history

/// One recorded release event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReleaseRecord {
    version: String,
    /// ISO-8601 UTC date (YYYY-MM-DD).
    date: String,
    /// `bump` (version advanced) or `release` (artifact produced).
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
}

/// The release history file; append-only by policy.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ReleaseHistory {
    format: u32,
    releases: Vec<ReleaseRecord>,
}

impl ReleaseHistory {
    fn load(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Ok(Self {
                format: 1,
                releases: Vec::new(),
            });
        }
        let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let history: Self =
            serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        if history.format != 1 {
            return Err(format!(
                "{} has unsupported format {}",
                path.display(),
                history.format
            ));
        }
        Ok(history)
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        atomic_write(
            path,
            &serde_json::to_string_pretty(self).map_err(|e| e.to_string())?,
        )
    }
}

fn history_path(root: &Path) -> PathBuf {
    root.join(HISTORY_FILE)
}

// ---------------------------------------------------------------- semver

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SemVer {
    major: u32,
    minor: u32,
    patch: u32,
}

fn parse_semver(candidate: &str) -> Result<SemVer, String> {
    let parts: Vec<&str> = candidate.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("'{candidate}' is not MAJOR.MINOR.PATCH"));
    }
    let mut values = [0_u32; 3];
    for (slot, part) in values.iter_mut().zip(parts) {
        *slot = part.parse::<u32>().map_err(|e| {
            format!("'{candidate}' is not MAJOR.MINOR.PATCH ({e}); purely numeric please")
        })?;
    }
    Ok(SemVer {
        major: values[0],
        minor: values[1],
        patch: values[2],
    })
}

fn semver_to_string(version: SemVer) -> String {
    format!("{}.{}.{}", version.major, version.minor, version.patch)
}

// ---------------------------------------------------------------- workspace version

/// Read the `version = "X.Y.Z"` line under `[workspace.package]` and return
/// both the parsed version and the byte range of the value literal so the
/// bump can replace exactly it (leaving all other bytes untouched).
fn read_workspace_version(root: &Path) -> Result<(SemVer, String, usize, usize), String> {
    let cargo_toml = root.join("Cargo.toml");
    let text = fs::read_to_string(&cargo_toml)
        .map_err(|e| format!("read {}: {e}", cargo_toml.display()))?;
    let header = text
        .find("[workspace.package]")
        .ok_or("Cargo.toml has no [workspace.package] section")?;
    let after = &text[header..];
    let line_start = after
        .find("\nversion = \"")
        .ok_or("no version key under [workspace.package]")?;
    let value_start = header + line_start + "\nversion = \"".len();
    let value_len = text[value_start..]
        .find('"')
        .ok_or("unterminated version string under [workspace.package]")?;
    let literal = &text[value_start..value_start + value_len];
    let parsed = parse_semver(literal)?;
    Ok((
        parsed,
        literal.to_owned(),
        value_start,
        value_start + value_len,
    ))
}

fn write_workspace_version(root: &Path, new_version: SemVer) -> Result<(), String> {
    let cargo_toml = root.join("Cargo.toml");
    let text = fs::read_to_string(&cargo_toml)
        .map_err(|e| format!("read {}: {e}", cargo_toml.display()))?;
    let (_, _, start, end) = read_workspace_version(root)?;
    let mut updated = String::with_capacity(text.len() + 2);
    updated.push_str(&text[..start]);
    updated.push_str(&semver_to_string(new_version));
    updated.push_str(&text[end..]);
    atomic_write(&cargo_toml, &updated)
}

// ---------------------------------------------------------------- bump

fn bump(to: &str, root: &Path) -> Result<(), String> {
    let target = parse_semver(to)?;
    let (current, _, _, _) = read_workspace_version(root)?;
    if target <= current {
        return Err(format!(
            "version must advance: current {}, target {}; same or lower targets are refused",
            semver_to_string(current),
            semver_to_string(target)
        ));
    }
    let path = history_path(root);
    let mut history = ReleaseHistory::load(&path)?;
    if history
        .releases
        .iter()
        .any(|record| record.version == semver_to_string(target))
    {
        return Err(format!(
            "release history already contains {}; versions are never reused",
            semver_to_string(target)
        ));
    }
    write_workspace_version(root, target)?;
    history.releases.push(ReleaseRecord {
        version: semver_to_string(target),
        date: utc_date_today(),
        kind: String::from("bump"),
        sha256: None,
        bytes: None,
        notes: None,
    });
    history.save(&path)?;
    println!(
        "workspace version advanced to {} (recorded in {})",
        semver_to_string(target),
        path.display()
    );
    Ok(())
}

// ---------------------------------------------------------------- release

/// Every run of the strictness gates, with incrementality disabled.
fn run_gate(root: &Path, program: &str, arguments: &[&str]) -> Result<(), String> {
    let status = ProcessCommand::new(program)
        .args(arguments)
        .current_dir(root)
        .env("CARGO_INCREMENTAL", "0")
        .status()
        .map_err(|error| format!("start {program}: {error}"))?;
    if status.success() {
        return Ok(());
    }
    Err(format!("gate failed: {program} {}", arguments.join(" ")))
}

fn run_gates(root: &Path) -> Result<(), String> {
    run_gate(root, "cargo", &["fmt", "--all"])?;
    run_gate(root, "cargo", &["fmt", "--all", "--", "--check"])?;
    run_gate(root, "cargo", &["check", "--workspace", "--all-targets"])?;
    run_gate(
        root,
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run_gate(root, "cargo", &["test", "--workspace"])?;
    Ok(())
}

fn assert_releaseable_version(root: &Path) -> Result<SemVer, String> {
    let (current, _, _, _) = read_workspace_version(root)?;
    let history = ReleaseHistory::load(&history_path(root))?;
    if let Some(prior) = history
        .releases
        .iter()
        .find(|record| record.kind == "release" && record.version == semver_to_string(current))
    {
        return Err(format!(
            "{} was already released on {}; bump to a fresh version first",
            semver_to_string(current),
            prior.date
        ));
    }
    let has_bump_record = history
        .releases
        .iter()
        .any(|record| record.kind == "bump" && record.version == semver_to_string(current));
    if !has_bump_record {
        return Err(format!(
            "{} has no bump record yet; run `xtask bump --to {}` first",
            semver_to_string(current),
            semver_to_string(current)
        ));
    }
    Ok(current)
}

fn release(root: &Path, notes: &str, force_dist: bool) -> Result<(), String> {
    let version = assert_releaseable_version(root)?;
    run_gates(root)?;
    run_gate(
        root,
        "cargo",
        &["build", "--release", "--package", "zx-cli"],
    )?;

    let built = root.join(EXE_RELATIVE);
    if !built.is_file() {
        return Err(format!("release build did not produce {}", built.display()));
    }

    let dist = root.join(DIST_DIR);
    if dist.exists() {
        if !force_dist {
            return Err(format!(
                "{} already exists; pass --force-dist to replace it explicitly",
                dist.display()
            ));
        }
        fs::remove_dir_all(&dist).map_err(|e| format!("clear {}: {e}", dist.display()))?;
    }
    fs::create_dir_all(&dist).map_err(|e| format!("create {}: {e}", dist.display()))?;

    let bytes = fs::metadata(&built)
        .map_err(|e| format!("stat {}: {e}", built.display()))?
        .len();
    let payload = fs::read(&built).map_err(|e| format!("read {}: {e}", built.display()))?;
    if payload.len() < 1024 * 1024 {
        return Err(format!(
            "release artifact is suspiciously small ({} bytes); refusing to assemble",
            payload.len()
        ));
    }
    let digest = sha256::sha256_hex(&payload);
    let dist_exe = dist.join("zx.exe");
    fs::write(&dist_exe, &payload).map_err(|e| format!("write {}: {e}", dist_exe.display()))?;

    let hash_file = dist.join("zx.exe.sha256");
    atomic_write(&hash_file, &format!("{digest}  zx.exe\n"))?;

    let skill_ids = package_skill(root, &dist)?;

    let manifest = serde_json::json!({
        "name": "zx",
        "version": semver_to_string(version),
        "sha256": digest,
        "bytes": bytes,
        "date": utc_date_today(),
        "artifact": "zx.exe",
        "skills": {
            "layout": "skills\\<skill-id>\\SKILL.md",
            "ids": skill_ids,
            "management": "zx skills (graphical manager); zx skills --json (headless)"
        },
        "notes": notes
    });
    atomic_write(
        &dist.join("manifest.json"),
        &format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?
        ),
    )?;

    let notes_file = dist.join(format!("release-notes-{}.txt", semver_to_string(version)));
    let notes_doc = format!(
        "ZX release {} ({})\nsha256: {digest}\nbytes: {bytes}\n\n{notes}\n",
        semver_to_string(version),
        utc_date_today()
    );
    atomic_write(&notes_file, &notes_doc)?;

    append_changelog(root, &semver_to_string(version), notes)?;

    let mut history = ReleaseHistory::load(&history_path(root))?;
    history.releases.push(ReleaseRecord {
        version: semver_to_string(version),
        date: utc_date_today(),
        kind: String::from("release"),
        sha256: Some(digest.clone()),
        bytes: Some(bytes),
        notes: Some(String::from(notes)),
    });
    history.save(&history_path(root))?;

    println!(
        "release {}: {} ({} bytes, sha256 {digest})",
        semver_to_string(version),
        dist_exe.display(),
        bytes
    );
    Ok(())
}

/// Packages every skill directory under `skills/`. The managed `zx-expert`
/// skill is mandatory, and every skill directory must carry a `SKILL.md` with
/// matching `name:` frontmatter and a `zx/version` marker.
fn package_skill(root: &Path, dist: &Path) -> Result<Vec<String>, String> {
    let skills_source = root.join("skills");
    let mut entries = fs::read_dir(&skills_source)
        .map_err(|e| format!("read {}: {e}", skills_source.display()))?
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .collect::<Vec<_>>();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    if entries.is_empty() {
        return Err(String::from(
            "the workspace must ship at least one skill directory (zx-expert)",
        ));
    }
    if !entries
        .iter()
        .any(|entry| entry.file_name().to_string_lossy() == "zx-expert")
    {
        return Err(String::from(
            "the workspace must ship the managed skill directory zx-expert",
        ));
    }
    let target_root = dist.join("skills");
    let mut skill_ids = Vec::with_capacity(entries.len());
    for entry in entries {
        let payload_dir = entry.path();
        let id = entry.file_name().to_string_lossy().into_owned();
        let markdown = payload_dir.join("SKILL.md");
        let body = fs::read_to_string(&markdown)
            .map_err(|e| format!("read {}: {e}", markdown.display()))?;
        let expected_name = format!("name: {id}");
        let named = body.lines().any(|line| line.trim() == expected_name);
        if !named || !body.contains("zx/version") {
            return Err(format!(
                "{} lacks the managed-skill frontmatter contract (expected `{expected_name}` and `zx/version`)",
                markdown.display()
            ));
        }
        let target = target_root.join(&id);
        copy_skill_tree(&payload_dir, &target)?;
        skill_ids.push(id);
    }
    Ok(skill_ids)
}

fn copy_skill_tree(source: &Path, target: &Path) -> Result<(), String> {
    fs::create_dir_all(target).map_err(|e| format!("create {}: {e}", target.display()))?;
    let mut entries = fs::read_dir(source)
        .map_err(|e| format!("read {}: {e}", source.display()))?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let destination = target.join(entry.file_name());
        if path.is_dir() {
            copy_skill_tree(&path, &destination)?;
        } else if path.is_file() {
            fs::copy(&path, &destination).map_err(|e| format!("copy {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Chronological append-only changelog inside dist.
fn append_changelog(root: &Path, version: &str, notes: &str) -> Result<(), String> {
    let path = root.join(CHANGELOG_FILE);
    if !path.is_file() {
        atomic_write(&path, "# ZX changelog\n")?;
    }
    let existing =
        fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let entry = format!("\n## {version} - {}\n{notes}\n", utc_date_today());
    atomic_write(&path, &format!("{}{entry}", existing.trim_end()))
}

// ---------------------------------------------------------------- utils

/// Write through a temp file in the same directory, then atomically rename.
fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = NamedTempFile::new_in(parent)
        .map_err(|error| format!("temp file next to {}: {error}", path.display()))?;
    fs::write(temp.path(), content).map_err(|e| format!("write temp: {e}"))?;
    temp.persist(path)
        .map_err(|e| format!("persist {}: {e}", path.display()))
        .map(|_| ())
}

/// Days since epoch to a civil date (Howard Hinnant's algorithm).
fn utc_date_today() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    utc_date_from_days(days)
}

/// Convert a days-since-epoch count to `YYYY-MM-DD` (UTC).
#[must_use]
pub fn utc_date_from_days(days: i64) -> String {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shift = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_shift + 2) / 5 + 1;
    let month = if month_shift < 10 {
        month_shift + 3
    } else {
        month_shift - 9
    };
    let adjusted_year = if month <= 2 { year + 1 } else { year };
    format!("{adjusted_year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_rejects_garbage_and_orders() {
        assert!(parse_semver("1.2").is_err());
        assert!(parse_semver("1.2.x").is_err());
        assert!(parse_semver("v1.2.0").is_err());
        assert_eq!(
            parse_semver("1.2.0").map(semver_to_string),
            Ok(String::from("1.2.0"))
        );
        assert!(parse_semver("1.2.0") < parse_semver("1.10.0"));
        assert!(parse_semver("1.2.0") < parse_semver("1.2.1"));
    }

    #[test]
    fn epoch_date_math_matches_known_days() {
        assert_eq!(utc_date_from_days(0), "1970-01-01");
        assert_eq!(utc_date_from_days(10_957), "2000-01-01");
        assert_eq!(utc_date_from_days(20_746), "2026-10-20");
        // The well-known leap boundary into 2000.
        assert_eq!(utc_date_from_days(11_016), "2000-02-29");
    }
}
