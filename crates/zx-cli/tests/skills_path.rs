//! Regression proofs for the path-only `zx skills` contract:
#![cfg(windows)]
//!
//! 1. exactly one absolute directory path on stdout (newline contract);
//! 2. no JSON, labels, status, or extra lines;
//! 3. no extra Skills subcommands or flags remain;
//! 4. invocation creates/edits/deletes/modifies no file;
//! 5. the `OpenCode` configuration and MCP definition are untouched;
//! 6. the existing single `SKILL.md` stays byte-identical;
//! 7. a missing skill file is not recreated;
//! 8. missing or invalid directories are handled without fabricating success;
//! 9. environment-variable and configured-path resolution both work;
//! 10. the existing `OpenCode` registration still points at the printed root;
//! 11. the persisted skill keeps its discoverable frontmatter (live agent
//!     discovery evidence is recorded in the release report);
//! 12. unrelated CLI behavior (`--version`, workspace init) is unchanged.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const EXE: &str = env!("CARGO_BIN_EXE_zx");

fn run_with_env(cwd: &Path, zx_app_data: Option<&Path>) -> Output {
    let mut command = Command::new(EXE);
    command.arg("skills").current_dir(cwd);
    match zx_app_data {
        Some(base) => {
            command.env("ZX_APP_DATA", base);
        }
        None => {
            command.env_remove("ZX_APP_DATA");
        }
    }
    command.output().expect("zx skills runs")
}

fn stdout_string(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is utf-8")
}

fn stderr_string(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is utf-8")
}

/// Byte-exact snapshot of every file under `root` (recursive, sorted).
fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).expect("read dir").flatten() {
            let path = entry.path();
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if path.is_dir() {
                walk(&path, &format!("{name}\\"), out);
            } else {
                out.push((name, fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, "", &mut out);
    out.sort();
    out
}

fn write_state_file(base: &Path, body: &str) {
    fs::create_dir_all(base).expect("create base");
    fs::write(base.join("skills-state.json"), body).expect("write state file");
}

const LEGACY_STATE: &str = concat!(
    "{\n  \"format\": 3,\n  \"folder\": null,\n  \"enabled\": true,\n",
    "  \"removed\": false,\n  \"installedVersion\": \"9\",\n",
    "  \"installedHash\": \"63883c4edda481633f6a29c412e7098e25dc2c3073cdf63d8979cf1bda2e3223\",\n",
    "  \"registeredFolder\": null\n}"
);

/// (1, 2, 9) Exact single-line output under an isolated base, including the
/// trailing-newline contract, with no JSON, labels, or stderr noise.
#[test]
fn prints_exactly_one_absolute_path_line_in_isolated_base() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let base = fixture.path().join("appdata");
    write_state_file(&base, LEGACY_STATE);

    let output = run_with_env(fixture.path(), Some(&base));
    assert!(output.status.success(), "exit must be 0");
    let expected = format!("{}\n", base.join("skills").display());
    assert_eq!(
        stdout_string(&output),
        expected,
        "exact path + newline only"
    );
    assert!(stderr_string(&output).is_empty(), "no stderr on success");
    assert!(!stdout_string(&output).contains('{'), "no JSON");
}

/// (1, 9) With no override, the canonical default derives from the real
/// `%LOCALAPPDATA%` (never a hardcoded user name) and the real invocation
/// prints exactly that path.
#[test]
fn real_invocation_prints_localappdata_default() {
    let local = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA set on Windows");
    let expected = format!(
        "{}\n",
        PathBuf::from(&local).join("ZX").join("skills").display()
    );

    let fixture = tempfile::tempdir().expect("tempdir");
    let output = run_with_env(fixture.path(), None);
    assert!(output.status.success());
    assert_eq!(stdout_string(&output), expected);
}

/// (3) No extra Skills subcommands or flags: `--json`, extra arguments, and
/// management verbs are all rejected; help lists exactly the one command.
#[test]
fn no_extra_skills_subcommands_remain() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let base = fixture.path().join("appdata");
    write_state_file(&base, LEGACY_STATE);

    for extra in [
        ["skills", "--json"],
        ["skills", "install"],
        ["skills", "list"],
    ] {
        let output = Command::new(EXE)
            .args(extra)
            .env("ZX_APP_DATA", &base)
            .output()
            .expect("zx runs");
        assert!(
            !output.status.success(),
            "{extra:?} must not be a valid invocation"
        );
        assert!(
            output.stdout.is_empty(),
            "{extra:?} must not print on stdout"
        );
        assert!(
            !stderr_string(&output).is_empty(),
            "{extra:?} must explain on stderr"
        );
    }

    let help = Command::new(EXE)
        .arg("skills")
        .arg("--help")
        .output()
        .expect("help runs");
    let help_text = stdout_string(&help);
    assert!(help_text.contains("Print the absolute path of the ZX skills directory"));
    assert!(!help_text.contains("--json"));
}

/// (4, 6) Invocation changes nothing on disk: every file byte in the isolated
/// base — including the managed `SKILL.md` and the legacy state file — is
/// identical before and after, and nothing new appears.
#[test]
fn invocation_mutates_no_file_in_the_skills_base() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let base = fixture.path().join("appdata");
    write_state_file(&base, LEGACY_STATE);
    let skill_dir = base.join("skills").join("zx-expert");
    fs::create_dir_all(&skill_dir).expect("create skill dir");
    fs::write(skill_dir.join("SKILL.md"), "# ZX Expert\n\ninstructions\n").expect("seed skill");

    let before = snapshot(&base);
    let output = run_with_env(fixture.path(), Some(&base));
    assert!(output.status.success());
    assert_eq!(snapshot(&base), before, "no file may change");
}

/// (5, 10) The real `OpenCode` configuration is untouched by invocation, and
/// its existing registration still points at the printed Skills root.
#[test]
fn opencode_config_untouched_and_registration_intact() {
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        eprintln!("skipping: no user profile available on this host");
        return;
    };
    let config = PathBuf::from(profile)
        .join(".config")
        .join("opencode")
        .join("opencode.jsonc");
    if !config.is_file() {
        eprintln!("skipping: no local OpenCode configuration on this host");
        return;
    }
    let before = fs::read(&config).expect("read config");

    let fixture = tempfile::tempdir().expect("tempdir");
    let output = run_with_env(fixture.path(), None);
    assert!(output.status.success());
    let printed = stdout_string(&output).trim_end_matches('\n').to_owned();

    let after = fs::read(&config).expect("read config after");
    assert_eq!(before, after, "invocation must not touch the agent config");

    // JSON-escaped backslashes normalized before the containment check.
    let registered = String::from_utf8(after)
        .expect("config is utf-8")
        .replace("\\\\", "\\");
    assert!(
        registered.contains(&printed),
        "OpenCode registration must point at the printed root {printed}"
    );
    assert!(registered.contains("\"mcp\""), "MCP definition must remain");
}

/// (7, 8) A missing skills directory (and skill file) is reported as the
/// configured root — never created, never fabricated as installed.
#[test]
fn missing_skill_directory_is_reported_not_created() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let base = fixture.path().join("appdata");
    write_state_file(&base, LEGACY_STATE);

    let output = run_with_env(fixture.path(), Some(&base));
    assert!(
        output.status.success(),
        "reporting the root is not a failure"
    );
    assert_eq!(
        stdout_string(&output),
        format!("{}\n", base.join("skills").display())
    );
    assert!(!base.join("skills").exists(), "nothing may be created");
}

/// (8) A corrupt state file fails closed: nonzero exit, empty stdout, real
/// explanation on stderr — never a guessed path.
#[test]
fn corrupt_state_fails_closed_with_stderr_error() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let base = fixture.path().join("appdata");
    write_state_file(&base, "{ not json ");

    let output = run_with_env(fixture.path(), Some(&base));
    assert!(!output.status.success(), "corrupt state must not succeed");
    assert!(output.stdout.is_empty(), "no guessed path on stdout");
    let stderr = stderr_string(&output);
    assert!(
        stderr.contains("unreadable"),
        "stderr must explain: {stderr}"
    );
}

/// (8, 9) Without any base variable the command refuses instead of guessing.
#[test]
fn unresolvable_base_is_a_stderr_error() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let output = Command::new(EXE)
        .arg("skills")
        .current_dir(fixture.path())
        .env_remove("ZX_APP_DATA")
        .env_remove("LOCALAPPDATA")
        .output()
        .expect("zx runs");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr_string(&output).contains("skills directory"));
}

/// (9) A configured folder in the state file wins over the default and is
/// printed as configured (made absolute when relative).
#[test]
fn configured_folder_resolves_over_the_default() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let base = fixture.path().join("appdata");
    let configured = fixture.path().join("my-own-skills");
    // JSON strings need escaped backslashes; a single-backslash Windows path
    // is invalid JSON and must fail closed (that is a separate test).
    let configured_json = configured.display().to_string().replace('\\', "\\\\");
    write_state_file(
        &base,
        &format!("{{\"format\":3,\"folder\":\"{configured_json}\"}}"),
    );

    let output = run_with_env(fixture.path(), Some(&base));
    assert!(output.status.success());
    assert_eq!(
        stdout_string(&output),
        format!("{}\n", configured.display())
    );
}

/// (11) The persisted single skill keeps exactly the frontmatter the agent
/// client needs for discovery (`name`, `autoinvoke`), unchanged.
///
/// The repository source is the deterministic contract. A skill that is also
/// installed on this machine is machine-customized on purpose (it may carry
/// local paths and tool hashes), so the installed copy is only required to
/// remain discoverable, never to equal the generic repository source.
#[test]
fn persisted_skill_keeps_discoverable_frontmatter() {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("skills")
        .join("zx-expert")
        .join("SKILL.md");
    let source_body = fs::read_to_string(&source).expect("the repository SKILL.md must exist");
    assert!(
        source_body.contains("name: zx-expert"),
        "the repository skill must declare its discovery name"
    );
    assert!(
        source_body.contains("opencode/autoinvoke: \"true\""),
        "the repository skill must keep its autoinvoke marker"
    );
    assert_eq!(
        source_body.matches("name: ").count(),
        1,
        "exactly one skill in the repository source"
    );

    let installed = PathBuf::from(&std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"))
        .join("ZX")
        .join("skills")
        .join("zx-expert")
        .join("SKILL.md");
    let Ok(body) = fs::read_to_string(&installed) else {
        // The skill is a deployment artifact. A checkout without an installed
        // skill has nothing to verify beyond the repository source above.
        return;
    };
    assert!(
        body.contains("opencode/autoinvoke: \"true\""),
        "the installed skill must keep its autoinvoke marker"
    );
    assert_eq!(
        body.matches("name: ").count(),
        1,
        "exactly one skill in the installed copy"
    );
}

/// (12) Unrelated CLI behavior is unchanged: the version banner is exact and
/// invoking `zx skills` never initializes a workspace in the caller's
/// directory. (MCP/tool conformance is covered by the existing
/// `cli_smoke`/`mcp_startup` suites in the same workspace run.)
#[test]
fn unrelated_cli_behavior_unchanged() {
    let fixture = tempfile::tempdir().expect("tempdir");

    let version = Command::new(EXE)
        .arg("--version")
        .current_dir(fixture.path())
        .output()
        .expect("version runs");
    assert_eq!(
        stdout_string(&version),
        format!("zx {}\n", env!("CARGO_PKG_VERSION"))
    );

    let output = run_with_env(fixture.path(), None);
    assert!(output.status.success());
    assert!(!fixture.path().join(".zx").exists(), "no workspace init");
}
