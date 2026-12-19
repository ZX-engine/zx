use std::{fs, process::Command};

fn run_doctor(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zx"))
        .args(args)
        .output()
        .expect("failed to run zx doctor");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "doctor failed with {:?}; stdout={stdout}; stderr={stderr}",
        output.status.code()
    );
    format!("{stdout}{stderr}")
}

fn fixture_workspace() -> tempfile::TempDir {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(
        fixture.path().join("Cargo.toml"),
        "[package]\nname='doctor-modes-smoke'\nversion='0.1.0'\n",
    )
    .unwrap();
    fixture
}

#[test]
fn doctor_default_skips_dev_toolchain_probes() {
    let fixture = fixture_workspace();
    let workspace = fixture.path().to_str().unwrap();
    let output = run_doctor(&["doctor", workspace]);

    assert!(
        output.contains("development toolchain: not checked"),
        "fast doctor must explain how to run detailed checks: {output}"
    );
    assert!(
        !output.contains("cargo:"),
        "fast doctor ran Cargo probe: {output}"
    );
    assert!(
        !output.contains("rustc:"),
        "fast doctor ran Rust probe: {output}"
    );
    assert!(
        !output.contains("Windows MSVC build environment:"),
        "fast doctor ran an optional Windows toolchain probe: {output}"
    );
    assert!(
        output.contains("ZX installation: ok"),
        "missing installation check: {output}"
    );
    assert!(
        output.contains("workspace access: ok"),
        "missing workspace check: {output}"
    );
    assert!(
        output.contains("path containment self-check: passed"),
        "missing security check: {output}"
    );
    assert!(
        output.contains("filesystem security:"),
        "missing filesystem security model: {output}"
    );
}

#[test]
fn doctor_dev_tools_enables_toolchain_probes() {
    let fixture = fixture_workspace();
    let workspace = fixture.path().to_str().unwrap();
    let output = run_doctor(&["doctor", workspace, "--dev-tools"]);

    assert!(
        output.contains("cargo:"),
        "detailed doctor did not report Cargo: {output}"
    );
    assert!(
        output.contains("rustc:"),
        "detailed doctor did not report Rust: {output}"
    );
    #[cfg(windows)]
    assert!(
        output.contains("Windows MSVC build environment:"),
        "detailed doctor did not report MSVC: {output}"
    );
    #[cfg(not(windows))]
    assert!(
        !output.contains("Windows MSVC build environment:"),
        "non-Windows doctor reported a Windows-only prerequisite: {output}"
    );
}
