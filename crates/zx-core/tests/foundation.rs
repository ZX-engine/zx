mod common;

use common::ProjectFixture;
use zx_core::{MetadataState, WorkspaceConfig, ZXEngine, ZXEngineConfig};
use zx_project::PathDisposition;
use zx_types::{EncodingKind, ErrorCode, LineEnding, TextKind};

#[test]
fn file_limit_cannot_exceed_in_memory_implementation_ceiling() {
    for max_file_bytes in [0, zx_types::MAX_IN_MEMORY_FILE_BYTES + 1, u64::MAX] {
        let config = WorkspaceConfig {
            max_file_bytes,
            ..WorkspaceConfig::default()
        };
        assert_eq!(
            config.validate().unwrap_err().code,
            ErrorCode::InvalidConfiguration
        );
    }
    WorkspaceConfig {
        max_file_bytes: zx_types::MAX_IN_MEMORY_FILE_BYTES,
        ..WorkspaceConfig::default()
    }
    .validate()
    .unwrap();
}

#[test]
fn empty_workspace_opens_without_metadata() {
    let fixture = ProjectFixture::empty();
    let engine = ZXEngine::default();
    let session = engine.open_workspace(fixture.root()).unwrap();
    assert!(matches!(session.metadata_state(), MetadataState::Missing));
}

#[test]
fn initialization_is_idempotent_and_preserves_identities() {
    let fixture = ProjectFixture::populated();
    let engine = ZXEngine::default();
    let first = engine.init_workspace(fixture.root()).unwrap();
    let MetadataState::Valid(first_manifest) = first.metadata_state() else {
        panic!("valid metadata expected");
    };
    let first_manifest = first_manifest.clone();
    let first_bytes = std::fs::read(fixture.root().join(".zx/manifest.zxm")).unwrap();
    let second = engine.init_workspace(fixture.root()).unwrap();
    let MetadataState::Valid(second_manifest) = second.metadata_state() else {
        panic!("valid metadata expected");
    };
    assert_eq!(first_manifest.project_id, second_manifest.project_id);
    assert_eq!(first_manifest.workspace_id, second_manifest.workspace_id);
    assert_eq!(
        std::fs::read(fixture.root().join(".zx/manifest.zxm")).unwrap(),
        first_bytes
    );
}

#[test]
fn reads_unicode_line_endings_binary_and_nested_files() {
    let fixture = ProjectFixture::populated();
    let session = ZXEngine::default().open_workspace(fixture.root()).unwrap();
    let unicode = session.read("src/main.rs").unwrap();
    assert_eq!(unicode.encoding, EncodingKind::Utf8);
    assert_eq!(unicode.text_kind, TextKind::Text);
    assert_eq!(
        session.read("src/lf.txt").unwrap().line_ending,
        LineEnding::Lf
    );
    assert_eq!(
        session.read("src/crlf.txt").unwrap().line_ending,
        LineEnding::CrLf
    );
    assert_eq!(
        session.read("assets/binary.bin").unwrap().text_kind,
        TextKind::Binary
    );
}

#[test]
fn traversal_is_rejected_and_ignore_rules_are_available() {
    let fixture = ProjectFixture::populated();
    let session = ZXEngine::default().open_workspace(fixture.root()).unwrap();
    assert_eq!(
        session.read("nested/../../../secret").unwrap_err().code,
        ErrorCode::PathOutsideWorkspace
    );
    assert_eq!(
        session
            .ignore_rules()
            .classify(std::path::Path::new("target/ignored.txt")),
        PathDisposition::Ignored
    );
}

#[test]
fn include_hidden_configuration_reaches_the_project_index() {
    let fixture = ProjectFixture::empty();
    fixture.write(".hidden", b"configured hidden source\n");
    fixture.write(".git/private", b"system metadata\n");
    fixture.write(
        ".github/workflows/check.yml",
        b"steps:\n  - run: cargo test\n    continue-on-error: true\n",
    );
    let config = WorkspaceConfig {
        include_hidden: true,
        ..WorkspaceConfig::default()
    };
    let engine = ZXEngine::new(ZXEngineConfig {
        workspace_defaults: config,
    });
    let session = engine.init_workspace(fixture.root()).unwrap();
    session.scan_index().unwrap();
    let snapshot = session.open_index().unwrap().snapshot();
    assert!(snapshot.file_by_path(".hidden").is_some());
    assert!(
        snapshot
            .file_by_path(".github/workflows/check.yml")
            .is_some()
    );
    assert!(snapshot.file_by_path(".git/private").is_none());
}

#[test]
fn invalid_project_configuration_is_rejected() {
    let fixture = ProjectFixture::empty();
    let config = WorkspaceConfig {
        ignore_rules: vec!["../escape".into()],
        ..WorkspaceConfig::default()
    };
    let engine = ZXEngine::new(ZXEngineConfig {
        workspace_defaults: config,
    });
    assert_eq!(
        engine.open_workspace(fixture.root()).unwrap_err().code,
        ErrorCode::InvalidConfiguration
    );
}

#[test]
fn corrupted_metadata_is_reported_and_not_overwritten() {
    let fixture = ProjectFixture::populated();
    let engine = ZXEngine::default();
    engine.init_workspace(fixture.root()).unwrap();
    let manifest_path = fixture.root().join(".zx/manifest.zxm");
    let mut bytes = std::fs::read(&manifest_path).unwrap();
    bytes[10] ^= 1;
    std::fs::write(&manifest_path, &bytes).unwrap();
    let mut reopened = engine.open_workspace(fixture.root()).unwrap();
    assert!(matches!(
        reopened.metadata_state(),
        MetadataState::Invalid(_)
    ));
    assert_eq!(
        reopened.initialize_metadata().unwrap_err().code,
        ErrorCode::InvalidConfiguration
    );
    assert_eq!(std::fs::read(manifest_path).unwrap(), bytes);
}

#[test]
fn closed_session_and_engine_reject_new_operations() {
    let fixture = ProjectFixture::populated();
    let engine = ZXEngine::default();
    let mut session = engine.open_workspace(fixture.root()).unwrap();
    session.close();
    assert_eq!(
        session.read("src/lf.txt").unwrap_err().code,
        ErrorCode::InvalidOperation
    );
    engine.shutdown();
    assert_eq!(
        engine.open_workspace(fixture.root()).unwrap_err().code,
        ErrorCode::InvalidOperation
    );
}

#[test]
fn metadata_is_reconstructible_after_safe_deletion() {
    let fixture = ProjectFixture::populated();
    let engine = ZXEngine::default();
    let first = engine.init_workspace(fixture.root()).unwrap();
    let first_id = first.id();
    std::fs::remove_dir_all(fixture.root().join(".zx")).unwrap();
    let second = engine.init_workspace(fixture.root()).unwrap();
    assert!(matches!(second.metadata_state(), MetadataState::Valid(_)));
    assert_ne!(first_id, second.id());
    assert_eq!(
        second.read("src/main.rs").unwrap().text_kind,
        TextKind::Text
    );
}

#[test]
fn initialization_recovers_from_config_only_partial_state() {
    let fixture = ProjectFixture::populated();
    let custom = WorkspaceConfig {
        ignore_rules: vec!["vendor".into()],
        ..WorkspaceConfig::default()
    };
    let custom_engine = ZXEngine::new(ZXEngineConfig {
        workspace_defaults: custom,
    });
    custom_engine.init_workspace(fixture.root()).unwrap();
    std::fs::remove_file(fixture.root().join(".zx/manifest.zxm")).unwrap();
    let default_engine = ZXEngine::default();
    let session = default_engine.init_workspace(fixture.root()).unwrap();
    assert_eq!(session.configuration().ignore_rules, vec!["vendor"]);
    assert!(matches!(session.metadata_state(), MetadataState::Valid(_)));
}

#[test]
fn configuration_replacement_preserves_identity_and_rewrites_rules() {
    let fixture = ProjectFixture::populated();
    let engine = ZXEngine::default();
    let mut session = engine.init_workspace(fixture.root()).unwrap();
    let MetadataState::Valid(original) = session.metadata_state() else {
        panic!("valid metadata expected");
    };
    let original_workspace_id = original.workspace_id;
    let original_project_id = original.project_id;

    let successor = WorkspaceConfig {
        ignore_rules: vec!["vendor".to_owned(), "docs/generated".to_owned()],
        ..WorkspaceConfig::default()
    };
    session
        .replace_workspace_configuration(successor.clone())
        .unwrap();
    assert_eq!(
        session.configuration().ignore_rules,
        vec!["vendor".to_owned(), "docs/generated".to_owned()]
    );
    let MetadataState::Valid(replaced) = session.metadata_state() else {
        panic!("valid metadata expected");
    };
    assert_eq!(replaced.workspace_id, original_workspace_id);
    assert_eq!(replaced.project_id, original_project_id);

    // Reopening through a fresh engine must find the consistent pair.
    let reopened = ZXEngine::default().open_workspace(fixture.root()).unwrap();
    assert_eq!(
        reopened.configuration().ignore_rules,
        vec!["vendor".to_owned(), "docs/generated".to_owned()]
    );
    assert!(matches!(reopened.metadata_state(), MetadataState::Valid(_)));
    // Port-aware subtree rules flow end to end into scan classification.
    assert_eq!(
        reopened
            .ignore_rules()
            .classify(std::path::Path::new("docs/generated/dep.rs")),
        PathDisposition::Ignored
    );

    // Invalid rules are rejected before any byte is written.
    let stable_config = std::fs::read(fixture.root().join(".zx/config.zxc")).unwrap();
    let invalid = WorkspaceConfig {
        ignore_rules: vec!["../escape".to_owned()],
        ..WorkspaceConfig::default()
    };
    let error = session
        .replace_workspace_configuration(invalid)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidConfiguration);
    assert_eq!(
        std::fs::read(fixture.root().join(".zx/config.zxc")).unwrap(),
        stable_config
    );
}
