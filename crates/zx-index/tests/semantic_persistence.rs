use std::sync::Arc;
use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{
    SemanticCallEdge, SemanticDependencyRecord, SemanticFileFingerprint, SemanticFingerprintInputs,
    SemanticImportRecord, SemanticIndexHealth, SemanticIndexSnapshot, SemanticIndexStore,
    SemanticInvalidationCause, SemanticLocation, SemanticReferenceRecord, SemanticSymbolRecord,
    plan_semantic_invalidation, stable_symbol_id,
};
use zx_types::{ContentHash, FileId, LanguageKind};

fn hash(label: &str) -> ContentHash {
    ContentHash::digest(label.as_bytes())
}

fn inputs(source: &str) -> SemanticFingerprintInputs {
    SemanticFingerprintInputs {
        source: hash(source),
        dependencies: hash("dependencies"),
        compiler_flags: hash("compiler-flags"),
        features: hash("features"),
        target: hash("target"),
        manifests: hash("manifests"),
        generated_inputs: hash("generated"),
        macros: hash("macros"),
        toolchain: hash("toolchain"),
        build_configuration: hash("build"),
        environment: hash("environment"),
    }
}

#[test]
fn semantic_index_survives_restart_without_source_scan() {
    let temp = TempDir::new().expect("temp workspace");
    let filesystem = Arc::new(WorkspaceFs::open(temp.path()).expect("workspace filesystem"));
    let store = SemanticIndexStore::open(Arc::clone(&filesystem)).expect("open semantic store");
    assert_eq!(store.health(), SemanticIndexHealth::Missing);

    let file = FileId::new();
    let symbol = stable_symbol_id(file, "crate::parse", 10);
    let callee = stable_symbol_id(file, "crate::sink", 80);
    let fingerprint = SemanticFileFingerprint {
        file_id: file,
        inputs: inputs("source-v1"),
    };
    let snapshot = SemanticIndexSnapshot::from_records(
        7,
        vec![
            SemanticSymbolRecord {
                id: symbol,
                qualified_name: "crate::parse".into(),
                language: LanguageKind::Rust,
                definition: SemanticLocation {
                    file_id: file,
                    byte_start: 10,
                    byte_end: 30,
                },
                references: vec![SemanticReferenceRecord {
                    location: SemanticLocation {
                        file_id: file,
                        byte_start: 50,
                        byte_end: 62,
                    },
                    kind: "call".into(),
                }],
                semantic_fingerprint: fingerprint.combined(),
            },
            SemanticSymbolRecord {
                id: callee,
                qualified_name: "crate::sink".into(),
                language: LanguageKind::Rust,
                definition: SemanticLocation {
                    file_id: file,
                    byte_start: 80,
                    byte_end: 100,
                },
                references: Vec::new(),
                semantic_fingerprint: fingerprint.combined(),
            },
        ],
        vec![
            SemanticCallEdge {
                caller: symbol,
                callee: Some(callee),
                target_hint: "crate::sink".into(),
                unresolved_reason: None,
            },
            SemanticCallEdge {
                caller: symbol,
                callee: None,
                target_hint: "dynamic_call".into(),
                unresolved_reason: Some("dynamic dispatch unresolved".into()),
            },
        ],
        vec![SemanticImportRecord {
            owner_file: file,
            target: "std::process".into(),
            resolved_file: None,
        }],
        vec![SemanticDependencyRecord {
            owner_file: file,
            target: "Cargo.toml:serde".into(),
            resolved_file: None,
        }],
        vec![fingerprint],
    );
    assert_eq!(store.publish(snapshot).expect("publish semantic index"), 1);
    drop(store);

    let reopened = SemanticIndexStore::open(filesystem).expect("reopen semantic store");
    assert!(matches!(
        reopened.health(),
        SemanticIndexHealth::Ready {
            generation: 1,
            workspace_generation: 7,
            symbols: 2
        }
    ));
    let snapshot = reopened.snapshot();
    assert_eq!(snapshot.symbol_count(), 2);
    assert_eq!(snapshot.symbols_named("crate::parse").len(), 1);
    assert_eq!(snapshot.outgoing_calls(symbol).len(), 2);
    assert_eq!(snapshot.incoming_calls(callee).len(), 1);
    assert_eq!(snapshot.unresolved_calls().len(), 1);
    assert_eq!(snapshot.imports_for(file).len(), 1);
    assert_eq!(snapshot.dependencies_for(file).len(), 1);
    assert!(snapshot.fingerprint(file).is_some());
}

#[test]
fn semantic_fingerprint_reports_exact_invalidation_cause() {
    let file = FileId::new();
    let before = SemanticFileFingerprint {
        file_id: file,
        inputs: inputs("same-source"),
    };
    let mut after = before.clone();
    after.inputs.compiler_flags = hash("changed-flags");
    assert_eq!(
        before.invalidation_causes(&after),
        vec![SemanticInvalidationCause::CompilerFlags]
    );
    assert_ne!(before.combined(), after.combined());
}

#[test]
fn stable_symbol_ids_are_deterministic_and_location_sensitive() {
    let file = FileId::new();
    let first = stable_symbol_id(file, "crate::f", 10);
    assert_eq!(first, stable_symbol_id(file, "crate::f", 10));
    assert_ne!(first, stable_symbol_id(file, "crate::f", 11));
    assert_ne!(first, stable_symbol_id(file, "crate::g", 10));
}

#[test]
fn invalidation_propagates_only_through_dependency_closure() {
    let root = FileId::new();
    let dependent = FileId::new();
    let transitive = FileId::new();
    let unrelated = FileId::new();
    let previous = SemanticIndexSnapshot::from_records(
        3,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![
            SemanticDependencyRecord {
                owner_file: dependent,
                target: "root".into(),
                resolved_file: Some(root),
            },
            SemanticDependencyRecord {
                owner_file: transitive,
                target: "dependent".into(),
                resolved_file: Some(dependent),
            },
        ],
        vec![
            SemanticFileFingerprint {
                file_id: root,
                inputs: inputs("root-v1"),
            },
            SemanticFileFingerprint {
                file_id: dependent,
                inputs: inputs("dependent"),
            },
            SemanticFileFingerprint {
                file_id: transitive,
                inputs: inputs("transitive"),
            },
            SemanticFileFingerprint {
                file_id: unrelated,
                inputs: inputs("unrelated"),
            },
        ],
    );
    let current = vec![
        SemanticFileFingerprint {
            file_id: root,
            inputs: inputs("root-v2"),
        },
        SemanticFileFingerprint {
            file_id: dependent,
            inputs: inputs("dependent"),
        },
        SemanticFileFingerprint {
            file_id: transitive,
            inputs: inputs("transitive"),
        },
        SemanticFileFingerprint {
            file_id: unrelated,
            inputs: inputs("unrelated"),
        },
    ];
    let plan = plan_semantic_invalidation(&previous, &current);
    assert_eq!(plan.invalidated_count(), 3);
    assert!(plan.invalidated_files.contains_key(&root));
    assert_eq!(
        plan.invalidated_files.get(&dependent),
        Some(&vec![SemanticInvalidationCause::Dependency])
    );
    assert_eq!(
        plan.invalidated_files.get(&transitive),
        Some(&vec![SemanticInvalidationCause::Dependency])
    );
    assert!(!plan.invalidated_files.contains_key(&unrelated));
}

#[test]
fn semantic_store_falls_back_to_previous_valid_generation() {
    use std::fs;

    let temp = TempDir::new().expect("temp workspace");
    let filesystem = Arc::new(WorkspaceFs::open(temp.path()).expect("workspace filesystem"));
    let store = SemanticIndexStore::open(Arc::clone(&filesystem)).expect("open semantic store");
    let file = FileId::new();
    let first = SemanticIndexSnapshot::from_records(
        1,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![SemanticFileFingerprint {
            file_id: file,
            inputs: inputs("v1"),
        }],
    );
    assert_eq!(store.publish(first).unwrap(), 1);
    let second = SemanticIndexSnapshot::from_records(
        2,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![SemanticFileFingerprint {
            file_id: file,
            inputs: inputs("v2"),
        }],
    );
    assert_eq!(store.publish(second).unwrap(), 2);
    drop(store);

    let path = temp
        .path()
        .join(".zx/index/semantic-gen-00000000000000000002.zxs");
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 0xff;
    fs::write(path, bytes).unwrap();

    let reopened = SemanticIndexStore::open(filesystem).unwrap();
    assert!(matches!(
        reopened.health(),
        SemanticIndexHealth::Recovered {
            generation: 1,
            workspace_generation: 1,
            skipped_generations: 1,
            ..
        }
    ));
    assert_eq!(
        reopened.snapshot().fingerprint(file).unwrap().inputs.source,
        hash("v1")
    );
}

#[test]
fn stale_semantic_publisher_cannot_move_workspace_generation_backward() {
    let temp = TempDir::new().expect("temp workspace");
    let first_fs = Arc::new(WorkspaceFs::open(temp.path()).expect("workspace filesystem"));
    first_fs.ensure_directory(".zx").unwrap();
    let first = SemanticIndexStore::open(Arc::clone(&first_fs)).unwrap();
    let stale = SemanticIndexStore::open(Arc::new(
        WorkspaceFs::open(temp.path()).expect("second workspace filesystem"),
    ))
    .unwrap();

    first
        .publish(SemanticIndexSnapshot::from_records(
            8,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ))
        .unwrap();

    let error = stale
        .publish(SemanticIndexSnapshot::from_records(
            7,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ))
        .unwrap_err();
    assert_eq!(error.code, zx_types::ErrorCode::IndexStale);

    let reopened = SemanticIndexStore::open(first_fs).unwrap();
    assert_eq!(reopened.snapshot().workspace_generation(), 8);
}
