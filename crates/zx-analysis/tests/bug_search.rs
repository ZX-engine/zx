use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};
use tempfile::TempDir;
use zx_analysis::{
    AnalysisCompleteness, BugClass, BugSearchBudget, BugSearchDepth, BugSearchEngine,
    BugSearchRequest, BugSearchScope, FindingSeverity, FindingStatus, SemanticMode, UnexploredKind,
};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

/// Compiler-assisted tests launch the same bounded toolchain sandbox. Running
/// several probes at once can exceed the frontend's infrastructure timeout on
/// a loaded machine, which is correctly reported as "compiler unavailable" but
/// makes these evidence tests nondeterministic.
static COMPILER_TEST_LOCK: Mutex<()> = Mutex::new(());

fn compiler_test_lock() -> MutexGuard<'static, ()> {
    COMPILER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        Self { temporary, index }
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.temporary.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }
}

#[test]
fn deep_search_returns_source_bound_findings_and_cross_file_drift() {
    let fixture = Fixture::new();
    fixture.write(
        "src/a.rs",
        br#"#[allow(clippy::too_many_lines)]
pub const MAX_BATCH_OPERATIONS: usize = 16;
pub fn unfinished() { todo!("later"); }
pub fn unsafe_gap() { unsafe { core::ptr::read_volatile(core::ptr::null()); } }
pub fn discard(mut file: std::fs::File) { let _ = file.flush(); }
"#,
    );
    fixture.write("src/b.rs", b"pub const MAX_BATCH_OPERATIONS: usize = 64;\n");
    fixture.write(
        "tests/skipped.rs",
        b"#[ignore]\n#[test]\nfn old_case() {}\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert_eq!(report.coverage.candidate_files, 3);
    assert_eq!(report.coverage.scanned_files, 3);
    assert!(report.graph.file_nodes >= 3);
    assert!(report.findings.iter().any(|finding| {
        finding.class == BugClass::VerificationBlindSpot
            && finding.status == FindingStatus::Hypothesis
            && !finding.evidence.is_empty()
    }));
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.class == BugClass::IncompleteBehavior)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.class == BugClass::UnsafeInvariantGap)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.class == BugClass::SilentFailureDiscard)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.class == BugClass::CrossFileContractDrift)
    );
    for finding in &report.findings {
        assert!(finding.id.starts_with('B'));
        assert!(
            finding
                .evidence
                .iter()
                .all(|site| site.end_byte >= site.start_byte)
        );
    }
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| area.kind == UnexploredKind::AdvancedSymbolic)
    );
}

#[test]
fn directory_scope_and_budgets_are_explicit_and_bounded() {
    let fixture = Fixture::new();
    fixture.write("src/one.rs", b"pub fn one() { todo!(); }\n");
    fixture.write("src/two.rs", b"pub fn two() { todo!(); }\n");
    fixture.write("other/three.rs", b"pub fn three() { todo!(); }\n");

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Directory("src".into()),
            depth: BugSearchDepth::Deep,
            budget: BugSearchBudget {
                max_files: 1,
                max_bytes: 1024 * 1024,
                max_findings: 8,
            },
            include_low_confidence: false,
            semantic_mode: SemanticMode::StaticSafe,
        })
        .unwrap();

    assert_eq!(report.coverage.candidate_files, 2);
    assert_eq!(report.coverage.scanned_files, 1);
    assert!(report.truncated);
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| area.kind == UnexploredKind::FileBudget)
    );
    assert!(report.findings.iter().all(|finding| {
        finding
            .evidence
            .iter()
            .all(|site| site.relative_path.starts_with("src"))
    }));
}

#[test]
fn root_sibling_contract_drift_is_reported_without_merging_separate_crates() {
    let fixture = Fixture::new();
    fixture.write(
        "coordinator.rs",
        b"pub const MAX_BATCH_OPERATIONS: usize = 16;\n",
    );
    fixture.write(
        "protocol.rs",
        b"pub const MAX_BATCH_OPERATIONS: usize = 64;\n",
    );
    fixture.write(
        "crates/a/src/lib.rs",
        b"pub const MAX_FRAME_BYTES: usize = 32;\n",
    );
    fixture.write(
        "crates/b/src/lib.rs",
        b"pub const MAX_FRAME_BYTES: usize = 64;\n",
    );
    let report = BugSearchEngine::new(Arc::clone(&fixture.index))
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    let drift: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.class == BugClass::CrossFileContractDrift)
        .collect();
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].evidence.len(), 2);
    assert!(drift[0].summary.contains("MAX_BATCH_OPERATIONS"));
    assert_eq!(drift[0].status, FindingStatus::Hypothesis);
}

#[test]
fn lexical_suppression_observations_never_claim_proof() {
    let fixture = Fixture::new();
    fixture.write(
        "test.rs",
        b"#[ignore]\n#[test]\nfn skipped() {}\n#[allow(dead_code)]\nfn optional() {}\n",
    );
    let report = BugSearchEngine::new(Arc::clone(&fixture.index))
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    let observations: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.class == BugClass::VerificationBlindSpot)
        .collect();
    assert!(!observations.is_empty());
    assert!(
        observations
            .iter()
            .all(|finding| finding.status != FindingStatus::Proven)
    );
}

#[test]
fn cache_is_generation_bound_and_rescans_after_change() {
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"pub fn ok() {}\n");
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let request = BugSearchRequest::project(BugSearchDepth::Deep);

    let first = engine.search(&request).unwrap();
    let second = engine.search(&request).unwrap();
    assert_eq!(first, second);

    fixture.write("src/lib.rs", b"pub fn changed() { todo!(); }\n");
    let third = engine.search(&request).unwrap();
    assert!(third.generation > first.generation);
    assert!(
        third
            .findings
            .iter()
            .any(|finding| finding.class == BugClass::IncompleteBehavior)
    );
}

#[test]
fn language_aware_rules_ignore_documentation_examples() {
    let fixture = Fixture::new();
    fixture.write(
        "README.md",
        b"example only: #[allow(dead_code)] and todo!() and unsafe { }\n",
    );
    fixture.write("src/lib.rs", b"pub fn unfinished() { todo!(); }\n");

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert!(report.findings.iter().any(|finding| {
        finding.class == BugClass::IncompleteBehavior
            && finding
                .evidence
                .iter()
                .any(|site| site.relative_path.as_path() == std::path::Path::new("src/lib.rs"))
    }));
    assert!(report.findings.iter().all(|finding| {
        finding
            .evidence
            .iter()
            .all(|site| site.relative_path.as_path() != std::path::Path::new("README.md"))
    }));
}

#[test]
fn fast_mode_reports_the_deeper_frontier_it_did_not_search() {
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"pub fn ok() {}\n");

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Fast))
        .unwrap();

    assert!(
        report
            .unexplored
            .iter()
            .any(|area| area.kind == UnexploredKind::DeepLocalAnalysis)
    );
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| area.kind == UnexploredKind::CrossFileContracts)
    );
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| area.kind == UnexploredKind::SemanticFrontend)
    );
    assert_eq!(
        report.coverage.semantic_workspace_units_total, 0,
        "Fast mode must not prepare a semantic dependency graph it never analyzes"
    );
    assert_eq!(report.coverage.semantic_files, 0);
}

#[test]
fn deep_semantic_prepass_obeys_the_declared_byte_budget() {
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"pub fn a() { let value = 42; }\n");
    let mut request = BugSearchRequest::project(BugSearchDepth::Deep);
    request.budget.max_files = 100;
    request.budget.max_bytes = 1;

    let report = BugSearchEngine::new(Arc::clone(&fixture.index))
        .search(&request)
        .unwrap();

    assert_eq!(report.coverage.semantic_workspace_units_total, 0);
    assert_eq!(report.coverage.scanned_files, 0);
    assert!(report.truncated);
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| { area.kind == UnexploredKind::ByteBudget && area.count > 0 })
    );
}

#[test]
fn requested_finding_bound_reports_omitted_ranked_findings() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"#[allow(dead_code)]\n#[allow(unused_variables)]\npub fn a() { todo!(); }\npub fn b() { todo!(); }\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Project,
            depth: BugSearchDepth::Deep,
            budget: BugSearchBudget {
                max_findings: 1,
                ..BugSearchBudget::for_depth(BugSearchDepth::Deep)
            },
            include_low_confidence: false,
            semantic_mode: SemanticMode::StaticSafe,
        })
        .unwrap();

    assert_eq!(report.findings.len(), 1);
    assert!(report.truncated);
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| { area.kind == UnexploredKind::FindingBudget && area.count >= 1 })
    );
}

#[test]
fn deep_search_surfaces_explicitly_swallowed_failure_paths() {
    let fixture = Fixture::new();
    fixture.write(
        "src/worker.py",
        b"def work():\n    try:\n        risky()\n    except Exception:\n        pass\n",
    );
    fixture.write(
        "src/worker.ts",
        b"export function work() { try { risky(); } catch (error) {} }\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    let swallowed = report
        .findings
        .iter()
        .filter(|finding| finding.class == BugClass::SuppressedFailure)
        .collect::<Vec<_>>();
    assert_eq!(swallowed.len(), 2);
    assert!(swallowed.iter().all(|finding| !finding.evidence.is_empty()));
}

#[test]
fn python_swallowed_failure_detection_skips_comments_before_pass() {
    let fixture = Fixture::new();
    fixture.write(
        "src/store.py",
        b"def publish(store):\n    try:\n        store.commit()\n    except Exception:\n        # Commit failures must not disappear silently.\n        pass\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    let swallowed = report
        .findings
        .iter()
        .filter(|finding| finding.class == BugClass::SuppressedFailure)
        .collect::<Vec<_>>();
    assert_eq!(swallowed.len(), 1);
    assert_eq!(swallowed[0].evidence.len(), 2);
}

#[test]
fn visibility_scan_recognizes_cross_language_and_script_suppressions() {
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"#[expect(dead_code)]\nfn old() {}\n");
    fixture.write("src/main.go", b"//nolint:gosec\nfunc main() {}\n");
    fixture.write(
        "scripts/check.ps1",
        b"cargo test -ErrorAction SilentlyContinue\n",
    );
    fixture.write(
        ".github/workflows/check.yml",
        b"steps:\n  - run: cargo test\n    continue-on-error: true\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Fast))
        .unwrap();

    let visibility = report
        .findings
        .iter()
        .filter(|finding| finding.class == BugClass::VerificationBlindSpot)
        .count();
    assert_eq!(visibility, 4);
}

#[test]
fn layout_lint_allow_is_not_reported_as_disabled_verification() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"#[allow(clippy::too_many_lines, clippy::similar_names)]\nfn layout_only() {}\n#[allow(unused_must_use)]\nfn discarded() {}\n",
    );
    let report = BugSearchEngine::new(Arc::clone(&fixture.index))
        .search(&BugSearchRequest::project(BugSearchDepth::Fast))
        .unwrap();
    let observations = report
        .findings
        .iter()
        .filter(|finding| finding.class == BugClass::VerificationBlindSpot)
        .collect::<Vec<_>>();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].evidence[0].line, 3);
}

#[test]
fn deep_search_recognizes_unfinished_behavior_and_disabled_tests_beyond_core_languages() {
    let fixture = Fixture::new();
    fixture.write(
        "src/service.go",
        b"func service() { panic(\"not implemented\") }\n",
    );
    fixture.write(
        "src/Service.java",
        b"void service() { throw new UnsupportedOperationException(\"later\"); }\n",
    );
    fixture.write(
        "tests/service_test.go",
        b"func TestService(t *testing.T) { t.Skip(\"temporarily disabled\") }\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert_eq!(
        report
            .findings
            .iter()
            .filter(|finding| finding.class == BugClass::IncompleteBehavior)
            .count(),
        2
    );
    assert!(report.findings.iter().any(|finding| {
        finding.class == BugClass::VerificationBlindSpot
            && finding.summary.contains("go skipped test")
    }));
}

#[test]
fn rust_deep_rules_ignore_markers_inside_strings_and_comments() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        br#"pub const TEXT: &str = "todo!() unsafe { #[ignore] MAX_LIMIT = 7";
// todo!(); unsafe { }
pub fn ok() { println!("unimplemented!() unsafe {"); }
"#,
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert!(report.findings.iter().all(|finding| {
        !matches!(
            finding.class,
            BugClass::IncompleteBehavior | BugClass::UnsafeInvariantGap
        )
    }));
    assert!(report.findings.iter().all(|finding| {
        !(finding.class == BugClass::VerificationBlindSpot
            && finding.summary.contains("rust ignored test"))
    }));
}

#[test]
fn deep_semantic_search_finds_cross_file_environment_to_command_with_source_and_sink_evidence() {
    let fixture = Fixture::new();
    fixture.write(
        "src/source.rs",
        b"pub fn command() {\n value = std::env::var(\"ZX_CMD\");\n return value;\n}\n",
    );
    fixture.write(
        "src/run.rs",
        b"pub fn run() {\n cmd = command();\n std::process::Command::new(cmd);\n}\n",
    );
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.class == BugClass::SecurityTaintedFlow)
        .expect("semantic taint finding");
    assert_eq!(finding.proof_tier, zx_analysis::ProofTier::SemanticPath);
    assert!(finding.summary.contains("CWE-78"));
    assert!(finding.evidence.len() >= 2);
    assert_ne!(finding.evidence[0].file_id, finding.evidence[1].file_id);
    assert!(report.coverage.semantic_files >= 2);
    assert!(report.coverage.dataflow_edges > 0);
    assert!(report.coverage.taint_paths_found > 0);
}

#[test]
fn semantic_cache_reuses_unchanged_files_after_unrelated_generation_change() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"pub fn run() { value = input(); consume(value); }\n",
    );
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let first = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    assert!(first.coverage.semantic_cache_misses >= 1);

    fixture.write("notes.txt", b"generation bump\n");
    let second = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    assert!(second.coverage.semantic_cache_hits >= 1);
}

#[test]
fn compiler_assisted_mode_reports_actual_compiler_validated_subset() {
    let _compiler_guard = compiler_test_lock();
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"pub fn ok() {}\n");
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let mut request = BugSearchRequest::project(BugSearchDepth::Deep);
    request.semantic_mode = SemanticMode::CompilerAssisted;
    let report = engine.search(&request).unwrap();
    assert!(report.coverage.semantic_files >= 1);
    // Compiler-assisted coverage is evidence-driven. A machine with an available
    // compiler must report validated files; an unavailable/rejected frontend must
    // remain explicit rather than fabricating compiler validation.
    assert_eq!(
        report.coverage.compiler_assisted_files + report.coverage.compiler_frontend_failures,
        report.coverage.semantic_files
    );
    assert!(
        report.coverage.compiler_assisted_files > 0
            || report.coverage.compiler_frontend_failures > 0
    );
}

#[test]
fn deep_search_ingests_local_osv_advisory_and_dependency_manifest() {
    let fixture = Fixture::new();
    fixture.write(
        "Cargo.lock",
        b"[[package]]\nname = \"demo-vuln\"\nversion = \"1.2.3\"\n",
    );
    fixture.write(
        "osv-advisories.json",
        br#"{"id":"OSV-DEMO","affected":[{"package":{"ecosystem":"crates.io","name":"demo-vuln"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"2.0.0"}]}]}]}"#,
    );
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    assert_eq!(report.coverage.sca_packages, 1);
    assert_eq!(report.coverage.sca_advisory_matches, 1);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.class == BugClass::VulnerableDependency)
    );
}

#[test]
fn deep_search_counts_binary_artifacts_without_executing_them() {
    let fixture = Fixture::new();
    let mut elf = vec![0_u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18] = 62;
    fixture.write("artifacts/demo.bin", &elf);
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    assert_eq!(report.coverage.binary_files_analyzed, 1);
}

#[test]
fn deep_search_binary_payloads_obey_the_aggregate_byte_budget() {
    let fixture = Fixture::new();
    let mut elf = vec![0_u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18] = 62;
    fixture.write("artifacts/demo.bin", &elf);

    let mut request = BugSearchRequest::project(BugSearchDepth::Deep);
    request.budget.max_files = 10;
    request.budget.max_bytes = 1;
    let report = BugSearchEngine::new(Arc::clone(&fixture.index))
        .search(&request)
        .unwrap();

    assert_eq!(report.coverage.binary_files_analyzed, 0);
    assert_eq!(report.coverage.scanned_files, 0);
    assert!(report.truncated);
    assert!(
        report
            .unexplored
            .iter()
            .any(|area| { area.kind == UnexploredKind::ByteBudget && area.count > 0 })
    );
}

#[test]
fn concurrency_metrics_surface_happens_before_and_static_race_evidence() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        br"pub fn a() {
    shared_counter = shared_counter + 1;
    worker.join();
}
pub fn b() {
    shared_counter = shared_counter + 1;
    counter.fetch_add(1, Ordering::SeqCst);
    rx.recv();
}
",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert!(report.coverage.concurrency_findings >= 1);
    assert!(report.coverage.concurrency_happens_before_facts >= 1);
    assert!(report.coverage.concurrency_join_sites >= 1);
    assert!(report.coverage.concurrency_atomic_ops >= 1);
    assert!(report.coverage.concurrency_channel_ops >= 1);
    assert!(report.coverage.concurrency_race_candidates >= 1);
}

#[test]
fn javascript_path_join_is_not_reported_as_a_concurrency_defect() {
    // Regression: `join` in JavaScript belongs to the collection and path
    // libraries (`path.join`, `Array.prototype.join`). Treating it as a
    // thread join produced `zx.concurrency.semantic_lock_state.v1` findings
    // ("join observed without a preceding spawn") on ordinary JavaScript,
    // which the ground-truth corpus recorded as a false positive.
    let fixture = Fixture::new();
    fixture.write(
        "src/path_join.js",
        br"const path = require('path');
function resolve(root, name) {
  const target = path.join(root, name);
  return [target, name].join(',');
}
",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    let concurrency = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "zx.concurrency.semantic_lock_state.v1")
        .collect::<Vec<_>>();
    assert!(
        concurrency.is_empty(),
        "JavaScript `join` must not produce a concurrency finding: {concurrency:?}"
    );
    assert_eq!(report.coverage.concurrency_join_sites, 0);
}

#[test]
fn rust_thread_join_is_still_reported_as_a_concurrency_defect() {
    // The counterpart of the JavaScript regression: the Rust thread join must
    // keep producing its concurrency evidence.
    let fixture = Fixture::new();
    fixture.write("src/thread.rs", b"pub fn run() {\n    worker.join();\n}\n");

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert!(report.coverage.concurrency_join_sites >= 1);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule == "zx.concurrency.semantic_lock_state.v1")
    );
}

#[test]
fn production_self_scan_excludes_dogfood_cases_from_candidates() {
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"pub fn production() { todo!(); }\n");
    fixture.write(
        "dogfood_cases/intentional.rs",
        b"pub fn intentional_vulnerability() { todo!(); }\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let request = BugSearchRequest::project(BugSearchDepth::Deep);
    let ordinary = engine.search(&request).unwrap();
    let production = engine.search_production(&request).unwrap();

    assert_eq!(ordinary.coverage.candidate_files, 2);
    assert_eq!(production.coverage.candidate_files, 1);
    assert!(production.findings.iter().all(|finding| {
        finding
            .evidence
            .iter()
            .all(|site| !site.relative_path.starts_with("dogfood_cases"))
    }));
}

#[test]
fn persistent_semantic_cache_survives_engine_restart_on_published_generation() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"pub fn run() { let value = input(); consume(value); }\n",
    );
    let request = BugSearchRequest::project(BugSearchDepth::Deep);
    {
        let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
        let first = engine.search(&request).unwrap();
        assert!(first.coverage.semantic_units_reanalyzed >= 1);
    }

    let reopened = BugSearchEngine::new(Arc::clone(&fixture.index));
    let warm = reopened.search_published_generation(&request).unwrap();
    assert!(warm.coverage.semantic_persistent_hits >= 1);
    assert_eq!(warm.coverage.semantic_units_reanalyzed, 0);
    assert_eq!(warm.coverage.semantic_cache_stale, 0);
}

#[test]
fn dependency_change_invalidates_dependent_semantic_unit() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"mod worker;\npub fn run() { worker::work(); }\n",
    );
    fixture.write("src/worker.rs", b"pub fn work() {}\n");
    let request = BugSearchRequest::project(BugSearchDepth::Deep);
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let first = engine.search(&request).unwrap();
    assert!(first.coverage.semantic_units_reanalyzed >= 2);

    fixture.write("src/worker.rs", b"pub fn work() { let changed = true; }\n");
    let second = engine.search(&request).unwrap();
    assert!(second.coverage.semantic_units_invalidated >= 2);
    assert!(second.coverage.semantic_units_reanalyzed >= 2);
    assert_eq!(second.coverage.semantic_cache_stale, 0);
}

#[test]
fn manifest_change_invalidates_semantic_context_without_stale_reuse() {
    let fixture = Fixture::new();
    fixture.write("Cargo.toml", b"[package]\nname='demo'\nversion='0.1.0'\n");
    fixture.write("src/lib.rs", b"pub fn run() {}\n");
    let request = BugSearchRequest::project(BugSearchDepth::Deep);
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    engine.search(&request).unwrap();

    fixture.write(
        "Cargo.toml",
        b"[package]\nname='demo'\nversion='0.1.1'\n[features]\ndefault=[]\n",
    );
    let second = engine.search(&request).unwrap();
    assert!(second.coverage.semantic_units_invalidated >= 1);
    assert!(second.coverage.semantic_units_reanalyzed >= 1);
}

#[test]
fn transitive_dependency_change_invalidates_full_semantic_chain() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"mod worker;\npub fn run() { worker::work(); }\n",
    );
    fixture.write(
        "src/worker.rs",
        b"use crate::leaf;\npub fn work() { let _ = leaf::VALUE; }\n",
    );
    fixture.write("src/leaf.rs", b"pub const VALUE: u8 = 1;\n");
    let request = BugSearchRequest::project(BugSearchDepth::Deep);
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let first = engine.search(&request).unwrap();
    assert!(first.coverage.semantic_units_reanalyzed >= 3);

    fixture.write("src/leaf.rs", b"pub const VALUE: u8 = 2;\n");
    let second = engine.search(&request).unwrap();
    assert!(second.coverage.semantic_units_invalidated >= 3);
    assert!(second.coverage.semantic_units_reanalyzed >= 3);
    assert_eq!(second.coverage.semantic_cache_stale, 0);
}

#[test]
fn compact_evidence_uses_current_semantic_generation_and_expands_handles() {
    let fixture = Fixture::new();
    fixture.write(
        "src/source.rs",
        b"pub fn command() {\n value = std::env::var(\"ZX_CMD\");\n return value;\n}\n",
    );
    fixture.write(
        "src/run.rs",
        b"pub fn run() {\n cmd = command();\n std::process::Command::new(cmd);\n}\n",
    );
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    let compact = engine
        .compact_evidence(
            &report,
            zx_analysis::CompactEvidenceBudget {
                related_sites: 0,
                dataflow_path_steps: 1,
                ..zx_analysis::CompactEvidenceBudget::default()
            },
        )
        .unwrap();
    let taint = compact
        .iter()
        .find(|evidence| evidence.rule == "zx.security.command_injection_flow.v1")
        .expect("compact taint evidence");
    assert!(taint.symbol.is_some());
    assert!(matches!(
        taint.path_feasibility.as_deref(),
        Some("Feasible" | "Unknown")
    ));
    assert!(!taint.expansions.is_empty());
    let expansion = engine
        .expand_compact_evidence(&report, &taint.expansions[0].handle)
        .unwrap();
    assert!(expansion.is_some());
}

#[test]
fn taint_findings_persist_smt_evidence_and_surface_proof_reference() {
    let fixture = Fixture::new();
    fixture.write(
        "src/run.rs",
        b"pub fn run() {\n input = std::env::var(\"ZX_CMD\");\n std::process::Command::new(input);\n}\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    let taint = report
        .findings
        .iter()
        .find(|finding| finding.rule == "zx.security.command_injection_flow.v1")
        .expect("command-injection taint finding");
    let analysis = taint.analysis.as_ref().expect("taint analysis evidence");
    assert!(!analysis.dataflow_path.is_empty());
    assert!(matches!(
        analysis.path_status.as_str(),
        "Feasible" | "Unknown"
    ));
    assert!(analysis.solver_status.is_some());
    assert!(!analysis.proof_references.is_empty());
    assert!(
        analysis
            .proof_references
            .iter()
            .all(|reference| reference.starts_with(".zx/proofs/smt/g"))
    );
    for reference in &analysis.proof_references {
        assert!(fixture.temporary.path().join(reference).is_file());
    }
    assert!(report.coverage.semantic_paths_generated >= 1);
    assert!(report.coverage.smt_queries >= 1 || report.coverage.smt_unavailable >= 1);
}

#[test]
fn compact_evidence_rejects_stale_report_generation() {
    let fixture = Fixture::new();
    fixture.write("src/lib.rs", b"pub fn old() { todo!(); }\n");
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let request = BugSearchRequest::project(BugSearchDepth::Deep);
    let report = engine.search(&request).unwrap();
    fixture.write("src/lib.rs", b"pub fn new() {}\n");
    fixture.index.scan().unwrap();
    let error = engine
        .compact_evidence(&report, zx_analysis::CompactEvidenceBudget::default())
        .unwrap_err();
    assert_eq!(error.code, zx_types::ErrorCode::StaleVersion);
}

#[test]
fn repeated_fast_search_reuses_proven_current_cache_without_reanalysis() {
    let fixture = Fixture::new();
    fixture.write(
        "src/a.rs",
        b"#[allow(dead_code)]\n#[ignore]\n#[test]\nfn skipped_case() {}\n",
    );
    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    // BUGS-DEFAULT-CACHE: Fast is also the profile the omitted-depth adapter
    // request now selects; the cache contract is identical for every depth.
    let request = BugSearchRequest::project(BugSearchDepth::Fast);
    let first = engine.search(&request).unwrap();
    assert_eq!(
        engine.report_cache_statistics(),
        (0, 1),
        "cold run analyzes"
    );

    let second = engine.search(&request).unwrap();
    assert_eq!(second.generation, first.generation);
    assert_eq!(
        engine.report_cache_statistics(),
        (1, 1),
        "a warm identical request must be served from cache without re-analysis"
    );

    // A workspace change publishes a new generation, which must invalidate the
    // cached report key and force a fresh analysis. Never serve stale findings.
    fixture.write("src/b.rs", b"#[ignore]\n#[test]\nfn other_case() {}\n");
    let third = engine.search(&request).unwrap();
    assert!(third.generation > second.generation);
    assert_eq!(
        engine.report_cache_statistics(),
        (1, 2),
        "the changed workspace must be re-analyzed"
    );
}

/// Seeds the four defect families the acceptance contract requires from the
/// general rule detectors: one-hop constant-zero division, literal-zero
/// division, both self-comparison spellings, and a statement after a
/// terminating statement. No gate depends on these exact files.
fn seed_defect_families(fixture: &Fixture) {
    fixture.write(
        "src/core.rs",
        b"pub fn seeded_one_hop() -> u32 {
    let denominator = 0;
    let ratio = 7 / denominator;
    ratio
}

pub fn seeded_literal() -> u32 {
    let ratio = 7 / 0;
    ratio
}
",
    );
    fixture.write(
        "src/flow.rs",
        b"pub fn seeded_flow(equal: u32, anti: u32) -> u32 {
    let doubled = equal == equal;
    let denied = anti != anti;
    return doubled as u32 + denied as u32;
    let unreachable_hint = equal;
    unreachable_hint
}
",
    );
}

fn assert_seeded_defect_families_at_sites(depth: BugSearchDepth) {
    let fixture = Fixture::new();
    seed_defect_families(&fixture);

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Project,
            depth,
            budget: BugSearchBudget::for_depth(depth),
            include_low_confidence: false,
            semantic_mode: SemanticMode::StaticSafe,
        })
        .unwrap();

    let has = |prefix: &str| report.findings.iter().any(|finding| finding.rule == prefix);
    let sites_for = |prefix: &str| -> Vec<(PathBuf, u64)> {
        report
            .findings
            .iter()
            .filter(|finding| finding.rule == prefix)
            .flat_map(|finding| {
                finding
                    .evidence
                    .iter()
                    .map(|site| (site.relative_path.clone(), site.line))
            })
            .collect()
    };

    // Literal zero division cites its own producer line (`7 / 0`).
    assert!(has("zx.correctness.division_by_literal_zero.v1"));
    assert_eq!(
        sites_for("zx.correctness.division_by_literal_zero.v1"),
        vec![(PathBuf::from("src/core.rs"), 8)],
        "the literal-zero division must cite the dividing statement line"
    );

    // One-hop constant-zero division: `denominator` binds to 0 exactly once
    // and is never reassigned.
    assert!(has("zx.correctness.division_by_const_zero.v1"));
    assert_eq!(
        sites_for("zx.correctness.division_by_const_zero.v1"),
        vec![(PathBuf::from("src/core.rs"), 3)]
    );

    // Self comparisons: both spellings (`==`, `!=`) in flow.rs.
    assert!(has("zx.correctness.self_comparison.v1"));
    let self_sites = sites_for("zx.correctness.self_comparison.v1");
    assert_eq!(self_sites.len(), 2, "exactly the two seeded comparisons");
    assert!(
        self_sites
            .iter()
            .all(|(path, _)| path == Path::new("src/flow.rs"))
    );

    // Statement after a terminating statement.
    assert!(has("zx.correctness.unreachable_statement.v1"));

    // Coverage counters are family-shaped, not free-form.
    assert_eq!(report.coverage.division_by_literal_zero_sites, 1);
    assert_eq!(report.coverage.division_by_const_zero_sites, 1);
    assert_eq!(report.coverage.self_comparison_sites, 2);
    assert!(report.coverage.unreachable_statement_sites >= 1);

    // Findings carry source-bound evidence.
    for finding in &report.findings {
        assert!(
            finding.rule.starts_with("zx.correctness."),
            "unexpected rule {}",
            finding.rule
        );
        assert!(
            finding
                .evidence
                .iter()
                .all(|site| site.line > 0 && site.end_byte >= site.start_byte)
        );
    }

    // Analysis finished inside scope and produced findings.
    assert_eq!(
        report.completeness,
        AnalysisCompleteness::CompleteWithFindings
    );
    assert!(!report.truncated);
}

#[test]
fn seeded_static_families_are_reported_in_fast_mode() {
    assert_seeded_defect_families_at_sites(BugSearchDepth::Fast);
}

#[test]
fn seeded_static_families_are_reported_in_deep_mode() {
    assert_seeded_defect_families_at_sites(BugSearchDepth::Deep);
}

#[test]
fn zero_binding_scope_is_the_enclosing_function_not_the_whole_file() {
    // Regression: a literal `let count = 0` in one function must never be used
    // to claim that a `count` parameter (or a same-named local) of another
    // function divides by zero. The previous file-wide scan produced
    // high-confidence false positives on innocent, parameter-shadowing code.
    let fixture = Fixture::new();
    fixture.write(
        "src/shadow.rs",
        b"pub fn zeroer() {\n    let count = 0;\n    let _ = count;\n}\n\npub fn divide(count: u32) -> u32 {\n    100 / count\n}\n\npub fn unrelated() {\n    let denominator = 0;\n    let _ = denominator;\n}\n\npub fn safe(denominator: u32) -> u32 {\n    7 / denominator\n}\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.rule != "zx.correctness.division_by_const_zero.v1"),
        "shadowed parameters must not inherit another function's zero binding: {:?}",
        report
            .findings
            .iter()
            .map(|finding| (
                &finding.rule,
                finding.evidence.first().map(|site| site.line)
            ))
            .collect::<Vec<_>>()
    );
    assert!(report.coverage.division_by_const_zero_sites == 0);
}

#[test]
fn clean_project_certifies_complete_without_findings() {
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"pub fn add(left: u64, right: u64) -> u64 {\n    left + right\n}\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Fast))
        .unwrap();

    assert!(
        report.findings.is_empty(),
        "an innocent file must not produce findings: {:?}",
        report
            .findings
            .iter()
            .map(|finding| &finding.rule)
            .collect::<Vec<_>>()
    );
    // Only by-design frontier disclosures may remain: budget or encoding
    // skips would mean the run did not cover its own scope.
    let blocking = |kind| {
        matches!(
            kind,
            UnexploredKind::FileBudget
                | UnexploredKind::ByteBudget
                | UnexploredKind::FindingBudget
                | UnexploredKind::GraphBudget
                | UnexploredKind::UnsupportedEncoding
        )
    };
    assert!(report.unexplored.iter().all(|area| !blocking(area.kind)));
    assert!(!report.truncated);
    assert_eq!(
        report.completeness,
        AnalysisCompleteness::CompleteWithoutFindings,
        "a certified clean scan must be explicit, not merely finding-free"
    );
    assert!(report.coverage.compiler_unavailable_files == 0);
    assert!(report.coverage.compiler_frontend_failures == 0);
}

#[test]
fn compiler_assisted_surface_rejections_and_warnings_as_findings() {
    let _compiler_guard = compiler_test_lock();
    let fixture = Fixture::new();
    fixture.write("src/core.rs", b"pub fn divided() -> u32 { 7 / 0 }\n");
    fixture.write(
        "src/warnings.rs",
        b"pub fn warnings_sink(value: u32) -> u32 {
    let unused = value * 2;
    return value;
    value
}
",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Project,
            depth: BugSearchDepth::Deep,
            budget: BugSearchBudget::for_depth(BugSearchDepth::Deep),
            include_low_confidence: false,
            semantic_mode: SemanticMode::CompilerAssisted,
        })
        .unwrap();

    // The rejection proves the pipeline: the constant-evaluation error
    // (divide by zero) is a producer error at line 1 with severe,
    // reproducible posture.
    let rejection = report
        .findings
        .iter()
        .find(|finding| finding.rule == "zx.compiler.unconditional_panic.v1")
        .expect("the compiler rejection must surface as a structured finding");
    assert_eq!(rejection.severity, FindingSeverity::Critical);
    assert_eq!(rejection.status, FindingStatus::Reproducible);
    assert_eq!(rejection.class, BugClass::CompilerDiagnostic);
    assert!(rejection.evidence.iter().all(|site| site.line == 1));

    // Rejected sources are not the only productive surface: validated
    // compilations still hand over their producer warnings.
    let warning = report
        .findings
        .iter()
        .find(|finding| finding.rule == "zx.compiler.unused_variables.v1")
        .expect("producer warnings must surface even for accepted sources");
    assert_eq!(warning.severity, FindingSeverity::Medium);
    assert_eq!(warning.status, FindingStatus::Hypothesis);
    assert!(warning.evidence.iter().all(|site| site.line == 2));

    // Compiler probes never fabricate diagnostics without a line anchor.
    for finding in &report.findings {
        if finding.class == BugClass::CompilerDiagnostic {
            assert!(
                finding
                    .evidence
                    .iter()
                    .all(|site| site.relative_path != Path::new("")),
                "every compiler finding must cite producer evidence"
            );
        }
    }

    // Coverage: exactly one file was rejected, no file was silent-unavailable,
    // and every in-budget diagnostic was converted.
    assert_eq!(report.coverage.compiler_frontend_failures, 1);
    assert_eq!(report.coverage.compiler_unavailable_files, 0);
    assert!(report.coverage.compiler_diagnostic_findings >= 2);
    assert_eq!(report.coverage.compiler_diagnostics_dropped, 0);

    // A failed component dominates the completion state: the run is never
    // presented as a certified clean scan.
    assert_eq!(report.completeness, AnalysisCompleteness::FailedComponents);
    assert!(!report.findings.is_empty());
}

#[test]
fn static_safe_mode_never_claims_compiler_validation() {
    let fixture = Fixture::new();
    fixture.write(
        "src/warnings.rs",
        b"pub fn warnings_sink(value: u32) -> u32 {
    let unused = value * 2;
    return value;
    value
}
",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Project,
            depth: BugSearchDepth::Deep,
            budget: BugSearchBudget::for_depth(BugSearchDepth::Deep),
            include_low_confidence: false,
            semantic_mode: SemanticMode::StaticSafe,
        })
        .unwrap();

    // No compiler attempt was made, so nothing may be reported as coming from
    // a compiler.
    assert_eq!(report.coverage.compiler_assisted_files, 0);
    assert_eq!(report.coverage.compiler_frontend_failures, 0);
    assert_eq!(report.coverage.compiler_unavailable_files, 0);
    assert!(
        report
            .findings
            .iter()
            .all(|finding| !finding.rule.starts_with("zx.compiler."))
    );

    // The static rule families still detect the defect without any compiler
    // participation (statement after `return`).
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule == "zx.correctness.unreachable_statement.v1")
    );
    assert_eq!(
        report.completeness,
        AnalysisCompleteness::CompleteWithFindings
    );
}

#[test]
fn unreachable_statement_stays_inside_the_terminated_block() {
    let fixture = Fixture::new();
    fixture.write(
        "src/branches.rs",
        br"pub fn choose(flag: bool) -> u32 {
    if flag {
        return 1;
    } else {
        return 2;
    }
}

pub fn classify(value: Option<u32>) -> u32 {
    match value {
        Some(item) => {
            return item;
        }
        None => {
            0
        }
    }
}

pub fn keyword_prefixes() -> u32 {
    return_value();
    breakfast();
    0
}

pub fn compact_close(flag: bool) -> u32 {
    if flag {
        return 1; }
    0
}
",
    );
    fixture.write(
        "src/choose.py",
        b"def choose(flag):\n    if flag:\n        return 1\n    return 2\n\ndef finish():\n    try:\n        return 1\n    finally:\n        cleanup()\n\ndef keyword_prefixes():\n    return_value = 1\n    breakfast = 2\n    return 0\n",
    );
    fixture.write(
        "src/choose.c",
        b"int choose(int value) {\n    switch (value) {\n    case 1:\n        return 1;\n    case(2):\n        return 2;\n    default:\n        return 0;\n    }\n}\n",
    );
    fixture.write(
        "src/dead.rs",
        b"pub fn dead() -> u32 {\n    return 1;\n    let unreachable = 2;\n    unreachable\n}\n",
    );
    fixture.write(
        "src/dead.py",
        b"def dead():\n    return 1\n    unreachable = 2\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();

    let mut sites = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "zx.correctness.unreachable_statement.v1")
        .flat_map(|finding| {
            finding
                .evidence
                .iter()
                .map(|site| (site.relative_path.clone(), site.line))
        })
        .collect::<Vec<_>>();
    sites.sort();

    assert_eq!(
        sites,
        vec![
            (PathBuf::from("src/dead.py"), 3),
            (PathBuf::from("src/dead.rs"), 3),
        ],
        "only statements inside the terminated block are unreachable; sibling \
         branches, match arms, Python dedents, and finally suites are reachable"
    );
}

#[test]
fn multiline_return_throw_and_jsx_are_not_unreachable_until_the_expression_ends() {
    let fixture = Fixture::new();
    fixture.write(
        "src/multiline.rs",
        br#"pub fn wrapped(value: u32) -> String {
    if value > 0 {
        return format!(
            "value={value}"
        );
    }
    "zero".to_owned()
}

pub fn dead_after_multiline() -> u32 {
    return (
        1
    );
    let unreachable = 2;
    unreachable
}
"#,
    );
    fixture.write(
        "src/throw.js",
        br#"function fail() {
  throw new Error(
    "boom"
  );
  after();
}
"#,
    );
    fixture.write(
        "src/view.jsx",
        br"export function render(props) {
  return (
    <section>
      <span>{props.label}</span>
    </section>
  );
}
",
    );
    fixture.write(
        "src/view.tsx",
        br"export const render = (props: { label: string }) => {
  return (
    <section>
      <span>{props.label}</span>
    </section>
  );
};
",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest::project(BugSearchDepth::Deep))
        .unwrap();
    let mut sites = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "zx.correctness.unreachable_statement.v1")
        .flat_map(|finding| {
            finding
                .evidence
                .iter()
                .map(|site| (site.relative_path.clone(), site.line))
        })
        .collect::<Vec<_>>();
    sites.sort();
    assert_eq!(
        sites,
        vec![
            (PathBuf::from("src/multiline.rs"), 14),
            (PathBuf::from("src/throw.js"), 5),
        ],
        "multiline return/throw expressions and JSX must stay reachable until the \
         expression closes, while a genuine dead statement after a completed \
         multiline return is still reported"
    );
}

#[test]
fn compiler_assisted_external_crates_are_context_incomplete_not_findings() {
    let _compiler_guard = compiler_test_lock();
    let fixture = Fixture::new();
    fixture.write(
        "Cargo.toml",
        b"[package]\nname = \"context-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\n",
    );
    fixture.write(
        "src/lib.rs",
        b"use serde::Serialize;\n\n#[derive(Serialize)]\npub struct Item {\n    pub value: u32,\n}\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Project,
            depth: BugSearchDepth::Deep,
            budget: BugSearchBudget::for_depth(BugSearchDepth::Deep),
            include_low_confidence: false,
            semantic_mode: SemanticMode::CompilerAssisted,
        })
        .unwrap();

    let compiler_findings = report
        .findings
        .iter()
        .filter(|finding| finding.rule.starts_with("zx.compiler."))
        .map(|finding| finding.rule.clone())
        .collect::<Vec<_>>();
    assert!(
        compiler_findings.is_empty(),
        "a single-file rustc probe without Cargo dependency context must not \
         publish unresolved crates as confirmed source defects: {compiler_findings:?}"
    );
    assert_eq!(report.coverage.compiler_frontend_failures, 0);
    assert_eq!(report.coverage.compiler_assisted_files, 0);
    assert_eq!(report.coverage.compiler_unavailable_files, 0);
    assert_eq!(report.completeness, AnalysisCompleteness::FailedComponents);
    assert!(
        report.unexplored.iter().any(|area| {
            area.kind == UnexploredKind::SemanticFrontend
                && area.count >= 1
                && area.detail.to_ascii_lowercase().contains("cargo")
        }),
        "context-incomplete compiler coverage must be explicit in the report"
    );
}

#[test]
fn compiler_assisted_real_type_errors_are_still_findings() {
    let _compiler_guard = compiler_test_lock();
    let fixture = Fixture::new();
    fixture.write(
        "src/lib.rs",
        b"pub fn type_error() -> u32 {\n    let _value: u32 = \"not a number\";\n    0\n}\n",
    );

    let engine = BugSearchEngine::new(Arc::clone(&fixture.index));
    let report = engine
        .search(&BugSearchRequest {
            scope: BugSearchScope::Project,
            depth: BugSearchDepth::Deep,
            budget: BugSearchBudget::for_depth(BugSearchDepth::Deep),
            include_low_confidence: false,
            semantic_mode: SemanticMode::CompilerAssisted,
        })
        .unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule.starts_with("zx.compiler.")),
        "a self-contained compiler rejection must remain visible"
    );
    assert_eq!(report.coverage.compiler_frontend_failures, 1);
}
