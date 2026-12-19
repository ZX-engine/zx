//! Regression coverage for qualified call resolution and Rust return shapes.
//!
//! These tests exercise the public taint engine on synthetic programs only.
//! They are deliberately separate from the release-lab end-to-end script so a
//! resolution regression fails at `cargo test` time with a small reproducer.

use std::path::Path;

use zx_compiler_frontends::{FrontendMode, analyze_source};
use zx_semantic_ir::{SemanticFile, SemanticProgram};
use zx_taint::{CWE_COMMAND_INJECTION, TaintOptions, TaintPath, TaintReport, analyze_with_alias};
use zx_types::{ContentHash, FileId, LanguageKind};

fn semantic_file(path: &str, source: &str, language: LanguageKind) -> SemanticFile {
    analyze_source(
        FileId::new(),
        Path::new(path),
        language,
        ContentHash::digest(source.as_bytes()),
        source,
        FrontendMode::StaticSafe,
    )
    .semantic
}

fn analyze(files: &[(&str, &str)], language: LanguageKind) -> TaintReport {
    let program = SemanticProgram {
        files: files
            .iter()
            .map(|(path, source)| semantic_file(path, source, language))
            .collect(),
    };
    let dataflow = zx_dataflow::build(&program);
    let alias = zx_alias::analyze(&program);
    analyze_with_alias(&program, &dataflow, &alias, TaintOptions::default())
}

fn command_flows(report: &TaintReport) -> Vec<&TaintPath> {
    report
        .paths
        .iter()
        .filter(|path| path.cwe == CWE_COMMAND_INJECTION)
        .collect()
}

const SOURCE_TAIL: &str = r#"pub fn command() -> String {
    let value = std::env::var("ZX_CMD").unwrap_or_default();
    value
}
"#;

#[test]
fn simple_unqualified_call_resolves_and_propagates_tail_return() {
    let report = analyze(
        &[(
            "src/probe.rs",
            r#"fn command() -> String {
    let value = std::env::var("ZX_CMD").unwrap_or_default();
    value
}
fn run() {
    let cmd = command();
    let _ = std::process::Command::new(cmd);
}
"#,
        )],
        LanguageKind::Rust,
    );
    let flows = command_flows(&report);
    assert_eq!(
        flows.len(),
        1,
        "one unqualified flow is expected: {report:?}"
    );
    assert!(
        flows[0].alias_hops >= 1,
        "the flow must cross a call boundary: {:?}",
        flows[0]
    );
    assert!(
        flows[0].flow.len() >= 3,
        "the flow must include source, return and sink nodes: {:?}",
        flows[0]
    );
}

#[test]
fn fully_qualified_crate_call_reaches_the_source_function() {
    let report = analyze(
        &[
            ("src/source.rs", SOURCE_TAIL),
            (
                "src/sink.rs",
                r"pub fn run() {
    let cmd = crate::source::command();
    let _ = std::process::Command::new(cmd);
}
",
            ),
        ],
        LanguageKind::Rust,
    );
    let flows = command_flows(&report);
    assert_eq!(
        flows.len(),
        1,
        "a crate-qualified flow is expected: {report:?}"
    );
    assert_eq!(flows[0].severity, zx_taint::TaintSeverity::Critical);
}

#[test]
fn module_qualified_call_without_crate_prefix_resolves() {
    let report = analyze(
        &[
            ("src/source.rs", SOURCE_TAIL),
            (
                "src/sink.rs",
                r"pub fn run() {
    let cmd = source::command();
    let _ = std::process::Command::new(cmd);
}
",
            ),
        ],
        LanguageKind::Rust,
    );
    assert_eq!(
        command_flows(&report).len(),
        1,
        "a module-qualified flow is expected: {report:?}"
    );
}

#[test]
fn nested_module_call_prefers_the_named_module_over_a_same_named_decoy() {
    let report = analyze(
        &[
            ("src/outer/inner.rs", SOURCE_TAIL),
            (
                "src/decoy.rs",
                r#"pub fn command() -> String {
    String::from("ls -la")
}
"#,
            ),
            (
                "src/main.rs",
                r"fn run() {
    let cmd = crate::outer::inner::command();
    let _ = std::process::Command::new(cmd);
}
",
            ),
        ],
        LanguageKind::Rust,
    );
    assert_eq!(
        command_flows(&report).len(),
        1,
        "qualified resolution must not become ambiguous when a decoy shares the simple name: {report:?}"
    );
}

#[test]
fn explicit_return_propagates_across_a_call() {
    let report = analyze(
        &[
            (
                "src/source.rs",
                r#"pub fn command() -> String {
    let value = std::env::var("ZX_CMD").unwrap_or_default();
    return value;
}
"#,
            ),
            (
                "src/sink.rs",
                r"pub fn run() {
    let cmd = crate::source::command();
    let _ = std::process::Command::new(cmd);
}
",
            ),
        ],
        LanguageKind::Rust,
    );
    assert_eq!(
        command_flows(&report).len(),
        1,
        "an explicit return must propagate: {report:?}"
    );
}

#[test]
fn implicit_tail_expression_return_propagates_across_a_call() {
    let report = analyze(
        &[
            (
                "src/source.rs",
                r#"pub fn command() -> String {
    std::env::var("ZX_CMD").unwrap_or_default()
}
"#,
            ),
            (
                "src/sink.rs",
                r"pub fn run() {
    let cmd = crate::source::command();
    let _ = std::process::Command::new(cmd);
}
",
            ),
        ],
        LanguageKind::Rust,
    );
    assert_eq!(
        command_flows(&report).len(),
        1,
        "a tail call expression must be treated as a return: {report:?}"
    );
}

#[test]
fn cross_function_argument_propagation_reaches_a_sink_in_the_callee() {
    let report = analyze(
        &[(
            "src/probe.rs",
            r#"fn execute(cmd: String) {
    let _ = std::process::Command::new(cmd);
}
fn run() {
    let value = std::env::var("ZX_CMD").unwrap_or_default();
    execute(value);
}
"#,
        )],
        LanguageKind::Rust,
    );
    let flows = command_flows(&report);
    assert_eq!(flows.len(), 1, "one argument flow is expected: {report:?}");
    assert!(
        flows[0].alias_hops >= 1,
        "the flow must enter the callee through a parameter: {:?}",
        flows[0]
    );
}

#[test]
fn alias_propagation_through_an_identity_function_keeps_the_flow() {
    let report = analyze(
        &[(
            "src/probe.rs",
            r#"fn identity(value: String) -> String {
    value
}
fn run() {
    let raw = std::env::var("ZX_CMD").unwrap_or_default();
    let cmd = identity(raw);
    let _ = std::process::Command::new(cmd);
}
"#,
        )],
        LanguageKind::Rust,
    );
    let flows = command_flows(&report);
    assert_eq!(flows.len(), 1, "the aliased flow must survive: {report:?}");
    assert!(
        flows[0].alias_hops >= 2,
        "the flow must cross into and back out of the identity function: {:?}",
        flows[0]
    );
}

#[test]
fn sanitizer_between_functions_suppresses_the_flow() {
    let report = analyze(
        &[(
            "src/probe.rs",
            r#"fn quote(value: String) -> String {
    shlex::quote(value)
}
fn run() {
    let raw = std::env::var("ZX_CMD").unwrap_or_default();
    let cmd = quote(raw);
    let _ = std::process::Command::new(cmd);
}
"#,
        )],
        LanguageKind::Rust,
    );
    assert!(
        report.paths.is_empty(),
        "a sink-protecting sanitizer must suppress the path even across a call: {report:?}"
    );
    assert!(
        report.metrics.sanitizer_suppressed_paths >= 1,
        "the suppression must be measured: {report:?}"
    );
}

#[test]
fn unresolved_call_target_does_not_fabricate_a_flow() {
    let report = analyze(
        &[(
            "src/probe.rs",
            r"fn run() {
    let cmd = unknown_external();
    let _ = std::process::Command::new(cmd);
}
",
        )],
        LanguageKind::Rust,
    );
    assert_eq!(report.metrics.sources, 0);
    assert!(
        report.paths.is_empty(),
        "an unresolved callee must not become a source: {report:?}"
    );
}
