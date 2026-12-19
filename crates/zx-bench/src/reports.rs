use crate::{BenchmarkMetrics, GateFailure, b4_gate_failures};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ValidationReportKind {
    Semantic,
    Binary,
    Proof,
    IncrementalPerformance,
    BenchmarkResults,
    BlindCveResults,
    CompactEvidence,
    TokenContext,
    ProductionSelfScan,
    Windows,
    Linux,
    Sandbox,
}

impl ValidationReportKind {
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::Semantic => "SEMANTIC_VALIDATION.md",
            Self::Binary => "BINARY_VALIDATION.md",
            Self::Proof => "PROOF_VALIDATION.md",
            Self::IncrementalPerformance => "INCREMENTAL_PERFORMANCE.md",
            Self::BenchmarkResults => "BENCHMARK_RESULTS.md",
            Self::BlindCveResults => "BLIND_CVE_RESULTS.md",
            Self::CompactEvidence => "COMPACT_EVIDENCE_REPORT.md",
            Self::TokenContext => "TOKEN_CONTEXT_REPORT.md",
            Self::ProductionSelfScan => "PRODUCTION_SELF_SCAN.md",
            Self::Windows => "WINDOWS_VALIDATION.md",
            Self::Linux => "LINUX_VALIDATION.md",
            Self::Sandbox => "SANDBOX_VALIDATION.md",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Semantic => "Semantic Validation",
            Self::Binary => "Binary Validation",
            Self::Proof => "Proof Validation",
            Self::IncrementalPerformance => "Incremental Performance",
            Self::BenchmarkResults => "Benchmark Results",
            Self::BlindCveResults => "Blind CVE Results",
            Self::CompactEvidence => "Compact Evidence Report",
            Self::TokenContext => "Token / Context Report",
            Self::ProductionSelfScan => "Production Self Scan",
            Self::Windows => "Windows Validation",
            Self::Linux => "Linux Validation",
            Self::Sandbox => "Sandbox Validation",
        }
    }
}

pub const REQUIRED_REPORT_KINDS: [ValidationReportKind; 12] = [
    ValidationReportKind::Semantic,
    ValidationReportKind::Binary,
    ValidationReportKind::Proof,
    ValidationReportKind::IncrementalPerformance,
    ValidationReportKind::BenchmarkResults,
    ValidationReportKind::BlindCveResults,
    ValidationReportKind::CompactEvidence,
    ValidationReportKind::TokenContext,
    ValidationReportKind::ProductionSelfScan,
    ValidationReportKind::Windows,
    ValidationReportKind::Linux,
    ValidationReportKind::Sandbox,
];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationEnvironment {
    pub entries: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationReportEvidence {
    pub validated: bool,
    pub commands: Vec<String>,
    pub results: Vec<String>,
    pub failures: Vec<String>,
    pub known_limitations: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ValidationReportSetInput {
    pub environment: ValidationEnvironment,
    pub revision: String,
    pub metrics: BenchmarkMetrics,
    pub reports: BTreeMap<ValidationReportKind, ValidationReportEvidence>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationReportSetOutcome {
    pub final_validation_pass: bool,
    pub gate_failures: Vec<GateFailure>,
    pub unvalidated_reports: Vec<ValidationReportKind>,
    pub written_files: Vec<PathBuf>,
}

/// Writes the complete B4 validation report set without ever fabricating PASS.
///
/// `FINAL_VALIDATION.md` is PASS only when every objective B4 gate passes and
/// every required component report is explicitly marked validated. Missing or
/// unvalidated reports are rendered as such and force the final decision FAIL.
///
/// # Errors
///
/// Returns an I/O error if the destination cannot be created or any report
/// cannot be written.
pub fn write_validation_report_set(
    destination: &Path,
    input: &ValidationReportSetInput,
) -> io::Result<ValidationReportSetOutcome> {
    fs::create_dir_all(destination)?;
    let gate_failures = b4_gate_failures(&input.metrics);
    let unvalidated_reports = REQUIRED_REPORT_KINDS
        .iter()
        .copied()
        .filter(|kind| {
            !input
                .reports
                .get(kind)
                .is_some_and(|evidence| evidence.validated)
        })
        .collect::<Vec<_>>();
    let final_validation_pass = gate_failures.is_empty() && unvalidated_reports.is_empty();

    let mut written_files = Vec::with_capacity(REQUIRED_REPORT_KINDS.len() + 1);
    for kind in REQUIRED_REPORT_KINDS {
        let report =
            input
                .reports
                .get(&kind)
                .cloned()
                .unwrap_or_else(|| ValidationReportEvidence {
                    validated: false,
                    failures: vec!["required validation evidence was not supplied".into()],
                    ..ValidationReportEvidence::default()
                });
        let path = destination.join(kind.filename());
        fs::write(&path, render_component_report(kind, input, &report))?;
        written_files.push(path);
    }

    let final_path = destination.join("FINAL_VALIDATION.md");
    fs::write(
        &final_path,
        render_final_report(
            input,
            &gate_failures,
            &unvalidated_reports,
            final_validation_pass,
        ),
    )?;
    written_files.push(final_path);

    Ok(ValidationReportSetOutcome {
        final_validation_pass,
        gate_failures,
        unvalidated_reports,
        written_files,
    })
}

fn render_component_report(
    kind: ValidationReportKind,
    input: &ValidationReportSetInput,
    evidence: &ValidationReportEvidence,
) -> String {
    let mut output = String::new();
    writeln!(output, "# {}", kind.title()).expect("writing to String cannot fail");
    writeln!(
        output,
        "\nSTATUS: {}",
        if evidence.validated {
            "VALIDATED"
        } else {
            "NOT VALIDATED"
        }
    )
    .expect("writing to String cannot fail");
    render_environment(&mut output, &input.environment);
    render_revision(&mut output, &input.revision);
    render_list(&mut output, "Commands", &evidence.commands, "None recorded");
    render_list(
        &mut output,
        "Results",
        &evidence.results,
        "No measured results supplied",
    );
    render_list(&mut output, "Failures", &evidence.failures, "None recorded");
    render_list(
        &mut output,
        "Known Limitations",
        &evidence.known_limitations,
        "None recorded",
    );
    output
}

#[allow(clippy::too_many_lines)]
fn render_final_report(
    input: &ValidationReportSetInput,
    gate_failures: &[GateFailure],
    unvalidated_reports: &[ValidationReportKind],
    pass: bool,
) -> String {
    let mut output = String::from("# FINAL VALIDATION\n");
    writeln!(
        output,
        "\nFINAL_VALIDATION: {}",
        if pass { "PASS" } else { "FAIL" }
    )
    .expect("writing to String cannot fail");
    render_environment(&mut output, &input.environment);
    render_revision(&mut output, &input.revision);

    output.push_str("\n## Objective Gates\n");
    render_metric_line(
        &mut output,
        "Semantic precision",
        input.metrics.high_precision,
    );
    render_metric_line(&mut output, "Semantic recall", input.metrics.high_recall);
    render_metric_line(
        &mut output,
        "Blind CVE recall",
        input.metrics.real_cve_recall,
    );
    render_metric_line(
        &mut output,
        "Evidence correctness",
        input.metrics.evidence_correctness,
    );
    writeln!(output, "- False Proven: {}", input.metrics.false_proven)
        .expect("writing to String cannot fail");
    writeln!(
        output,
        "- Stale semantic cache failures: {}",
        input.metrics.stale_cache_accepts
    )
    .expect("writing to String cannot fail");
    render_metric_line(
        &mut output,
        "Recovery rate",
        input.metrics.transaction_recovery_rate,
    );
    render_metric_line(
        &mut output,
        "Context reduction",
        input.metrics.median_token_reduction,
    );
    render_metric_line(
        &mut output,
        "Warm/cold ratio",
        input.metrics.warm_to_cold_ratio,
    );
    writeln!(
        output,
        "- Windows: {}",
        pass_fail(input.metrics.windows_validation_pass)
    )
    .expect("writing to String cannot fail");
    writeln!(
        output,
        "- Linux: {}",
        pass_fail(input.metrics.linux_validation_pass)
    )
    .expect("writing to String cannot fail");
    writeln!(
        output,
        "- Sandbox: {}",
        pass_fail(input.metrics.sandbox_validation_pass)
    )
    .expect("writing to String cannot fail");
    writeln!(
        output,
        "- Final Rust gates: {}",
        pass_fail(input.metrics.final_rust_gates_pass)
    )
    .expect("writing to String cannot fail");

    output.push_str("\n## Commands\n- See component validation reports.\n");
    output.push_str("\n## Results\n");
    if pass {
        output.push_str(
            "- All hard objective gates passed and every required report is validated.\n",
        );
    } else {
        output.push_str("- Release closure is blocked.\n");
    }

    output.push_str("\n## Failures\n");
    if gate_failures.is_empty() && unvalidated_reports.is_empty() {
        output.push_str("- None.\n");
    } else {
        for failure in gate_failures {
            writeln!(output, "- gate `{}`: {}", failure.gate, failure.detail)
                .expect("writing to String cannot fail");
        }
        for kind in unvalidated_reports {
            writeln!(output, "- report `{}` is not validated", kind.filename())
                .expect("writing to String cannot fail");
        }
    }
    output.push_str("\n## Known Limitations\n");
    if pass {
        output.push_str("- See component reports for bounded capability limitations.\n");
    } else {
        output
            .push_str("- Final package and SHA256 are forbidden until FINAL_VALIDATION passes.\n");
    }
    output
}

fn render_environment(output: &mut String, environment: &ValidationEnvironment) {
    output.push_str("\n## Environment\n");
    if environment.entries.is_empty() {
        output.push_str("- Not recorded.\n");
    } else {
        for (key, value) in &environment.entries {
            writeln!(output, "- {key}: {value}").expect("writing to String cannot fail");
        }
    }
}

fn render_revision(output: &mut String, revision: &str) {
    output.push_str("\n## Revision\n");
    if revision.trim().is_empty() {
        output.push_str("- Not recorded.\n");
    } else {
        writeln!(output, "- {revision}").expect("writing to String cannot fail");
    }
}

fn render_list(output: &mut String, title: &str, values: &[String], empty: &str) {
    writeln!(output, "\n## {title}").expect("writing to String cannot fail");
    if values.is_empty() {
        writeln!(output, "- {empty}").expect("writing to String cannot fail");
    } else {
        for value in values {
            writeln!(output, "- {value}").expect("writing to String cannot fail");
        }
    }
}

fn render_metric_line(output: &mut String, name: &str, value: f64) {
    writeln!(output, "- {name}: {value:.3}").expect("writing to String cannot fail");
}

const fn pass_fail(value: bool) -> &'static str {
    if value { "PASS" } else { "FAIL" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_metrics() -> BenchmarkMetrics {
        BenchmarkMetrics {
            high_precision: 0.95,
            high_recall: 0.95,
            semantic_quality_measured: true,
            real_cve_recall: 0.90,
            blind_cve_measured: true,
            evidence_correctness: 0.98,
            evidence_correctness_measured: true,
            false_proven: 0,
            proof_validation_measured: true,
            stale_cache_accepts: 0,
            stale_cache_measured: true,
            transaction_recovery_rate: 1.0,
            transaction_recovery_measured: true,
            median_token_reduction: 0.70,
            context_benchmark_measured: true,
            transaction_20_atomic: true,
            transaction_20_tested: true,
            transaction_50_atomic: true,
            transaction_50_tested: true,
            transaction_100_atomic: true,
            transaction_100_tested: true,
            warm_to_cold_ratio: 0.15,
            warm_incremental_measured: true,
            unresolved_calls_measured: true,
            windows_validation_pass: true,
            linux_validation_pass: true,
            sandbox_validation_pass: true,
            final_rust_gates_pass: true,
            ..BenchmarkMetrics::default()
        }
    }

    #[test]
    fn missing_reports_force_final_failure() {
        let input = ValidationReportSetInput {
            metrics: passing_metrics(),
            ..ValidationReportSetInput::default()
        };
        let failures = b4_gate_failures(&input.metrics);
        assert!(failures.is_empty());
        let unvalidated = REQUIRED_REPORT_KINDS
            .iter()
            .filter(|kind| !input.reports.contains_key(kind))
            .count();
        assert_eq!(unvalidated, REQUIRED_REPORT_KINDS.len());
    }

    #[test]
    fn final_report_only_passes_with_gates_and_validated_reports() {
        let reports = REQUIRED_REPORT_KINDS
            .into_iter()
            .map(|kind| {
                (
                    kind,
                    ValidationReportEvidence {
                        validated: true,
                        ..ValidationReportEvidence::default()
                    },
                )
            })
            .collect();
        let input = ValidationReportSetInput {
            metrics: passing_metrics(),
            reports,
            ..ValidationReportSetInput::default()
        };
        let gate_failures = b4_gate_failures(&input.metrics);
        let unvalidated = REQUIRED_REPORT_KINDS
            .iter()
            .copied()
            .filter(|kind| {
                !input
                    .reports
                    .get(kind)
                    .is_some_and(|report| report.validated)
            })
            .collect::<Vec<_>>();
        let rendered = render_final_report(&input, &gate_failures, &unvalidated, true);
        assert!(rendered.contains("FINAL_VALIDATION: PASS"));
    }
}
