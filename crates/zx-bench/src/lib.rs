//! Objective release-gate evaluator for ZX P2 quality targets.

mod corpus_adapters;
mod harness;
mod reports;
pub use corpus_adapters::{
    BlindCveCase, DECLARED_SECURITY_CWES, DevelopmentSecurityCase, build_blind_cve_manifest,
    build_sard_juliet_suite,
};
pub use harness::{
    BenchmarkCase, BenchmarkCorpusDescriptor, BenchmarkEvaluation, BenchmarkLabelSet,
    BenchmarkManifestError, BenchmarkObservation, BenchmarkRunManifest, BenchmarkSuiteEvaluation,
    CorpusVisibility, DetectionOutcome, GroundTruthLabel, GroundTruthRecord, evaluate_run,
    load_labels, load_manifest, write_labels, write_manifest,
};
pub use reports::{
    REQUIRED_REPORT_KINDS, ValidationEnvironment, ValidationReportEvidence, ValidationReportKind,
    ValidationReportSetInput, ValidationReportSetOutcome, write_validation_report_set,
};

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BenchmarkMetrics {
    pub parse_coverage: f64,
    pub silent_frontend_failures: u64,
    pub unsupported_as_resolved: u64,
    pub high_precision: f64,
    pub high_recall: f64,
    pub semantic_quality_measured: bool,
    pub real_cve_recall: f64,
    pub blind_cve_measured: bool,
    pub evidence_correctness: f64,
    pub evidence_correctness_measured: bool,
    pub false_proven: u64,
    pub proof_validation_measured: bool,
    pub secret_exposures: u64,
    pub stale_cache_accepts: u64,
    pub stale_cache_measured: bool,
    pub transaction_recovery_rate: f64,
    pub transaction_recovery_measured: bool,
    pub partial_generation_reads: u64,
    pub test_selection_misses: u64,
    pub median_token_reduction: f64,
    pub context_benchmark_measured: bool,
    pub context_quality_regressions: u64,
    pub context_missing_evidence: u64,
    pub transaction_20_atomic: bool,
    pub transaction_20_tested: bool,
    pub transaction_50_atomic: bool,
    pub transaction_50_tested: bool,
    pub transaction_100_atomic: bool,
    pub transaction_100_tested: bool,
    pub warm_to_cold_ratio: f64,
    pub warm_incremental_measured: bool,
    pub unresolved_calls_measured: bool,
    pub windows_validation_pass: bool,
    pub linux_validation_pass: bool,
    pub sandbox_validation_pass: bool,
    pub final_rust_gates_pass: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConfusionMatrix {
    pub true_positive: u64,
    pub false_positive: u64,
    pub true_negative: u64,
    pub false_negative: u64,
    pub unknown: u64,
}

impl ConfusionMatrix {
    #[must_use]
    pub fn precision(self) -> Option<f64> {
        ratio(
            self.true_positive,
            self.true_positive.saturating_add(self.false_positive),
        )
    }

    #[must_use]
    pub fn recall(self) -> Option<f64> {
        ratio(
            self.true_positive,
            self.true_positive.saturating_add(self.false_negative),
        )
    }

    #[must_use]
    pub fn false_positive_rate(self) -> Option<f64> {
        ratio(
            self.false_positive,
            self.false_positive.saturating_add(self.true_negative),
        )
    }

    #[must_use]
    pub fn false_negative_rate(self) -> Option<f64> {
        ratio(
            self.false_negative,
            self.false_negative.saturating_add(self.true_positive),
        )
    }

    #[must_use]
    pub fn unknown_rate(self) -> Option<f64> {
        let known = self
            .true_positive
            .saturating_add(self.false_positive)
            .saturating_add(self.true_negative)
            .saturating_add(self.false_negative);
        ratio(self.unknown, known.saturating_add(self.unknown))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ContextBenchmarkSample {
    pub full_bytes: u64,
    pub compact_bytes: u64,
    pub full_tokens: u64,
    pub compact_tokens: u64,
    pub full_tool_calls: u64,
    pub compact_tool_calls: u64,
    pub full_correct: bool,
    pub compact_correct: bool,
    pub missing_required_evidence: bool,
    pub extra_retrieval_calls: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContextBenchmarkReport {
    pub samples: usize,
    pub median_byte_reduction: f64,
    pub median_token_reduction: f64,
    pub median_tool_call_reduction: f64,
    pub quality_regressions: usize,
    pub missing_evidence_samples: usize,
    pub total_extra_retrieval_calls: u64,
}

impl ContextBenchmarkReport {
    #[must_use]
    pub fn from_samples(samples: &[ContextBenchmarkSample]) -> Self {
        let mut byte_reductions = Vec::with_capacity(samples.len());
        let mut token_reductions = Vec::with_capacity(samples.len());
        let mut tool_call_reductions = Vec::with_capacity(samples.len());
        let mut quality_regressions = 0;
        let mut missing_evidence_samples = 0;
        let mut total_extra_retrieval_calls = 0_u64;

        for sample in samples {
            byte_reductions.push(reduction(sample.full_bytes, sample.compact_bytes));
            token_reductions.push(reduction(sample.full_tokens, sample.compact_tokens));
            tool_call_reductions.push(reduction(sample.full_tool_calls, sample.compact_tool_calls));
            quality_regressions += usize::from(sample.full_correct && !sample.compact_correct);
            missing_evidence_samples += usize::from(sample.missing_required_evidence);
            total_extra_retrieval_calls =
                total_extra_retrieval_calls.saturating_add(sample.extra_retrieval_calls);
        }

        Self {
            samples: samples.len(),
            median_byte_reduction: median(&mut byte_reductions),
            median_token_reduction: median(&mut token_reductions),
            median_tool_call_reduction: median(&mut tool_call_reductions),
            quality_regressions,
            missing_evidence_samples,
            total_extra_retrieval_calls,
        }
    }

    #[must_use]
    pub fn meets_context_target(&self) -> bool {
        self.samples > 0
            && self.median_token_reduction >= 0.70
            && self.quality_regressions == 0
            && self.missing_evidence_samples == 0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IncrementalPerformanceSample {
    pub cold_micros: u64,
    pub warm_micros: u64,
    pub incremental_micros: u64,
    pub files_invalidated: u64,
    pub symbols_invalidated: u64,
    pub analysis_units_rerun: u64,
    pub peak_ram_bytes: u64,
    pub disk_reads: u64,
}

impl IncrementalPerformanceSample {
    #[must_use]
    pub fn warm_to_cold_ratio(self) -> Option<f64> {
        ratio(self.warm_micros, self.cold_micros)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateFailure {
    pub gate: &'static str,
    pub detail: String,
}

#[must_use]
pub fn p2_gate_failures(metrics: &BenchmarkMetrics) -> Vec<GateFailure> {
    let mut out = Vec::new();
    analysis_gates(metrics, &mut out);
    workspace_gates(metrics, &mut out);
    out
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn b4_gate_failures(metrics: &BenchmarkMetrics) -> Vec<GateFailure> {
    let mut out = Vec::new();
    gate(
        &mut out,
        "semantic_quality_measured",
        metrics.semantic_quality_measured,
        metrics.semantic_quality_measured.to_string(),
    );
    gate(
        &mut out,
        "blind_cve_measured",
        metrics.blind_cve_measured,
        metrics.blind_cve_measured.to_string(),
    );
    gate(
        &mut out,
        "evidence_correctness_measured",
        metrics.evidence_correctness_measured,
        metrics.evidence_correctness_measured.to_string(),
    );
    gate(
        &mut out,
        "proof_validation_measured",
        metrics.proof_validation_measured,
        metrics.proof_validation_measured.to_string(),
    );
    gate(
        &mut out,
        "stale_cache_measured",
        metrics.stale_cache_measured,
        metrics.stale_cache_measured.to_string(),
    );
    gate(
        &mut out,
        "transaction_recovery_measured",
        metrics.transaction_recovery_measured,
        metrics.transaction_recovery_measured.to_string(),
    );
    gate(
        &mut out,
        "context_benchmark_measured",
        metrics.context_benchmark_measured,
        metrics.context_benchmark_measured.to_string(),
    );
    gate(
        &mut out,
        "warm_incremental_measured",
        metrics.warm_incremental_measured,
        metrics.warm_incremental_measured.to_string(),
    );
    gate(
        &mut out,
        "semantic_precision",
        metrics.high_precision >= 0.95,
        format!("{:.3}", metrics.high_precision),
    );
    gate(
        &mut out,
        "semantic_recall",
        metrics.high_recall >= 0.95,
        format!("{:.3}", metrics.high_recall),
    );
    gate(
        &mut out,
        "blind_cve_recall",
        metrics.real_cve_recall >= 0.90,
        format!("{:.3}", metrics.real_cve_recall),
    );
    gate(
        &mut out,
        "evidence_correctness",
        metrics.evidence_correctness >= 0.98,
        format!("{:.3}", metrics.evidence_correctness),
    );
    gate(
        &mut out,
        "false_proven",
        metrics.false_proven == 0,
        metrics.false_proven.to_string(),
    );
    gate(
        &mut out,
        "stale_semantic_cache",
        metrics.stale_cache_accepts == 0,
        metrics.stale_cache_accepts.to_string(),
    );
    gate(
        &mut out,
        "transaction_recovery",
        metrics.transaction_recovery_rate >= 1.0,
        format!("{:.3}", metrics.transaction_recovery_rate),
    );
    gate(
        &mut out,
        "transaction_20_atomic",
        metrics.transaction_20_atomic,
        metrics.transaction_20_atomic.to_string(),
    );
    gate(
        &mut out,
        "transaction_20_tested",
        metrics.transaction_20_tested,
        metrics.transaction_20_tested.to_string(),
    );
    gate(
        &mut out,
        "transaction_50_atomic",
        metrics.transaction_50_atomic,
        metrics.transaction_50_atomic.to_string(),
    );
    gate(
        &mut out,
        "transaction_50_tested",
        metrics.transaction_50_tested,
        metrics.transaction_50_tested.to_string(),
    );
    gate(
        &mut out,
        "transaction_100_atomic",
        metrics.transaction_100_atomic,
        metrics.transaction_100_atomic.to_string(),
    );
    gate(
        &mut out,
        "transaction_100_tested",
        metrics.transaction_100_tested,
        metrics.transaction_100_tested.to_string(),
    );
    gate(
        &mut out,
        "partial_generation_reads",
        metrics.partial_generation_reads == 0,
        metrics.partial_generation_reads.to_string(),
    );
    gate(
        &mut out,
        "context_reduction",
        metrics.median_token_reduction >= 0.70,
        format!("{:.3}", metrics.median_token_reduction),
    );
    gate(
        &mut out,
        "context_quality_regressions",
        metrics.context_quality_regressions == 0,
        metrics.context_quality_regressions.to_string(),
    );
    gate(
        &mut out,
        "context_missing_evidence",
        metrics.context_missing_evidence == 0,
        metrics.context_missing_evidence.to_string(),
    );
    gate(
        &mut out,
        "unresolved_calls_reported",
        metrics.unresolved_calls_measured,
        metrics.unresolved_calls_measured.to_string(),
    );
    gate(
        &mut out,
        "warm_incremental_ratio",
        metrics.warm_to_cold_ratio <= 0.15,
        format!("{:.3}", metrics.warm_to_cold_ratio),
    );
    gate(
        &mut out,
        "windows_validation",
        metrics.windows_validation_pass,
        metrics.windows_validation_pass.to_string(),
    );
    gate(
        &mut out,
        "linux_validation",
        metrics.linux_validation_pass,
        metrics.linux_validation_pass.to_string(),
    );
    gate(
        &mut out,
        "sandbox_validation",
        metrics.sandbox_validation_pass,
        metrics.sandbox_validation_pass.to_string(),
    );
    gate(
        &mut out,
        "final_rust_gates",
        metrics.final_rust_gates_pass,
        metrics.final_rust_gates_pass.to_string(),
    );
    out
}

fn analysis_gates(metrics: &BenchmarkMetrics, out: &mut Vec<GateFailure>) {
    gate(
        out,
        "parse_coverage",
        metrics.parse_coverage >= 0.995,
        format!("{:.3}", metrics.parse_coverage),
    );
    gate(
        out,
        "silent_frontend_failures",
        metrics.silent_frontend_failures == 0,
        metrics.silent_frontend_failures.to_string(),
    );
    gate(
        out,
        "unsupported_as_resolved",
        metrics.unsupported_as_resolved == 0,
        metrics.unsupported_as_resolved.to_string(),
    );
    gate(
        out,
        "high_precision",
        metrics.high_precision >= 0.95,
        format!("{:.3}", metrics.high_precision),
    );
    gate(
        out,
        "high_recall",
        metrics.high_recall >= 0.95,
        format!("{:.3}", metrics.high_recall),
    );
    gate(
        out,
        "real_cve_recall",
        metrics.real_cve_recall >= 0.90,
        format!("{:.3}", metrics.real_cve_recall),
    );
    gate(
        out,
        "evidence_correctness",
        metrics.evidence_correctness >= 0.98,
        format!("{:.3}", metrics.evidence_correctness),
    );
    gate(
        out,
        "false_proven",
        metrics.false_proven == 0,
        metrics.false_proven.to_string(),
    );
    gate(
        out,
        "secret_exposures",
        metrics.secret_exposures == 0,
        metrics.secret_exposures.to_string(),
    );
    gate(
        out,
        "stale_cache_accepts",
        metrics.stale_cache_accepts == 0,
        metrics.stale_cache_accepts.to_string(),
    );
}

fn workspace_gates(metrics: &BenchmarkMetrics, out: &mut Vec<GateFailure>) {
    gate(
        out,
        "transaction_recovery_measured",
        metrics.transaction_recovery_measured,
        metrics.transaction_recovery_measured.to_string(),
    );
    gate(
        out,
        "transaction_recovery",
        metrics.transaction_recovery_rate >= 1.0,
        format!("{:.3}", metrics.transaction_recovery_rate),
    );
    gate(
        out,
        "partial_generation_reads",
        metrics.partial_generation_reads == 0,
        metrics.partial_generation_reads.to_string(),
    );
    gate(
        out,
        "test_selection_misses",
        metrics.test_selection_misses == 0,
        metrics.test_selection_misses.to_string(),
    );
    gate(
        out,
        "context_benchmark_measured",
        metrics.context_benchmark_measured,
        metrics.context_benchmark_measured.to_string(),
    );
    gate(
        out,
        "token_reduction",
        metrics.median_token_reduction >= 0.70,
        format!("{:.3}", metrics.median_token_reduction),
    );
    gate(
        out,
        "20_file_transaction",
        metrics.transaction_20_atomic,
        metrics.transaction_20_atomic.to_string(),
    );
    gate(
        out,
        "20_file_transaction_tested",
        metrics.transaction_20_tested,
        metrics.transaction_20_tested.to_string(),
    );
    gate(
        out,
        "50_file_transaction",
        metrics.transaction_50_atomic,
        metrics.transaction_50_atomic.to_string(),
    );
    gate(
        out,
        "50_file_transaction_tested",
        metrics.transaction_50_tested,
        metrics.transaction_50_tested.to_string(),
    );
    gate(
        out,
        "100_file_transaction_atomic",
        metrics.transaction_100_atomic,
        metrics.transaction_100_atomic.to_string(),
    );
    gate(
        out,
        "100_file_transaction_tested",
        metrics.transaction_100_tested,
        metrics.transaction_100_tested.to_string(),
    );
    gate(
        out,
        "warm_incremental_measured",
        metrics.warm_incremental_measured,
        metrics.warm_incremental_measured.to_string(),
    );
    gate(
        out,
        "incremental_latency",
        metrics.warm_to_cold_ratio <= 0.15,
        format!("{:.3}", metrics.warm_to_cold_ratio),
    );
    gate(
        out,
        "unresolved_calls_measured",
        metrics.unresolved_calls_measured,
        metrics.unresolved_calls_measured.to_string(),
    );
}

#[allow(clippy::cast_precision_loss)]
fn ratio(numerator: u64, denominator: u64) -> Option<f64> {
    if denominator == 0 {
        None
    } else {
        Some(numerator as f64 / denominator as f64)
    }
}

#[allow(clippy::cast_precision_loss)]
fn reduction(full: u64, compact: u64) -> f64 {
    if full == 0 {
        return 0.0;
    }
    1.0 - compact.min(full) as f64 / full as f64
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        f64::midpoint(values[middle - 1], values[middle])
    } else {
        values[middle]
    }
}

fn gate(out: &mut Vec<GateFailure>, name: &'static str, ok: bool, detail: String) {
    if !ok {
        out.push(GateFailure { gate: name, detail });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_metrics_fail_gates() {
        assert!(!p2_gate_failures(&BenchmarkMetrics::default()).is_empty());
    }

    #[test]
    fn b4_never_passes_default_unvalidated_metrics() {
        let failures = b4_gate_failures(&BenchmarkMetrics::default());
        assert!(!failures.is_empty());
        assert!(
            failures
                .iter()
                .any(|failure| failure.gate == "final_rust_gates")
        );
        assert!(
            failures
                .iter()
                .any(|failure| failure.gate == "windows_validation")
        );
        assert!(
            failures
                .iter()
                .any(|failure| failure.gate == "sandbox_validation")
        );
    }

    #[test]
    fn confusion_matrix_reports_rates_without_hiding_unknowns() {
        let matrix = ConfusionMatrix {
            true_positive: 95,
            false_positive: 5,
            true_negative: 90,
            false_negative: 5,
            unknown: 10,
        };
        assert!(
            matrix
                .precision()
                .is_some_and(|value| (value - 0.95).abs() < f64::EPSILON)
        );
        assert!(
            matrix
                .recall()
                .is_some_and(|value| (value - 0.95).abs() < f64::EPSILON)
        );
        assert!(matrix.unknown_rate().is_some_and(|rate| rate > 0.0));
    }

    #[test]
    fn context_target_requires_reduction_and_quality() {
        let report = ContextBenchmarkReport::from_samples(&[
            ContextBenchmarkSample {
                full_bytes: 10_000,
                compact_bytes: 2_000,
                full_tokens: 1_000,
                compact_tokens: 250,
                full_tool_calls: 8,
                compact_tool_calls: 3,
                full_correct: true,
                compact_correct: true,
                missing_required_evidence: false,
                extra_retrieval_calls: 0,
            },
            ContextBenchmarkSample {
                full_bytes: 8_000,
                compact_bytes: 1_000,
                full_tokens: 800,
                compact_tokens: 160,
                full_tool_calls: 6,
                compact_tool_calls: 2,
                full_correct: true,
                compact_correct: true,
                missing_required_evidence: false,
                extra_retrieval_calls: 1,
            },
        ]);
        assert!(report.median_token_reduction >= 0.70);
        assert!(report.meets_context_target());
    }

    #[test]
    fn context_target_fails_on_quality_regression_even_with_large_reduction() {
        let report = ContextBenchmarkReport::from_samples(&[ContextBenchmarkSample {
            full_bytes: 10_000,
            compact_bytes: 100,
            full_tokens: 2_000,
            compact_tokens: 20,
            full_tool_calls: 10,
            compact_tool_calls: 1,
            full_correct: true,
            compact_correct: false,
            missing_required_evidence: false,
            extra_retrieval_calls: 0,
        }]);
        assert_eq!(report.quality_regressions, 1);
        assert!(!report.meets_context_target());
    }
}
