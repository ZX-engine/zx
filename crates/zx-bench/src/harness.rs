use crate::ConfusionMatrix;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CorpusVisibility {
    Development,
    Blind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BenchmarkCase {
    pub id: String,
    pub suite: String,
    pub category: String,
    pub cwe: Option<u32>,
    pub source_path: PathBuf,
    pub visibility: CorpusVisibility,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BenchmarkCorpusDescriptor {
    pub name: String,
    pub version: String,
    pub source: String,
    pub content_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BenchmarkRunManifest {
    pub schema_version: u32,
    pub corpora: Vec<BenchmarkCorpusDescriptor>,
    pub cases: Vec<BenchmarkCase>,
}

impl Default for BenchmarkRunManifest {
    fn default() -> Self {
        Self {
            schema_version: 1,
            corpora: Vec::new(),
            cases: Vec::new(),
        }
    }
}

impl BenchmarkRunManifest {
    pub fn blind_cases(&self) -> impl Iterator<Item = &BenchmarkCase> {
        self.cases
            .iter()
            .filter(|case| case.visibility == CorpusVisibility::Blind)
    }

    pub fn development_cases(&self) -> impl Iterator<Item = &BenchmarkCase> {
        self.cases
            .iter()
            .filter(|case| case.visibility == CorpusVisibility::Development)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum GroundTruthLabel {
    Vulnerable,
    Benign,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroundTruthRecord {
    pub case_id: String,
    pub label: GroundTruthLabel,
    pub expected_evidence: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BenchmarkLabelSet {
    pub schema_version: u32,
    pub records: Vec<GroundTruthRecord>,
}

impl Default for BenchmarkLabelSet {
    fn default() -> Self {
        Self {
            schema_version: 1,
            records: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BenchmarkManifestError {
    Io(String),
    Json(String),
    UnsupportedSchema(u32),
    DuplicateCorpus(String),
    DuplicateCase(String),
    DuplicateLabel(String),
    DuplicateObservation(String),
    UnsafeCasePath(PathBuf),
    UnknownLabelCase(String),
    UnsupportedCwe(u32),
}

impl std::fmt::Display for BenchmarkManifestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for BenchmarkManifestError {}

impl From<io::Error> for BenchmarkManifestError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<serde_json::Error> for BenchmarkManifestError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.to_string())
    }
}

/// Loads a versioned benchmark manifest without opening any case source files.
///
/// # Errors
///
/// Returns an error for I/O/JSON failures, unsupported schemas, duplicate IDs,
/// duplicate corpus descriptors, or source paths that escape the corpus root.
pub fn load_manifest(path: &Path) -> Result<BenchmarkRunManifest, BenchmarkManifestError> {
    let bytes = fs::read(path)?;
    let manifest: BenchmarkRunManifest = serde_json::from_slice(&bytes)?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Loads labels separately from the execution manifest.
///
/// # Errors
///
/// Returns an error for I/O/JSON failures, unsupported schemas, duplicate
/// labels, or labels referring to cases outside `manifest`.
pub fn load_labels(
    path: &Path,
    manifest: &BenchmarkRunManifest,
) -> Result<BenchmarkLabelSet, BenchmarkManifestError> {
    let bytes = fs::read(path)?;
    let labels: BenchmarkLabelSet = serde_json::from_slice(&bytes)?;
    validate_labels(&labels, manifest)?;
    Ok(labels)
}

/// Writes a validated manifest using stable pretty JSON.
///
/// # Errors
///
/// Returns an error if the manifest is invalid or cannot be serialized/written.
pub fn write_manifest(
    path: &Path,
    manifest: &BenchmarkRunManifest,
) -> Result<(), BenchmarkManifestError> {
    validate_manifest(manifest)?;
    let bytes = serde_json::to_vec_pretty(manifest)?;
    fs::write(path, bytes)?;
    Ok(())
}

/// Writes labels only after verifying they match the manifest.
///
/// # Errors
///
/// Returns an error if labels are invalid or cannot be serialized/written.
pub fn write_labels(
    path: &Path,
    labels: &BenchmarkLabelSet,
    manifest: &BenchmarkRunManifest,
) -> Result<(), BenchmarkManifestError> {
    validate_labels(labels, manifest)?;
    let bytes = serde_json::to_vec_pretty(labels)?;
    fs::write(path, bytes)?;
    Ok(())
}

pub(crate) fn validate_manifest(
    manifest: &BenchmarkRunManifest,
) -> Result<(), BenchmarkManifestError> {
    if manifest.schema_version != 1 {
        return Err(BenchmarkManifestError::UnsupportedSchema(
            manifest.schema_version,
        ));
    }
    let mut corpora = BTreeSet::new();
    for corpus in &manifest.corpora {
        if !corpora.insert((corpus.name.as_str(), corpus.version.as_str())) {
            return Err(BenchmarkManifestError::DuplicateCorpus(format!(
                "{}@{}",
                corpus.name, corpus.version
            )));
        }
    }
    let mut cases = BTreeSet::new();
    for case in &manifest.cases {
        if !cases.insert(case.id.as_str()) {
            return Err(BenchmarkManifestError::DuplicateCase(case.id.clone()));
        }
        if !safe_relative_path(&case.source_path) {
            return Err(BenchmarkManifestError::UnsafeCasePath(
                case.source_path.clone(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_labels(
    labels: &BenchmarkLabelSet,
    manifest: &BenchmarkRunManifest,
) -> Result<(), BenchmarkManifestError> {
    if labels.schema_version != 1 {
        return Err(BenchmarkManifestError::UnsupportedSchema(
            labels.schema_version,
        ));
    }
    let cases = manifest
        .cases
        .iter()
        .map(|case| case.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for record in &labels.records {
        if !seen.insert(record.case_id.as_str()) {
            return Err(BenchmarkManifestError::DuplicateLabel(
                record.case_id.clone(),
            ));
        }
        if !cases.contains(record.case_id.as_str()) {
            return Err(BenchmarkManifestError::UnknownLabelCase(
                record.case_id.clone(),
            ));
        }
    }
    Ok(())
}

fn safe_relative_path(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DetectionOutcome {
    Detected,
    NotDetected,
    Unknown,
    Timeout,
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BenchmarkObservation {
    pub case_id: String,
    pub outcome: DetectionOutcome,
    pub reported_evidence: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BenchmarkEvaluation {
    pub cases: usize,
    pub confusion: ConfusionMatrix,
    pub unknown: u64,
    pub timeout: u64,
    pub unsupported: u64,
    pub missing_observations: u64,
    pub unclassified_vulnerable: u64,
    pub unclassified_benign: u64,
    pub evidence_checked: u64,
    pub evidence_correct: u64,
}

impl BenchmarkEvaluation {
    #[must_use]
    pub fn evidence_correctness(&self) -> Option<f64> {
        if self.evidence_checked == 0 {
            None
        } else {
            #[allow(clippy::cast_precision_loss)]
            let ratio = self.evidence_correct as f64 / self.evidence_checked as f64;
            Some(ratio)
        }
    }

    #[must_use]
    pub fn unknown_rate(&self) -> Option<f64> {
        rate(self.unknown, self.cases)
    }

    #[must_use]
    pub fn timeout_rate(&self) -> Option<f64> {
        rate(self.timeout, self.cases)
    }

    #[must_use]
    pub fn unsupported_rate(&self) -> Option<f64> {
        rate(self.unsupported, self.cases)
    }

    #[must_use]
    pub fn vulnerable_recall_including_unclassified(&self) -> Option<f64> {
        let denominator = self
            .confusion
            .true_positive
            .saturating_add(self.confusion.false_negative)
            .saturating_add(self.unclassified_vulnerable);
        if denominator == 0 {
            None
        } else {
            #[allow(clippy::cast_precision_loss)]
            let recall = self.confusion.true_positive as f64 / denominator as f64;
            Some(recall)
        }
    }

    #[must_use]
    pub fn coverage_rate(&self) -> Option<f64> {
        let unclassified = self
            .unknown
            .saturating_add(self.timeout)
            .saturating_add(self.unsupported)
            .saturating_add(self.missing_observations);
        let total = u64::try_from(self.cases).unwrap_or(u64::MAX);
        rate(total.saturating_sub(unclassified), self.cases)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BenchmarkSuiteEvaluation {
    pub aggregate: BenchmarkEvaluation,
    pub by_category: BTreeMap<String, BenchmarkEvaluation>,
    pub by_cwe: BTreeMap<u32, BenchmarkEvaluation>,
}

/// Evaluates observations against labels only after validating all benchmark inputs.
///
/// Blind/development labels remain outside the run manifest; this function is
/// the explicit join point after execution. Duplicate observations are rejected
/// instead of being silently overwritten.
///
/// # Errors
///
/// Returns an error for invalid manifests/labels or duplicate observation IDs.
pub fn evaluate_run(
    manifest: &BenchmarkRunManifest,
    observations: &[BenchmarkObservation],
    labels: &BenchmarkLabelSet,
) -> Result<BenchmarkSuiteEvaluation, BenchmarkManifestError> {
    validate_manifest(manifest)?;
    validate_labels(labels, manifest)?;

    let mut observation_map = BTreeMap::new();
    for observation in observations {
        if observation_map
            .insert(observation.case_id.as_str(), observation)
            .is_some()
        {
            return Err(BenchmarkManifestError::DuplicateObservation(
                observation.case_id.clone(),
            ));
        }
    }
    let labels = labels
        .records
        .iter()
        .map(|record| (record.case_id.as_str(), record))
        .collect::<BTreeMap<_, _>>();

    let mut evaluation = BenchmarkSuiteEvaluation::default();
    for case in &manifest.cases {
        let Some(truth) = labels.get(case.id.as_str()).copied() else {
            continue;
        };
        let observation = observation_map.get(case.id.as_str()).copied();
        record_case(&mut evaluation.aggregate, truth, observation);
        record_case(
            evaluation
                .by_category
                .entry(case.category.clone())
                .or_default(),
            truth,
            observation,
        );
        if let Some(cwe) = case.cwe {
            record_case(
                evaluation.by_cwe.entry(cwe).or_default(),
                truth,
                observation,
            );
        }
    }
    Ok(evaluation)
}

fn record_case(
    evaluation: &mut BenchmarkEvaluation,
    truth: &GroundTruthRecord,
    observation: Option<&BenchmarkObservation>,
) {
    evaluation.cases = evaluation.cases.saturating_add(1);
    let Some(observation) = observation else {
        evaluation.missing_observations = evaluation.missing_observations.saturating_add(1);
        evaluation.confusion.unknown = evaluation.confusion.unknown.saturating_add(1);
        record_unclassified_truth(evaluation, truth.label);
        return;
    };
    match observation.outcome {
        DetectionOutcome::Detected => match truth.label {
            GroundTruthLabel::Vulnerable => {
                evaluation.confusion.true_positive =
                    evaluation.confusion.true_positive.saturating_add(1);
            }
            GroundTruthLabel::Benign => {
                evaluation.confusion.false_positive =
                    evaluation.confusion.false_positive.saturating_add(1);
            }
        },
        DetectionOutcome::NotDetected => match truth.label {
            GroundTruthLabel::Vulnerable => {
                evaluation.confusion.false_negative =
                    evaluation.confusion.false_negative.saturating_add(1);
            }
            GroundTruthLabel::Benign => {
                evaluation.confusion.true_negative =
                    evaluation.confusion.true_negative.saturating_add(1);
            }
        },
        DetectionOutcome::Unknown => {
            evaluation.unknown = evaluation.unknown.saturating_add(1);
            evaluation.confusion.unknown = evaluation.confusion.unknown.saturating_add(1);
            record_unclassified_truth(evaluation, truth.label);
        }
        DetectionOutcome::Timeout => {
            evaluation.timeout = evaluation.timeout.saturating_add(1);
            evaluation.confusion.unknown = evaluation.confusion.unknown.saturating_add(1);
            record_unclassified_truth(evaluation, truth.label);
        }
        DetectionOutcome::Unsupported => {
            evaluation.unsupported = evaluation.unsupported.saturating_add(1);
            evaluation.confusion.unknown = evaluation.confusion.unknown.saturating_add(1);
            record_unclassified_truth(evaluation, truth.label);
        }
    }

    if observation.outcome == DetectionOutcome::Detected && !truth.expected_evidence.is_empty() {
        evaluation.evidence_checked = evaluation.evidence_checked.saturating_add(1);
        if evidence_matches(&truth.expected_evidence, &observation.reported_evidence) {
            evaluation.evidence_correct = evaluation.evidence_correct.saturating_add(1);
        }
    }
}

fn record_unclassified_truth(evaluation: &mut BenchmarkEvaluation, label: GroundTruthLabel) {
    match label {
        GroundTruthLabel::Vulnerable => {
            evaluation.unclassified_vulnerable =
                evaluation.unclassified_vulnerable.saturating_add(1);
        }
        GroundTruthLabel::Benign => {
            evaluation.unclassified_benign = evaluation.unclassified_benign.saturating_add(1);
        }
    }
}

fn evidence_matches(expected: &[String], reported: &[String]) -> bool {
    expected
        .iter()
        .all(|item| reported.iter().any(|candidate| candidate == item))
}

#[allow(clippy::cast_precision_loss)]
fn rate(numerator: u64, denominator: usize) -> Option<f64> {
    if denominator == 0 {
        None
    } else {
        Some(numerator as f64 / denominator as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(id: &str, label_visibility: CorpusVisibility, cwe: u32) -> BenchmarkCase {
        BenchmarkCase {
            id: id.into(),
            suite: "fixture".into(),
            category: format!("CWE-{cwe}"),
            cwe: Some(cwe),
            source_path: PathBuf::from(format!("cases/{id}.rs")),
            visibility: label_visibility,
        }
    }

    #[test]
    fn blind_manifest_contains_no_ground_truth_labels() {
        let manifest = BenchmarkRunManifest {
            schema_version: 1,
            corpora: Vec::new(),
            cases: vec![case("blind-1", CorpusVisibility::Blind, 78)],
        };
        assert_eq!(manifest.blind_cases().count(), 1);
        assert_eq!(manifest.development_cases().count(), 0);
    }

    #[test]
    fn evaluation_keeps_unknown_out_of_tp_fp_tn_fn() {
        let manifest = BenchmarkRunManifest {
            schema_version: 1,
            corpora: Vec::new(),
            cases: vec![
                case("vuln", CorpusVisibility::Development, 78),
                case("benign", CorpusVisibility::Development, 78),
                case("unknown", CorpusVisibility::Blind, 89),
            ],
        };
        let labels = BenchmarkLabelSet {
            schema_version: 1,
            records: vec![
                GroundTruthRecord {
                    case_id: "vuln".into(),
                    label: GroundTruthLabel::Vulnerable,
                    expected_evidence: vec!["source->sink".into()],
                },
                GroundTruthRecord {
                    case_id: "benign".into(),
                    label: GroundTruthLabel::Benign,
                    expected_evidence: Vec::new(),
                },
                GroundTruthRecord {
                    case_id: "unknown".into(),
                    label: GroundTruthLabel::Vulnerable,
                    expected_evidence: Vec::new(),
                },
            ],
        };
        let observations = vec![
            BenchmarkObservation {
                case_id: "vuln".into(),
                outcome: DetectionOutcome::Detected,
                reported_evidence: vec!["source->sink".into()],
            },
            BenchmarkObservation {
                case_id: "benign".into(),
                outcome: DetectionOutcome::NotDetected,
                reported_evidence: Vec::new(),
            },
            BenchmarkObservation {
                case_id: "unknown".into(),
                outcome: DetectionOutcome::Unknown,
                reported_evidence: Vec::new(),
            },
        ];
        let result = evaluate_run(&manifest, &observations, &labels).expect("valid evaluation");
        assert_eq!(result.aggregate.confusion.true_positive, 1);
        assert_eq!(result.aggregate.confusion.true_negative, 1);
        assert_eq!(result.aggregate.confusion.unknown, 1);
        assert_eq!(result.aggregate.unknown, 1);
        assert_eq!(result.aggregate.unclassified_vulnerable, 1);
        assert!(
            result
                .aggregate
                .vulnerable_recall_including_unclassified()
                .is_some_and(|value| (value - 0.5).abs() < f64::EPSILON)
        );
        assert!(
            result
                .aggregate
                .evidence_correctness()
                .is_some_and(|value| (value - 1.0).abs() < f64::EPSILON)
        );
    }

    #[test]
    fn missing_observation_is_visible_as_unknown_coverage() {
        let manifest = BenchmarkRunManifest {
            schema_version: 1,
            corpora: Vec::new(),
            cases: vec![case("missing", CorpusVisibility::Blind, 22)],
        };
        let labels = BenchmarkLabelSet {
            schema_version: 1,
            records: vec![GroundTruthRecord {
                case_id: "missing".into(),
                label: GroundTruthLabel::Vulnerable,
                expected_evidence: Vec::new(),
            }],
        };
        let result = evaluate_run(&manifest, &[], &labels).expect("valid evaluation");
        assert_eq!(result.aggregate.missing_observations, 1);
        assert_eq!(result.aggregate.confusion.unknown, 1);
        assert_eq!(result.aggregate.confusion.false_negative, 0);
    }
    #[test]
    fn manifest_rejects_duplicate_case_ids_and_parent_paths() {
        let duplicate = BenchmarkRunManifest {
            schema_version: 1,
            corpora: Vec::new(),
            cases: vec![
                case("same", CorpusVisibility::Development, 78),
                case("same", CorpusVisibility::Blind, 78),
            ],
        };
        assert!(matches!(
            validate_manifest(&duplicate),
            Err(BenchmarkManifestError::DuplicateCase(_))
        ));

        let mut escaping = BenchmarkRunManifest::default();
        escaping.cases.push(BenchmarkCase {
            id: "escape".into(),
            suite: "fixture".into(),
            category: "CWE-78".into(),
            cwe: Some(78),
            source_path: PathBuf::from("../outside.rs"),
            visibility: CorpusVisibility::Development,
        });
        assert!(matches!(
            validate_manifest(&escaping),
            Err(BenchmarkManifestError::UnsafeCasePath(_))
        ));
    }

    #[test]
    fn labels_cannot_reference_cases_outside_manifest() {
        let manifest = BenchmarkRunManifest {
            schema_version: 1,
            corpora: Vec::new(),
            cases: vec![case("known", CorpusVisibility::Blind, 89)],
        };
        let labels = BenchmarkLabelSet {
            schema_version: 1,
            records: vec![GroundTruthRecord {
                case_id: "unknown".into(),
                label: GroundTruthLabel::Vulnerable,
                expected_evidence: Vec::new(),
            }],
        };
        assert!(matches!(
            validate_labels(&labels, &manifest),
            Err(BenchmarkManifestError::UnknownLabelCase(_))
        ));
    }

    #[test]
    fn duplicate_observations_are_rejected() {
        let manifest = BenchmarkRunManifest {
            schema_version: 1,
            corpora: Vec::new(),
            cases: vec![case("dup", CorpusVisibility::Development, 78)],
        };
        let labels = BenchmarkLabelSet {
            schema_version: 1,
            records: vec![GroundTruthRecord {
                case_id: "dup".into(),
                label: GroundTruthLabel::Vulnerable,
                expected_evidence: Vec::new(),
            }],
        };
        let observation = BenchmarkObservation {
            case_id: "dup".into(),
            outcome: DetectionOutcome::Detected,
            reported_evidence: Vec::new(),
        };
        let error = evaluate_run(&manifest, &[observation.clone(), observation], &labels)
            .expect_err("duplicates must fail");
        assert!(matches!(
            error,
            BenchmarkManifestError::DuplicateObservation(ref case_id) if case_id == "dup"
        ));
    }
}
