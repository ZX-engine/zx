use crate::harness::{
    BenchmarkCase, BenchmarkCorpusDescriptor, BenchmarkLabelSet, BenchmarkManifestError,
    BenchmarkRunManifest, CorpusVisibility, GroundTruthLabel, GroundTruthRecord,
};
use std::path::PathBuf;

/// Security weakness families that the current ZX taint benchmark contract
/// declares for the SARD/Juliet evaluation lane.
pub const DECLARED_SECURITY_CWES: [u32; 5] = [22, 78, 79, 89, 95];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevelopmentSecurityCase {
    pub id: String,
    pub source_path: PathBuf,
    pub cwe: u32,
    pub label: GroundTruthLabel,
    pub expected_evidence: Vec<String>,
}

/// A blind-CVE execution case deliberately has no ground-truth field. Labels
/// are supplied later through a separate `BenchmarkLabelSet` after execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindCveCase {
    pub id: String,
    pub source_path: PathBuf,
    pub category: String,
    pub cwe: Option<u32>,
}

/// Builds a development SARD/Juliet lane and its labels as two separate
/// artifacts. The manifest itself never contains vulnerable/benign truth.
///
/// # Errors
///
/// Returns a manifest error when a case uses a CWE outside the declared ZX
/// security benchmark families, duplicates an ID, or uses an unsafe path.
pub fn build_sard_juliet_suite(
    corpus: BenchmarkCorpusDescriptor,
    cases: &[DevelopmentSecurityCase],
) -> Result<(BenchmarkRunManifest, BenchmarkLabelSet), BenchmarkManifestError> {
    for case in cases {
        if !DECLARED_SECURITY_CWES.contains(&case.cwe) {
            return Err(BenchmarkManifestError::UnsupportedCwe(case.cwe));
        }
    }

    let suite = corpus.name.clone();
    let manifest = BenchmarkRunManifest {
        schema_version: 1,
        corpora: vec![corpus],
        cases: cases
            .iter()
            .map(|case| BenchmarkCase {
                id: case.id.clone(),
                suite: suite.clone(),
                category: format!("CWE-{}", case.cwe),
                cwe: Some(case.cwe),
                source_path: case.source_path.clone(),
                visibility: CorpusVisibility::Development,
            })
            .collect(),
    };
    let labels = BenchmarkLabelSet {
        schema_version: 1,
        records: cases
            .iter()
            .map(|case| GroundTruthRecord {
                case_id: case.id.clone(),
                label: case.label,
                expected_evidence: case.expected_evidence.clone(),
            })
            .collect(),
    };
    crate::harness::validate_manifest(&manifest)?;
    crate::harness::validate_labels(&labels, &manifest)?;
    Ok((manifest, labels))
}

/// Builds the execution manifest for a blind real-CVE corpus. This function
/// cannot accept labels by construction, preventing truth leakage into the
/// analysis input.
///
/// # Errors
///
/// Returns a manifest error for duplicate IDs or unsafe source paths.
pub fn build_blind_cve_manifest(
    corpus: BenchmarkCorpusDescriptor,
    cases: &[BlindCveCase],
) -> Result<BenchmarkRunManifest, BenchmarkManifestError> {
    let suite = corpus.name.clone();
    let manifest = BenchmarkRunManifest {
        schema_version: 1,
        corpora: vec![corpus],
        cases: cases
            .iter()
            .map(|case| BenchmarkCase {
                id: case.id.clone(),
                suite: suite.clone(),
                category: case.category.clone(),
                cwe: case.cwe,
                source_path: case.source_path.clone(),
                visibility: CorpusVisibility::Blind,
            })
            .collect(),
    };
    crate::harness::validate_manifest(&manifest)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus(name: &str) -> BenchmarkCorpusDescriptor {
        BenchmarkCorpusDescriptor {
            name: name.into(),
            version: "pinned-1".into(),
            source: "local-fixture".into(),
            content_digest: "sha256:fixture".into(),
        }
    }

    #[test]
    fn sard_juliet_manifest_keeps_truth_out_of_execution_cases() {
        let (manifest, labels) = build_sard_juliet_suite(
            corpus("juliet"),
            &[
                DevelopmentSecurityCase {
                    id: "cwe78-bad".into(),
                    source_path: PathBuf::from("CWE78/bad.c"),
                    cwe: 78,
                    label: GroundTruthLabel::Vulnerable,
                    expected_evidence: vec!["source->system".into()],
                },
                DevelopmentSecurityCase {
                    id: "cwe78-good".into(),
                    source_path: PathBuf::from("CWE78/good.c"),
                    cwe: 78,
                    label: GroundTruthLabel::Benign,
                    expected_evidence: Vec::new(),
                },
            ],
        )
        .expect("valid paired suite");
        assert_eq!(manifest.cases.len(), 2);
        assert_eq!(labels.records.len(), 2);
        assert!(manifest.cases.iter().all(|case| case.cwe == Some(78)));
        let json = serde_json::to_string(&manifest).expect("serialize manifest");
        assert!(!json.contains("Vulnerable"));
        assert!(!json.contains("Benign"));
    }

    #[test]
    fn blind_cve_builder_has_no_label_input_or_output() {
        let manifest = build_blind_cve_manifest(
            corpus("blind-cve"),
            &[BlindCveCase {
                id: "CVE-TEST-0001".into(),
                source_path: PathBuf::from("cases/CVE-TEST-0001"),
                category: "real-cve".into(),
                cwe: Some(89),
            }],
        )
        .expect("valid blind manifest");
        assert_eq!(manifest.blind_cases().count(), 1);
        let json = serde_json::to_string(&manifest).expect("serialize manifest");
        assert!(!json.contains("label"));
        assert!(!json.contains("expected_evidence"));
    }

    #[test]
    fn development_security_suite_rejects_undeclared_cwe() {
        let error = build_sard_juliet_suite(
            corpus("juliet"),
            &[DevelopmentSecurityCase {
                id: "other".into(),
                source_path: PathBuf::from("CWE999/other.c"),
                cwe: 999,
                label: GroundTruthLabel::Vulnerable,
                expected_evidence: Vec::new(),
            }],
        )
        .expect_err("undeclared CWE must fail");
        assert!(matches!(error, BenchmarkManifestError::UnsupportedCwe(999)));
    }
}
