use crate::{BugFinding, EvidenceSite, ProofTier};
use zx_types::ContentHash;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactEvidenceBudget {
    pub related_sites: usize,
    pub call_path_steps: usize,
    pub dataflow_path_steps: usize,
    pub unresolved_edges: usize,
    pub analysis_facts: usize,
    pub proof_references: usize,
    pub source_binary_mappings: usize,
}

impl Default for CompactEvidenceBudget {
    fn default() -> Self {
        Self {
            related_sites: 8,
            call_path_steps: 12,
            dataflow_path_steps: 12,
            unresolved_edges: 8,
            analysis_facts: 12,
            proof_references: 4,
            source_binary_mappings: 4,
        }
    }
}

impl CompactEvidenceBudget {
    #[must_use]
    pub const fn full() -> Self {
        Self {
            related_sites: usize::MAX,
            call_path_steps: usize::MAX,
            dataflow_path_steps: usize::MAX,
            unresolved_edges: usize::MAX,
            analysis_facts: usize::MAX,
            proof_references: usize::MAX,
            source_binary_mappings: usize::MAX,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactPathStep {
    pub label: String,
    pub evidence: Option<EvidenceSite>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactUncertainty {
    pub category: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactProofReference {
    pub tier: ProofTier,
    pub reference: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactSourceBinaryMapping {
    pub source_symbol: String,
    pub binary_symbol: String,
    pub confidence: String,
    pub evidence_reference: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactExpansionHandle {
    pub section: String,
    pub handle: String,
    pub omitted_items: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompactEvidenceContext {
    pub symbol: Option<String>,
    pub relevant_references: Vec<EvidenceSite>,
    pub call_path: Vec<CompactPathStep>,
    pub dataflow_path: Vec<CompactPathStep>,
    pub path_feasibility: Option<String>,
    pub uncertainty: Vec<CompactUncertainty>,
    pub unresolved_edges: Vec<String>,
    pub analysis_facts: Vec<String>,
    pub proof_references: Vec<CompactProofReference>,
    pub source_binary_mappings: Vec<CompactSourceBinaryMapping>,
    pub reproduction_reference: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactEvidence {
    pub finding_id: String,
    pub rule: String,
    pub summary: String,
    pub proof_tier: ProofTier,
    pub symbol: Option<String>,
    pub primary_site: Option<EvidenceSite>,
    pub related_sites: Vec<EvidenceSite>,
    pub call_path: Vec<CompactPathStep>,
    pub dataflow_path: Vec<CompactPathStep>,
    pub path_feasibility: Option<String>,
    pub uncertainty: Vec<CompactUncertainty>,
    pub unresolved_edges: Vec<String>,
    pub unresolved_edge_count: usize,
    pub analysis_facts: Vec<String>,
    pub proof_references: Vec<CompactProofReference>,
    pub source_binary_mappings: Vec<CompactSourceBinaryMapping>,
    pub reproduction_reference: Option<String>,
    pub expansions: Vec<CompactExpansionHandle>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactEvidenceExpansion {
    Sites(Vec<EvidenceSite>),
    Path(Vec<CompactPathStep>),
    Strings(Vec<String>),
    ProofReferences(Vec<CompactProofReference>),
    SourceBinaryMappings(Vec<CompactSourceBinaryMapping>),
}

/// Resolves one deterministic expansion handle against the exact finding/context
/// that produced it. Unknown, stale, or tampered handles are rejected.
#[must_use]
pub fn expand_compact_finding_evidence(
    finding: &BugFinding,
    context: &CompactEvidenceContext,
    handle: &str,
) -> Option<CompactEvidenceExpansion> {
    let sections = [
        "related-sites",
        "call-path",
        "dataflow-path",
        "unresolved-edges",
        "analysis-facts",
        "proof-references",
        "source-binary-mappings",
    ];
    let section = sections
        .into_iter()
        .find(|section| expansion_handle(&finding.id, section) == handle)?;
    match section {
        "related-sites" => Some(CompactEvidenceExpansion::Sites(related_sites(
            finding, context,
        ))),
        "call-path" => Some(CompactEvidenceExpansion::Path(context.call_path.clone())),
        "dataflow-path" => Some(CompactEvidenceExpansion::Path(
            context.dataflow_path.clone(),
        )),
        "unresolved-edges" => Some(CompactEvidenceExpansion::Strings(
            context.unresolved_edges.clone(),
        )),
        "analysis-facts" => Some(CompactEvidenceExpansion::Strings(
            context.analysis_facts.clone(),
        )),
        "proof-references" => Some(CompactEvidenceExpansion::ProofReferences(
            context.proof_references.clone(),
        )),
        "source-binary-mappings" => Some(CompactEvidenceExpansion::SourceBinaryMappings(
            context.source_binary_mappings.clone(),
        )),
        _ => None,
    }
}

#[must_use]
pub fn compact_finding_evidence(
    finding: &BugFinding,
    context: &CompactEvidenceContext,
    budget: CompactEvidenceBudget,
) -> CompactEvidence {
    let primary_site = finding.evidence.first().cloned();
    let related = related_sites(finding, context);

    let mut expansions = Vec::new();
    let related_sites = take_with_handle(
        finding,
        "related-sites",
        related,
        budget.related_sites,
        &mut expansions,
    );
    let call_path = take_with_handle(
        finding,
        "call-path",
        context.call_path.clone(),
        budget.call_path_steps,
        &mut expansions,
    );
    let dataflow_path = take_with_handle(
        finding,
        "dataflow-path",
        context.dataflow_path.clone(),
        budget.dataflow_path_steps,
        &mut expansions,
    );
    let unresolved_edge_count = context.unresolved_edges.len();
    let unresolved_edges = take_with_handle(
        finding,
        "unresolved-edges",
        context.unresolved_edges.clone(),
        budget.unresolved_edges,
        &mut expansions,
    );
    let analysis_facts = take_with_handle(
        finding,
        "analysis-facts",
        context.analysis_facts.clone(),
        budget.analysis_facts,
        &mut expansions,
    );
    let proof_references = take_with_handle(
        finding,
        "proof-references",
        context.proof_references.clone(),
        budget.proof_references,
        &mut expansions,
    );
    let source_binary_mappings = take_with_handle(
        finding,
        "source-binary-mappings",
        context.source_binary_mappings.clone(),
        budget.source_binary_mappings,
        &mut expansions,
    );

    let mut uncertainty = context.uncertainty.clone();
    if unresolved_edge_count > 0 {
        uncertainty.push(CompactUncertainty {
            category: "unresolved-call-edges".into(),
            detail: format!("{unresolved_edge_count} unresolved edge(s) remain explicit"),
        });
    }
    if !expansions.is_empty() {
        uncertainty.push(CompactUncertainty {
            category: "compact-truncation".into(),
            detail: "additional deterministic evidence is available through expansion handles"
                .into(),
        });
    }

    CompactEvidence {
        finding_id: finding.id.clone(),
        rule: finding.rule.clone(),
        summary: finding.summary.clone(),
        proof_tier: finding.proof_tier,
        symbol: context.symbol.clone(),
        primary_site,
        related_sites,
        call_path,
        dataflow_path,
        path_feasibility: context.path_feasibility.clone(),
        uncertainty,
        unresolved_edges,
        unresolved_edge_count,
        analysis_facts,
        proof_references,
        source_binary_mappings,
        reproduction_reference: context.reproduction_reference.clone(),
        expansions,
    }
}

fn related_sites(finding: &BugFinding, context: &CompactEvidenceContext) -> Vec<EvidenceSite> {
    let mut related = finding.evidence.iter().skip(1).cloned().collect::<Vec<_>>();
    related.extend(context.relevant_references.iter().cloned());
    related.sort_by(|left, right| {
        left.relative_path
            .cmp(&right.relative_path)
            .then(left.start_byte.cmp(&right.start_byte))
            .then(left.end_byte.cmp(&right.end_byte))
    });
    related.dedup();
    related
}

fn take_with_handle<T: Clone>(
    finding: &BugFinding,
    section: &str,
    values: Vec<T>,
    limit: usize,
    expansions: &mut Vec<CompactExpansionHandle>,
) -> Vec<T> {
    if values.len() <= limit {
        return values;
    }
    let omitted_items = values.len() - limit;
    expansions.push(CompactExpansionHandle {
        section: section.into(),
        handle: expansion_handle(&finding.id, section),
        omitted_items,
    });
    values.into_iter().take(limit).collect()
}

fn expansion_handle(finding_id: &str, section: &str) -> String {
    let mut bytes = Vec::with_capacity(finding_id.len() + section.len() + 1);
    bytes.extend_from_slice(finding_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(section.as_bytes());
    let hex = ContentHash::digest(&bytes).to_hex();
    format!("ev:{}", &hex[..20])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BugClass, FindingConfidence, FindingSeverity, FindingStatus};
    use std::path::PathBuf;
    use zx_types::{ContentHash, FileId};

    fn site(line: u64) -> EvidenceSite {
        EvidenceSite {
            file_id: FileId::from_bytes([1; 16]),
            relative_path: PathBuf::from("src/lib.rs"),
            content_hash: ContentHash::digest(b"source"),
            start_byte: line * 10,
            end_byte: line * 10 + 5,
            line,
        }
    }

    fn finding() -> BugFinding {
        BugFinding {
            id: "finding-1".into(),
            rule: "test-rule".into(),
            class: BugClass::IncompleteBehavior,
            status: FindingStatus::Hypothesis,
            severity: FindingSeverity::Medium,
            confidence: FindingConfidence::Medium,
            proof_tier: ProofTier::SemanticPath,
            summary: "test finding".into(),
            invariant: "test invariant".into(),
            evidence: vec![site(1), site(2), site(3)],
            analysis: None,
        }
    }

    #[test]
    fn compact_mode_keeps_primary_and_exposes_truncation_handle() {
        let finding = finding();
        let context = CompactEvidenceContext {
            unresolved_edges: vec!["dynamic dispatch unresolved".into(), "external".into()],
            ..CompactEvidenceContext::default()
        };
        let budget = CompactEvidenceBudget {
            related_sites: 1,
            unresolved_edges: 1,
            ..CompactEvidenceBudget::default()
        };
        let compact = compact_finding_evidence(&finding, &context, budget);
        assert_eq!(compact.primary_site, Some(site(1)));
        assert_eq!(compact.related_sites.len(), 1);
        assert_eq!(compact.unresolved_edge_count, 2);
        assert_eq!(compact.unresolved_edges.len(), 1);
        assert_eq!(compact.expansions.len(), 2);
        assert!(
            compact
                .uncertainty
                .iter()
                .any(|item| item.category == "compact-truncation")
        );
    }

    #[test]
    fn full_budget_does_not_create_expansion_handles() {
        let finding = finding();
        let compact = compact_finding_evidence(
            &finding,
            &CompactEvidenceContext::default(),
            CompactEvidenceBudget::full(),
        );
        assert_eq!(compact.related_sites.len(), 2);
        assert!(compact.expansions.is_empty());
    }

    #[test]
    fn expansion_handles_are_stable() {
        assert_eq!(
            expansion_handle("finding", "call-path"),
            expansion_handle("finding", "call-path")
        );
        assert_ne!(
            expansion_handle("finding", "call-path"),
            expansion_handle("finding", "dataflow-path")
        );
    }

    #[test]
    fn expansion_handle_resolves_only_for_matching_finding_and_section() {
        let finding = finding();
        let context = CompactEvidenceContext {
            unresolved_edges: vec!["dynamic dispatch unresolved".into()],
            ..CompactEvidenceContext::default()
        };
        let handle = expansion_handle(&finding.id, "unresolved-edges");
        assert_eq!(
            expand_compact_finding_evidence(&finding, &context, &handle),
            Some(CompactEvidenceExpansion::Strings(vec![
                "dynamic dispatch unresolved".into()
            ]))
        );
        assert!(expand_compact_finding_evidence(&finding, &context, "ev:tampered").is_none());
    }
}
