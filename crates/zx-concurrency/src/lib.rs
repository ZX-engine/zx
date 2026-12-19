//! Static lock-state, happens-before, and lock-order reasoning.
//!
//! This crate produces conservative static evidence. It does not claim dynamic
//! proof of races or deadlocks; runtime/proof adapters must reproduce or prove a
//! property before a higher proof tier is assigned.

use std::collections::{BTreeMap, BTreeSet};
use zx_semantic_ir::{SemanticOp, SemanticOpKind, SemanticProgram, SourceSpan};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConcurrencyFindingKind {
    AwaitWhileLocked,
    UnlockWithoutLock,
    PotentialDeadlockCycle,
    PotentialDataRace,
    UnmatchedJoin,
    ChannelOrderRisk,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum LockMode {
    Mutex,
    Read,
    Write,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum HappensBeforeKind {
    ProgramOrder,
    Spawn,
    Join,
    LockReleaseAcquire,
    ChannelSendReceive,
    AtomicOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HappensBeforeFact {
    pub kind: HappensBeforeKind,
    pub function: String,
    pub from_op: u32,
    pub to_op: u32,
    pub subject: String,
    pub span: SourceSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConcurrencyFinding {
    pub kind: ConcurrencyFindingKind,
    pub function: String,
    pub span: SourceSpan,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConcurrencyReport {
    pub findings: Vec<ConcurrencyFinding>,
    pub lock_edges: BTreeSet<(String, String)>,
    pub spawn_sites: usize,
    pub await_sites: usize,
    pub join_sites: usize,
    pub channel_ops: usize,
    pub atomic_ops: usize,
    pub race_candidates: usize,
    pub lock_modes: BTreeMap<String, LockMode>,
    pub happens_before: Vec<HappensBeforeFact>,
}

#[derive(Clone, Debug)]
struct HeldLock {
    name: String,
    mode: LockMode,
    acquired_at: u32,
}

#[derive(Clone, Debug)]
struct AccessRecord {
    function: String,
    op_id: u32,
    span: SourceSpan,
    variable: String,
    write: bool,
    lockset: BTreeSet<String>,
    atomic: bool,
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn analyze(program: &SemanticProgram) -> ConcurrencyReport {
    let mut report = ConcurrencyReport::default();
    let mut accesses = Vec::<AccessRecord>::new();

    for (_, function) in program.iter_functions() {
        let mut held = Vec::<HeldLock>::new();
        let mut pending_spawns = Vec::<u32>::new();
        let mut last_op = None::<u32>;
        let mut seen_channel_sends = BTreeSet::<String>::new();

        for op in &function.operations {
            if let Some(previous) = last_op {
                report.happens_before.push(HappensBeforeFact {
                    kind: HappensBeforeKind::ProgramOrder,
                    function: function.qualified_name.clone(),
                    from_op: previous,
                    to_op: op.id,
                    subject: function.qualified_name.clone(),
                    span: op.span.clone(),
                });
            }
            last_op = Some(op.id);

            match op.kind {
                SemanticOpKind::Spawn => {
                    report.spawn_sites += 1;
                    pending_spawns.push(op.id);
                    report.happens_before.push(HappensBeforeFact {
                        kind: HappensBeforeKind::Spawn,
                        function: function.qualified_name.clone(),
                        from_op: op.id,
                        to_op: op.id,
                        subject: operation_subject(op, "spawn"),
                        span: op.span.clone(),
                    });
                }
                SemanticOpKind::Join => {
                    report.join_sites += 1;
                    if let Some(spawn_op) = pending_spawns.pop() {
                        report.happens_before.push(HappensBeforeFact {
                            kind: HappensBeforeKind::Join,
                            function: function.qualified_name.clone(),
                            from_op: spawn_op,
                            to_op: op.id,
                            subject: operation_subject(op, "join"),
                            span: op.span.clone(),
                        });
                    } else {
                        report.findings.push(ConcurrencyFinding {
                            kind: ConcurrencyFindingKind::UnmatchedJoin,
                            function: function.qualified_name.clone(),
                            span: op.span.clone(),
                            detail: "join observed without a preceding spawn in the same bounded static slice".into(),
                        });
                    }
                }
                SemanticOpKind::Await => {
                    report.await_sites += 1;
                    if !held.is_empty() {
                        report.findings.push(ConcurrencyFinding {
                            kind: ConcurrencyFindingKind::AwaitWhileLocked,
                            function: function.qualified_name.clone(),
                            span: op.span.clone(),
                            detail: format!(
                                "await while holding {}",
                                held.iter()
                                    .map(|lock| format!("{}:{:?}", lock.name, lock.mode))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                        });
                    }
                }
                SemanticOpKind::Lock => {
                    let lock = lock_name(&op.text_hint);
                    let mode = lock_mode(&op.text_hint);
                    report.lock_modes.entry(lock.clone()).or_insert(mode);
                    for previous in &held {
                        if previous.name != lock {
                            report
                                .lock_edges
                                .insert((previous.name.clone(), lock.clone()));
                        }
                    }
                    for release in held.iter().filter(|held_lock| held_lock.name == lock) {
                        report.happens_before.push(HappensBeforeFact {
                            kind: HappensBeforeKind::LockReleaseAcquire,
                            function: function.qualified_name.clone(),
                            from_op: release.acquired_at,
                            to_op: op.id,
                            subject: lock.clone(),
                            span: op.span.clone(),
                        });
                    }
                    held.push(HeldLock {
                        name: lock,
                        mode,
                        acquired_at: op.id,
                    });
                }
                SemanticOpKind::Unlock => {
                    let lock = lock_name(&op.text_hint);
                    if let Some(position) = held.iter().rposition(|item| item.name == lock) {
                        let released = held.remove(position);
                        report.happens_before.push(HappensBeforeFact {
                            kind: HappensBeforeKind::LockReleaseAcquire,
                            function: function.qualified_name.clone(),
                            from_op: released.acquired_at,
                            to_op: op.id,
                            subject: released.name,
                            span: op.span.clone(),
                        });
                    } else {
                        report.findings.push(ConcurrencyFinding {
                            kind: ConcurrencyFindingKind::UnlockWithoutLock,
                            function: function.qualified_name.clone(),
                            span: op.span.clone(),
                            detail: format!("unlock for {lock} without a matching observed lock"),
                        });
                    }
                }
                SemanticOpKind::Atomic => {
                    report.atomic_ops += 1;
                    report.happens_before.push(HappensBeforeFact {
                        kind: HappensBeforeKind::AtomicOrder,
                        function: function.qualified_name.clone(),
                        from_op: op.id,
                        to_op: op.id,
                        subject: operation_subject(op, "atomic"),
                        span: op.span.clone(),
                    });
                }
                _ => {}
            }

            if let Some(channel) = channel_subject(&op.text_hint) {
                report.channel_ops += 1;
                if is_channel_send(&op.text_hint) {
                    seen_channel_sends.insert(channel.clone());
                    report.happens_before.push(HappensBeforeFact {
                        kind: HappensBeforeKind::ChannelSendReceive,
                        function: function.qualified_name.clone(),
                        from_op: op.id,
                        to_op: op.id,
                        subject: channel,
                        span: op.span.clone(),
                    });
                } else if !seen_channel_sends.contains(&channel) {
                    report.findings.push(ConcurrencyFinding {
                        kind: ConcurrencyFindingKind::ChannelOrderRisk,
                        function: function.qualified_name.clone(),
                        span: op.span.clone(),
                        detail: format!(
                            "channel receive on {channel} has no preceding send in this bounded static slice"
                        ),
                    });
                }
            }

            for access in access_records(&function.qualified_name, op, &held) {
                accesses.push(access);
            }
        }
    }

    add_lock_cycle_findings(program, &mut report);
    add_race_findings(&mut report, &accesses);
    report
}

fn add_lock_cycle_findings(program: &SemanticProgram, report: &mut ConcurrencyReport) {
    let graph = report.lock_edges.iter().cloned().fold(
        BTreeMap::<String, BTreeSet<String>>::new(),
        |mut graph, (from, to)| {
            graph.entry(from).or_default().insert(to);
            graph
        },
    );
    for (from, to) in report.lock_edges.clone() {
        if reachable(&graph, &to, &from) {
            let span = program
                .files
                .first()
                .and_then(|file| file.functions.first())
                .map_or_else(dummy_span, |function| function.span.clone());
            report.findings.push(ConcurrencyFinding {
                kind: ConcurrencyFindingKind::PotentialDeadlockCycle,
                function: "<program>".into(),
                span,
                detail: format!("lock-order cycle includes {from} -> {to}"),
            });
            break;
        }
    }
}

fn add_race_findings(report: &mut ConcurrencyReport, accesses: &[AccessRecord]) {
    let mut by_variable = BTreeMap::<&str, Vec<&AccessRecord>>::new();
    for access in accesses {
        if !access.atomic {
            by_variable
                .entry(access.variable.as_str())
                .or_default()
                .push(access);
        }
    }

    let mut reported = BTreeSet::<String>::new();
    for (variable, records) in by_variable {
        for (index, left) in records.iter().enumerate() {
            for right in records.iter().skip(index + 1) {
                if !left.write && !right.write {
                    continue;
                }
                if !left.lockset.is_disjoint(&right.lockset) {
                    continue;
                }
                if !reported.insert(variable.to_owned()) {
                    continue;
                }
                report.race_candidates += 1;
                report.findings.push(ConcurrencyFinding {
                    kind: ConcurrencyFindingKind::PotentialDataRace,
                    function: format!("{} / {}", left.function, right.function),
                    span: left.span.clone(),
                    detail: format!(
                        "static race-like access to {variable}: op {} lockset {:?}, op {} lockset {:?}; evidence is bounded and not dynamic proof",
                        left.op_id, left.lockset, right.op_id, right.lockset
                    ),
                });
            }
        }
    }
}

fn access_records(function: &str, op: &SemanticOp, held: &[HeldLock]) -> Vec<AccessRecord> {
    let lockset = held
        .iter()
        .map(|lock| lock.name.clone())
        .collect::<BTreeSet<_>>();
    let atomic = op.kind == SemanticOpKind::Atomic || looks_atomic(&op.text_hint);
    let mut records = Vec::new();
    for defined in &op.defines {
        if shared_candidate(defined) {
            records.push(AccessRecord {
                function: function.to_owned(),
                op_id: op.id,
                span: op.span.clone(),
                variable: defined.clone(),
                write: true,
                lockset: lockset.clone(),
                atomic,
            });
        }
    }
    for used in &op.uses {
        if shared_candidate(used) {
            records.push(AccessRecord {
                function: function.to_owned(),
                op_id: op.id,
                span: op.span.clone(),
                variable: used.clone(),
                write: matches!(op.kind, SemanticOpKind::Store),
                lockset: lockset.clone(),
                atomic,
            });
        }
    }
    records
}

fn shared_candidate(identifier: &str) -> bool {
    let lower = identifier.to_ascii_lowercase();
    lower.starts_with("shared")
        || lower.starts_with("global")
        || lower.contains(".shared")
        || lower.contains("_shared")
        || lower.contains("counter")
}

fn reachable(graph: &BTreeMap<String, BTreeSet<String>>, start: &str, goal: &str) -> bool {
    let mut stack = vec![start.to_owned()];
    let mut seen = BTreeSet::new();
    while let Some(node) = stack.pop() {
        if node == goal {
            return true;
        }
        if !seen.insert(node.clone()) {
            continue;
        }
        stack.extend(graph.get(&node).into_iter().flatten().cloned());
    }
    false
}

fn lock_name(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    for marker in [".read(", ".write(", ".lock(", ".unlock("] {
        if let Some(before) = lower.find(marker).and_then(|index| text.get(..index)) {
            return last_identifier(before).unwrap_or_else(|| "lock".into());
        }
    }
    last_identifier(text).unwrap_or_else(|| "lock".into())
}

fn lock_mode(text: &str) -> LockMode {
    let lower = text.to_ascii_lowercase();
    if lower.contains(".read(") || lower.contains("read_lock") {
        LockMode::Read
    } else if lower.contains(".write(") || lower.contains("write_lock") {
        LockMode::Write
    } else if lower.contains("mutex") || lower.contains(".lock(") {
        LockMode::Mutex
    } else {
        LockMode::Unknown
    }
}

fn operation_subject(op: &SemanticOp, fallback: &str) -> String {
    op.defines
        .first()
        .or_else(|| op.uses.first())
        .cloned()
        .unwrap_or_else(|| fallback.to_owned())
}

fn channel_subject(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if !(is_channel_send(&lower) || is_channel_receive(&lower)) {
        return None;
    }
    text.split(['.', '(', ',', ';', ' '])
        .find(|token| {
            let token = token.trim();
            !token.is_empty()
                && !matches!(
                    token.to_ascii_lowercase().as_str(),
                    "send" | "recv" | "receive" | "await" | "let" | "mut"
                )
        })
        .map(|token| token.trim_matches(&['&', '*'][..]).to_owned())
}

fn is_channel_send(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(".send(") || lower.contains("send(") || lower.contains("<- ")
}

fn is_channel_receive(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(".recv(") || lower.contains("receive(") || lower.contains("recv(")
}

fn looks_atomic(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("atomic")
        || lower.contains("ordering::")
        || lower.contains(".fetch_add(")
        || lower.contains(".compare_exchange(")
        || lower.contains(".load(") && lower.contains("ordering")
        || lower.contains(".store(") && lower.contains("ordering")
}

fn last_identifier(text: &str) -> Option<String> {
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || character == '_' || character == '.')
    })
    .rfind(|token| !token.is_empty())
    .map(|token| token.trim_matches('.').to_owned())
}

fn dummy_span() -> SourceSpan {
    SourceSpan {
        file_id: zx_types::FileId::from_bytes([0; 16]),
        start_byte: 0,
        end_byte: 0,
        line: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use zx_compiler_frontends::{FrontendMode, analyze_source};
    use zx_semantic_ir::SemanticProgram;
    use zx_types::{ContentHash, FileId, LanguageKind};

    fn program(source: &str) -> SemanticProgram {
        let file = analyze_source(
            FileId::new(),
            Path::new("a.rs"),
            LanguageKind::Rust,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        )
        .semantic;
        SemanticProgram { files: vec![file] }
    }

    #[test]
    fn detects_await_while_locked() {
        let source = "fn run() {\n guard = mutex.lock();\n value.await;\n mutex.unlock();\n}\n";
        let report = analyze(&program(source));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.kind == ConcurrencyFindingKind::AwaitWhileLocked)
        );
    }

    #[test]
    fn detects_unmatched_join_without_claiming_proof() {
        let source = "fn run() {\n worker.join();\n}\n";
        let report = analyze(&program(source));
        assert_eq!(report.join_sites, 1);
        assert!(report.findings.iter().any(|finding| {
            finding.kind == ConcurrencyFindingKind::UnmatchedJoin
                && finding.detail.contains("bounded static slice")
        }));
    }

    #[test]
    fn records_lock_modes_and_deadlock_cycle() {
        let source = "fn a() {\n x.write();\n y.read();\n y.unlock();\n x.unlock();\n}\nfn b() {\n y.read();\n x.write();\n x.unlock();\n y.unlock();\n}\n";
        let report = analyze(&program(source));
        assert_eq!(report.lock_modes.get("x"), Some(&LockMode::Write));
        assert_eq!(report.lock_modes.get("y"), Some(&LockMode::Read));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| { finding.kind == ConcurrencyFindingKind::PotentialDeadlockCycle })
        );
    }

    #[test]
    fn detects_bounded_race_like_access_without_dynamic_proof_claim() {
        let source = "fn a() {\n shared_counter = shared_counter + 1;\n}\nfn b() {\n shared_counter = shared_counter + 1;\n}\n";
        let report = analyze(&program(source));
        assert_eq!(report.race_candidates, 1);
        assert!(report.findings.iter().any(|finding| {
            finding.kind == ConcurrencyFindingKind::PotentialDataRace
                && finding.detail.contains("not dynamic proof")
        }));
    }

    #[test]
    fn records_atomic_and_channel_static_evidence() {
        let source = "fn run() {\n counter.fetch_add(1, Ordering::SeqCst);\n rx.recv();\n tx.send(value);\n}\n";
        let report = analyze(&program(source));
        assert!(report.atomic_ops >= 1);
        assert!(report.channel_ops >= 2);
        assert!(report.happens_before.iter().any(|fact| {
            fact.kind == HappensBeforeKind::AtomicOrder
                || fact.kind == HappensBeforeKind::ChannelSendReceive
        }));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| { finding.kind == ConcurrencyFindingKind::ChannelOrderRisk })
        );
    }
}
