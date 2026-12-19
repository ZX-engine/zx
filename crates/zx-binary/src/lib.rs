//! Safe binary/artifact inspection and bounded disassembly.
//! Project binaries are never executed.

mod machine_ssa;
mod metadata;
mod tooling;

pub use machine_ssa::{
    AbstractMemoryLocation, CallingConvention, MachineBasicBlock, MachinePhi, MachinePhiInput,
    MachineSsaFunction, MachineSsaOp,
};
pub use metadata::{
    BinaryGlobal, BinaryMetadata, BinaryRelocation, DebugArtifact, DebugArtifactKind,
    DebugArtifactReference, DebugSourceLocation, SourceBinaryCorrelation,
};

use std::{collections::BTreeMap, ffi::OsString, fs, path::Path, time::Duration};
use zx_semantic_ir::{
    CallSite, CapabilityLevel, CompilerValidationStatus, ControlEdge, ControlEdgeKind,
    FactConfidence, FrontendDiagnostic, Provenance, SemanticCapabilities, SemanticFile,
    SemanticFunction, SemanticOp, SemanticOpKind, SourceSpan,
};
use zx_types::{ContentHash, FileId, LanguageKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    Wasm,
    Archive,
    IntelHex,
    SRecord,
    Raw,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    AArch64,
    RiscV32,
    RiscV64,
    Mips,
    PowerPc,
    Avr,
    Msp430,
    Ebpf,
    Wasm,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineInstruction {
    pub address: u64,
    pub mnemonic: String,
    pub operands: String,
    pub is_call: bool,
    pub is_branch: bool,
    pub is_return: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryFunction {
    pub name: String,
    pub address: u64,
    pub instructions: Vec<MachineInstruction>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryReport {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub bits: Option<u8>,
    pub little_endian: Option<bool>,
    pub functions: Vec<BinaryFunction>,
    pub machine_ssa: Vec<MachineSsaFunction>,
    pub metadata: BinaryMetadata,
    pub instruction_count: usize,
    pub call_count: usize,
    pub branch_count: usize,
    pub disassembler: Option<String>,
    pub truncated: bool,
    pub assumptions: Vec<String>,
}

#[must_use]
pub fn inspect(bytes: &[u8]) -> BinaryReport {
    let (format, architecture, bits, little_endian) = identify(bytes);
    BinaryReport {
        format,
        architecture,
        bits,
        little_endian,
        functions: Vec::new(),
        machine_ssa: Vec::new(),
        metadata: BinaryMetadata::default(),
        instruction_count: 0,
        call_count: 0,
        branch_count: 0,
        disassembler: None,
        truncated: false,
        assumptions: Vec::new(),
    }
}

#[must_use]
pub fn lift(bytes: &[u8], max_instructions: usize) -> BinaryReport {
    lift_with_debug_artifacts(bytes, max_instructions, &[])
}

/// Performs bounded binary lifting while allowing the caller to supply debug
/// artifacts (currently PDB bytes) explicitly. The binary itself is never
/// executed. Missing tools/debug artifacts degrade capability rather than
/// creating guessed source mappings.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn lift_with_debug_artifacts(
    bytes: &[u8],
    max_instructions: usize,
    debug_artifacts: &[DebugArtifact<'_>],
) -> BinaryReport {
    const DISASSEMBLY_TIMEOUT: Duration = Duration::from_secs(12);

    let mut report = inspect(bytes);
    if !matches!(
        report.format,
        BinaryFormat::Elf | BinaryFormat::Pe | BinaryFormat::MachO
    ) {
        report.assumptions.push(
            "bounded disassembly is available only for recognized native object formats".into(),
        );
        return report;
    }
    let temp = std::env::temp_dir().join(format!("zx-binary-{}-{}", std::process::id(), unique()));
    if fs::write(&temp, bytes).is_err() {
        report
            .assumptions
            .push("could not stage binary for disassembly".into());
        return report;
    }
    let selection = if let Some(tool) = tooling::resolve_tool("llvm-objdump") {
        Some((
            tool,
            vec![OsString::from("-d"), OsString::from("--no-show-raw-insn")],
        ))
    } else {
        tooling::resolve_tool("objdump").map(|tool| (tool, vec![OsString::from("-d")]))
    };
    let Some((tool, mut args)) = selection else {
        let _ = fs::remove_file(&temp);
        report
            .assumptions
            .push("no supported disassembler was available".into());
        return report;
    };
    args.push(temp.as_os_str().to_owned());
    let output = tooling::run_bounded(&tool, &args, DISASSEMBLY_TIMEOUT);
    let Some(output) = output else {
        let _ = fs::remove_file(&temp);
        report
            .assumptions
            .push("bounded disassembler execution could not be started".into());
        return report;
    };
    if output.timed_out {
        report.assumptions.push("disassembler timed out".into());
        let _ = fs::remove_file(&temp);
        return report;
    }
    if output.truncated {
        report.truncated = true;
        report
            .assumptions
            .push("disassembler output reached the sandbox output bound".into());
    }
    if !output.status.is_some_and(|status| status.success()) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().chars().take(240).collect::<String>();
        report.assumptions.push(if detail.is_empty() {
            format!("{} rejected the artifact", output.executable.display())
        } else {
            format!(
                "{} rejected the artifact: {detail}",
                output.executable.display()
            )
        });
        let _ = fs::remove_file(&temp);
        return report;
    }
    report.disassembler = Some(output.executable.display().to_string());
    parse_disassembly(
        &String::from_utf8_lossy(&output.stdout),
        max_instructions,
        &mut report,
    );
    let metadata = metadata::collect_metadata(
        &temp,
        bytes,
        report.format,
        &report.functions,
        debug_artifacts,
    );
    report
        .assumptions
        .extend(metadata.assumptions.iter().cloned());
    report.metadata = metadata;
    report.machine_ssa = report
        .functions
        .iter()
        .map(|function| {
            machine_ssa::build_machine_ssa(
                report.format,
                report.architecture,
                function,
                &report.metadata,
            )
        })
        .collect();
    report.assumptions.extend(
        report
            .machine_ssa
            .iter()
            .flat_map(|ssa| ssa.assumptions.iter().cloned()),
    );
    report.assumptions.sort();
    report.assumptions.dedup();
    let _ = fs::remove_file(&temp);
    report
}

/// Lifts a bounded native disassembly into the same source-neutral Semantic IR
/// used by ZX data-flow/security engines. The lift is intentionally conservative:
/// machine instructions are represented exactly as observed, while unresolved
/// indirect targets remain unresolved instead of being guessed.
#[must_use]
pub fn lift_to_semantic(
    file_id: FileId,
    relative_path: &Path,
    content_hash: ContentHash,
    bytes: &[u8],
    max_instructions: usize,
) -> (BinaryReport, SemanticFile) {
    let report = lift(bytes, max_instructions);
    let provenance = semantic_provenance(&report);
    let functions = report
        .functions
        .iter()
        .enumerate()
        .map(|(function_id, function)| {
            let ssa = report
                .machine_ssa
                .iter()
                .find(|candidate| candidate.address == function.address);
            lift_machine_function(file_id, function_id, function, ssa, &provenance)
        })
        .collect();
    let semantic = SemanticFile {
        file_id,
        relative_path: relative_path.to_path_buf(),
        language: LanguageKind::Assembly,
        content_hash,
        compiler_validated: false,
        functions,
        ffi_boundaries: Vec::new(),
        diagnostics: semantic_diagnostics(&report),
        capabilities: SemanticCapabilities {
            parsing: CapabilityLevel::Partial,
            types: CapabilityLevel::Unknown,
            calls: machine_call_capability(&report),
            control_flow: machine_control_flow_capability(&report),
            dataflow: machine_dataflow_capability(&report),
            generics: CapabilityLevel::Unsupported,
            macro_provenance: CapabilityLevel::Unsupported,
            debug_source_correlation: if report.metadata.debug_locations.is_empty() {
                CapabilityLevel::Unknown
            } else {
                CapabilityLevel::Partial
            },
            interprocedural: CapabilityLevel::Partial,
            concurrency: CapabilityLevel::Unknown,
            binary_correlation: if report.metadata.correlations.is_empty() {
                CapabilityLevel::Unknown
            } else {
                CapabilityLevel::Partial
            },
            evidence_source: "bounded binary disassembly".into(),
            known_limits: report.assumptions.clone(),
        },
        provenance,
        compiler_diagnostics: Vec::new(),
        compiler_status: CompilerValidationStatus::NotAttempted,
    };
    (report, semantic)
}

fn machine_control_flow_capability(report: &BinaryReport) -> CapabilityLevel {
    if report.machine_ssa.is_empty() {
        return CapabilityLevel::Partial;
    }
    let unresolved = report
        .machine_ssa
        .iter()
        .flat_map(|function| function.blocks.iter())
        .any(|block| block.unresolved_successor);
    if report.architecture == Architecture::X86_64 && !report.truncated && !unresolved {
        CapabilityLevel::Exact
    } else {
        CapabilityLevel::Partial
    }
}

fn machine_call_capability(_: &BinaryReport) -> CapabilityLevel {
    // Call recovery is deliberately Partial even when every observed indirect
    // call is resolved: stripped/optimized binaries can hide targets and no
    // absence claim is made without parity benchmarks.
    CapabilityLevel::Partial
}

fn machine_dataflow_capability(_: &BinaryReport) -> CapabilityLevel {
    // Register/memory SSA may be available, but unknown memory and optimized
    // code remain conservative by design.
    CapabilityLevel::Partial
}

fn semantic_provenance(report: &BinaryReport) -> Provenance {
    Provenance {
        producer: "zx-binary".into(),
        producer_version: env!("CARGO_PKG_VERSION").into(),
        toolchain: report.disassembler.clone(),
        confidence: if report.disassembler.is_some() {
            FactConfidence::High
        } else {
            FactConfidence::Unknown
        },
        assumptions: report.assumptions.clone(),
    }
}

fn semantic_diagnostics(report: &BinaryReport) -> Vec<FrontendDiagnostic> {
    if report.disassembler.is_some() {
        Vec::new()
    } else {
        vec![FrontendDiagnostic {
            message: "binary format was identified but no bounded disassembly was available".into(),
            fatal: false,
        }]
    }
}

#[allow(clippy::too_many_lines)]
fn lift_machine_function(
    file_id: FileId,
    function_id: usize,
    function: &BinaryFunction,
    machine_ssa: Option<&MachineSsaFunction>,
    provenance: &Provenance,
) -> SemanticFunction {
    let ssa_by_address = machine_ssa
        .map(|ssa| {
            ssa.operations
                .iter()
                .map(|operation| (operation.address, operation))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let mut operations = Vec::with_capacity(function.instructions.len());
    for (index, instruction) in function.instructions.iter().enumerate() {
        let id = u32::try_from(index).unwrap_or(u32::MAX);
        let span = machine_span(file_id, instruction.address);
        let mut operation = lift_machine_instruction(id, instruction, span.clone(), provenance);
        if let Some(ssa) = ssa_by_address.get(&instruction.address) {
            operation.defines = ssa
                .defs
                .iter()
                .chain(ssa.flag_defs.iter())
                .chain(ssa.memory_defs.iter())
                .cloned()
                .collect();
            operation.uses = ssa
                .uses
                .iter()
                .chain(ssa.flag_uses.iter())
                .chain(ssa.memory_uses.iter())
                .cloned()
                .collect();
            if instruction.is_call || ssa.tail_call {
                let target = ssa
                    .direct_call
                    .clone()
                    .or_else(|| ssa.recovered_targets.first().cloned())
                    .unwrap_or_else(|| "<indirect>".into());
                let mut resolved_targets = ssa.recovered_targets.clone();
                if resolved_targets.is_empty() && ssa.direct_call.is_some() {
                    resolved_targets.push(target.clone());
                }
                operation.calls = vec![CallSite {
                    target,
                    receiver: None,
                    receiver_type: None,
                    arguments: Vec::new(),
                    resolved_targets,
                    span,
                    provenance: provenance.clone(),
                }];
                if ssa.tail_call {
                    operation.kind = SemanticOpKind::Call;
                }
            }
        }
        operations.push(operation);
    }
    if let Some(ssa) = machine_ssa {
        for phi in &ssa.phis {
            let Some(block) = ssa.blocks.iter().find(|block| block.id == phi.block) else {
                continue;
            };
            let Some(first_index) = block.instruction_indices.first().copied() else {
                continue;
            };
            if let Some(operation) = operations.get_mut(first_index) {
                operation.defines.push(phi.output.clone());
                operation
                    .uses
                    .extend(phi.inputs.iter().map(|input| input.value.clone()));
            }
        }
    }
    let mut edges = Vec::new();
    if let Some(ssa) = machine_ssa {
        for block in &ssa.blocks {
            for window in block.instruction_indices.windows(2) {
                edges.push(ControlEdge {
                    from: u32::try_from(window[0]).unwrap_or(u32::MAX),
                    to: u32::try_from(window[1]).unwrap_or(u32::MAX),
                    kind: ControlEdgeKind::Next,
                });
            }
            let Some(last_index) = block.instruction_indices.last().copied() else {
                continue;
            };
            let from = u32::try_from(last_index).unwrap_or(u32::MAX);
            for successor in &block.successors {
                let Some(successor_block) = ssa
                    .blocks
                    .iter()
                    .find(|candidate| candidate.id == *successor)
                else {
                    continue;
                };
                let Some(target_index) = successor_block.instruction_indices.first().copied()
                else {
                    continue;
                };
                edges.push(ControlEdge {
                    from,
                    to: u32::try_from(target_index).unwrap_or(u32::MAX),
                    kind: if block.branch_target_successor == Some(*successor)
                        && block.fallthrough_successor.is_some()
                    {
                        ControlEdgeKind::TrueBranch
                    } else if block.fallthrough_successor == Some(*successor)
                        && block.branch_target_successor.is_some()
                    {
                        ControlEdgeKind::FalseBranch
                    } else {
                        ControlEdgeKind::Next
                    },
                });
            }
        }
    } else {
        for index in 1..function.instructions.len() {
            if !function.instructions[index - 1].is_return {
                edges.push(ControlEdge {
                    from: u32::try_from(index - 1).unwrap_or(u32::MAX),
                    to: u32::try_from(index).unwrap_or(u32::MAX),
                    kind: ControlEdgeKind::Next,
                });
            }
        }
    }
    let first = function
        .instructions
        .first()
        .map_or(function.address, |instruction| instruction.address);
    let last = function
        .instructions
        .last()
        .map_or(first, |instruction| instruction.address.saturating_add(1));
    SemanticFunction {
        id: u32::try_from(function_id).unwrap_or(u32::MAX),
        qualified_name: function.name.clone(),
        parameters: Vec::new(),
        operations,
        cfg_edges: edges,
        span: SourceSpan {
            file_id,
            start_byte: first,
            end_byte: last,
            line: first,
        },
        provenance: provenance.clone(),
    }
}

fn lift_machine_instruction(
    id: u32,
    instruction: &MachineInstruction,
    span: SourceSpan,
    provenance: &Provenance,
) -> SemanticOp {
    let kind = machine_semantic_kind(instruction);
    let calls = instruction
        .is_call
        .then(|| CallSite {
            target: call_target(&instruction.operands),
            receiver: None,
            receiver_type: None,
            arguments: Vec::new(),
            resolved_targets: Vec::new(),
            span: span.clone(),
            provenance: provenance.clone(),
        })
        .into_iter()
        .collect();
    let (defines, uses) = machine_def_use(&instruction.mnemonic, &instruction.operands);
    SemanticOp {
        id,
        kind,
        defines,
        uses,
        calls,
        text_hint: format!("{} {}", instruction.mnemonic, instruction.operands)
            .trim()
            .chars()
            .take(240)
            .collect(),
        span,
        provenance: provenance.clone(),
    }
}

fn machine_semantic_kind(instruction: &MachineInstruction) -> SemanticOpKind {
    if instruction.is_call {
        SemanticOpKind::Call
    } else if instruction.is_return {
        SemanticOpKind::Return
    } else if instruction.is_branch {
        SemanticOpKind::Branch
    } else if looks_like_store(&instruction.mnemonic, &instruction.operands) {
        SemanticOpKind::Store
    } else if looks_like_load(&instruction.mnemonic, &instruction.operands) {
        SemanticOpKind::Load
    } else {
        SemanticOpKind::Statement
    }
}

fn machine_span(file_id: FileId, address: u64) -> SourceSpan {
    SourceSpan {
        file_id,
        start_byte: address,
        end_byte: address.saturating_add(1),
        line: address,
    }
}

fn looks_like_load(mnemonic: &str, operands: &str) -> bool {
    let lower = mnemonic.to_ascii_lowercase();
    lower.starts_with("ld")
        || lower.starts_with("ldr")
        || (lower.starts_with("mov") && operands.contains('['))
}

fn looks_like_store(mnemonic: &str, operands: &str) -> bool {
    let lower = mnemonic.to_ascii_lowercase();
    lower.starts_with("st")
        || lower.starts_with("str")
        || (lower.starts_with("mov") && operands.contains('[') && operands.contains(','))
}

fn call_target(operands: &str) -> String {
    let trimmed = operands.trim();
    if let Some(open) = trimmed.find('<')
        && let Some(close) = trimmed[open + 1..].find('>')
    {
        return trimmed[open + 1..open + 1 + close].to_owned();
    }
    let token = trimmed.split_whitespace().next().unwrap_or("<indirect>");
    if token.starts_with('*') || token.starts_with('%') || token.starts_with('x') {
        "<indirect>".into()
    } else {
        token.trim_end_matches(',').to_owned()
    }
}

fn machine_def_use(mnemonic: &str, operands: &str) -> (Vec<String>, Vec<String>) {
    let registers = operands
        .split(|character: char| {
            !character.is_ascii_alphanumeric() && character != '_' && character != '%'
        })
        .filter(|token| is_register(token))
        .map(|token| token.trim_start_matches('%').to_ascii_lowercase())
        .collect::<Vec<_>>();
    let lower = mnemonic.to_ascii_lowercase();
    if registers.is_empty() {
        return (Vec::new(), Vec::new());
    }
    if lower.starts_with("cmp")
        || lower.starts_with("test")
        || lower.starts_with('j')
        || lower.starts_with('b')
    {
        return (Vec::new(), registers);
    }
    let mut uses = registers.clone();
    let define = uses.pop().into_iter().collect();
    (define, uses)
}

fn is_register(token: &str) -> bool {
    let token = token.trim_start_matches('%').to_ascii_lowercase();
    matches!(
        token.as_str(),
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rsp"
            | "rbp"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "esp"
            | "ebp"
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "bp"
            | "al"
            | "ah"
            | "bl"
            | "bh"
            | "cl"
            | "ch"
            | "dl"
            | "dh"
            | "sil"
            | "dil"
            | "bpl"
            | "spl"
            | "a0"
            | "a1"
            | "a2"
            | "a3"
            | "a4"
            | "a5"
            | "a6"
            | "a7"
            | "zero"
            | "ra"
            | "gp"
            | "tp"
            | "sp"
            | "lr"
            | "pc"
            | "fp"
            | "xzr"
            | "wzr"
    ) || token
        .strip_prefix(['r', 'x', 'w', 'v'])
        .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()))
}

#[must_use]
pub fn identify(bytes: &[u8]) -> (BinaryFormat, Architecture, Option<u8>, Option<bool>) {
    if bytes.starts_with(b"\x7fELF") && bytes.len() >= 20 {
        let bits = match bytes[4] {
            1 => Some(32),
            2 => Some(64),
            _ => None,
        };
        let little = match bytes[5] {
            1 => Some(true),
            2 => Some(false),
            _ => None,
        };
        let machine = if little == Some(false) {
            u16::from_be_bytes([bytes[18], bytes[19]])
        } else {
            u16::from_le_bytes([bytes[18], bytes[19]])
        };
        let arch = match machine {
            3 => Architecture::X86,
            8 => Architecture::Mips,
            20 | 21 => Architecture::PowerPc,
            40 => Architecture::Arm,
            62 => Architecture::X86_64,
            83 => Architecture::Avr,
            105 => Architecture::Msp430,
            183 => Architecture::AArch64,
            243 => {
                if bits == Some(32) {
                    Architecture::RiscV32
                } else {
                    Architecture::RiscV64
                }
            }
            247 => Architecture::Ebpf,
            _ => Architecture::Unknown,
        };
        return (BinaryFormat::Elf, arch, bits, little);
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 0x40 {
        let pe_offset =
            u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
        if bytes.get(pe_offset..pe_offset + 4) == Some(b"PE\0\0") {
            let machine = bytes
                .get(pe_offset + 4..pe_offset + 6)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            let arch = match machine {
                0x014c => Architecture::X86,
                0x8664 => Architecture::X86_64,
                0x01c0 | 0x01c4 => Architecture::Arm,
                0xaa64 => Architecture::AArch64,
                0x5032 => Architecture::RiscV32,
                0x5064 => Architecture::RiscV64,
                _ => Architecture::Unknown,
            };
            let bits = matches!(
                arch,
                Architecture::X86_64 | Architecture::AArch64 | Architecture::RiscV64
            )
            .then_some(64)
            .or(Some(32));
            return (BinaryFormat::Pe, arch, bits, Some(true));
        }
    }
    if bytes.len() >= 4 {
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if matches!(
            magic,
            0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe
        ) {
            return (BinaryFormat::MachO, Architecture::Unknown, None, None);
        }
    }
    if bytes.starts_with(b"\0asm") {
        return (BinaryFormat::Wasm, Architecture::Wasm, Some(32), Some(true));
    }
    if bytes.starts_with(b"!<arch>\n") {
        return (BinaryFormat::Archive, Architecture::Unknown, None, None);
    }
    if bytes.starts_with(b":") {
        return (BinaryFormat::IntelHex, Architecture::Unknown, None, None);
    }
    if bytes.starts_with(b"S0")
        || bytes.starts_with(b"S1")
        || bytes.starts_with(b"S2")
        || bytes.starts_with(b"S3")
    {
        return (BinaryFormat::SRecord, Architecture::Unknown, None, None);
    }
    (BinaryFormat::Raw, Architecture::Unknown, None, None)
}

fn parse_disassembly(text: &str, max_instructions: usize, report: &mut BinaryReport) {
    let mut current = BinaryFunction {
        name: "<entry>".into(),
        address: 0,
        instructions: Vec::new(),
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((address, name)) = parse_function_header(trimmed) {
            if !current.instructions.is_empty() {
                report.functions.push(current);
            }
            current = BinaryFunction {
                name,
                address,
                instructions: Vec::new(),
            };
            continue;
        }
        if report.instruction_count >= max_instructions {
            report.truncated = true;
            break;
        }
        if let Some(instruction) = parse_instruction(trimmed) {
            report.instruction_count += 1;
            report.call_count += usize::from(instruction.is_call);
            report.branch_count += usize::from(instruction.is_branch);
            current.instructions.push(instruction);
        }
    }
    if !current.instructions.is_empty() {
        report.functions.push(current);
    }
}

fn parse_function_header(line: &str) -> Option<(u64, String)> {
    let (address, rest) = line.split_once(" <")?;
    let name = rest.strip_suffix(">:")?;
    u64::from_str_radix(address.trim(), 16)
        .ok()
        .map(|address| (address, name.to_owned()))
}

fn parse_instruction(line: &str) -> Option<MachineInstruction> {
    let (address_text, body) = line.split_once(':')?;
    let address = u64::from_str_radix(address_text.trim(), 16).ok()?;
    let mut parts = body.split_whitespace();
    // llvm-objdump --no-show-raw-insn: first token is mnemonic; GNU objdump may
    // include raw hex bytes, so skip byte-like tokens.
    let mut mnemonic = parts.next()?.to_owned();
    while mnemonic.len() == 2 && mnemonic.chars().all(|c| c.is_ascii_hexdigit()) {
        parts.next()?.clone_into(&mut mnemonic);
    }
    let operands = parts.collect::<Vec<_>>().join(" ");
    let lower = mnemonic.to_ascii_lowercase();
    let is_call =
        lower.starts_with("call") || matches!(lower.as_str(), "bl" | "blr" | "jal" | "jalr");
    let is_return = matches!(lower.as_str(), "ret" | "retq" | "bx")
        && (lower != "bx" || operands.contains("lr"));
    let is_branch = is_call
        || is_return
        || lower.starts_with('j')
        || lower.starts_with('b')
        || matches!(lower.as_str(), "cbz" | "cbnz" | "tbz" | "tbnz");
    Some(MachineInstruction {
        address,
        mnemonic,
        operands,
        is_call,
        is_branch,
        is_return,
    })
}

fn unique() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_wasm() {
        let report = inspect(b"\0asm\x01\0\0\0");
        assert_eq!(report.format, BinaryFormat::Wasm);
        assert_eq!(report.architecture, Architecture::Wasm);
    }

    #[test]
    fn machine_helpers_preserve_unresolved_targets() {
        assert_eq!(call_target("*%rax"), "<indirect>");
        assert_eq!(call_target("401000 <demo>"), "demo");
        let (defines, uses) = machine_def_use("mov", "%rax, %rbx");
        assert_eq!(defines, vec!["rbx"]);
        assert_eq!(uses, vec!["rax"]);
    }

    #[test]
    fn identifies_elf_x86_64() {
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[18] = 62;
        let report = inspect(&bytes);
        assert_eq!(report.format, BinaryFormat::Elf);
        assert_eq!(report.architecture, Architecture::X86_64);
    }
}
