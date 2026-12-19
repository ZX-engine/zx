use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Architecture, BinaryFormat, BinaryFunction, MachineInstruction,
    metadata::{BinaryGlobal, BinaryMetadata},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallingConvention {
    X86_64SysV,
    X86_64Windows,
    AArch64Aapcs64,
    RiscV,
    Unknown,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AbstractMemoryLocation {
    Stack(i64),
    Global {
        address: u64,
        symbol: Option<String>,
    },
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineBasicBlock {
    pub id: usize,
    pub start_address: u64,
    pub end_address: u64,
    pub instruction_indices: Vec<usize>,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
    /// Direct branch target when recovered inside this function.
    pub branch_target_successor: Option<usize>,
    /// Fall-through block when the control transfer permits fall-through.
    pub fallthrough_successor: Option<usize>,
    pub unresolved_successor: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachinePhiInput {
    pub predecessor: usize,
    pub value: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachinePhi {
    pub block: usize,
    pub variable: String,
    pub output: String,
    pub inputs: Vec<MachinePhiInput>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineSsaOp {
    pub address: u64,
    pub defs: Vec<String>,
    pub uses: Vec<String>,
    pub flag_defs: Vec<String>,
    pub flag_uses: Vec<String>,
    pub memory_defs: Vec<String>,
    pub memory_uses: Vec<String>,
    pub memory_read: Option<AbstractMemoryLocation>,
    pub memory_write: Option<AbstractMemoryLocation>,
    pub direct_call: Option<String>,
    pub indirect_call: bool,
    pub recovered_targets: Vec<String>,
    pub tail_call: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineSsaFunction {
    pub name: String,
    pub address: u64,
    pub calling_convention: CallingConvention,
    pub blocks: Vec<MachineBasicBlock>,
    pub phis: Vec<MachinePhi>,
    pub operations: Vec<MachineSsaOp>,
    pub unresolved_indirect_calls: usize,
    pub assumptions: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct RawMachineFacts {
    defs: Vec<String>,
    uses: Vec<String>,
    flag_defs: Vec<String>,
    flag_uses: Vec<String>,
    memory_read: Option<AbstractMemoryLocation>,
    memory_write: Option<AbstractMemoryLocation>,
    direct_call: Option<String>,
    indirect_call: bool,
    recovered_targets: Vec<String>,
    tail_call: bool,
    target_assignment: Option<(String, String)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct BlockState {
    registers: BTreeMap<String, String>,
    memory: BTreeMap<String, String>,
    exact_targets: BTreeMap<String, String>,
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub(crate) fn build_machine_ssa(
    format: BinaryFormat,
    architecture: Architecture,
    function: &BinaryFunction,
    metadata: &BinaryMetadata,
) -> MachineSsaFunction {
    let calling_convention = calling_convention(format, architecture);
    let mut blocks = build_basic_blocks(function, architecture);
    populate_predecessors(&mut blocks);
    let addresses = function
        .instructions
        .iter()
        .map(|instruction| instruction.address)
        .collect::<BTreeSet<_>>();
    let raw = function
        .instructions
        .iter()
        .map(|instruction| {
            raw_machine_facts(
                instruction,
                architecture,
                calling_convention,
                &addresses,
                metadata,
            )
        })
        .collect::<Vec<_>>();

    let mut outgoing = vec![BlockState::default(); blocks.len()];
    let mut phis = Vec::new();
    let mut operations = vec![empty_ssa_op(); function.instructions.len()];
    let mut converged = false;

    for _ in 0..32 {
        let previous_outgoing = outgoing.clone();
        let mut next_phis = Vec::new();
        for block in &blocks {
            let (mut state, block_phis) = merge_predecessors(block, &previous_outgoing);
            next_phis.extend(block_phis);
            for &instruction_index in &block.instruction_indices {
                let instruction = &function.instructions[instruction_index];
                let facts = &raw[instruction_index];
                let operation = rename_operation(
                    instruction,
                    facts,
                    &mut state,
                    architecture,
                    calling_convention,
                );
                operations[instruction_index] = operation;
            }
            outgoing[block.id] = state;
        }
        phis = deduplicate_phis(next_phis);
        if outgoing == previous_outgoing {
            converged = true;
            break;
        }
    }

    let unresolved_indirect_calls = operations
        .iter()
        .filter(|operation| operation.indirect_call && operation.recovered_targets.is_empty())
        .count();
    let mut assumptions = Vec::new();
    if !converged {
        assumptions
            .push("machine SSA data-flow iteration reached the bounded 32-pass limit".into());
    }
    if blocks.iter().any(|block| block.unresolved_successor) {
        assumptions
            .push("one or more indirect/jump-table control-flow targets remain unresolved".into());
    }
    if operations.iter().any(|operation| {
        matches!(
            operation
                .memory_read
                .as_ref()
                .or(operation.memory_write.as_ref()),
            Some(AbstractMemoryLocation::Unknown)
        )
    }) {
        assumptions
            .push("unknown memory is conservatively joined with all observed memory state".into());
    }
    if unresolved_indirect_calls > 0 {
        assumptions.push(format!(
            "{unresolved_indirect_calls} indirect call(s) remain unresolved"
        ));
    }
    if matches!(
        architecture,
        Architecture::AArch64 | Architecture::RiscV32 | Architecture::RiscV64
    ) {
        assumptions.push(
            "non-x86 machine SSA is semantic foundation support and remains Partial until parity benchmarks pass"
                .into(),
        );
    }

    let mut ssa = MachineSsaFunction {
        name: function.name.clone(),
        address: function.address,
        calling_convention,
        blocks,
        phis,
        operations,
        unresolved_indirect_calls,
        assumptions,
    };
    enrich_with_metadata(&mut ssa, function, metadata);
    ssa
}

fn empty_ssa_op() -> MachineSsaOp {
    MachineSsaOp {
        address: 0,
        defs: Vec::new(),
        uses: Vec::new(),
        flag_defs: Vec::new(),
        flag_uses: Vec::new(),
        memory_defs: Vec::new(),
        memory_uses: Vec::new(),
        memory_read: None,
        memory_write: None,
        direct_call: None,
        indirect_call: false,
        recovered_targets: Vec::new(),
        tail_call: false,
    }
}

pub(crate) fn enrich_with_metadata(
    ssa: &mut MachineSsaFunction,
    function: &BinaryFunction,
    metadata: &BinaryMetadata,
) {
    let globals = metadata.globals.iter().collect::<Vec<_>>();
    let next_address = function
        .instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| {
            let end = function.instructions.get(index + 1).map_or_else(
                || instruction.address.saturating_add(16),
                |next| next.address,
            );
            (instruction.address, end)
        })
        .collect::<BTreeMap<_, _>>();

    for operation in &mut ssa.operations {
        operation.memory_read = operation
            .memory_read
            .take()
            .map(|memory| attach_global_symbol(memory, &globals));
        operation.memory_write = operation
            .memory_write
            .take()
            .map(|memory| attach_global_symbol(memory, &globals));

        let end = next_address
            .get(&operation.address)
            .copied()
            .unwrap_or_else(|| operation.address.saturating_add(16));
        let relocation_targets = metadata
            .relocations
            .iter()
            .filter(|relocation| relocation.offset >= operation.address && relocation.offset < end)
            .filter_map(|relocation| relocation.symbol.clone())
            .filter(|symbol| !symbol.is_empty())
            .collect::<BTreeSet<_>>();
        if relocation_targets.len() == 1 {
            let target = relocation_targets
                .iter()
                .next()
                .cloned()
                .unwrap_or_default();
            if operation.indirect_call && operation.recovered_targets.is_empty() {
                operation.recovered_targets = vec![target];
            } else if operation.direct_call.is_some() {
                operation.direct_call = Some(target.clone());
                operation.recovered_targets = vec![target];
            }
        }
    }
    ssa.unresolved_indirect_calls = ssa
        .operations
        .iter()
        .filter(|operation| operation.indirect_call && operation.recovered_targets.is_empty())
        .count();
}

fn attach_global_symbol(
    memory: AbstractMemoryLocation,
    globals: &[&BinaryGlobal],
) -> AbstractMemoryLocation {
    let AbstractMemoryLocation::Global { address, symbol } = memory else {
        return memory;
    };
    if symbol.is_some() {
        return AbstractMemoryLocation::Global { address, symbol };
    }
    let exact = globals
        .iter()
        .filter(|global| global.address == address && global.address != 0)
        .map(|global| global.name.clone())
        .collect::<BTreeSet<_>>();
    AbstractMemoryLocation::Global {
        address,
        symbol: (exact.len() == 1).then(|| exact.into_iter().next().unwrap_or_default()),
    }
}

fn calling_convention(format: BinaryFormat, architecture: Architecture) -> CallingConvention {
    match (format, architecture) {
        (BinaryFormat::Pe, Architecture::X86_64) => CallingConvention::X86_64Windows,
        (_, Architecture::X86_64) => CallingConvention::X86_64SysV,
        (_, Architecture::AArch64) => CallingConvention::AArch64Aapcs64,
        (_, Architecture::RiscV32 | Architecture::RiscV64) => CallingConvention::RiscV,
        _ => CallingConvention::Unknown,
    }
}

fn build_basic_blocks(
    function: &BinaryFunction,
    architecture: Architecture,
) -> Vec<MachineBasicBlock> {
    if function.instructions.is_empty() {
        return Vec::new();
    }
    let address_to_index = function
        .instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.address, index))
        .collect::<BTreeMap<_, _>>();
    let mut leaders = BTreeSet::from([0_usize]);
    for (index, instruction) in function.instructions.iter().enumerate() {
        if let Some(target) = branch_target_address(instruction)
            && let Some(&target_index) = address_to_index.get(&target)
        {
            leaders.insert(target_index);
        }
        if terminates_basic_block(instruction, architecture)
            && index + 1 < function.instructions.len()
        {
            leaders.insert(index + 1);
        }
    }
    let leaders = leaders.into_iter().collect::<Vec<_>>();
    let mut blocks = Vec::with_capacity(leaders.len());
    for (position, start) in leaders.iter().copied().enumerate() {
        let end = leaders
            .get(position + 1)
            .copied()
            .unwrap_or(function.instructions.len());
        let instruction_indices = (start..end).collect::<Vec<_>>();
        let start_address = function.instructions[start].address;
        let end_address = function.instructions[end - 1].address;
        blocks.push(MachineBasicBlock {
            id: position,
            start_address,
            end_address,
            instruction_indices,
            predecessors: Vec::new(),
            successors: Vec::new(),
            branch_target_successor: None,
            fallthrough_successor: None,
            unresolved_successor: false,
        });
    }
    let index_to_block = blocks
        .iter()
        .flat_map(|block| {
            block
                .instruction_indices
                .iter()
                .copied()
                .map(move |index| (index, block.id))
        })
        .collect::<BTreeMap<_, _>>();
    for block_index in 0..blocks.len() {
        let Some(last_index) = blocks[block_index].instruction_indices.last().copied() else {
            continue;
        };
        let instruction = &function.instructions[last_index];
        let branch_kind = branch_kind(instruction, architecture);
        if let Some(target) = branch_target_address(instruction) {
            if let Some(&target_index) = address_to_index.get(&target)
                && let Some(&target_block) = index_to_block.get(&target_index)
            {
                blocks[block_index].successors.push(target_block);
                blocks[block_index].branch_target_successor = Some(target_block);
            } else if !matches!(branch_kind, BranchKind::None | BranchKind::Call) {
                // A direct branch outside this function is a tail transfer, not a
                // successor in this function's CFG.
            }
        } else if matches!(branch_kind, BranchKind::UnconditionalIndirect) {
            blocks[block_index].unresolved_successor = true;
        }
        if should_fall_through(branch_kind)
            && let Some(next) = blocks.get(block_index + 1).map(|block| block.id)
        {
            blocks[block_index].successors.push(next);
            blocks[block_index].fallthrough_successor = Some(next);
        }
        blocks[block_index].successors.sort_unstable();
        blocks[block_index].successors.dedup();
    }
    blocks
}

fn populate_predecessors(blocks: &mut [MachineBasicBlock]) {
    let edges = blocks
        .iter()
        .flat_map(|block| {
            block
                .successors
                .iter()
                .copied()
                .map(move |successor| (block.id, successor))
        })
        .collect::<Vec<_>>();
    for (predecessor, successor) in edges {
        if let Some(block) = blocks.get_mut(successor) {
            block.predecessors.push(predecessor);
            block.predecessors.sort_unstable();
            block.predecessors.dedup();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BranchKind {
    None,
    Call,
    Conditional,
    UnconditionalDirect,
    UnconditionalIndirect,
    Return,
}

fn branch_kind(instruction: &MachineInstruction, architecture: Architecture) -> BranchKind {
    if instruction.is_return {
        return BranchKind::Return;
    }
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if is_call_instruction(&mnemonic, &instruction.operands, architecture) {
        return BranchKind::Call;
    }
    match architecture {
        Architecture::X86 | Architecture::X86_64 => {
            if matches!(mnemonic.as_str(), "jmp" | "jmpq") {
                if is_indirect_operand(&instruction.operands) {
                    BranchKind::UnconditionalIndirect
                } else {
                    BranchKind::UnconditionalDirect
                }
            } else if mnemonic.starts_with('j') || mnemonic.starts_with("loop") {
                BranchKind::Conditional
            } else {
                BranchKind::None
            }
        }
        Architecture::AArch64 | Architecture::Arm => {
            if matches!(mnemonic.as_str(), "br" | "bx") {
                BranchKind::UnconditionalIndirect
            } else if mnemonic == "b" {
                BranchKind::UnconditionalDirect
            } else if mnemonic.starts_with("b.")
                || matches!(mnemonic.as_str(), "cbz" | "cbnz" | "tbz" | "tbnz")
            {
                BranchKind::Conditional
            } else {
                BranchKind::None
            }
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            if matches!(mnemonic.as_str(), "jr" | "ret") {
                BranchKind::UnconditionalIndirect
            } else if mnemonic == "j"
                || (mnemonic == "jal" && !is_riscv_call_operands(&instruction.operands))
            {
                BranchKind::UnconditionalDirect
            } else if mnemonic.starts_with('b') {
                BranchKind::Conditional
            } else if mnemonic == "jalr" && !is_riscv_call_operands(&instruction.operands) {
                BranchKind::UnconditionalIndirect
            } else {
                BranchKind::None
            }
        }
        _ => {
            if instruction.is_branch {
                BranchKind::Conditional
            } else {
                BranchKind::None
            }
        }
    }
}

fn terminates_basic_block(instruction: &MachineInstruction, architecture: Architecture) -> bool {
    !matches!(
        branch_kind(instruction, architecture),
        BranchKind::None | BranchKind::Call
    )
}

fn should_fall_through(kind: BranchKind) -> bool {
    matches!(
        kind,
        BranchKind::None | BranchKind::Call | BranchKind::Conditional
    )
}

fn branch_target_address(instruction: &MachineInstruction) -> Option<u64> {
    if is_indirect_operand(&instruction.operands) {
        return None;
    }
    instruction
        .operands
        .split(|character: char| character.is_whitespace() || character == ',')
        .find_map(parse_address_token)
}

fn parse_address_token(token: &str) -> Option<u64> {
    let token = token
        .trim_matches(|character: char| {
            matches!(character, '#' | '$' | '*' | '[' | ']' | '(' | ')')
        })
        .trim_end_matches(':');
    let token = token.strip_prefix("0x").unwrap_or(token);
    if token.len() < 3 || !token.chars().all(|character| character.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(token, 16).ok()
}

fn raw_machine_facts(
    instruction: &MachineInstruction,
    architecture: Architecture,
    convention: CallingConvention,
    function_addresses: &BTreeSet<u64>,
    metadata: &BinaryMetadata,
) -> RawMachineFacts {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let operands = split_operands(&instruction.operands);
    let mut facts = RawMachineFacts::default();
    let call = is_call_instruction(&mnemonic, &instruction.operands, architecture);
    let branch = branch_kind(instruction, architecture);

    let register_operands = operands
        .iter()
        .map(|operand| registers_in_operand(operand, architecture))
        .collect::<Vec<_>>();

    match architecture {
        Architecture::X86 | Architecture::X86_64 => {
            x86_register_facts(
                &mnemonic,
                &operands,
                &register_operands,
                architecture,
                &mut facts,
            );
        }
        Architecture::AArch64 | Architecture::Arm => {
            aarch64_register_facts(&mnemonic, &operands, &register_operands, &mut facts);
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            riscv_register_facts(&mnemonic, &operands, &register_operands, &mut facts);
        }
        _ => {
            facts
                .uses
                .extend(register_operands.iter().flatten().cloned());
        }
    }

    let (memory_read, memory_write) = memory_accesses(&mnemonic, &operands, architecture);
    facts.memory_read = memory_read;
    facts.memory_write = memory_write;

    if call {
        facts.uses.extend(
            argument_registers(convention)
                .iter()
                .map(|value| (*value).into()),
        );
        facts.defs.extend(
            caller_clobbered_registers(convention)
                .iter()
                .map(|value| (*value).into()),
        );
        facts.direct_call = direct_target(&instruction.operands);
        facts.indirect_call = facts.direct_call.is_none();
        if facts.indirect_call
            && let Some(target) = annotated_symbol(&instruction.operands)
                .or_else(|| relocation_target(&instruction.operands, metadata))
        {
            facts.recovered_targets.push(target);
        }
    }

    if matches!(branch, BranchKind::UnconditionalDirect) {
        if let Some(target_address) = branch_target_address(instruction) {
            facts.tail_call = !function_addresses.contains(&target_address);
        } else if direct_target(&instruction.operands).is_some() {
            facts.tail_call = true;
        }
    }
    if matches!(branch, BranchKind::UnconditionalIndirect) {
        facts.tail_call = true;
    }

    facts.target_assignment =
        exact_target_assignment(&mnemonic, &operands, &register_operands, architecture);
    dedup(&mut facts.defs);
    dedup(&mut facts.uses);
    dedup(&mut facts.flag_defs);
    dedup(&mut facts.flag_uses);
    facts
}

fn x86_register_facts(
    mnemonic: &str,
    operands: &[String],
    registers: &[Vec<String>],
    architecture: Architecture,
    facts: &mut RawMachineFacts,
) {
    if writes_x86_flags(mnemonic) {
        facts.flag_defs.push("eflags".into());
    }
    if reads_x86_flags(mnemonic) {
        facts.flag_uses.push("eflags".into());
    }
    if mnemonic.starts_with('j') || mnemonic.starts_with("loop") {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if matches!(
        mnemonic,
        "cmp" | "cmpq" | "cmpl" | "cmpw" | "cmpb" | "test" | "testq" | "testl" | "testw" | "testb"
    ) {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if operands.is_empty() {
        return;
    }
    if mnemonic.starts_with("push") {
        facts.uses.extend(registers.iter().flatten().cloned());
        facts.uses.push(canonical_register("rsp", architecture));
        facts.defs.push(canonical_register("rsp", architecture));
        return;
    }
    if mnemonic.starts_with("pop") {
        facts.uses.push(canonical_register("rsp", architecture));
        facts.defs.push(canonical_register("rsp", architecture));
        if let Some(destination) = registers.last().and_then(|values| values.first()) {
            facts.defs.push(destination.clone());
            add_partial_dependency(destination, operands.last(), architecture, facts);
        }
        return;
    }
    if mnemonic.starts_with("set") {
        if let Some(destination) = registers.last().and_then(|values| values.first()) {
            facts.defs.push(destination.clone());
            add_partial_dependency(destination, operands.last(), architecture, facts);
        }
        return;
    }
    let Some(destination_registers) = registers.last() else {
        return;
    };
    let destination = destination_registers.first().cloned();
    let source_registers = registers
        .iter()
        .take(registers.len().saturating_sub(1))
        .flatten()
        .cloned();
    facts.uses.extend(source_registers);
    if let Some(destination) = destination {
        facts.defs.push(destination.clone());
        let write_only = mnemonic.starts_with("mov")
            || mnemonic.starts_with("lea")
            || mnemonic.starts_with("cmov");
        if !write_only {
            facts.uses.push(destination.clone());
        }
        add_partial_dependency(&destination, operands.last(), architecture, facts);
    } else {
        facts.uses.extend(destination_registers.iter().cloned());
    }
}

fn add_partial_dependency(
    canonical: &str,
    operand: Option<&String>,
    architecture: Architecture,
    facts: &mut RawMachineFacts,
) {
    let Some(operand) = operand else {
        return;
    };
    let raw = operand
        .trim()
        .trim_start_matches('%')
        .split(|character: char| !character.is_ascii_alphanumeric())
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if is_partial_register_write(&raw, architecture) {
        facts.uses.push(canonical.to_owned());
    }
}

fn aarch64_register_facts(
    mnemonic: &str,
    _operands: &[String],
    registers: &[Vec<String>],
    facts: &mut RawMachineFacts,
) {
    if writes_aarch64_flags(mnemonic) {
        facts.flag_defs.push("nzcv".into());
    }
    if reads_aarch64_flags(mnemonic) {
        facts.flag_uses.push("nzcv".into());
    }
    if mnemonic.starts_with('b') || matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz") {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if mnemonic.starts_with("str") || mnemonic.starts_with("stp") {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if mnemonic.starts_with("cmp") || mnemonic.starts_with("tst") {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if let Some(destination) = registers.first().and_then(|values| values.first()) {
        if destination != "xzr" {
            facts.defs.push(destination.clone());
        }
        facts
            .uses
            .extend(registers.iter().skip(1).flatten().cloned());
        if reads_destination(mnemonic) {
            facts.uses.push(destination.clone());
        }
    } else {
        facts.uses.extend(registers.iter().flatten().cloned());
    }
}

fn riscv_register_facts(
    mnemonic: &str,
    _operands: &[String],
    registers: &[Vec<String>],
    facts: &mut RawMachineFacts,
) {
    if mnemonic.starts_with('b') || matches!(mnemonic, "j" | "jr" | "ret") {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if matches!(mnemonic, "sb" | "sh" | "sw" | "sd" | "fsw" | "fsd") {
        facts.uses.extend(registers.iter().flatten().cloned());
        return;
    }
    if let Some(destination) = registers.first().and_then(|values| values.first()) {
        if destination != "x0" {
            facts.defs.push(destination.clone());
        }
        facts
            .uses
            .extend(registers.iter().skip(1).flatten().cloned());
    } else {
        facts.uses.extend(registers.iter().flatten().cloned());
    }
}

fn memory_accesses(
    mnemonic: &str,
    operands: &[String],
    architecture: Architecture,
) -> (
    Option<AbstractMemoryLocation>,
    Option<AbstractMemoryLocation>,
) {
    let memory_operands = operands
        .iter()
        .filter(|operand| looks_like_memory_operand(operand, architecture))
        .collect::<Vec<_>>();
    if memory_operands.is_empty() {
        return (None, None);
    }
    let lower = mnemonic.to_ascii_lowercase();
    match architecture {
        Architecture::X86 | Architecture::X86_64 => {
            if lower.starts_with("lea") {
                return (None, None);
            }
            if lower.starts_with("push") {
                return (None, Some(AbstractMemoryLocation::Stack(0)));
            }
            if lower.starts_with("pop") || lower.starts_with("call") || lower.starts_with("jmp") {
                return (
                    Some(memory_location(memory_operands[0], architecture)),
                    None,
                );
            }
            let first_is_memory = operands
                .first()
                .is_some_and(|operand| looks_like_memory_operand(operand, architecture));
            let last_is_memory = operands
                .last()
                .is_some_and(|operand| looks_like_memory_operand(operand, architecture));
            let read = first_is_memory
                .then(|| memory_location(operands.first().expect("checked first"), architecture));
            let write = last_is_memory
                .then(|| memory_location(operands.last().expect("checked last"), architecture));
            (read, write)
        }
        Architecture::AArch64 | Architecture::Arm => {
            let location = memory_location(memory_operands[0], architecture);
            if lower.starts_with("ld") {
                (Some(location), None)
            } else if lower.starts_with("st") {
                (None, Some(location))
            } else {
                (Some(location.clone()), Some(location))
            }
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            let location = memory_location(memory_operands[0], architecture);
            if lower.starts_with('l') {
                (Some(location), None)
            } else if lower.starts_with('s') {
                (None, Some(location))
            } else {
                (Some(location.clone()), Some(location))
            }
        }
        _ => (
            Some(AbstractMemoryLocation::Unknown),
            Some(AbstractMemoryLocation::Unknown),
        ),
    }
}

fn memory_location(operand: &str, architecture: Architecture) -> AbstractMemoryLocation {
    let lower = operand.to_ascii_lowercase();
    let is_stack = match architecture {
        Architecture::X86 | Architecture::X86_64 => ["%rsp", "%rbp", "rsp", "rbp"]
            .iter()
            .any(|register| lower.contains(register)),
        Architecture::AArch64 | Architecture::Arm => ["sp", "fp", "x29"]
            .iter()
            .any(|register| lower.contains(register)),
        Architecture::RiscV32 | Architecture::RiscV64 => ["sp", "fp", "s0", "x2", "x8"]
            .iter()
            .any(|register| lower.contains(register)),
        _ => false,
    };
    if is_stack {
        return AbstractMemoryLocation::Stack(parse_displacement(&lower).unwrap_or(0));
    }
    if let Some(address) =
        parse_comment_address(&lower).or_else(|| parse_absolute_memory_address(&lower))
    {
        return AbstractMemoryLocation::Global {
            address,
            symbol: None,
        };
    }
    AbstractMemoryLocation::Unknown
}

fn parse_displacement(operand: &str) -> Option<i64> {
    let prefix = operand
        .split(['(', '['])
        .next()
        .unwrap_or_default()
        .trim()
        .trim_start_matches('#');
    if prefix.is_empty() {
        return Some(0);
    }
    parse_signed_integer(prefix)
}

fn parse_signed_integer(text: &str) -> Option<i64> {
    let text = text.trim();
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    let radix = if text.contains("0x") { 16 } else { 10 };
    let value = i64::from_str_radix(digits, radix).ok()?;
    Some(if negative {
        value.saturating_neg()
    } else {
        value
    })
}

fn parse_comment_address(operand: &str) -> Option<u64> {
    let comment = operand.split_once('#')?.1.trim();
    comment.split_whitespace().find_map(parse_address_token)
}

fn parse_absolute_memory_address(operand: &str) -> Option<u64> {
    if operand.contains('%') || operand.contains("rip") || operand.contains("pc") {
        return None;
    }
    operand.split_whitespace().find_map(parse_address_token)
}

fn looks_like_memory_operand(operand: &str, architecture: Architecture) -> bool {
    match architecture {
        Architecture::X86
        | Architecture::X86_64
        | Architecture::RiscV32
        | Architecture::RiscV64 => operand.contains('(') || operand.contains('['),
        Architecture::AArch64 | Architecture::Arm => operand.contains('['),
        _ => operand.contains('[') || operand.contains('('),
    }
}

fn rename_operation(
    instruction: &MachineInstruction,
    facts: &RawMachineFacts,
    state: &mut BlockState,
    architecture: Architecture,
    convention: CallingConvention,
) -> MachineSsaOp {
    let mut uses = facts
        .uses
        .iter()
        .map(|register| current_register_value(state, register))
        .collect::<Vec<_>>();
    let flag_uses = facts
        .flag_uses
        .iter()
        .map(|flag| current_register_value(state, flag))
        .collect::<Vec<_>>();
    let mut memory_uses = memory_uses_for(state, facts.memory_read.as_ref());
    if facts.memory_write.is_some() {
        memory_uses.extend(memory_uses_for(state, facts.memory_write.as_ref()));
    }
    dedup(&mut uses);
    dedup(&mut memory_uses);

    let mut recovered_targets = facts.recovered_targets.clone();
    if facts.indirect_call {
        for register in registers_in_operand(&instruction.operands, architecture) {
            if let Some(target) = state.exact_targets.get(&register) {
                recovered_targets.push(target.clone());
            }
        }
        recovered_targets.sort();
        recovered_targets.dedup();
    }

    let mut defs = Vec::new();
    for register in &facts.defs {
        let version = versioned(register, instruction.address);
        state.registers.insert(register.clone(), version.clone());
        defs.push(version);
        if caller_clobbered_registers(convention).contains(&register.as_str()) {
            state.exact_targets.remove(register);
        }
    }
    let mut flag_defs = Vec::new();
    for flag in &facts.flag_defs {
        let version = versioned(flag, instruction.address);
        state.registers.insert(flag.clone(), version.clone());
        flag_defs.push(version);
    }
    let memory_defs = memory_defs_for(state, facts.memory_write.as_ref(), instruction.address);

    if let Some((register, target)) = &facts.target_assignment {
        state.exact_targets.insert(register.clone(), target.clone());
    } else {
        for register in &facts.defs {
            state.exact_targets.remove(register);
        }
    }

    MachineSsaOp {
        address: instruction.address,
        defs,
        uses,
        flag_defs,
        flag_uses,
        memory_defs,
        memory_uses,
        memory_read: facts.memory_read.clone(),
        memory_write: facts.memory_write.clone(),
        direct_call: facts.direct_call.clone(),
        indirect_call: facts.indirect_call,
        recovered_targets,
        tail_call: facts.tail_call,
    }
}

fn current_register_value(state: &BlockState, register: &str) -> String {
    state
        .registers
        .get(register)
        .cloned()
        .unwrap_or_else(|| format!("{register}@entry"))
}

fn memory_uses_for(state: &BlockState, location: Option<&AbstractMemoryLocation>) -> Vec<String> {
    let Some(location) = location else {
        return Vec::new();
    };
    if matches!(location, AbstractMemoryLocation::Unknown) {
        let mut values = state.memory.values().cloned().collect::<Vec<_>>();
        if values.is_empty() {
            values.push("mem:*@entry".into());
        }
        dedup(&mut values);
        return values;
    }
    let key = memory_key(location);
    let mut values = vec![
        state
            .memory
            .get(&key)
            .cloned()
            .unwrap_or_else(|| format!("{key}@entry")),
    ];
    if let Some(unknown) = state.memory.get("mem:*") {
        values.push(unknown.clone());
    }
    values
}

fn memory_defs_for(
    state: &mut BlockState,
    location: Option<&AbstractMemoryLocation>,
    address: u64,
) -> Vec<String> {
    let Some(location) = location else {
        return Vec::new();
    };
    if matches!(location, AbstractMemoryLocation::Unknown) {
        let mut keys = state.memory.keys().cloned().collect::<Vec<_>>();
        keys.push("mem:*".into());
        keys.sort();
        keys.dedup();
        let mut defs = Vec::with_capacity(keys.len());
        for key in keys {
            let value = versioned_memory(&key, address);
            state.memory.insert(key, value.clone());
            defs.push(value);
        }
        return defs;
    }
    let key = memory_key(location);
    let value = versioned_memory(&key, address);
    state.memory.insert(key, value.clone());
    vec![value]
}

#[allow(clippy::too_many_lines)]
fn merge_predecessors(
    block: &MachineBasicBlock,
    outgoing: &[BlockState],
) -> (BlockState, Vec<MachinePhi>) {
    if block.predecessors.is_empty() {
        return (BlockState::default(), Vec::new());
    }
    let mut state = BlockState::default();
    let mut phis = Vec::new();
    let register_keys = block
        .predecessors
        .iter()
        .filter_map(|predecessor| outgoing.get(*predecessor))
        .flat_map(|state| state.registers.keys().cloned())
        .collect::<BTreeSet<_>>();
    for variable in register_keys {
        let inputs = block
            .predecessors
            .iter()
            .map(|predecessor| MachinePhiInput {
                predecessor: *predecessor,
                value: outgoing
                    .get(*predecessor)
                    .and_then(|state| state.registers.get(&variable))
                    .cloned()
                    .unwrap_or_else(|| format!("{variable}@entry")),
            })
            .collect::<Vec<_>>();
        let values = inputs
            .iter()
            .map(|input| input.value.as_str())
            .collect::<BTreeSet<_>>();
        if values.len() > 1 {
            let output = format!("{variable}@phi_b{}", block.id);
            state.registers.insert(variable.clone(), output.clone());
            phis.push(MachinePhi {
                block: block.id,
                variable,
                output,
                inputs,
            });
        } else if let Some(value) = inputs.first().map(|input| input.value.clone()) {
            state.registers.insert(variable, value);
        }
    }
    let memory_keys = block
        .predecessors
        .iter()
        .filter_map(|predecessor| outgoing.get(*predecessor))
        .flat_map(|state| state.memory.keys().cloned())
        .collect::<BTreeSet<_>>();
    for variable in memory_keys {
        let inputs = block
            .predecessors
            .iter()
            .map(|predecessor| MachinePhiInput {
                predecessor: *predecessor,
                value: outgoing
                    .get(*predecessor)
                    .and_then(|state| state.memory.get(&variable))
                    .cloned()
                    .unwrap_or_else(|| format!("{variable}@entry")),
            })
            .collect::<Vec<_>>();
        let values = inputs
            .iter()
            .map(|input| input.value.as_str())
            .collect::<BTreeSet<_>>();
        if values.len() > 1 {
            let output = format!("{variable}@phi_b{}", block.id);
            state.memory.insert(variable.clone(), output.clone());
            phis.push(MachinePhi {
                block: block.id,
                variable,
                output,
                inputs,
            });
        } else if let Some(value) = inputs.first().map(|input| input.value.clone()) {
            state.memory.insert(variable, value);
        }
    }

    let target_keys = block
        .predecessors
        .iter()
        .filter_map(|predecessor| outgoing.get(*predecessor))
        .flat_map(|state| state.exact_targets.keys().cloned())
        .collect::<BTreeSet<_>>();
    for register in target_keys {
        let values = block
            .predecessors
            .iter()
            .map(|predecessor| {
                outgoing
                    .get(*predecessor)
                    .and_then(|state| state.exact_targets.get(&register))
            })
            .collect::<Vec<_>>();
        let first = values.first().and_then(|value| *value);
        if values.iter().all(|value| *value == first)
            && let Some(target) = first
        {
            state.exact_targets.insert(register, target.clone());
        }
    }
    (state, phis)
}

fn deduplicate_phis(phis: Vec<MachinePhi>) -> Vec<MachinePhi> {
    let mut unique = BTreeMap::new();
    for phi in phis {
        unique.insert((phi.block, phi.variable.clone()), phi);
    }
    unique.into_values().collect()
}

fn memory_key(location: &AbstractMemoryLocation) -> String {
    match location {
        AbstractMemoryLocation::Stack(offset) => format!("mem:stack:{offset:+}"),
        AbstractMemoryLocation::Global { address, symbol } => symbol.as_ref().map_or_else(
            || format!("mem:global:{address:#x}"),
            |symbol| format!("mem:global:{address:#x}:{symbol}"),
        ),
        AbstractMemoryLocation::Unknown => "mem:*".into(),
    }
}

fn versioned(variable: &str, address: u64) -> String {
    format!("{variable}@{address:x}")
}

fn versioned_memory(variable: &str, address: u64) -> String {
    format!("{variable}@{address:x}")
}

fn direct_target(operands: &str) -> Option<String> {
    if is_indirect_operand(operands) {
        return None;
    }
    if let Some(open) = operands.find('<')
        && let Some(close) = operands[open + 1..].find('>')
    {
        let symbol = &operands[open + 1..open + 1 + close];
        if !symbol.is_empty() {
            return Some(symbol.to_owned());
        }
    }
    operands
        .split(|character: char| character.is_whitespace() || character == ',')
        .find_map(parse_address_token)
        .map(|address| format!("0x{address:x}"))
}

fn exact_target_assignment(
    mnemonic: &str,
    operands: &[String],
    registers: &[Vec<String>],
    architecture: Architecture,
) -> Option<(String, String)> {
    match architecture {
        Architecture::X86 | Architecture::X86_64 => {
            if !(mnemonic.starts_with("lea") || mnemonic.starts_with("mov")) {
                return None;
            }
            let destination = registers.last()?.first()?.clone();
            let source = operands.first()?;
            let annotated = operands
                .iter()
                .filter_map(|operand| annotated_symbol(operand))
                .collect::<BTreeSet<_>>();
            let target = if annotated.len() == 1 {
                annotated.into_iter().next()
            } else {
                direct_target(source)
            }?;
            Some((destination, target))
        }
        Architecture::AArch64 => {
            if !matches!(mnemonic, "adr" | "adrp" | "mov") {
                return None;
            }
            let destination = registers.first()?.first()?.clone();
            let source = operands.get(1)?;
            direct_target(source).map(|target| (destination, target))
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            if !matches!(mnemonic, "la" | "li" | "auipc") {
                return None;
            }
            let destination = registers.first()?.first()?.clone();
            let source = operands.get(1)?;
            direct_target(source).map(|target| (destination, target))
        }
        _ => None,
    }
}

fn annotated_symbol(operands: &str) -> Option<String> {
    let open = operands.find('<')?;
    let close = operands[open + 1..].find('>')?;
    let symbol = operands[open + 1..open + 1 + close]
        .split('@')
        .next()
        .unwrap_or_default()
        .trim();
    (!symbol.is_empty()).then(|| symbol.to_owned())
}

fn relocation_target(operands: &str, metadata: &BinaryMetadata) -> Option<String> {
    let addresses = operands
        .split(|character: char| {
            character.is_whitespace()
                || matches!(character, ',' | '#' | '[' | ']' | '(' | ')' | '+' | '-')
        })
        .filter_map(parse_address_token)
        .collect::<BTreeSet<_>>();
    metadata
        .relocations
        .iter()
        .find(|relocation| addresses.contains(&relocation.offset))
        .and_then(|relocation| relocation.symbol.clone())
}

fn is_indirect_operand(operands: &str) -> bool {
    let trimmed = operands.trim();
    trimmed.starts_with('*')
        || trimmed.starts_with('%')
        || trimmed.starts_with('[')
        || (trimmed.contains('(') && !trimmed.contains('<'))
        || trimmed
            .split_whitespace()
            .next()
            .is_some_and(is_register_name)
}

fn is_call_instruction(mnemonic: &str, operands: &str, architecture: Architecture) -> bool {
    match architecture {
        Architecture::AArch64 | Architecture::Arm => matches!(mnemonic, "bl" | "blr"),
        Architecture::RiscV32 | Architecture::RiscV64 => {
            mnemonic == "call"
                || ((mnemonic == "jal" || mnemonic == "jalr") && is_riscv_call_operands(operands))
        }
        _ => mnemonic.starts_with("call"),
    }
}

fn is_riscv_call_operands(operands: &str) -> bool {
    let operands = split_operands(operands);
    if operands.len() <= 1 {
        return true;
    }
    matches!(operands[0].as_str(), "ra" | "x1")
}

fn split_operands(operands: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut depth = 0_u32;
    for character in operands.chars() {
        match character {
            '[' | '(' => {
                depth = depth.saturating_add(1);
                current.push(character);
            }
            ']' | ')' => {
                depth = depth.saturating_sub(1);
                current.push(character);
            }
            ',' if depth == 0 => {
                let item = current.trim();
                if !item.is_empty() {
                    result.push(item.to_owned());
                }
                current.clear();
            }
            _ => current.push(character),
        }
    }
    let item = current.trim();
    if !item.is_empty() {
        result.push(item.to_owned());
    }
    result
}

fn registers_in_operand(operand: &str, architecture: Architecture) -> Vec<String> {
    let mut registers = operand
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '%')
        .filter_map(|token| canonical_register_if_valid(token, architecture))
        .collect::<Vec<_>>();
    dedup(&mut registers);
    registers
}

fn canonical_register_if_valid(token: &str, architecture: Architecture) -> Option<String> {
    let token = token.trim_start_matches('%').to_ascii_lowercase();
    if !is_register_for_architecture(&token, architecture) {
        return None;
    }
    Some(canonical_register(&token, architecture))
}

fn canonical_register(token: &str, architecture: Architecture) -> String {
    let token = token.trim_start_matches('%').to_ascii_lowercase();
    match architecture {
        Architecture::X86_64 => canonical_x86_64(&token),
        Architecture::X86 => canonical_x86_32(&token),
        Architecture::AArch64 => {
            if let Some(index) = token.strip_prefix('w')
                && index.chars().all(|character| character.is_ascii_digit())
            {
                return format!("x{index}");
            }
            match token.as_str() {
                "fp" => "x29".into(),
                "lr" => "x30".into(),
                "wzr" => "xzr".into(),
                _ => token,
            }
        }
        Architecture::RiscV32 | Architecture::RiscV64 => canonical_riscv(&token),
        _ => token,
    }
}

fn canonical_x86_64(token: &str) -> String {
    match token {
        "eax" | "ax" | "al" | "ah" => "rax".into(),
        "ebx" | "bx" | "bl" | "bh" => "rbx".into(),
        "ecx" | "cx" | "cl" | "ch" => "rcx".into(),
        "edx" | "dx" | "dl" | "dh" => "rdx".into(),
        "esi" | "si" | "sil" => "rsi".into(),
        "edi" | "di" | "dil" => "rdi".into(),
        "esp" | "sp" | "spl" => "rsp".into(),
        "ebp" | "bp" | "bpl" => "rbp".into(),
        "eip" | "ip" => "rip".into(),
        _ if token.starts_with('r') && token.ends_with('d') => token.trim_end_matches('d').into(),
        _ if token.starts_with('r') && token.ends_with('w') => token.trim_end_matches('w').into(),
        _ if token.starts_with('r') && token.ends_with('b') => token.trim_end_matches('b').into(),
        _ => token.into(),
    }
}

fn canonical_x86_32(token: &str) -> String {
    match token {
        "ax" | "al" | "ah" => "eax".into(),
        "bx" | "bl" | "bh" => "ebx".into(),
        "cx" | "cl" | "ch" => "ecx".into(),
        "dx" | "dl" | "dh" => "edx".into(),
        "si" => "esi".into(),
        "di" => "edi".into(),
        "sp" => "esp".into(),
        "bp" => "ebp".into(),
        "ip" => "eip".into(),
        _ => token.into(),
    }
}

fn canonical_riscv(token: &str) -> String {
    match token {
        "zero" => "x0".into(),
        "ra" => "x1".into(),
        "sp" => "x2".into(),
        "gp" => "x3".into(),
        "tp" => "x4".into(),
        "t0" => "x5".into(),
        "t1" => "x6".into(),
        "t2" => "x7".into(),
        "fp" | "s0" => "x8".into(),
        "s1" => "x9".into(),
        "a0" => "x10".into(),
        "a1" => "x11".into(),
        "a2" => "x12".into(),
        "a3" => "x13".into(),
        "a4" => "x14".into(),
        "a5" => "x15".into(),
        "a6" => "x16".into(),
        "a7" => "x17".into(),
        _ => token.into(),
    }
}

fn is_register_for_architecture(token: &str, architecture: Architecture) -> bool {
    match architecture {
        Architecture::X86 | Architecture::X86_64 => is_x86_register(token),
        Architecture::AArch64 | Architecture::Arm => is_aarch64_register(token),
        Architecture::RiscV32 | Architecture::RiscV64 => is_riscv_register(token),
        _ => is_register_name(token),
    }
}

fn is_register_name(token: &str) -> bool {
    let token = token.trim_start_matches('%').to_ascii_lowercase();
    is_x86_register(&token) || is_aarch64_register(&token) || is_riscv_register(&token)
}

fn is_x86_register(token: &str) -> bool {
    matches!(
        token,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rsp"
            | "rbp"
            | "rip"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "esp"
            | "ebp"
            | "eip"
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "sp"
            | "bp"
            | "ip"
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
            | "spl"
            | "bpl"
    ) || token.strip_prefix('r').is_some_and(|suffix| {
        let suffix = suffix.trim_end_matches(['d', 'w', 'b']);
        suffix
            .parse::<u8>()
            .is_ok_and(|index| (8..=15).contains(&index))
    })
}

fn is_aarch64_register(token: &str) -> bool {
    matches!(token, "sp" | "fp" | "lr" | "pc" | "xzr" | "wzr")
        || token
            .strip_prefix(['x', 'w', 'v'])
            .is_some_and(|suffix| suffix.parse::<u8>().is_ok_and(|index| index <= 31))
}

fn is_riscv_register(token: &str) -> bool {
    matches!(
        token,
        "zero"
            | "ra"
            | "sp"
            | "gp"
            | "tp"
            | "fp"
            | "s0"
            | "s1"
            | "a0"
            | "a1"
            | "a2"
            | "a3"
            | "a4"
            | "a5"
            | "a6"
            | "a7"
            | "t0"
            | "t1"
            | "t2"
    ) || token
        .strip_prefix('x')
        .is_some_and(|suffix| suffix.parse::<u8>().is_ok_and(|index| index <= 31))
}

fn is_partial_register_write(raw: &str, architecture: Architecture) -> bool {
    match architecture {
        Architecture::X86_64 => {
            !raw.starts_with('e')
                && !matches!(
                    raw,
                    "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rsp" | "rbp" | "rip"
                )
                && !raw.starts_with("r8")
                && !raw.starts_with("r9")
                && !raw.starts_with("r10")
                && !raw.starts_with("r11")
                && !raw.starts_with("r12")
                && !raw.starts_with("r13")
                && !raw.starts_with("r14")
                && !raw.starts_with("r15")
        }
        Architecture::X86 => matches!(
            raw,
            "ax" | "bx"
                | "cx"
                | "dx"
                | "si"
                | "di"
                | "sp"
                | "bp"
                | "al"
                | "ah"
                | "bl"
                | "bh"
                | "cl"
                | "ch"
                | "dl"
                | "dh"
        ),
        _ => false,
    }
}

fn writes_x86_flags(mnemonic: &str) -> bool {
    mnemonic.starts_with("cmp")
        || mnemonic.starts_with("test")
        || mnemonic.starts_with("add")
        || mnemonic.starts_with("sub")
        || mnemonic.starts_with("and")
        || mnemonic.starts_with("or")
        || mnemonic.starts_with("xor")
        || mnemonic.starts_with("inc")
        || mnemonic.starts_with("dec")
        || mnemonic.starts_with("shl")
        || mnemonic.starts_with("shr")
        || mnemonic.starts_with("sar")
}

fn reads_x86_flags(mnemonic: &str) -> bool {
    (mnemonic.starts_with('j') && !matches!(mnemonic, "jmp" | "jmpq"))
        || mnemonic.starts_with("cmov")
        || mnemonic.starts_with("set")
}

fn writes_aarch64_flags(mnemonic: &str) -> bool {
    matches!(mnemonic, "cmp" | "cmn" | "tst") || mnemonic.ends_with('s')
}

fn reads_aarch64_flags(mnemonic: &str) -> bool {
    mnemonic.starts_with("b.") || mnemonic.starts_with("csel") || mnemonic.starts_with("cs")
}

fn reads_destination(mnemonic: &str) -> bool {
    mnemonic.starts_with("add")
        || mnemonic.starts_with("sub")
        || mnemonic.starts_with("and")
        || mnemonic.starts_with("orr")
        || mnemonic.starts_with("eor")
}

fn argument_registers(convention: CallingConvention) -> &'static [&'static str] {
    match convention {
        CallingConvention::X86_64SysV => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        CallingConvention::X86_64Windows => &["rcx", "rdx", "r8", "r9"],
        CallingConvention::AArch64Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        CallingConvention::RiscV => &["x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"],
        CallingConvention::Unknown => &[],
    }
}

fn caller_clobbered_registers(convention: CallingConvention) -> &'static [&'static str] {
    match convention {
        CallingConvention::X86_64SysV => {
            &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
        }
        CallingConvention::X86_64Windows => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        CallingConvention::AArch64Aapcs64 => &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18",
        ],
        CallingConvention::RiscV => &[
            "x1", "x5", "x6", "x7", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x28",
            "x29", "x30", "x31",
        ],
        CallingConvention::Unknown => &[],
    }
}

fn dedup(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instruction(address: u64, mnemonic: &str, operands: &str) -> MachineInstruction {
        MachineInstruction {
            address,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            is_call: mnemonic.starts_with("call"),
            is_branch: mnemonic.starts_with('j') || mnemonic.starts_with('b'),
            is_return: mnemonic == "ret",
        }
    }

    #[test]
    fn x86_64_ssa_inserts_phi_at_cfg_merge() {
        let function = BinaryFunction {
            name: "demo".into(),
            address: 0x1000,
            instructions: vec![
                instruction(0x1000, "cmp", "$0, %edi"),
                instruction(0x1003, "je", "0x100c <demo+0xc>"),
                instruction(0x1005, "mov", "$1, %eax"),
                instruction(0x100a, "jmp", "0x1011 <demo+0x11>"),
                instruction(0x100c, "mov", "$2, %eax"),
                instruction(0x1011, "add", "$1, %eax"),
                instruction(0x1014, "ret", ""),
            ],
        };
        let ssa = build_machine_ssa(
            BinaryFormat::Elf,
            Architecture::X86_64,
            &function,
            &BinaryMetadata::default(),
        );
        assert_eq!(ssa.calling_convention, CallingConvention::X86_64SysV);
        assert!(ssa.phis.iter().any(|phi| phi.variable == "rax"));
        assert_eq!(ssa.blocks.len(), 4);
    }

    #[test]
    fn win64_uses_windows_calling_convention() {
        let function = BinaryFunction {
            name: "demo".into(),
            address: 0x1000,
            instructions: vec![instruction(0x1000, "call", "0x2000 <target>")],
        };
        let ssa = build_machine_ssa(
            BinaryFormat::Pe,
            Architecture::X86_64,
            &function,
            &BinaryMetadata::default(),
        );
        assert_eq!(ssa.calling_convention, CallingConvention::X86_64Windows);
        assert!(
            ssa.operations[0]
                .uses
                .iter()
                .any(|value| value.starts_with("rcx@"))
        );
    }

    #[test]
    fn unresolved_indirect_call_is_not_guessed() {
        let function = BinaryFunction {
            name: "demo".into(),
            address: 0x1000,
            instructions: vec![instruction(0x1000, "callq", "*%rax")],
        };
        let ssa = build_machine_ssa(
            BinaryFormat::Elf,
            Architecture::X86_64,
            &function,
            &BinaryMetadata::default(),
        );
        assert!(ssa.operations[0].direct_call.is_none());
        assert!(ssa.operations[0].recovered_targets.is_empty());
        assert_eq!(ssa.unresolved_indirect_calls, 1);
    }

    #[test]
    fn exact_function_pointer_assignment_can_recover_target() {
        let function = BinaryFunction {
            name: "demo".into(),
            address: 0x1000,
            instructions: vec![
                instruction(0x1000, "lea", "0xff9(%rip), %rax # 0x2000 <target>"),
                instruction(0x1007, "callq", "*%rax"),
            ],
        };
        let ssa = build_machine_ssa(
            BinaryFormat::Elf,
            Architecture::X86_64,
            &function,
            &BinaryMetadata::default(),
        );
        assert_eq!(ssa.operations[1].recovered_targets, vec!["target"]);
    }

    #[test]
    fn unknown_memory_write_is_conservative() {
        let function = BinaryFunction {
            name: "demo".into(),
            address: 0x1000,
            instructions: vec![
                instruction(0x1000, "mov", "%eax, -0x8(%rbp)"),
                instruction(0x1003, "mov", "%ecx, (%rax)"),
                instruction(0x1005, "mov", "-0x8(%rbp), %edx"),
            ],
        };
        let ssa = build_machine_ssa(
            BinaryFormat::Elf,
            Architecture::X86_64,
            &function,
            &BinaryMetadata::default(),
        );
        assert!(
            ssa.operations[1]
                .memory_defs
                .iter()
                .any(|value| value.starts_with("mem:*@"))
        );
        assert!(ssa.operations[2].memory_uses.len() >= 2);
    }

    #[test]
    fn architecture_conventions_are_explicit() {
        let function = BinaryFunction {
            name: "demo".into(),
            address: 0,
            instructions: vec![instruction(0, "ret", "")],
        };
        assert_eq!(
            build_machine_ssa(
                BinaryFormat::Elf,
                Architecture::AArch64,
                &function,
                &BinaryMetadata::default()
            )
            .calling_convention,
            CallingConvention::AArch64Aapcs64
        );
        assert_eq!(
            build_machine_ssa(
                BinaryFormat::Elf,
                Architecture::RiscV64,
                &function,
                &BinaryMetadata::default()
            )
            .calling_convention,
            CallingConvention::RiscV
        );
    }
}
