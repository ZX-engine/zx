use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{BinaryFormat, BinaryFunction, tooling};

const TOOL_TIMEOUT: Duration = Duration::from_secs(8);
const DEBUG_BATCH: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryRelocation {
    pub offset: u64,
    pub relocation_type: String,
    pub symbol: Option<String>,
    pub addend: Option<i64>,
    pub evidence_source: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryGlobal {
    pub address: u64,
    pub size: Option<u64>,
    pub name: String,
    pub kind: String,
    pub evidence_source: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DebugArtifactKind {
    Pdb,
    Dwarf,
    CodeView,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct DebugArtifact<'a> {
    pub kind: DebugArtifactKind,
    pub name: Option<&'a str>,
    pub bytes: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DebugArtifactReference {
    pub kind: DebugArtifactKind,
    pub name: Option<String>,
    pub identifier: Option<String>,
    pub evidence_source: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DebugSourceLocation {
    pub address: u64,
    pub function: Option<String>,
    pub source_file: Option<PathBuf>,
    pub line: Option<u64>,
    pub column: Option<u64>,
    pub inlined: bool,
    pub evidence_source: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceBinaryCorrelation {
    pub source_symbol: String,
    pub source_file: Option<PathBuf>,
    pub line: Option<u64>,
    pub column: Option<u64>,
    pub binary_function: String,
    pub start_address: u64,
    pub end_address: u64,
    pub confidence: String,
    pub evidence_source: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BinaryMetadata {
    pub relocations: Vec<BinaryRelocation>,
    pub globals: Vec<BinaryGlobal>,
    pub debug_artifacts: Vec<DebugArtifactReference>,
    pub debug_locations: Vec<DebugSourceLocation>,
    pub correlations: Vec<SourceBinaryCorrelation>,
    pub imports: Vec<String>,
    pub assumptions: Vec<String>,
}

pub(crate) fn collect_metadata(
    binary_path: &Path,
    bytes: &[u8],
    format: BinaryFormat,
    functions: &[BinaryFunction],
    debug_artifacts: &[DebugArtifact<'_>],
) -> BinaryMetadata {
    let mut metadata = BinaryMetadata::default();
    match format {
        BinaryFormat::Elf => collect_elf(binary_path, functions, &mut metadata),
        BinaryFormat::Pe => collect_pe(binary_path, bytes, debug_artifacts, &mut metadata),
        BinaryFormat::MachO => collect_macho(binary_path, functions, &mut metadata),
        _ => {}
    }
    collect_globals(binary_path, &mut metadata);
    if matches!(format, BinaryFormat::Elf | BinaryFormat::MachO) {
        collect_addr2line(binary_path, functions, &mut metadata);
    }
    correlate(functions, &mut metadata);
    metadata
        .relocations
        .sort_by_key(|relocation| relocation.offset);
    metadata.globals.sort_by_key(|global| global.address);
    metadata
        .debug_locations
        .sort_by_key(|location| location.address);
    metadata.imports.sort();
    metadata.imports.dedup();
    metadata.assumptions.sort();
    metadata.assumptions.dedup();
    metadata
}

fn collect_elf(binary_path: &Path, functions: &[BinaryFunction], metadata: &mut BinaryMetadata) {
    let Some(readelf) = tooling::resolve_tool("readelf") else {
        metadata
            .assumptions
            .push("ELF relocation extraction unavailable: readelf not found".into());
        return;
    };
    let args = vec![OsString::from("-rW"), binary_path.as_os_str().to_owned()];
    let Some(output) = tooling::run_bounded(&readelf, &args, TOOL_TIMEOUT) else {
        metadata
            .assumptions
            .push("ELF relocation extraction could not be started".into());
        return;
    };
    note_tool_limit("readelf", &output, metadata);
    if !output.status.is_some_and(|status| status.success()) {
        metadata
            .assumptions
            .push("readelf did not produce usable relocation evidence".into());
        return;
    }
    parse_readelf_relocations(&String::from_utf8_lossy(&output.stdout), metadata);
    if functions.is_empty() {
        metadata
            .assumptions
            .push("ELF function list is empty; source correlation is unavailable".into());
    }
}

fn parse_readelf_relocations(text: &str, metadata: &mut BinaryMetadata) {
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 3 {
            continue;
        }
        let Some(offset) = parse_hex(fields[0]) else {
            continue;
        };
        let Some(type_index) = fields.iter().position(|field| field.starts_with("R_")) else {
            continue;
        };
        let relocation_type = fields[type_index].to_owned();
        let symbol = fields
            .get(type_index + 2)
            .filter(|field| !field.starts_with('+') && !field.starts_with('-'))
            .map(|field| trim_symbol(field));
        if let Some(symbol) = symbol.as_ref().filter(|symbol| !symbol.is_empty()) {
            metadata.imports.push(symbol.clone());
        }
        let addend = parse_addend(&fields);
        metadata.relocations.push(BinaryRelocation {
            offset,
            relocation_type,
            symbol,
            addend,
            evidence_source: "readelf -rW".into(),
        });
    }
}

fn collect_pe(
    binary_path: &Path,
    bytes: &[u8],
    debug_artifacts: &[DebugArtifact<'_>],
    metadata: &mut BinaryMetadata,
) {
    if let Some(reference) = parse_codeview_reference(bytes) {
        metadata.debug_artifacts.push(reference);
    } else {
        metadata.assumptions.push(
            "PE artifact contained no recoverable RSDS CodeView reference; PDB correlation may be unavailable"
                .into(),
        );
    }
    collect_pe_imports(binary_path, metadata);
    collect_supplied_pdb(debug_artifacts, metadata);
}

fn collect_pe_imports(binary_path: &Path, metadata: &mut BinaryMetadata) {
    let Some(objdump) = tooling::resolve_tool("objdump") else {
        metadata
            .assumptions
            .push("PE IAT/import extraction unavailable: objdump not found".into());
        return;
    };
    let args = vec![OsString::from("-p"), binary_path.as_os_str().to_owned()];
    let Some(output) = tooling::run_bounded(&objdump, &args, TOOL_TIMEOUT) else {
        metadata
            .assumptions
            .push("PE IAT/import extraction could not be started".into());
        return;
    };
    note_tool_limit("objdump -p", &output, metadata);
    if !output.status.is_some_and(|status| status.success()) {
        metadata
            .assumptions
            .push("objdump -p did not produce usable PE metadata".into());
        return;
    }
    parse_pe_private_headers(&String::from_utf8_lossy(&output.stdout), metadata);
}

fn parse_pe_private_headers(text: &str, metadata: &mut BinaryMetadata) {
    let mut current_dll = None::<String>;
    let mut in_import_table = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("The Import Tables") {
            in_import_table = true;
            continue;
        }
        if let Some(name) = trimmed.strip_prefix("DLL Name:") {
            current_dll = Some(name.trim().to_owned());
            continue;
        }
        if !in_import_table || trimmed.is_empty() {
            continue;
        }
        let fields = trimmed.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            continue;
        }
        let Some(offset) = parse_hex(fields[0]) else {
            continue;
        };
        let Some(symbol) = fields
            .iter()
            .rev()
            .find(|field| {
                field
                    .chars()
                    .any(|character| character.is_ascii_alphabetic())
            })
            .map(|field| field.trim_matches(['[', ']']).to_owned())
        else {
            continue;
        };
        if symbol.eq_ignore_ascii_case("bound-to") || symbol.eq_ignore_ascii_case("name") {
            continue;
        }
        let qualified = current_dll
            .as_ref()
            .map_or_else(|| symbol.clone(), |dll| format!("{dll}!{symbol}"));
        metadata.imports.push(qualified.clone());
        metadata.relocations.push(BinaryRelocation {
            offset,
            relocation_type: "PE_IAT".into(),
            symbol: Some(qualified),
            addend: None,
            evidence_source: "objdump -p".into(),
        });
    }
}

fn collect_macho(binary_path: &Path, functions: &[BinaryFunction], metadata: &mut BinaryMetadata) {
    let tool = tooling::resolve_tool("otool").or_else(|| tooling::resolve_tool("llvm-objdump"));
    let Some(tool) = tool else {
        metadata.assumptions.push(
            "Mach-O relocation/import extraction unavailable: no approved metadata tool found"
                .into(),
        );
        return;
    };
    let tool_name = tool
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let args = if tool_name.contains("otool") {
        vec![OsString::from("-l"), binary_path.as_os_str().to_owned()]
    } else {
        vec![
            OsString::from("--macho"),
            OsString::from("--syms"),
            binary_path.as_os_str().to_owned(),
        ]
    };
    let Some(output) = tooling::run_bounded(&tool, &args, TOOL_TIMEOUT) else {
        metadata
            .assumptions
            .push("Mach-O metadata extraction could not be started".into());
        return;
    };
    note_tool_limit("Mach-O metadata tool", &output, metadata);
    if !output.status.is_some_and(|status| status.success()) {
        metadata
            .assumptions
            .push("Mach-O metadata tool returned no usable evidence".into());
    }
    if functions.is_empty() {
        metadata
            .assumptions
            .push("Mach-O function list is empty; correlation is unavailable".into());
    }
}

fn collect_globals(binary_path: &Path, metadata: &mut BinaryMetadata) {
    let Some(nm) = tooling::resolve_tool("nm") else {
        metadata
            .assumptions
            .push("global/static symbol extraction unavailable: nm not found".into());
        return;
    };
    let args = vec![
        OsString::from("-n"),
        OsString::from("-S"),
        OsString::from("--defined-only"),
        binary_path.as_os_str().to_owned(),
    ];
    let Some(output) = tooling::run_bounded(&nm, &args, TOOL_TIMEOUT) else {
        metadata
            .assumptions
            .push("global/static symbol extraction could not be started".into());
        return;
    };
    note_tool_limit("nm", &output, metadata);
    if !output.status.is_some_and(|status| status.success()) {
        metadata
            .assumptions
            .push("nm did not produce usable symbol evidence".into());
        return;
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 {
            continue;
        }
        let (Some(address), Some(size)) = (parse_hex(fields[0]), parse_hex(fields[1])) else {
            continue;
        };
        let kind = fields[2];
        if !matches!(
            kind,
            "B" | "b" | "D" | "d" | "G" | "g" | "R" | "r" | "S" | "s" | "V" | "v"
        ) {
            continue;
        }
        metadata.globals.push(BinaryGlobal {
            address,
            size: Some(size),
            name: fields[3..].join(" "),
            kind: kind.to_owned(),
            evidence_source: "nm -n -S --defined-only".into(),
        });
    }
}

fn collect_addr2line(
    binary_path: &Path,
    functions: &[BinaryFunction],
    metadata: &mut BinaryMetadata,
) {
    if functions.is_empty() {
        return;
    }
    let Some(addr2line) = tooling::resolve_tool("addr2line") else {
        metadata
            .assumptions
            .push("DWARF source mapping unavailable: addr2line not found".into());
        return;
    };
    for batch in functions.chunks(DEBUG_BATCH) {
        let mut args = vec![
            OsString::from("-e"),
            binary_path.as_os_str().to_owned(),
            OsString::from("-f"),
            OsString::from("-C"),
            OsString::from("-a"),
        ];
        args.extend(
            batch
                .iter()
                .map(|function| OsString::from(format!("0x{:x}", function.address))),
        );
        let Some(output) = tooling::run_bounded(&addr2line, &args, TOOL_TIMEOUT) else {
            metadata
                .assumptions
                .push("DWARF source mapping could not be started".into());
            return;
        };
        note_tool_limit("addr2line", &output, metadata);
        if !output.status.is_some_and(|status| status.success()) {
            metadata
                .assumptions
                .push("addr2line did not produce usable DWARF mappings".into());
            return;
        }
        parse_addr2line(&String::from_utf8_lossy(&output.stdout), metadata);
    }
    if metadata.debug_locations.is_empty() {
        metadata.assumptions.push(
            "DWARF/debug-line mapping was requested but no trustworthy source locations were recovered"
                .into(),
        );
    }
}

fn parse_addr2line(text: &str, metadata: &mut BinaryMetadata) {
    let lines = text.lines().collect::<Vec<_>>();
    let mut index = 0;
    while index + 2 < lines.len() {
        let Some(address) = parse_hex(lines[index].trim()) else {
            index += 1;
            continue;
        };
        let function = lines[index + 1].trim();
        let location = lines[index + 2].trim();
        index += 3;
        if function == "??" || location.starts_with("??") {
            continue;
        }
        let (source_file, line, column) = parse_source_location(location);
        if source_file.is_none() || line.is_none() {
            continue;
        }
        metadata.debug_locations.push(DebugSourceLocation {
            address,
            function: Some(function.to_owned()),
            source_file,
            line,
            column,
            inlined: false,
            evidence_source: "addr2line/DWARF".into(),
        });
    }
}

fn parse_source_location(location: &str) -> (Option<PathBuf>, Option<u64>, Option<u64>) {
    let mut pieces = location.rsplitn(3, ':');
    let last = pieces.next().unwrap_or_default();
    let second = pieces.next();
    let third = pieces.next();
    match (third, second) {
        (Some(path), Some(line)) => (
            Some(PathBuf::from(path)),
            line.parse().ok(),
            last.parse().ok(),
        ),
        (None, Some(path)) => (Some(PathBuf::from(path)), last.parse().ok(), None),
        _ => (None, None, None),
    }
}

fn parse_codeview_reference(bytes: &[u8]) -> Option<DebugArtifactReference> {
    let offset = bytes.windows(4).position(|window| window == b"RSDS")?;
    let payload = bytes.get(offset + 4..)?;
    if payload.len() < 20 {
        return None;
    }
    let guid = &payload[..16];
    let age = u32::from_le_bytes(payload[16..20].try_into().ok()?);
    let path_bytes = payload[20..]
        .split(|byte| *byte == 0)
        .next()
        .unwrap_or_default();
    let name = String::from_utf8_lossy(path_bytes).trim().to_owned();
    let identifier = format!("{}-{age}", hex(guid));
    Some(DebugArtifactReference {
        kind: DebugArtifactKind::CodeView,
        name: (!name.is_empty()).then_some(name),
        identifier: Some(identifier),
        evidence_source: "PE RSDS CodeView record".into(),
    })
}

fn collect_supplied_pdb(debug_artifacts: &[DebugArtifact<'_>], metadata: &mut BinaryMetadata) {
    for artifact in debug_artifacts {
        if artifact.kind != DebugArtifactKind::Pdb {
            metadata.debug_artifacts.push(DebugArtifactReference {
                kind: artifact.kind,
                name: artifact.name.map(str::to_owned),
                identifier: None,
                evidence_source: "caller-supplied debug artifact".into(),
            });
            continue;
        }
        metadata.debug_artifacts.push(DebugArtifactReference {
            kind: DebugArtifactKind::Pdb,
            name: artifact.name.map(str::to_owned),
            identifier: pdb_signature(artifact.bytes),
            evidence_source: "caller-supplied PDB".into(),
        });
        let Some(pdbutil) = tooling::resolve_tool("llvm-pdbutil") else {
            metadata.assumptions.push(
                "PDB bytes were supplied but llvm-pdbutil is unavailable; source correlation remains Partial/Unknown"
                    .into(),
            );
            continue;
        };
        let pdb_path = std::env::temp_dir().join(format!(
            "zx-binary-pdb-{}-{}.pdb",
            std::process::id(),
            unique()
        ));
        if fs::write(&pdb_path, artifact.bytes).is_err() {
            metadata
                .assumptions
                .push("supplied PDB could not be staged safely".into());
            continue;
        }
        let args = vec![
            OsString::from("dump"),
            OsString::from("-lines"),
            OsString::from("-symbols"),
            pdb_path.as_os_str().to_owned(),
        ];
        let output = tooling::run_bounded(&pdbutil, &args, TOOL_TIMEOUT);
        let _ = fs::remove_file(&pdb_path);
        let Some(output) = output else {
            metadata
                .assumptions
                .push("llvm-pdbutil could not be started".into());
            continue;
        };
        note_tool_limit("llvm-pdbutil", &output, metadata);
        if !output.status.is_some_and(|status| status.success()) {
            metadata
                .assumptions
                .push("llvm-pdbutil did not produce usable PDB evidence".into());
            continue;
        }
        // PDB textual output varies considerably across LLVM releases. Preserve
        // the artifact/tool evidence, but do not invent address-to-line mappings
        // from unstable text unless an address and source location are both explicit.
        parse_explicit_pdb_lines(&String::from_utf8_lossy(&output.stdout), metadata);
    }
}

fn parse_explicit_pdb_lines(text: &str, metadata: &mut BinaryMetadata) {
    let mut current_address = None;
    let mut current_function = None::<String>;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_prefix("name = ") {
            current_function = Some(name.trim_matches('"').to_owned());
        }
        if let Some(value) = trimmed.strip_prefix("addr = ") {
            current_address = value.split_whitespace().find_map(parse_hex);
        }
        if let Some(location) = trimmed.strip_prefix("line = ") {
            let Some(address) = current_address else {
                continue;
            };
            let (source_file, source_line, column) = parse_source_location(location.trim());
            if source_file.is_none() || source_line.is_none() {
                continue;
            }
            metadata.debug_locations.push(DebugSourceLocation {
                address,
                function: current_function.clone(),
                source_file,
                line: source_line,
                column,
                inlined: false,
                evidence_source: "llvm-pdbutil explicit address/line record".into(),
            });
        }
    }
}

fn correlate(functions: &[BinaryFunction], metadata: &mut BinaryMetadata) {
    for location in &metadata.debug_locations {
        let function = functions.iter().find(|function| {
            let end = function
                .instructions
                .last()
                .map_or(function.address, |instruction| {
                    instruction.address.saturating_add(1)
                });
            (function.address..end).contains(&location.address)
                || function.address == location.address
        });
        let Some(function) = function else {
            continue;
        };
        let end_address = function
            .instructions
            .last()
            .map_or(function.address, |instruction| {
                instruction.address.saturating_add(1)
            });
        metadata.correlations.push(SourceBinaryCorrelation {
            source_symbol: location
                .function
                .clone()
                .unwrap_or_else(|| function.name.clone()),
            source_file: location.source_file.clone(),
            line: location.line,
            column: location.column,
            binary_function: function.name.clone(),
            start_address: function.address,
            end_address,
            confidence: if location.address == function.address {
                "High"
            } else {
                "Medium"
            }
            .into(),
            evidence_source: location.evidence_source.clone(),
        });
    }
}

fn note_tool_limit(tool: &str, output: &tooling::BoundedOutput, metadata: &mut BinaryMetadata) {
    if output.timed_out {
        metadata.assumptions.push(format!("{tool} timed out"));
    }
    if output.truncated {
        metadata
            .assumptions
            .push(format!("{tool} output reached the bounded capture limit"));
    }
    if !output.stderr.is_empty() && !output.status.is_some_and(|status| status.success()) {
        metadata.assumptions.push(format!(
            "{tool} reported an error: {}",
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(240)
                .collect::<String>()
        ));
    }
}

fn trim_symbol(symbol: &str) -> String {
    symbol
        .split('@')
        .next()
        .unwrap_or(symbol)
        .trim_matches(['[', ']'])
        .to_owned()
}

fn parse_addend(fields: &[&str]) -> Option<i64> {
    for window in fields.windows(2) {
        if matches!(window[0], "+" | "-") {
            let value = parse_signed_or_hex(window[1])?;
            return Some(if window[0] == "-" {
                value.saturating_neg()
            } else {
                value
            });
        }
    }
    None
}

fn parse_signed_or_hex(value: &str) -> Option<i64> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn parse_hex(value: &str) -> Option<u64> {
    let value = value.trim().trim_start_matches("0x").trim_end_matches(':');
    (!value.is_empty() && value.chars().all(|character| character.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(value, 16).ok())
        .flatten()
}

fn pdb_signature(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(b"Microsoft C/C++ MSF") {
        return None;
    }
    // A full PDB GUID parser belongs to the PDB parser adapter. This stable
    // content signature identifies the supplied artifact without pretending it
    // is the CodeView GUID.
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Some(format!("content-fnv64-{hash:016x}"))
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn unique() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_codeview_rsds_reference_without_guessing_source_lines() {
        let mut bytes = b"prefixRSDS".to_vec();
        bytes.extend(0_u8..16);
        bytes.extend(3_u32.to_le_bytes());
        bytes.extend(b"C:\\symbols\\demo.pdb\0");
        let reference = parse_codeview_reference(&bytes).expect("RSDS reference");
        assert_eq!(reference.kind, DebugArtifactKind::CodeView);
        assert_eq!(reference.name.as_deref(), Some("C:\\symbols\\demo.pdb"));
        assert!(reference.identifier.is_some());
    }

    #[test]
    fn parses_elf_relocation_symbol() {
        let mut metadata = BinaryMetadata::default();
        parse_readelf_relocations(
            "000000403fd8  000100000006 R_X86_64_GLOB_DAT 0000000000000000 puts@GLIBC_2.2.5 + 0",
            &mut metadata,
        );
        assert_eq!(metadata.relocations.len(), 1);
        assert_eq!(metadata.relocations[0].symbol.as_deref(), Some("puts"));
        assert_eq!(metadata.relocations[0].offset, 0x0040_3fd8);
    }

    #[test]
    fn source_location_keeps_windows_drive_prefix() {
        let (path, line, column) = parse_source_location(r"C:\src\main.rs:42:7");
        assert_eq!(path, Some(PathBuf::from(r"C:\src\main.rs")));
        assert_eq!(line, Some(42));
        assert_eq!(column, Some(7));
    }
}
