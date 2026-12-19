use crate::{BlockRecord, FileRecord, IndexSnapshot, TrigramPostings};
use std::{
    collections::HashSet,
    path::PathBuf,
    time::{Duration, UNIX_EPOCH},
};
use zx_fs::FileSystemIdentity;
use zx_types::{
    BlockId, ContentHash, EncodingKind, ErrorCode, FileId, FileKind, LanguageKind, LineEnding,
    ModifiedState, Recoverability, ZxError, ZxResult,
};

const MAGIC: &[u8; 4] = b"ZXIX";
const SCHEMA_MAJOR: u16 = 1;
/// D2: minor 1 added the bounded per-record trigram-postings section. Minor 0
/// (postings-free) remains decodable; those records simply never prune.
const SCHEMA_MINOR: u16 = 1;
const MAX_RECORDS: usize = 10_000_000;
const MAX_PATH_BYTES: usize = 1024 * 1024;

pub(crate) fn encode(snapshot: &IndexSnapshot, include_postings: bool) -> ZxResult<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MAGIC);
    put_u16(&mut bytes, SCHEMA_MAJOR);
    if include_postings {
        put_u16(&mut bytes, SCHEMA_MINOR);
    } else {
        // Legacy layout (D2 compatibility fixture path): identical to the
        // pre-postings format; such artifacts decode with Unknown postings.
        put_u16(&mut bytes, SCHEMA_MINOR - 1);
    }
    put_u64(&mut bytes, snapshot.generation());
    put_u32(&mut bytes, narrow(snapshot.len(), "file count")?);
    let mut records = snapshot.files().collect::<Vec<_>>();
    records.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    for record in records {
        encode_record(&mut bytes, record, include_postings)?;
    }
    let checksum = ContentHash::digest(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    Ok(bytes)
}

fn encode_record(bytes: &mut Vec<u8>, record: &FileRecord, include_postings: bool) -> ZxResult<()> {
    bytes.extend_from_slice(record.id.as_bytes());
    let path = record
        .relative_path
        .to_str()
        .ok_or_else(|| corrupt("persistent index requires lossless UTF-8 paths"))?;
    put_bytes(bytes, path.as_bytes())?;
    bytes.push(file_kind_to_byte(record.file_kind));
    bytes.push(language_to_byte(record.language));
    bytes.push(encoding_to_byte(record.encoding));
    bytes.push(line_ending_to_byte(record.line_ending));
    bytes.push(modified_to_byte(record.modified));
    put_u64(bytes, record.size);
    bytes.extend_from_slice(record.content_hash.as_bytes());
    if let Some(duration) = record
        .modified_at
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
    {
        bytes.push(1);
        put_u64(bytes, duration.as_secs());
        put_u32(bytes, duration.subsec_nanos());
    } else {
        bytes.push(0);
    }
    if let Some(identity) = record.filesystem_identity {
        bytes.push(1);
        put_u64(bytes, identity.filesystem);
        put_u64(bytes, identity.file);
    } else {
        bytes.push(0);
    }
    if let Some(count) = record.hard_link_count {
        bytes.push(1);
        put_u64(bytes, count);
    } else {
        bytes.push(0);
    }
    put_u32(bytes, narrow(record.line_starts.len(), "line count")?);
    for offset in &record.line_starts {
        put_u64(bytes, *offset);
    }
    put_u32(bytes, narrow(record.blocks.len(), "block count")?);
    for block in &record.blocks {
        bytes.extend_from_slice(block.id.as_bytes());
        put_u64(bytes, block.byte_start);
        put_u64(bytes, block.byte_end);
        put_u64(bytes, block.line_start);
        put_u64(bytes, block.line_end);
        bytes.extend_from_slice(block.content_hash.as_bytes());
    }
    if include_postings {
        put_u16(
            bytes,
            narrow_u16(record.trigram_postings.len(), "trigram postings count")?,
        );
        if let TrigramPostings::Known(values) = &record.trigram_postings {
            for value in values {
                put_u24(bytes, *value);
            }
        }
    }
    Ok(())
}

pub(crate) fn decode(bytes: &[u8]) -> ZxResult<IndexSnapshot> {
    if bytes.len() < 4 + 2 + 2 + 8 + 4 + 32 {
        return Err(corrupt("index artifact is truncated"));
    }
    let (body, stored) = bytes.split_at(bytes.len() - 32);
    if ContentHash::digest(body).as_bytes() != stored {
        return Err(corrupt("index checksum mismatch"));
    }
    let mut reader = Reader::new(body);
    if reader.take(4)? != MAGIC {
        return Err(corrupt("index magic mismatch"));
    }
    if reader.u16()? != SCHEMA_MAJOR {
        return Err(corrupt("unsupported index schema"));
    }
    let schema_minor = reader.u16()?;
    if schema_minor > SCHEMA_MINOR {
        return Err(corrupt("unsupported index schema"));
    }
    let postings_expected = schema_minor >= SCHEMA_MINOR;
    let generation = reader.u64()?;
    let count = reader.u32()? as usize;
    if count > MAX_RECORDS {
        return Err(corrupt("index record count exceeds limit"));
    }
    // Do not reserve directly from an untrusted persisted count. A tiny
    // corrupt artifact can otherwise force a very large allocation before the
    // decoder discovers that the record body is truncated. Grow only as valid
    // records are actually decoded.
    let mut records = Vec::with_capacity(count.min(1_024));
    let mut paths = HashSet::with_capacity(count.min(1_024));
    for _ in 0..count {
        let record = decode_record(&mut reader, postings_expected)?;
        if !paths.insert(record.relative_path.clone()) {
            return Err(corrupt("index contains duplicate relative paths"));
        }
        records.push(record);
    }
    if !reader.is_empty() {
        return Err(corrupt("index artifact has trailing payload"));
    }
    let snapshot = IndexSnapshot::from_records(generation, records)?;
    if snapshot.len() != count {
        return Err(corrupt("index contains duplicate file IDs"));
    }
    Ok(snapshot)
}

fn decode_record(reader: &mut Reader<'_>, postings_expected: bool) -> ZxResult<FileRecord> {
    let id = FileId::from_bytes(reader.array()?);
    let path = std::str::from_utf8(reader.bytes(MAX_PATH_BYTES)?)
        .map_err(|_| corrupt("index path is not UTF-8"))?;
    let relative_path = PathBuf::from(path);
    if relative_path.is_absolute()
        || relative_path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::RootDir
            )
        })
    {
        return Err(corrupt("index contains an unsafe path"));
    }
    let file_kind = file_kind_from_byte(reader.u8()?)?;
    let language = language_from_byte(reader.u8()?)?;
    let encoding = encoding_from_byte(reader.u8()?)?;
    let line_ending = line_ending_from_byte(reader.u8()?)?;
    let modified = modified_from_byte(reader.u8()?)?;
    let size = reader.u64()?;
    let content_hash = ContentHash::from_bytes(reader.array()?);
    let modified_at = if reader.bool()? {
        Some(UNIX_EPOCH + Duration::new(reader.u64()?, reader.u32()?))
    } else {
        None
    };
    let filesystem_identity = if reader.bool()? {
        Some(FileSystemIdentity {
            filesystem: reader.u64()?,
            file: reader.u64()?,
        })
    } else {
        None
    };
    let hard_link_count = if reader.bool()? {
        Some(reader.u64()?)
    } else {
        None
    };
    let line_count = reader.u32()? as usize;
    if line_count > reader.remaining() / 8 {
        return Err(corrupt("invalid line map length"));
    }
    let mut line_starts = Vec::with_capacity(line_count);
    for _ in 0..line_count {
        line_starts.push(reader.u64()?);
    }
    let block_count = reader.u32()? as usize;
    if block_count > reader.remaining() / 80 {
        return Err(corrupt("invalid block count"));
    }
    let mut blocks = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        blocks.push(BlockRecord {
            id: BlockId::from_bytes(reader.array()?),
            file_id: id,
            byte_start: reader.u64()?,
            byte_end: reader.u64()?,
            line_start: reader.u64()?,
            line_end: reader.u64()?,
            content_hash: ContentHash::from_bytes(reader.array()?),
        });
    }
    validate_record(size, &line_starts, &blocks)?;
    let trigram_postings = if postings_expected {
        let count = reader.u16()? as usize;
        if count > reader.remaining() / 3 {
            return Err(corrupt("invalid trigram postings length"));
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(reader.u24()?);
        }
        TrigramPostings::validated(values)?
    } else {
        TrigramPostings::Unknown
    };
    Ok(FileRecord {
        id,
        relative_path,
        file_kind,
        language,
        size,
        content_hash,
        encoding,
        line_ending,
        modified,
        modified_at,
        filesystem_identity,
        hard_link_count,
        line_starts,
        blocks,
        trigram_postings,
    })
}

fn validate_record(size: u64, lines: &[u64], blocks: &[BlockRecord]) -> ZxResult<()> {
    if lines.first().is_some_and(|offset| *offset != 0)
        || lines.windows(2).any(|pair| pair[0] >= pair[1])
        || lines.last().is_some_and(|offset| *offset > size)
    {
        return Err(corrupt("invalid line map offsets"));
    }
    if blocks.iter().any(|block| {
        block.byte_start >= block.byte_end
            || block.byte_end > size
            || block.line_start == 0
            || block.line_start > block.line_end
    }) {
        return Err(corrupt("invalid block range"));
    }
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }
    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
    fn take(&mut self, count: usize) -> ZxResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| corrupt("index length overflow"))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| corrupt("index artifact is truncated"))?;
        self.position = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> ZxResult<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| corrupt("invalid fixed field"))
    }
    fn u8(&mut self) -> ZxResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> ZxResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt("invalid Boolean field")),
        }
    }
    fn u16(&mut self) -> ZxResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u24(&mut self) -> ZxResult<u32> {
        let raw = self.array::<3>()?;
        Ok(u32::from(raw[0]) << 16 | u32::from(raw[1]) << 8 | u32::from(raw[2]))
    }
    fn u32(&mut self) -> ZxResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> ZxResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn bytes(&mut self, maximum: usize) -> ZxResult<&'a [u8]> {
        let count = self.u32()? as usize;
        if count > maximum {
            return Err(corrupt("variable field exceeds limit"));
        }
        self.take(count)
    }
}

fn put_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}
fn put_u24(bytes: &mut Vec<u8>, value: u32) {
    bytes.push(u8::try_from((value >> 16) & 0xff).unwrap_or(u8::MAX));
    bytes.push(u8::try_from((value >> 8) & 0xff).unwrap_or(u8::MAX));
    bytes.push(u8::try_from(value & 0xff).unwrap_or(u8::MAX));
}
fn put_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}
fn put_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> ZxResult<()> {
    put_u32(bytes, narrow(value.len(), "field length")?);
    bytes.extend_from_slice(value);
    Ok(())
}
fn narrow(value: usize, field: &str) -> ZxResult<u32> {
    u32::try_from(value).map_err(|_| corrupt(format!("{field} exceeds format limit")))
}
fn narrow_u16(value: usize, field: &str) -> ZxResult<u16> {
    u16::try_from(value).map_err(|_| corrupt(format!("{field} exceeds format limit")))
}
fn corrupt(message: impl Into<String>) -> ZxError {
    ZxError::new(ErrorCode::IndexCorrupted, message, Recoverability::Repair)
}

fn file_kind_to_byte(value: FileKind) -> u8 {
    match value {
        FileKind::Regular => 0,
        FileKind::Text => 1,
        FileKind::Binary => 2,
        FileKind::Directory => 3,
        FileKind::Symlink => 4,
        FileKind::Special => 5,
    }
}
fn file_kind_from_byte(value: u8) -> ZxResult<FileKind> {
    match value {
        0 => Ok(FileKind::Regular),
        1 => Ok(FileKind::Text),
        2 => Ok(FileKind::Binary),
        3 => Ok(FileKind::Directory),
        4 => Ok(FileKind::Symlink),
        5 => Ok(FileKind::Special),
        _ => Err(corrupt("invalid file kind")),
    }
}
pub(crate) fn language_to_byte(value: LanguageKind) -> u8 {
    match value {
        LanguageKind::Generic => 0,
        LanguageKind::Rust => 1,
        LanguageKind::TypeScript => 2,
        LanguageKind::JavaScript => 3,
        LanguageKind::Python => 4,
        LanguageKind::CSharp => 5,
        LanguageKind::Cpp => 6,
        LanguageKind::Unknown => 7,
        LanguageKind::C => 8,
        LanguageKind::Go => 9,
        LanguageKind::Java => 10,
        LanguageKind::Kotlin => 11,
        LanguageKind::Swift => 12,
        LanguageKind::ObjectiveC => 13,
        LanguageKind::Php => 14,
        LanguageKind::Ruby => 15,
        LanguageKind::Dart => 16,
        LanguageKind::Scala => 17,
        LanguageKind::Lua => 18,
        LanguageKind::Perl => 19,
        LanguageKind::R => 20,
        LanguageKind::Julia => 21,
        LanguageKind::Shell => 22,
        LanguageKind::PowerShell => 23,
        LanguageKind::Batch => 24,
        LanguageKind::Sql => 25,
        LanguageKind::Html => 26,
        LanguageKind::Css => 27,
        LanguageKind::Json => 28,
        LanguageKind::Yaml => 29,
        LanguageKind::Toml => 30,
        LanguageKind::Xml => 31,
        LanguageKind::Hcl => 32,
        LanguageKind::Dockerfile => 33,
        LanguageKind::Make => 34,
        LanguageKind::CMake => 35,
        LanguageKind::Starlark => 36,
        LanguageKind::Solidity => 37,
        LanguageKind::Vyper => 38,
        LanguageKind::Move => 39,
        LanguageKind::Cobol => 40,
        LanguageKind::Fortran => 41,
        LanguageKind::Ada => 42,
        LanguageKind::Pascal => 43,
        LanguageKind::VisualBasic => 44,
        LanguageKind::Vba => 45,
        LanguageKind::Erlang => 46,
        LanguageKind::Elixir => 47,
        LanguageKind::Haskell => 48,
        LanguageKind::Ocaml => 49,
        LanguageKind::FSharp => 50,
        LanguageKind::Clojure => 51,
        LanguageKind::Groovy => 52,
        LanguageKind::Abap => 53,
        LanguageKind::Apex => 54,
        LanguageKind::Assembly => 55,
        LanguageKind::LlvmIr => 56,
        LanguageKind::WebAssembly => 57,
        LanguageKind::Ebpf => 58,
        LanguageKind::JvmBytecode => 59,
        LanguageKind::Cil => 60,
        LanguageKind::Firmware => 61,
    }
}
pub(crate) fn language_from_byte(value: u8) -> ZxResult<LanguageKind> {
    match value {
        0 => Ok(LanguageKind::Generic),
        1 => Ok(LanguageKind::Rust),
        2 => Ok(LanguageKind::TypeScript),
        3 => Ok(LanguageKind::JavaScript),
        4 => Ok(LanguageKind::Python),
        5 => Ok(LanguageKind::CSharp),
        6 => Ok(LanguageKind::Cpp),
        7 => Ok(LanguageKind::Unknown),
        8 => Ok(LanguageKind::C),
        9 => Ok(LanguageKind::Go),
        10 => Ok(LanguageKind::Java),
        11 => Ok(LanguageKind::Kotlin),
        12 => Ok(LanguageKind::Swift),
        13 => Ok(LanguageKind::ObjectiveC),
        14 => Ok(LanguageKind::Php),
        15 => Ok(LanguageKind::Ruby),
        16 => Ok(LanguageKind::Dart),
        17 => Ok(LanguageKind::Scala),
        18 => Ok(LanguageKind::Lua),
        19 => Ok(LanguageKind::Perl),
        20 => Ok(LanguageKind::R),
        21 => Ok(LanguageKind::Julia),
        22 => Ok(LanguageKind::Shell),
        23 => Ok(LanguageKind::PowerShell),
        24 => Ok(LanguageKind::Batch),
        25 => Ok(LanguageKind::Sql),
        26 => Ok(LanguageKind::Html),
        27 => Ok(LanguageKind::Css),
        28 => Ok(LanguageKind::Json),
        29 => Ok(LanguageKind::Yaml),
        30 => Ok(LanguageKind::Toml),
        31 => Ok(LanguageKind::Xml),
        32 => Ok(LanguageKind::Hcl),
        33 => Ok(LanguageKind::Dockerfile),
        34 => Ok(LanguageKind::Make),
        35 => Ok(LanguageKind::CMake),
        36 => Ok(LanguageKind::Starlark),
        37 => Ok(LanguageKind::Solidity),
        38 => Ok(LanguageKind::Vyper),
        39 => Ok(LanguageKind::Move),
        40 => Ok(LanguageKind::Cobol),
        41 => Ok(LanguageKind::Fortran),
        42 => Ok(LanguageKind::Ada),
        43 => Ok(LanguageKind::Pascal),
        44 => Ok(LanguageKind::VisualBasic),
        45 => Ok(LanguageKind::Vba),
        46 => Ok(LanguageKind::Erlang),
        47 => Ok(LanguageKind::Elixir),
        48 => Ok(LanguageKind::Haskell),
        49 => Ok(LanguageKind::Ocaml),
        50 => Ok(LanguageKind::FSharp),
        51 => Ok(LanguageKind::Clojure),
        52 => Ok(LanguageKind::Groovy),
        53 => Ok(LanguageKind::Abap),
        54 => Ok(LanguageKind::Apex),
        55 => Ok(LanguageKind::Assembly),
        56 => Ok(LanguageKind::LlvmIr),
        57 => Ok(LanguageKind::WebAssembly),
        58 => Ok(LanguageKind::Ebpf),
        59 => Ok(LanguageKind::JvmBytecode),
        60 => Ok(LanguageKind::Cil),
        61 => Ok(LanguageKind::Firmware),
        _ => Err(corrupt("invalid language kind")),
    }
}
fn encoding_to_byte(value: EncodingKind) -> u8 {
    match value {
        EncodingKind::Utf8 => 0,
        EncodingKind::Utf8Bom => 1,
        EncodingKind::Utf16Le => 2,
        EncodingKind::Utf16Be => 3,
        EncodingKind::Unknown => 4,
    }
}
fn encoding_from_byte(value: u8) -> ZxResult<EncodingKind> {
    match value {
        0 => Ok(EncodingKind::Utf8),
        1 => Ok(EncodingKind::Utf8Bom),
        2 => Ok(EncodingKind::Utf16Le),
        3 => Ok(EncodingKind::Utf16Be),
        4 => Ok(EncodingKind::Unknown),
        _ => Err(corrupt("invalid encoding")),
    }
}
fn line_ending_to_byte(value: LineEnding) -> u8 {
    match value {
        LineEnding::None => 0,
        LineEnding::Lf => 1,
        LineEnding::CrLf => 2,
        LineEnding::Cr => 3,
        LineEnding::Mixed => 4,
        LineEnding::Unknown => 5,
    }
}
fn line_ending_from_byte(value: u8) -> ZxResult<LineEnding> {
    match value {
        0 => Ok(LineEnding::None),
        1 => Ok(LineEnding::Lf),
        2 => Ok(LineEnding::CrLf),
        3 => Ok(LineEnding::Cr),
        4 => Ok(LineEnding::Mixed),
        5 => Ok(LineEnding::Unknown),
        _ => Err(corrupt("invalid line ending")),
    }
}
fn modified_to_byte(value: ModifiedState) -> u8 {
    match value {
        ModifiedState::Unmodified => 0,
        ModifiedState::Modified => 1,
        ModifiedState::Unknown => 2,
    }
}
fn modified_from_byte(value: u8) -> ZxResult<ModifiedState> {
    match value {
        0 => Ok(ModifiedState::Unmodified),
        1 => Ok(ModifiedState::Modified),
        2 => Ok(ModifiedState::Unknown),
        _ => Err(corrupt("invalid modified state")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TrigramPostings;
    use zx_types::{EncodingKind, FileKind, LanguageKind, LineEnding, ModifiedState};

    #[test]
    fn corrupt_large_record_count_does_not_require_large_preallocation() {
        let mut body = Vec::new();
        body.extend_from_slice(MAGIC);
        body.extend_from_slice(&SCHEMA_MAJOR.to_le_bytes());
        body.extend_from_slice(&SCHEMA_MINOR.to_le_bytes());
        body.extend_from_slice(&1_u64.to_le_bytes());
        body.extend_from_slice(&u32::try_from(MAX_RECORDS).unwrap().to_le_bytes());
        let checksum = ContentHash::digest(&body);
        body.extend_from_slice(checksum.as_bytes());

        let error = decode(&body).unwrap_err();
        assert_eq!(error.code, ErrorCode::IndexCorrupted);
    }

    fn short_sample() -> IndexSnapshot {
        let body = b"fn needle_here() {}\n";
        let record = FileRecord {
            id: FileId::new(),
            relative_path: "src/plain.rs".into(),
            file_kind: FileKind::Text,
            language: LanguageKind::Rust,
            size: u64::try_from(body.len()).unwrap(),
            content_hash: ContentHash::digest(body),
            encoding: EncodingKind::Utf8,
            line_ending: LineEnding::Lf,
            modified: ModifiedState::Unmodified,
            modified_at: None,
            filesystem_identity: None,
            hard_link_count: Some(1),
            line_starts: vec![0],
            blocks: Vec::new(),
            trigram_postings: TrigramPostings::known(body),
        };
        IndexSnapshot::from_records(1, vec![record]).unwrap()
    }

    #[test]
    fn postings_roundtrip_through_the_schema_minor_one_layout() {
        let snapshot = short_sample();
        let encoded = encode(&snapshot, true).unwrap();
        let decoded = decode(&encoded).unwrap();
        let original = snapshot
            .file_by_path("src/plain.rs")
            .unwrap()
            .trigram_postings
            .clone();
        assert!(original.is_known());
        let record = decoded.file_by_path("src/plain.rs").unwrap();
        assert_eq!(record.trigram_postings, original);
    }

    #[test]
    fn legacy_layout_decodes_with_unknown_postings() {
        let snapshot = short_sample();
        let encoded = encode(&snapshot, false).unwrap();
        let decoded = decode(&encoded).unwrap();
        let record = decoded.file_by_path("src/plain.rs").unwrap();
        assert_eq!(record.trigram_postings, TrigramPostings::Unknown);
    }
}
