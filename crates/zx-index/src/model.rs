use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use zx_fs::FileSystemIdentity;
use zx_types::{
    BlockId, ContentHash, EncodingKind, ErrorCode, FileId, FileKind, LanguageKind, LineEnding,
    ModifiedState, Recoverability, ZxError, ZxResult,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockRecord {
    pub id: BlockId,
    pub file_id: FileId,
    pub byte_start: u64,
    pub byte_end: u64,
    pub line_start: u64,
    pub line_end: u64,
    pub content_hash: ContentHash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileRecord {
    pub id: FileId,
    pub relative_path: PathBuf,
    pub file_kind: FileKind,
    pub language: LanguageKind,
    pub size: u64,
    pub content_hash: ContentHash,
    pub encoding: EncodingKind,
    pub line_ending: LineEnding,
    pub modified: ModifiedState,
    pub modified_at: Option<SystemTime>,
    pub filesystem_identity: Option<FileSystemIdentity>,
    pub hard_link_count: Option<u64>,
    pub line_starts: Vec<u64>,
    pub blocks: Vec<BlockRecord>,
    /// D2 trigram postings: byte-level trigram membership for the record's
    /// searchable UTF-8 body (BOM excluded), derived from the same verified
    /// bytes as the hash and reused under the same scan-trust contract.
    pub trigram_postings: TrigramPostings,
}

/// Byte-level trigram membership postings computed while indexing a record.
///
/// `Known` holds the sorted, distinct 3-byte window values (each below `2^24`)
/// of the body. `Unknown` means no postings could be derived (non-UTF-8
/// bodies, bodies shorter than three bytes, or over the bounded entry cap) —
/// searches must never prune a record whose postings are `Unknown`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum TrigramPostings {
    #[default]
    Unknown,
    Known(Vec<u32>),
}

impl TrigramPostings {
    /// Maximum persisted trigram values per record (bounded codec payloads).
    pub const MAX_ENTRIES: usize = 16_384;

    const WINDOW: usize = 3;

    #[must_use]
    pub fn known(body: &[u8]) -> Self {
        let mut values = body
            .windows(Self::WINDOW)
            .map(Self::window_value)
            .collect::<Vec<u32>>();
        values.sort_unstable();
        values.dedup();
        if values.len() > Self::MAX_ENTRIES {
            return Self::Unknown;
        }
        Self::Known(values)
    }

    #[must_use]
    fn window_value(window: &[u8]) -> u32 {
        (u32::from(window[0]) << 16) | (u32::from(window[1]) << 8) | u32::from(window[2])
    }

    #[must_use]
    pub const fn is_known(&self) -> bool {
        matches!(self, Self::Known(_))
    }

    /// Whether every 3-byte window of `needle` is listed in the postings.
    /// `Unknown` cannot confirm anything and returns `false`.
    #[must_use]
    pub fn has_all_windows(&self, needle: &[u8]) -> bool {
        match self {
            Self::Unknown => false,
            Self::Known(values) => needle
                .windows(Self::WINDOW)
                .all(|window| values.binary_search(&Self::window_value(window)).is_ok()),
        }
    }

    /// Validates a decoded postings list: bounded count, strictly ascending
    /// distinct values, and every value below `2^24`.
    ///
    /// # Errors
    ///
    /// Returns `IndexCorrupted` when the persisted list is out of bounds.
    pub(crate) fn validated(values: Vec<u32>) -> ZxResult<Self> {
        if values.len() > Self::MAX_ENTRIES
            || values.windows(2).any(|pair| pair[0] >= pair[1])
            || values.iter().any(|value| *value >= 1u32 << 24)
        {
            return Err(ZxError::new(
                ErrorCode::IndexCorrupted,
                "trigram postings are outside the encoded domain",
                Recoverability::Repair,
            ));
        }
        Ok(Self::Known(values))
    }

    /// Number of distinct trigram values listed (0 for `Unknown`).
    #[must_use]
    pub const fn len(&self) -> usize {
        match self {
            Self::Unknown => 0,
            Self::Known(values) => values.len(),
        }
    }

    /// Whether the postings list is empty (also true for `Unknown`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Debug, Default)]
pub struct IndexSnapshot {
    generation: u64,
    files: BTreeMap<FileId, Arc<FileRecord>>,
    paths: BTreeMap<PathBuf, FileId>,
}

impl IndexSnapshot {
    pub(crate) fn from_records(generation: u64, records: Vec<FileRecord>) -> ZxResult<Self> {
        Self::from_record_arcs(
            generation,
            records.into_iter().map(Arc::new).collect::<Vec<_>>(),
        )
    }

    /// Builds a successor snapshot from cheaply re-shared warm records.
    ///
    /// INDEX-INCREMENTAL publication: unchanged records arrive as shared
    /// `Arc` clones of the previous snapshot's records, so publishing a warm
    /// generation no longer deep-clones the entire corpus.
    ///
    /// # Errors
    ///
    /// Returns `IndexCorrupted` on duplicate paths or file identities.
    pub(crate) fn from_record_arcs(
        generation: u64,
        mut records: Vec<Arc<FileRecord>>,
    ) -> ZxResult<Self> {
        records.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        let mut files = BTreeMap::new();
        let mut paths = BTreeMap::new();
        for record in records {
            if paths
                .insert(record.relative_path.clone(), record.id)
                .is_some()
                || files.insert(record.id, record).is_some()
            {
                return Err(ZxError::new(
                    ErrorCode::IndexCorrupted,
                    "index records contain duplicate paths or file identities",
                    Recoverability::Repair,
                ));
            }
        }
        Ok(Self {
            generation,
            files,
            paths,
        })
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    #[must_use]
    pub fn file(&self, id: FileId) -> Option<&FileRecord> {
        self.files.get(&id).map(Arc::as_ref)
    }

    #[must_use]
    pub fn file_by_path(&self, path: impl AsRef<Path>) -> Option<&FileRecord> {
        self.paths
            .get(path.as_ref())
            .and_then(|id| self.files.get(id))
            .map(Arc::as_ref)
    }

    /// Warm-publication accessor: shared handles to every record, allowing a
    /// successor snapshot to re-share unchanged records without deep clones.
    #[must_use]
    pub fn file_arcs(&self) -> impl ExactSizeIterator<Item = &Arc<FileRecord>> {
        self.files.values()
    }

    #[must_use]
    pub(crate) fn file_arc_by_path(&self, path: impl AsRef<Path>) -> Option<&Arc<FileRecord>> {
        self.paths
            .get(path.as_ref())
            .and_then(|id| self.files.get(id))
    }

    #[must_use]
    pub fn files(&self) -> impl ExactSizeIterator<Item = &FileRecord> {
        self.paths.values().map(|id| self.files[id].as_ref())
    }
}

pub type SharedSnapshot = Arc<IndexSnapshot>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
    Unchanged,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexChange {
    pub kind: ChangeKind,
    pub file_id: FileId,
    pub old_path: Option<PathBuf>,
    pub new_path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub generation: u64,
    pub indexed_files: usize,
    pub content_files_read: usize,
    pub changes: Vec<IndexChange>,
}

impl ScanReport {
    #[must_use]
    pub fn count(&self, kind: ChangeKind) -> usize {
        self.changes
            .iter()
            .filter(|change| change.kind == kind)
            .count()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndexHealth {
    Missing,
    Ready {
        generation: u64,
        files: usize,
    },
    Recovered {
        generation: u64,
        files: usize,
        skipped_generations: usize,
    },
    Corrupted {
        generation: u64,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexOptions {
    pub max_file_bytes: u64,
}

impl IndexOptions {
    /// Validates the allocation ceiling before any index state is opened.
    ///
    /// # Errors
    /// Rejects zero or file limits exceeding the in-memory implementation bound.
    pub fn validate(self) -> ZxResult<()> {
        if self.max_file_bytes == 0 || self.max_file_bytes > zx_types::MAX_IN_MEMORY_FILE_BYTES {
            return Err(ZxError::new(
                ErrorCode::InvalidConfiguration,
                "index max_file_bytes must be between 1 byte and 64 MiB",
                Recoverability::Replan,
            ));
        }
        Ok(())
    }
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: &str, id: FileId) -> FileRecord {
        FileRecord {
            id,
            relative_path: path.into(),
            file_kind: FileKind::Text,
            language: LanguageKind::Rust,
            size: 0,
            content_hash: ContentHash::digest(b""),
            encoding: EncodingKind::Utf8,
            line_ending: LineEnding::None,
            modified: ModifiedState::Unmodified,
            modified_at: None,
            filesystem_identity: None,
            hard_link_count: Some(1),
            line_starts: vec![0],
            blocks: Vec::new(),
            trigram_postings: TrigramPostings::known(b""),
        }
    }

    #[test]
    fn postings_are_bounded_sorted_distinct_and_below_2p24() {
        assert!(TrigramPostings::validated(vec![5, 1]).is_err(), "unsorted");
        assert!(
            TrigramPostings::validated(vec![1, 1]).is_err(),
            "duplicate values are not distinct postings"
        );
        assert!(
            TrigramPostings::validated(vec![1 << 24]).is_err(),
            "values must stay below 2^24"
        );
        assert!(TrigramPostings::validated(Vec::new()).is_ok());
        assert!(TrigramPostings::validated(vec![0, 0x61_62_63, (1u32 << 24) - 1]).is_ok());
    }

    #[test]
    fn known_postings_never_exceed_the_bounded_cap() {
        // Distinct-window construction: every 3-byte window starting pattern
        // `(marker, high, low)` is unique, so the deduplicated list exceeds the
        // encoded cap and must abstain instead of failing the scan.
        let big_body = (0..=TrigramPostings::MAX_ENTRIES)
            .flat_map(|index| {
                [
                    0x7f_u8,
                    u8::try_from(index / 256).unwrap_or(u8::MAX),
                    u8::try_from(index % 256).unwrap_or(u8::MAX),
                ]
            })
            .collect::<Vec<u8>>();
        assert_eq!(TrigramPostings::known(&big_body), TrigramPostings::Unknown);
        // A short body with fewer than WINDOW bytes yields an empty Known list.
        assert_eq!(
            TrigramPostings::known(b"ab"),
            TrigramPostings::Known(Vec::new())
        );
    }

    #[test]
    fn snapshot_rejects_forced_id_and_path_collisions() {
        let id = FileId::from_bytes([7; 16]);
        assert_eq!(
            IndexSnapshot::from_records(1, vec![record("a.rs", id), record("b.rs", id)])
                .unwrap_err()
                .code,
            ErrorCode::IndexCorrupted
        );
        assert_eq!(
            IndexSnapshot::from_records(
                1,
                vec![
                    record("a.rs", id),
                    record("a.rs", FileId::from_bytes([8; 16]))
                ]
            )
            .unwrap_err()
            .code,
            ErrorCode::IndexCorrupted
        );
        assert_eq!(
            IndexSnapshot::from_records(1, vec![record("a.rs", id)])
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn index_limits_reject_zero_and_oversized_allocations() {
        for max_file_bytes in [0, zx_types::MAX_IN_MEMORY_FILE_BYTES + 1, u64::MAX] {
            assert_eq!(
                IndexOptions { max_file_bytes }.validate().unwrap_err().code,
                ErrorCode::InvalidConfiguration
            );
        }
        IndexOptions::default().validate().unwrap();
    }
}
