//! Exact, capability-bound byte editing for ZX workspaces.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zx_fs::{
    AtomicReplaceMetrics, FileSystemIdentity, WorkspaceFs, inspect_bytes, validate_relative_path,
};
use zx_index::ProjectIndex;
use zx_types::{
    ContentHash, EncodingKind, ErrorCode, FileId, FileKind, Recoverability, TextKind, ZxError,
    ZxResult,
};

/// One exact half-open byte-range replacement against an identified file state.
///
/// `replace_file` is the explicit whole-file replacement contract: only an
/// operation whose range covers the entire current file and that also carries
/// this flag may replace the full file content. The dispatcher refuses
/// implicit whole-file replacements before any bytes move.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditOperation {
    pub file_id: FileId,
    pub expected_content_hash: ContentHash,
    pub start_byte: u64,
    pub end_byte: u64,
    pub replacement: Vec<u8>,
    pub replace_file: bool,
}

/// Exact range data for callers that share one file/hash precondition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByteEdit {
    pub start_byte: u64,
    pub end_byte: u64,
    pub replacement: Vec<u8>,
}

/// Metrics and durable state returned after a verified edit and index publication.
#[derive(Clone, Debug)]
pub struct EditResult {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub previous_hash: ContentHash,
    pub content_hash: ContentHash,
    pub edits_applied: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub validation_time: Duration,
    pub index_update_time: Duration,
    pub index_generation: u64,
    pub metrics: EditMetrics,
}

/// Measured stages of one adaptive edit execution.
#[derive(Clone, Copy, Debug, Default)]
pub struct EditMetrics {
    pub routing_and_record_validation: Duration,
    pub source_validation: Duration,
    pub edit_construction: Duration,
    pub temporary_write: Duration,
    pub temporary_verification: Duration,
    pub precommit_validation: Duration,
    pub replacement: Duration,
    pub committed_verification: Duration,
    pub index_update: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EditRoute {
    Minimal,
    Fused,
}

/// A fully validated same-file edit plan which has not mutated the filesystem.
#[derive(Clone, Debug)]
pub struct PreparedFileEdit {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub original_hash: ContentHash,
    pub result_hash: ContentHash,
    pub filesystem_identity: FileSystemIdentity,
    pub original_bytes: Vec<u8>,
    pub result_bytes: Vec<u8>,
}

/// Result of an explicit create, delete, rename, or move operation.
#[derive(Clone, Debug)]
pub struct FileMutationResult {
    pub relative_path: Option<PathBuf>,
    pub content_hash: Option<ContentHash>,
    pub index_generation: u64,
}

/// Editing service bound to one persistent index and its filesystem capability.
#[derive(Debug)]
pub struct EditEngine {
    filesystem: Arc<WorkspaceFs>,
    index: Arc<ProjectIndex>,
}

impl EditEngine {
    #[must_use]
    pub fn new(index: Arc<ProjectIndex>) -> Self {
        Self {
            filesystem: index.filesystem(),
            index,
        }
    }

    /// Applies one exact byte edit.
    ///
    /// # Errors
    ///
    /// Returns structured validation, stale-state, security, write, verification,
    /// or index-publication errors. Validation failures never write the target.
    pub fn apply_edit(&self, operation: EditOperation) -> ZxResult<EditResult> {
        let file_id = operation.file_id;
        self.apply_edits(file_id, &[operation])
    }

    /// Applies a same-file batch validated entirely against the original bytes.
    ///
    /// # Errors
    ///
    /// Rejects empty, cross-file, mixed-hash, invalid, duplicate, overlapping,
    /// stale, binary, unsupported-encoding, hard-link, and unsafe requests.
    pub fn apply_edits(
        &self,
        file_id: FileId,
        operations: &[EditOperation],
    ) -> ZxResult<EditResult> {
        if operations.is_empty() {
            return Err(invalid_input("edit batch must not be empty"));
        }
        if operations
            .iter()
            .any(|operation| operation.file_id != file_id)
        {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "cross-file atomic edit batches require Phase 5 transactions",
                Recoverability::Replan,
            ));
        }
        let expected_hash = operations[0].expected_content_hash;
        if operations
            .iter()
            .any(|operation| operation.expected_content_hash != expected_hash)
        {
            return Err(invalid_input(
                "all edits in a batch must use the same expected content hash",
            ));
        }
        let ranges = operations
            .iter()
            .map(|operation| ByteEdit {
                start_byte: operation.start_byte,
                end_byte: operation.end_byte,
                replacement: operation.replacement.clone(),
            })
            .collect::<Vec<_>>();
        self.apply_ranges(file_id, expected_hash, &ranges)
    }

    /// Applies exact same-file ranges with one shared state precondition.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::apply_edits`].
    pub fn apply_ranges(
        &self,
        file_id: FileId,
        expected_hash: ContentHash,
        edits: &[ByteEdit],
    ) -> ZxResult<EditResult> {
        let routing_started = Instant::now();
        let route = route_edits(edits)?;
        let record = self
            .index
            .snapshot()
            .file(file_id)
            .cloned()
            .ok_or_else(|| stale("file ID is not present in the current index"))?;
        if record.content_hash != expected_hash {
            return Err(stale("expected hash does not match the indexed file state"));
        }
        validate_record(&record)?;
        let identity = record
            .filesystem_identity
            .ok_or_else(identity_unavailable)?;
        let routing_and_record_validation = routing_started.elapsed();
        let _path_lock = self.filesystem.lock_paths([&record.relative_path])?;
        let prepared = self.filesystem.prepare_file_mutation(
            &record.relative_path,
            expected_hash,
            identity,
        )?;
        let original_len = prepared.original_bytes().len();
        let construction_started = Instant::now();
        let result_bytes = match route {
            EditRoute::Minimal => apply_minimal(prepared.original_bytes(), &edits[0])?,
            EditRoute::Fused => {
                let ordered = validate_ranges(edits, original_len)?;
                apply_reference(prepared.original_bytes(), &ordered)?
            }
        };
        let result_metadata = inspect_bytes(&result_bytes);
        if result_metadata.text_kind != TextKind::Text
            || result_metadata.encoding != record.encoding
        {
            return Err(ZxError::new(
                ErrorCode::UnsupportedEncoding,
                "edit would corrupt or change the indexed text encoding",
                Recoverability::Replan,
            ));
        }
        let edit_construction = construction_started.elapsed();
        let replacement = WorkspaceFs::commit_prepared_file_mutation(prepared, &result_bytes)?;
        let new_hash = replacement.content_hash;
        let validation_time = routing_and_record_validation
            + replacement.metrics.source_validation
            + edit_construction
            + replacement.metrics.precommit_validation;
        let index_started = Instant::now();
        let report = self
            .index
            .publish_edited_file(file_id, &record.relative_path, expected_hash, new_hash)
            .map_err(index_update_failed)?;
        let refreshed = self.index.snapshot();
        let updated = refreshed.file(file_id).ok_or_else(|| {
            index_update_failed(stale("edited file disappeared from the published index"))
        })?;
        if updated.content_hash != new_hash {
            return Err(index_update_failed(ZxError::new(
                ErrorCode::VerificationFailed,
                "published index hash does not match edited file",
                Recoverability::Repair,
            )));
        }
        let index_update_time = index_started.elapsed();
        Ok(EditResult {
            file_id,
            relative_path: record.relative_path,
            previous_hash: expected_hash,
            content_hash: new_hash,
            edits_applied: edits.len(),
            bytes_read: original_len as u64,
            bytes_written: result_bytes.len() as u64,
            validation_time,
            index_update_time,
            index_generation: report.generation,
            metrics: edit_metrics(
                routing_and_record_validation,
                edit_construction,
                replacement.metrics,
                index_update_time,
            ),
        })
    }

    /// Validates and computes an exact edit result without modifying final files.
    ///
    /// # Errors
    ///
    /// Rejects stale, invalid, overlapping, binary, encoding-changing, or hard-linked input.
    pub fn prepare_ranges(
        &self,
        file_id: FileId,
        expected_hash: ContentHash,
        edits: &[ByteEdit],
    ) -> ZxResult<PreparedFileEdit> {
        let record = self
            .index
            .snapshot()
            .file(file_id)
            .cloned()
            .ok_or_else(|| stale("file ID is not present in the current index"))?;
        if record.content_hash != expected_hash {
            return Err(stale("expected hash does not match the indexed file state"));
        }
        validate_record(&record)?;
        let original = self
            .index
            .read_file_state(file_id, &record.relative_path, expected_hash)?;
        let ordered = validate_ranges(edits, original.len())?;
        let result_bytes = apply_reference(&original, &ordered)?;
        let result_metadata = inspect_bytes(&result_bytes);
        if result_metadata.text_kind != TextKind::Text
            || result_metadata.encoding != record.encoding
        {
            return Err(ZxError::new(
                ErrorCode::UnsupportedEncoding,
                "edit would corrupt or change the indexed text encoding",
                Recoverability::Replan,
            ));
        }
        let current = self.filesystem.metadata_relative(&record.relative_path)?;
        if current.hard_link_count != Some(1) {
            return Err(hard_link_error());
        }
        let identity = matching_identity(record.filesystem_identity, current.filesystem_identity)?;
        Ok(PreparedFileEdit {
            file_id,
            relative_path: record.relative_path,
            original_hash: expected_hash,
            result_hash: ContentHash::digest(&result_bytes),
            filesystem_identity: identity,
            original_bytes: original,
            result_bytes,
        })
    }

    /// Explicitly creates a new text file without overwriting an existing path.
    ///
    /// # Errors
    ///
    /// Rejects binary/unsupported content, unsafe paths, existing destinations,
    /// write failures, and index publication failures.
    pub fn create_file(
        &self,
        relative_path: impl AsRef<Path>,
        content: &[u8],
        mkdir_parents: bool,
    ) -> ZxResult<FileMutationResult> {
        validate_new_text(content)?;
        let relative_path = validate_relative_path(relative_path)?;
        if !self.index.path_is_indexable(&relative_path) {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "create path is excluded from the project index",
                Recoverability::Replan,
            ));
        }
        if mkdir_parents
            && let Some(parent) = relative_path.parent()
            && !parent.as_os_str().is_empty()
        {
            self.filesystem.ensure_directory(parent)?;
        }
        let _path_lock = self.filesystem.lock_paths([relative_path.as_path()])?;
        self.filesystem.write_new_atomic(&relative_path, content)?;
        let hash = ContentHash::digest(content);
        let report = self
            .index
            .publish_created_file(&relative_path, hash)
            .map_err(index_update_failed)?;
        let indexed = self.index.snapshot();
        if indexed
            .file_by_path(&relative_path)
            .is_none_or(|record| record.content_hash != hash)
        {
            return Err(index_update_failed(ZxError::new(
                ErrorCode::VerificationFailed,
                "created file is not reflected in the index",
                Recoverability::Repair,
            )));
        }
        Ok(FileMutationResult {
            relative_path: Some(relative_path.clone()),
            content_hash: Some(hash),
            index_generation: report.generation,
        })
    }

    /// Deletes one indexed file only when its ID, hash, identity, and link count match.
    ///
    /// # Errors
    ///
    /// Rejects stale, hard-linked, escaping, missing, or failed deletions and
    /// reports index publication failure after a successful filesystem delete.
    pub fn delete_file(
        &self,
        file_id: FileId,
        expected_hash: ContentHash,
    ) -> ZxResult<FileMutationResult> {
        let record = self.indexed_record(file_id, expected_hash)?;
        let _path_lock = self.filesystem.lock_paths([&record.relative_path])?;
        let identity = record
            .filesystem_identity
            .ok_or_else(identity_unavailable)?;
        self.filesystem
            .remove_file_if(&record.relative_path, expected_hash, identity)?;
        let report = self
            .index
            .publish_deleted_file(file_id, &record.relative_path, expected_hash)
            .map_err(index_update_failed)?;
        if self.index.snapshot().file(file_id).is_some() {
            return Err(index_update_failed(ZxError::new(
                ErrorCode::VerificationFailed,
                "deleted file remains in the published index",
                Recoverability::Repair,
            )));
        }
        Ok(FileMutationResult {
            relative_path: None,
            content_hash: None,
            index_generation: report.generation,
        })
    }

    /// Renames or moves one indexed file to an exact, non-existing destination.
    ///
    /// # Errors
    ///
    /// Rejects stale state, hard links, unsafe paths, and destination collisions.
    pub fn rename_file(
        &self,
        file_id: FileId,
        expected_hash: ContentHash,
        destination: impl AsRef<Path>,
    ) -> ZxResult<FileMutationResult> {
        let record = self.indexed_record(file_id, expected_hash)?;
        let destination = validate_relative_path(destination)?;
        if !self.index.path_is_indexable(&destination) {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "rename destination is excluded from the project index",
                Recoverability::Replan,
            ));
        }
        let _path_locks = self
            .filesystem
            .lock_paths([record.relative_path.as_path(), destination.as_path()])?;
        let identity = record
            .filesystem_identity
            .ok_or_else(identity_unavailable)?;
        self.filesystem.rename_file_if(
            &record.relative_path,
            &destination,
            expected_hash,
            identity,
        )?;
        let report = self
            .index
            .publish_renamed_file(file_id, &record.relative_path, &destination, expected_hash)
            .map_err(index_update_failed)?;
        let snapshot = self.index.snapshot();
        let updated = snapshot.file(file_id).ok_or_else(|| {
            index_update_failed(stale("renamed file ID was not preserved by the index"))
        })?;
        if updated.relative_path != destination || updated.content_hash != expected_hash {
            return Err(index_update_failed(ZxError::new(
                ErrorCode::VerificationFailed,
                "renamed file is not reflected correctly in the index",
                Recoverability::Repair,
            )));
        }
        Ok(FileMutationResult {
            relative_path: Some(destination.clone()),
            content_hash: Some(expected_hash),
            index_generation: report.generation,
        })
    }

    /// Returns the indexed record for a delete/rename target after metadata checks.
    ///
    /// This deliberately does not read the file content. The protected mutation
    /// (`remove_file_if` / `rename_file_if`) re-opens the file under the path
    /// lock, validates its live identity and link count, and hashes the actual
    /// bytes as the authoritative pre-mutation check. A second full read before
    /// the lock would double the read/hash cost per mutation without adding any
    /// TOCTOU protection, because only the validation under the lock is bound to
    /// the same handle that performs the mutation.
    ///
    /// # Errors
    ///
    /// Rejects missing file IDs, hash drift against the published index, and
    /// records failing metadata validation (binary content, unsupported
    /// encoding, ambiguous hard links).
    fn indexed_record(
        &self,
        file_id: FileId,
        expected_hash: ContentHash,
    ) -> ZxResult<zx_index::FileRecord> {
        let record = self
            .index
            .snapshot()
            .file(file_id)
            .cloned()
            .ok_or_else(|| stale("file ID is not present in the current index"))?;
        if record.content_hash != expected_hash {
            return Err(stale("expected hash does not match the indexed file state"));
        }
        validate_record(&record)?;
        Ok(record)
    }
}

fn route_edits(edits: &[ByteEdit]) -> ZxResult<EditRoute> {
    match edits.len() {
        0 => Err(invalid_input("edit batch must not be empty")),
        1 => Ok(EditRoute::Minimal),
        _ => Ok(EditRoute::Fused),
    }
}

fn apply_minimal(original: &[u8], edit: &ByteEdit) -> ZxResult<Vec<u8>> {
    let start = usize::try_from(edit.start_byte).map_err(|_| invalid_range())?;
    let end = usize::try_from(edit.end_byte).map_err(|_| invalid_range())?;
    if start > end || end > original.len() {
        return Err(invalid_range());
    }
    let capacity = original
        .len()
        .checked_sub(end - start)
        .and_then(|size| size.checked_add(edit.replacement.len()))
        .ok_or_else(invalid_range)?;
    let mut result = Vec::with_capacity(capacity);
    result.extend_from_slice(&original[..start]);
    result.extend_from_slice(&edit.replacement);
    result.extend_from_slice(&original[end..]);
    Ok(result)
}

fn edit_metrics(
    routing_and_record_validation: Duration,
    edit_construction: Duration,
    filesystem: AtomicReplaceMetrics,
    index_update: Duration,
) -> EditMetrics {
    EditMetrics {
        routing_and_record_validation,
        source_validation: filesystem.source_validation,
        edit_construction,
        temporary_write: filesystem.temporary_write,
        temporary_verification: filesystem.temporary_verification,
        precommit_validation: filesystem.precommit_validation,
        replacement: filesystem.replacement,
        committed_verification: filesystem.committed_verification,
        index_update,
    }
}

fn validate_record(record: &zx_index::FileRecord) -> ZxResult<()> {
    if record.file_kind == FileKind::Binary {
        return Err(ZxError::new(
            ErrorCode::BinaryFile,
            "binary files cannot be edited by the text editing engine",
            Recoverability::Denied,
        ));
    }
    if !matches!(
        record.encoding,
        EncodingKind::Utf8 | EncodingKind::Utf8Bom | EncodingKind::Utf16Le | EncodingKind::Utf16Be
    ) {
        return Err(ZxError::new(
            ErrorCode::UnsupportedEncoding,
            "indexed file encoding is not safely editable",
            Recoverability::Denied,
        ));
    }
    if record.hard_link_count != Some(1) {
        return Err(hard_link_error());
    }
    Ok(())
}

fn validate_new_text(content: &[u8]) -> ZxResult<()> {
    let metadata = inspect_bytes(content);
    if metadata.text_kind == TextKind::Binary {
        return Err(ZxError::new(
            ErrorCode::BinaryFile,
            "binary content cannot be created by the text editing engine",
            Recoverability::Denied,
        ));
    }
    if metadata.text_kind != TextKind::Text
        || !matches!(
            metadata.encoding,
            EncodingKind::Utf8
                | EncodingKind::Utf8Bom
                | EncodingKind::Utf16Le
                | EncodingKind::Utf16Be
        )
    {
        return Err(ZxError::new(
            ErrorCode::UnsupportedEncoding,
            "new file content must use a recognized text encoding",
            Recoverability::Replan,
        ));
    }
    Ok(())
}

fn validate_ranges(edits: &[ByteEdit], original_len: usize) -> ZxResult<Vec<&ByteEdit>> {
    if edits.is_empty() {
        return Err(invalid_input("edit batch must not be empty"));
    }
    let mut ordered = edits.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|edit| (edit.start_byte, edit.end_byte));
    for edit in &ordered {
        let start = usize::try_from(edit.start_byte).map_err(|_| invalid_range())?;
        let end = usize::try_from(edit.end_byte).map_err(|_| invalid_range())?;
        if start > end || end > original_len {
            return Err(invalid_range());
        }
    }
    for pair in ordered.windows(2) {
        let left = &pair[0];
        let right = &pair[1];
        if left.start_byte == right.start_byte && left.end_byte == right.end_byte {
            return Err(ZxError::new(
                ErrorCode::DuplicateEdit,
                "duplicate edit ranges are forbidden",
                Recoverability::Replan,
            ));
        }
        if right.start_byte < left.end_byte || right.start_byte == left.start_byte {
            return Err(ZxError::new(
                ErrorCode::OverlappingEdits,
                "overlapping edit ranges are forbidden",
                Recoverability::Replan,
            ));
        }
    }
    Ok(ordered)
}

fn apply_reference(original: &[u8], edits: &[&ByteEdit]) -> ZxResult<Vec<u8>> {
    let removed = edits.iter().try_fold(0_usize, |total, edit| {
        let length =
            usize::try_from(edit.end_byte - edit.start_byte).map_err(|_| invalid_range())?;
        total.checked_add(length).ok_or_else(invalid_range)
    })?;
    let added = edits.iter().try_fold(0_usize, |total, edit| {
        total
            .checked_add(edit.replacement.len())
            .ok_or_else(invalid_range)
    })?;
    let capacity = original
        .len()
        .checked_sub(removed)
        .and_then(|value| value.checked_add(added))
        .ok_or_else(invalid_range)?;
    let mut result = Vec::with_capacity(capacity);
    let mut cursor = 0;
    for edit in edits {
        let start = usize::try_from(edit.start_byte).map_err(|_| invalid_range())?;
        let end = usize::try_from(edit.end_byte).map_err(|_| invalid_range())?;
        result.extend_from_slice(&original[cursor..start]);
        result.extend_from_slice(&edit.replacement);
        cursor = end;
    }
    result.extend_from_slice(&original[cursor..]);
    Ok(result)
}

/// Computes the exact edited result for original bytes without any I/O.
///
/// This is the same deterministic composition that `prepare_ranges` performs
/// on freshly read bytes: edits are validated (ranges, duplicates, overlaps)
/// and applied in original-content order. Callers must supply the true
/// original bytes for the edges to be meaningful.
///
/// # Errors
///
/// Rejects empty, invalid, duplicate, or overlapping edit ranges and ranges
/// that leave the original bytes.
pub fn compose_exact_result(original: &[u8], edits: &[ByteEdit]) -> ZxResult<Vec<u8>> {
    let ordered = validate_ranges(edits, original.len())?;
    apply_reference(original, &ordered)
}

fn matching_identity(
    indexed: Option<FileSystemIdentity>,
    current: Option<FileSystemIdentity>,
) -> ZxResult<FileSystemIdentity> {
    match (indexed, current) {
        (Some(indexed), Some(current)) if indexed == current => Ok(indexed),
        (Some(_), Some(_)) => Err(stale("file identity changed before edit")),
        _ => Err(identity_unavailable()),
    }
}

fn identity_unavailable() -> ZxError {
    ZxError::new(
        ErrorCode::InvalidOperation,
        "platform file identity is required for safe mutation",
        Recoverability::Denied,
    )
}

fn hard_link_error() -> ZxError {
    ZxError::new(
        ErrorCode::HardLinkAmbiguous,
        "files with multiple hard links cannot be edited",
        Recoverability::Denied,
    )
}

fn invalid_range() -> ZxError {
    ZxError::new(
        ErrorCode::InvalidRange,
        "edit byte range is outside the original file",
        Recoverability::Replan,
    )
}

fn invalid_input(message: &str) -> ZxError {
    ZxError::new(ErrorCode::InvalidInput, message, Recoverability::Replan)
}

fn stale(message: &str) -> ZxError {
    ZxError::new(ErrorCode::IndexStale, message, Recoverability::Refresh)
}

fn index_update_failed(error: ZxError) -> ZxError {
    let ZxError {
        code,
        message,
        recoverability: _,
    } = error;
    ZxError::new(
        ErrorCode::IndexUpdateFailed,
        format!(
            "file mutation succeeded but index update failed; rebuild required: {code:?}: {message}"
        ),
        Recoverability::Repair,
    )
}

#[cfg(test)]
mod router_tests {
    use super::{ByteEdit, EditRoute, route_edits};

    fn edit() -> ByteEdit {
        ByteEdit {
            start_byte: 0,
            end_byte: 0,
            replacement: vec![b'x'],
        }
    }

    #[test]
    fn router_is_structural_and_deterministic() {
        assert!(route_edits(&[]).is_err());
        assert_eq!(route_edits(&[edit()]).unwrap(), EditRoute::Minimal);
        assert_eq!(route_edits(&[edit(), edit()]).unwrap(), EditRoute::Fused);
        assert_eq!(route_edits(&vec![edit(); 1_000]).unwrap(), EditRoute::Fused);
    }
}
