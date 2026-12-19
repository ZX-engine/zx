//! Filesystem-backed transaction verification.

use std::{path::PathBuf, sync::Arc};
use zx_fs::{WorkspaceFs, inspect_bytes};
use zx_index::ProjectIndex;
use zx_types::{
    ContentHash, Deadline, EncodingKind, ErrorCode, FileId, LineEnding, Recoverability, ZxError,
    ZxResult,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedFileState {
    pub file_id: Option<FileId>,
    pub relative_path: PathBuf,
    pub content_hash: Option<ContentHash>,
    pub size: Option<u64>,
    pub encoding: Option<EncodingKind>,
    pub line_ending: Option<LineEnding>,
}

impl ExpectedFileState {
    #[must_use]
    pub fn absent(relative_path: PathBuf) -> Self {
        Self {
            file_id: None,
            relative_path,
            content_hash: None,
            size: None,
            encoding: None,
            line_ending: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationReport {
    pub files_verified: usize,
    pub bytes_read: u64,
    pub index_generation: u64,
}

#[derive(Debug)]
pub struct VerificationEngine {
    filesystem: Arc<WorkspaceFs>,
    index: Arc<ProjectIndex>,
}

impl VerificationEngine {
    #[must_use]
    pub fn new(index: Arc<ProjectIndex>) -> Self {
        Self {
            filesystem: index.filesystem(),
            index,
        }
    }

    /// Verifies actual filesystem bytes and the published index for every state.
    ///
    /// # Errors
    ///
    /// Returns structured filesystem, verification, or index-consistency errors.
    pub fn verify(&self, states: &[ExpectedFileState]) -> ZxResult<VerificationReport> {
        self.verify_with_deadline(states, &Deadline::unbounded())
    }

    /// Same as [`Self::verify`] with cooperative deadline cancellation at
    /// per-state checkpoints. Verification reads are read-only, so a canceled
    /// verification leaves the workspace and index untouched.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::verify`] plus `Canceled`.
    pub fn verify_with_deadline(
        &self,
        states: &[ExpectedFileState],
        deadline: &Deadline,
    ) -> ZxResult<VerificationReport> {
        let snapshot = self.index.snapshot();
        let mut bytes_read = 0_u64;
        for expected in states {
            deadline.check()?;
            let exists = self.filesystem.path_exists(&expected.relative_path)?;
            let Some(expected_hash) = expected.content_hash else {
                if exists {
                    return Err(verification_failed("expected deleted path still exists"));
                }
                if snapshot.file_by_path(&expected.relative_path).is_some() {
                    return Err(index_inconsistent("deleted path remains indexed"));
                }
                continue;
            };
            if !exists {
                return Err(verification_failed("expected transaction file is missing"));
            }
            let content = self.filesystem.read_relative(&expected.relative_path)?;
            bytes_read = bytes_read.saturating_add(content.bytes.len() as u64);
            let inspected = inspect_bytes(&content.bytes);
            if content.hash != expected_hash
                || expected
                    .size
                    .is_some_and(|size| size != content.bytes.len() as u64)
                || expected
                    .encoding
                    .is_some_and(|value| value != inspected.encoding)
                || expected
                    .line_ending
                    .is_some_and(|value| value != inspected.line_ending)
            {
                return Err(verification_failed(
                    "actual file content or metadata differs from transaction result",
                ));
            }
            let record = snapshot
                .file_by_path(&expected.relative_path)
                .ok_or_else(|| index_inconsistent("verified filesystem path is not indexed"))?;
            let metadata = self.filesystem.metadata_relative(&expected.relative_path)?;
            if expected.file_id.is_some_and(|id| id != record.id)
                || record.content_hash != expected_hash
                || record.size != content.bytes.len() as u64
                || record.encoding != inspected.encoding
                || record.line_ending != inspected.line_ending
                || record.filesystem_identity != metadata.filesystem_identity
                || record.hard_link_count != Some(1)
            {
                return Err(index_inconsistent(
                    "index state differs from verified filesystem state",
                ));
            }
        }
        // A single expected state has no mid-loop boundary, so the final
        // check here guarantees an in-flight budget overrun is still
        // reported as Canceled instead of a silently-successful return
        // whose latency exceeded the deadline.
        deadline.check()?;
        Ok(VerificationReport {
            files_verified: states.len(),
            bytes_read,
            index_generation: snapshot.generation(),
        })
    }
}

fn verification_failed(message: &str) -> ZxError {
    ZxError::new(
        ErrorCode::VerificationFailed,
        message,
        Recoverability::Repair,
    )
}
fn index_inconsistent(message: &str) -> ZxError {
    ZxError::new(
        ErrorCode::IndexInconsistent,
        message,
        Recoverability::Repair,
    )
}
