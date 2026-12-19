use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};
use zx_fs::WorkspaceFs;
use zx_semantic_ir::SemanticFile;
use zx_types::{ContentHash, ErrorCode, FileId, Recoverability, ZxError, ZxResult};

const CACHE_DIRECTORY: &str = ".zx/semantic-cache";
const CACHE_SCHEMA: u16 = 1;
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheMode {
    StaticSafe,
    CompilerAssisted,
}

impl CacheMode {
    const fn code(self) -> &'static str {
        match self {
            Self::StaticSafe => "static",
            Self::CompilerAssisted => "compiler",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistentLookupState {
    Hit,
    Miss,
    Stale,
    Corrupt,
}

#[derive(Clone, Debug)]
pub struct PersistentSemanticLookup {
    pub state: PersistentLookupState,
    pub file: Option<SemanticFile>,
}

#[derive(Debug)]
pub struct PersistentSemanticCache {
    filesystem: Arc<WorkspaceFs>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Envelope {
    schema: u16,
    fingerprint: ContentHash,
    mode: String,
    semantic: SemanticFile,
}

impl PersistentSemanticCache {
    #[must_use]
    pub fn new(filesystem: Arc<WorkspaceFs>) -> Self {
        Self { filesystem }
    }

    #[must_use]
    pub fn load(
        &self,
        file_id: FileId,
        mode: CacheMode,
        expected_fingerprint: ContentHash,
        expected_content_hash: ContentHash,
    ) -> PersistentSemanticLookup {
        let path = cache_path(file_id, mode, expected_fingerprint);
        let content = match self.filesystem.read_relative(&path) {
            Ok(content) => content,
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::TargetNotFound | ErrorCode::FileDisappeared
                ) =>
            {
                return PersistentSemanticLookup {
                    state: PersistentLookupState::Miss,
                    file: None,
                };
            }
            Err(_) => {
                return PersistentSemanticLookup {
                    state: PersistentLookupState::Corrupt,
                    file: None,
                };
            }
        };
        if content.bytes.len() > MAX_CACHE_BYTES {
            return PersistentSemanticLookup {
                state: PersistentLookupState::Corrupt,
                file: None,
            };
        }
        let Ok(envelope) = serde_json::from_slice::<Envelope>(&content.bytes) else {
            return PersistentSemanticLookup {
                state: PersistentLookupState::Corrupt,
                file: None,
            };
        };
        if envelope.schema != CACHE_SCHEMA
            || envelope.mode != mode.code()
            || envelope.fingerprint != expected_fingerprint
            || envelope.semantic.file_id != file_id
        {
            return PersistentSemanticLookup {
                state: PersistentLookupState::Corrupt,
                file: None,
            };
        }
        if envelope.semantic.content_hash != expected_content_hash {
            return PersistentSemanticLookup {
                state: PersistentLookupState::Stale,
                file: None,
            };
        }
        PersistentSemanticLookup {
            state: PersistentLookupState::Hit,
            file: Some(envelope.semantic),
        }
    }

    /// # Errors
    ///
    /// Returns an I/O or workspace error when the cached semantic payload cannot
    /// be written durably.
    pub fn store(
        &self,
        mode: CacheMode,
        fingerprint: ContentHash,
        semantic: &SemanticFile,
    ) -> ZxResult<()> {
        self.filesystem.ensure_directory(CACHE_DIRECTORY)?;
        let path = cache_path(semantic.file_id, mode, fingerprint);
        let envelope = Envelope {
            schema: CACHE_SCHEMA,
            fingerprint,
            mode: mode.code().to_owned(),
            semantic: semantic.clone(),
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|error| {
            ZxError::new(
                ErrorCode::Internal,
                format!("failed to encode semantic cache: {error}"),
                Recoverability::Repair,
            )
        })?;
        if bytes.len() > MAX_CACHE_BYTES {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "semantic cache entry exceeds the bounded artifact size",
                Recoverability::Replan,
            ));
        }
        match self.filesystem.write_new_atomic(&path, &bytes) {
            Ok(()) => Ok(()),
            Err(error) if error.code == ErrorCode::DestinationExists => {
                // The cache key is content/fingerprint bound. An existing valid
                // entry is already the desired committed state. A corrupt entry
                // is deliberately not overwritten here: the next lookup will
                // reanalyze rather than trust it, while source correctness is
                // never coupled to cache repair.
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

fn cache_path(file_id: FileId, mode: CacheMode, fingerprint: ContentHash) -> PathBuf {
    let fingerprint = fingerprint.to_hex();
    PathBuf::from(format!(
        "{CACHE_DIRECTORY}/{file_id}-{}-{}.json",
        mode.code(),
        &fingerprint[..24]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tempfile::TempDir;
    use zx_semantic_ir::{FactConfidence, Provenance};
    use zx_types::LanguageKind;

    fn semantic(file_id: FileId, hash: ContentHash) -> SemanticFile {
        SemanticFile {
            file_id,
            relative_path: PathBuf::from("src/lib.rs"),
            language: LanguageKind::Rust,
            content_hash: hash,
            compiler_validated: false,
            functions: Vec::new(),
            ffi_boundaries: Vec::new(),
            diagnostics: Vec::new(),
            capabilities: zx_semantic_ir::SemanticCapabilities::default(),
            provenance: Provenance {
                producer: "test".into(),
                producer_version: "1".into(),
                toolchain: None,
                confidence: FactConfidence::Exact,
                assumptions: Vec::new(),
            },
            compiler_diagnostics: Vec::new(),
            compiler_status: zx_semantic_ir::CompilerValidationStatus::NotAttempted,
        }
    }

    #[test]
    fn committed_semantic_cache_survives_reopen() {
        let root = TempDir::new().unwrap();
        let fs = Arc::new(WorkspaceFs::open(root.path()).unwrap());
        let cache = PersistentSemanticCache::new(Arc::clone(&fs));
        let id = FileId::new();
        let source = ContentHash::digest(b"fn main() {}\n");
        let fingerprint = ContentHash::digest(b"semantic-context");
        cache
            .store(CacheMode::StaticSafe, fingerprint, &semantic(id, source))
            .unwrap();

        let reopened = PersistentSemanticCache::new(fs);
        let hit = reopened.load(id, CacheMode::StaticSafe, fingerprint, source);
        assert_eq!(hit.state, PersistentLookupState::Hit);
        assert_eq!(hit.file.unwrap().content_hash, source);
    }

    #[test]
    fn wrong_fingerprint_is_a_miss_not_stale_evidence() {
        let root = TempDir::new().unwrap();
        let fs = Arc::new(WorkspaceFs::open(root.path()).unwrap());
        let cache = PersistentSemanticCache::new(fs);
        let id = FileId::new();
        let source = ContentHash::digest(b"fn main() {}\n");
        let stored = ContentHash::digest(b"context-a");
        let current = ContentHash::digest(b"context-b");
        cache
            .store(CacheMode::StaticSafe, stored, &semantic(id, source))
            .unwrap();

        let lookup = cache.load(id, CacheMode::StaticSafe, current, source);
        assert_eq!(lookup.state, PersistentLookupState::Miss);
        assert!(lookup.file.is_none());
    }

    #[test]
    fn cache_paths_remain_below_internal_directory() {
        let path = cache_path(
            FileId::new(),
            CacheMode::CompilerAssisted,
            ContentHash::digest(b"fingerprint"),
        );
        assert!(path.starts_with(Path::new(CACHE_DIRECTORY)));
        assert!(
            !path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        );
    }
}
