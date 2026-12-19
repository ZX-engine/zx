use crate::config::{Reader, append_checksum, invalid, verify_checksum};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zx_types::{ContentHash, ProjectId, WorkspaceId, ZxResult};

const MANIFEST_MAGIC: &[u8; 4] = b"ZXMF";
const MANIFEST_SCHEMA_MAJOR: u16 = 1;
const MANIFEST_SCHEMA_MINOR: u16 = 0;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataManifest {
    pub schema_major: u16,
    pub schema_minor: u16,
    pub zx_version: String,
    pub project_id: ProjectId,
    pub workspace_id: WorkspaceId,
    pub workspace_root_hash: ContentHash,
    pub config_hash: ContentHash,
    pub created_unix_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MetadataState {
    Missing,
    Valid(MetadataManifest),
    Invalid(String),
}

impl MetadataManifest {
    #[must_use]
    pub(crate) fn new(root: &Path, config_hash: ContentHash) -> Self {
        let created_unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        Self {
            schema_major: MANIFEST_SCHEMA_MAJOR,
            schema_minor: MANIFEST_SCHEMA_MINOR,
            zx_version: env!("CARGO_PKG_VERSION").to_owned(),
            project_id: ProjectId::new(),
            workspace_id: WorkspaceId::new(),
            workspace_root_hash: root_hash(root),
            config_hash,
            created_unix_seconds,
        }
    }

    #[must_use]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MANIFEST_MAGIC);
        bytes.extend_from_slice(&self.schema_major.to_le_bytes());
        bytes.extend_from_slice(&self.schema_minor.to_le_bytes());
        let version_length =
            u16::try_from(self.zx_version.len()).expect("package version fits u16");
        bytes.extend_from_slice(&version_length.to_le_bytes());
        bytes.extend_from_slice(self.zx_version.as_bytes());
        bytes.extend_from_slice(self.project_id.as_bytes());
        bytes.extend_from_slice(self.workspace_id.as_bytes());
        bytes.extend_from_slice(self.workspace_root_hash.as_bytes());
        bytes.extend_from_slice(self.config_hash.as_bytes());
        bytes.extend_from_slice(&self.created_unix_seconds.to_le_bytes());
        append_checksum(bytes)
    }

    pub(crate) fn decode(bytes: &[u8], root: &Path) -> ZxResult<Self> {
        let payload = verify_checksum(bytes, *MANIFEST_MAGIC)?;
        let mut reader = Reader::new(&payload[4..]);
        let schema_major = reader.u16()?;
        let schema_minor = reader.u16()?;
        if schema_major != MANIFEST_SCHEMA_MAJOR || schema_minor > MANIFEST_SCHEMA_MINOR {
            return Err(invalid("unsupported manifest schema"));
        }
        let zx_version = reader.string()?;
        let project_id = ProjectId::from_bytes(reader.fixed()?);
        let workspace_id = WorkspaceId::from_bytes(reader.fixed()?);
        let workspace_root_hash = ContentHash::from_bytes(reader.fixed()?);
        let config_hash = ContentHash::from_bytes(reader.fixed()?);
        let created_unix_seconds = reader.u64()?;
        reader.finish()?;
        if workspace_root_hash != root_hash(root) {
            return Err(invalid("metadata belongs to a different workspace root"));
        }
        Ok(Self {
            schema_major,
            schema_minor,
            zx_version,
            project_id,
            workspace_id,
            workspace_root_hash,
            config_hash,
            created_unix_seconds,
        })
    }
}

fn root_hash(root: &Path) -> ContentHash {
    ContentHash::digest(root.as_os_str().as_encoded_bytes())
}
