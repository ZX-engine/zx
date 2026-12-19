use zx_types::{ContentHash, ErrorCode, Recoverability, ZxError, ZxResult};

pub(crate) const CONFIG_MAGIC: &[u8; 4] = b"ZXCF";
const CONFIG_SCHEMA_MAJOR: u16 = 1;
const CONFIG_SCHEMA_MINOR: u16 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceConfig {
    pub ignore_rules: Vec<String>,
    pub include_hidden: bool,
    pub follow_contained_read_symlinks: bool,
    pub max_file_bytes: u64,
    pub read_buffer_bytes: u32,
    pub daemon_idle_seconds: u32,
    pub log_level: LogLevel,
    pub allow_build_verification: bool,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            ignore_rules: vec![
                "node_modules".into(),
                "target".into(),
                "bin".into(),
                "obj".into(),
                "build".into(),
            ],
            include_hidden: false,
            follow_contained_read_symlinks: true,
            max_file_bytes: 64 * 1024 * 1024,
            read_buffer_bytes: 64 * 1024,
            daemon_idle_seconds: 300,
            log_level: LogLevel::Warn,
            allow_build_verification: false,
        }
    }
}

impl WorkspaceConfig {
    /// Validates bounded, component-oriented project configuration.
    ///
    /// # Errors
    ///
    /// Returns `InvalidConfiguration` for unsafe or unreasonable values.
    pub fn validate(&self) -> ZxResult<()> {
        if self.max_file_bytes == 0 || self.max_file_bytes > zx_types::MAX_IN_MEMORY_FILE_BYTES {
            return Err(invalid("max_file_bytes must be between 1 byte and 64 MiB"));
        }
        if !(4 * 1024..=16 * 1024 * 1024).contains(&self.read_buffer_bytes) {
            return Err(invalid(
                "read_buffer_bytes must be between 4 KiB and 16 MiB",
            ));
        }
        if self.ignore_rules.len() > 1024 {
            return Err(invalid("too many ignore rules"));
        }
        for rule in &self.ignore_rules {
            // IGNORE-INVENTORY: path-aware rules are allowed. A rule containing
            // `/` or `\` expresses an anchored subtree; every segment (of every
            // rule) must still be a plain, safe path component with optional
            // `*` wildcards. `..`, absolute roots, and empty segments stay
            // rejected, so rules can never traverse outside the workspace.
            if rule.is_empty() || rule.len() > 512 || rule.contains('\0') {
                return Err(invalid(
                    "ignore rules must be non-empty and at most 512 bytes",
                ));
            }
            for segment in rule.split(['/', '\\']) {
                if segment.is_empty() || segment.len() > 255 || matches!(segment, "." | "..") {
                    return Err(invalid(
                        "ignore rule segments must be plain path components (optionally containing '*' wildcards)",
                    ));
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CONFIG_MAGIC);
        bytes.extend_from_slice(&CONFIG_SCHEMA_MAJOR.to_le_bytes());
        bytes.extend_from_slice(&CONFIG_SCHEMA_MINOR.to_le_bytes());
        bytes.push(u8::from(self.include_hidden));
        bytes.push(u8::from(self.follow_contained_read_symlinks));
        bytes.push(u8::from(self.allow_build_verification));
        bytes.push(log_level_byte(self.log_level));
        bytes.extend_from_slice(&self.max_file_bytes.to_le_bytes());
        bytes.extend_from_slice(&self.read_buffer_bytes.to_le_bytes());
        bytes.extend_from_slice(&self.daemon_idle_seconds.to_le_bytes());
        let count = u16::try_from(self.ignore_rules.len()).expect("validated rule count fits u16");
        bytes.extend_from_slice(&count.to_le_bytes());
        for rule in &self.ignore_rules {
            let length = u16::try_from(rule.len()).expect("validated rule length fits u16");
            bytes.extend_from_slice(&length.to_le_bytes());
            bytes.extend_from_slice(rule.as_bytes());
        }
        append_checksum(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> ZxResult<Self> {
        let payload = verify_checksum(bytes, *CONFIG_MAGIC)?;
        let mut reader = Reader::new(&payload[4..]);
        let major = reader.u16()?;
        let minor = reader.u16()?;
        if major != CONFIG_SCHEMA_MAJOR || minor > CONFIG_SCHEMA_MINOR {
            return Err(invalid("unsupported configuration schema"));
        }
        let include_hidden = reader.boolean()?;
        let follow_contained_read_symlinks = reader.boolean()?;
        let allow_build_verification = reader.boolean()?;
        let log_level = parse_log_level(reader.byte()?)?;
        let max_file_bytes = reader.u64()?;
        let read_buffer_bytes = reader.u32()?;
        let daemon_idle_seconds = reader.u32()?;
        let count = usize::from(reader.u16()?);
        if count > 1024 {
            return Err(invalid("too many ignore rules"));
        }
        let mut ignore_rules = Vec::with_capacity(count);
        for _ in 0..count {
            ignore_rules.push(reader.string()?);
        }
        reader.finish()?;
        let config = Self {
            ignore_rules,
            include_hidden,
            follow_contained_read_symlinks,
            max_file_bytes,
            read_buffer_bytes,
            daemon_idle_seconds,
            log_level,
            allow_build_verification,
        };
        config.validate()?;
        Ok(config)
    }
}

pub(crate) fn append_checksum(mut payload: Vec<u8>) -> Vec<u8> {
    let checksum = ContentHash::digest(&payload);
    payload.extend_from_slice(checksum.as_bytes());
    payload
}

pub(crate) fn verify_checksum(bytes: &[u8], magic: [u8; 4]) -> ZxResult<&[u8]> {
    if bytes.len() < 4 + 32 || bytes.get(..4) != Some(magic.as_slice()) {
        return Err(invalid("invalid metadata header"));
    }
    let payload_length = bytes.len() - 32;
    let (payload, checksum) = bytes.split_at(payload_length);
    if ContentHash::digest(payload).as_bytes() != checksum {
        return Err(invalid("metadata checksum mismatch"));
    }
    Ok(payload)
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    pub(crate) fn byte(&mut self) -> ZxResult<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn boolean(&mut self) -> ZxResult<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid("invalid boolean")),
        }
    }
    pub(crate) fn u16(&mut self) -> ZxResult<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().expect("exact slice"),
        ))
    }
    pub(crate) fn u32(&mut self) -> ZxResult<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("exact slice"),
        ))
    }
    pub(crate) fn u64(&mut self) -> ZxResult<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("exact slice"),
        ))
    }
    pub(crate) fn fixed<const N: usize>(&mut self) -> ZxResult<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("exact slice"))
    }
    pub(crate) fn string(&mut self) -> ZxResult<String> {
        let length = usize::from(self.u16()?);
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| invalid("invalid UTF-8 metadata string"))
    }
    pub(crate) fn finish(self) -> ZxResult<()> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid("trailing metadata bytes"))
        }
    }
    fn take(&mut self, count: usize) -> ZxResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| invalid("metadata length overflow"))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| invalid("truncated metadata"))?;
        self.position = end;
        Ok(value)
    }
}

fn log_level_byte(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 0,
        LogLevel::Warn => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
        LogLevel::Trace => 4,
    }
}
fn parse_log_level(value: u8) -> ZxResult<LogLevel> {
    match value {
        0 => Ok(LogLevel::Error),
        1 => Ok(LogLevel::Warn),
        2 => Ok(LogLevel::Info),
        3 => Ok(LogLevel::Debug),
        4 => Ok(LogLevel::Trace),
        _ => Err(invalid("invalid log level")),
    }
}
pub(crate) fn invalid(message: &str) -> ZxError {
    ZxError::new(
        ErrorCode::InvalidConfiguration,
        message,
        Recoverability::Repair,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_codec_is_deterministic_and_round_trips() {
        let config = WorkspaceConfig::default();
        let first = config.encode();
        assert_eq!(first, config.encode());
        assert_eq!(WorkspaceConfig::decode(&first).unwrap(), config);
    }

    #[test]
    fn configuration_codec_rejects_corruption() {
        let mut bytes = WorkspaceConfig::default().encode();
        bytes[8] ^= 1;
        assert_eq!(
            WorkspaceConfig::decode(&bytes).unwrap_err().code,
            ErrorCode::InvalidConfiguration
        );
    }
}
