//! Conservative raw-firmware profile recovery.

use zx_binary::{Architecture, BinaryFormat, inspect};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirmwareProfile {
    pub architecture: Architecture,
    pub load_address: Option<u64>,
    pub initial_stack_pointer: Option<u64>,
    pub reset_vector: Option<u64>,
    pub confidence: FirmwareConfidence,
    pub assumptions: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirmwareConfidence {
    High,
    Medium,
    Low,
    Unknown,
}

#[must_use]
pub fn analyze(bytes: &[u8]) -> FirmwareProfile {
    let binary = inspect(bytes);
    if binary.format != BinaryFormat::Raw {
        return FirmwareProfile {
            architecture: binary.architecture,
            load_address: None,
            initial_stack_pointer: None,
            reset_vector: None,
            confidence: FirmwareConfidence::High,
            assumptions: vec![
                "architecture derived from recognized executable/object header".into(),
            ],
        };
    }
    if bytes.len() >= 8 {
        let sp = u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
        let reset = u64::from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]));
        let plausible_ram = (0x1000_0000..0x6000_0000).contains(&sp);
        let thumb = reset & 1 == 1;
        if plausible_ram && thumb {
            return FirmwareProfile {
                architecture: Architecture::Arm,
                load_address: Some(0),
                initial_stack_pointer: Some(sp),
                reset_vector: Some(reset & !1),
                confidence: FirmwareConfidence::Medium,
                assumptions: vec![
                    "vector table interpreted as little-endian Cortex-M style".into(),
                    "reset vector Thumb bit was set".into(),
                ],
            };
        }
    }
    FirmwareProfile {
        architecture: Architecture::Unknown,
        load_address: None,
        initial_stack_pointer: None,
        reset_vector: None,
        confidence: FirmwareConfidence::Unknown,
        assumptions: vec![
            "raw image lacks enough metadata for a defensible architecture profile".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_plausible_cortex_m_vectors() {
        let mut bytes = vec![0; 32];
        bytes[..4].copy_from_slice(&0x2000_1000_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x0800_0101_u32.to_le_bytes());
        let profile = analyze(&bytes);
        assert_eq!(profile.architecture, Architecture::Arm);
        assert_eq!(profile.reset_vector, Some(0x0800_0100));
    }
}
