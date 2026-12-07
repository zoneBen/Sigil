use crate::error::{CoreError, CoreResult, ErrorCode};

pub const LICENSE_MAGIC: &[u8; 6] = b"SIGIL1";
pub const LICENSE_VERSION: u8 = 1;
pub const MAX_PAYLOAD_SIZE: usize = 1024 * 1024;
pub const HEADER_SIZE: usize = 13;
pub const SIGNATURE_SIZE: usize = 64;
pub const KEY_ID_SIZE: usize = 8;
pub const MAX_LICENSE_SIZE: usize = HEADER_SIZE + MAX_PAYLOAD_SIZE + SIGNATURE_SIZE + KEY_ID_SIZE;

/// Parsed `.sigil` container. The signature covers `payload` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseFile {
    pub flags: u16,
    pub payload: Vec<u8>,
    pub signature: [u8; SIGNATURE_SIZE],
    pub key_id: [u8; KEY_ID_SIZE],
}

impl LicenseFile {
    pub fn new(
        payload: Vec<u8>,
        signature: [u8; SIGNATURE_SIZE],
        key_id: [u8; KEY_ID_SIZE],
    ) -> CoreResult<Self> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_SIZE {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "payload size out of range",
            ));
        }
        Ok(Self {
            flags: 0,
            payload,
            signature,
            key_id,
        })
    }

    pub fn parse(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() < HEADER_SIZE + SIGNATURE_SIZE + KEY_ID_SIZE {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "license file too short",
            ));
        }
        if &bytes[0..6] != LICENSE_MAGIC {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "bad license magic",
            ));
        }
        if bytes[6] != LICENSE_VERSION {
            return Err(CoreError::new(
                ErrorCode::UnsupportedVersion,
                format!("unsupported license version {}", bytes[6]),
            ));
        }
        let flags = u16::from_le_bytes([bytes[7], bytes[8]]);
        let payload_len = u32::from_le_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]) as usize;
        if payload_len == 0 || payload_len > MAX_PAYLOAD_SIZE {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "payload length out of range",
            ));
        }
        let expected = HEADER_SIZE + payload_len + SIGNATURE_SIZE + KEY_ID_SIZE;
        if bytes.len() != expected {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                format!(
                    "license length mismatch: expected {expected}, got {}",
                    bytes.len()
                ),
            ));
        }

        let payload = bytes[HEADER_SIZE..HEADER_SIZE + payload_len].to_vec();
        let sig_start = HEADER_SIZE + payload_len;
        let mut signature = [0u8; SIGNATURE_SIZE];
        signature.copy_from_slice(&bytes[sig_start..sig_start + SIGNATURE_SIZE]);
        let key_start = sig_start + SIGNATURE_SIZE;
        let mut key_id = [0u8; KEY_ID_SIZE];
        key_id.copy_from_slice(&bytes[key_start..key_start + KEY_ID_SIZE]);

        Ok(Self {
            flags,
            payload,
            signature,
            key_id,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HEADER_SIZE + self.payload.len() + SIGNATURE_SIZE + KEY_ID_SIZE);
        out.extend_from_slice(LICENSE_MAGIC);
        out.push(LICENSE_VERSION);
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.key_id);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> LicenseFile {
        LicenseFile {
            flags: 0,
            payload: br#"{"fmt":1}"#.to_vec(),
            signature: [7u8; 64],
            key_id: [9u8; 8],
        }
    }

    #[test]
    fn roundtrip() {
        let file = sample();
        let bytes = file.to_bytes();
        assert_eq!(LicenseFile::parse(&bytes).unwrap(), file);
    }

    #[test]
    fn rejects_truncated() {
        let mut bytes = sample().to_bytes();
        bytes.pop();
        assert_eq!(
            LicenseFile::parse(&bytes).unwrap_err().code,
            ErrorCode::InvalidFormat
        );
    }

    #[test]
    fn rejects_extra_bytes() {
        let mut bytes = sample().to_bytes();
        bytes.push(0);
        assert!(LicenseFile::parse(&bytes).is_err());
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = sample().to_bytes();
        bytes[0] = b'X';
        assert!(LicenseFile::parse(&bytes).is_err());
    }

    #[test]
    fn rejects_unknown_version() {
        let mut bytes = sample().to_bytes();
        bytes[6] = 2;
        assert_eq!(
            LicenseFile::parse(&bytes).unwrap_err().code,
            ErrorCode::UnsupportedVersion
        );
    }

    #[test]
    fn rejects_zero_payload() {
        let file = LicenseFile {
            payload: Vec::new(),
            ..sample()
        };
        // to_bytes would produce a zero-length payload; parse must reject it.
        let mut bytes = file.to_bytes();
        bytes[9..13].copy_from_slice(&0u32.to_le_bytes());
        // Remove payload bytes to keep the length consistent is unnecessary:
        // the length check fires first.
        assert!(LicenseFile::parse(&bytes).is_err());
    }
}
