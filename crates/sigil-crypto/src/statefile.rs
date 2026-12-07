use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::kdf::{derive, hmac_sm3, hmac_sm3_verify, master_key};
use crate::seal::{open, seal, seeded_nonce, NONCE_LEN, TAG_LEN};
use crate::{sm3_bytes, CryptoError};

pub const FILE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 56;
pub const MAC_LEN: usize = 32;
pub const AAD_LEN: usize = 40;
/// Upper bound for a state/anchor payload. Real payloads are < 4 KiB.
pub const MAX_STATE_SIZE: usize = 1024 * 1024;

pub const STATE_MAGIC: &[u8; 4] = b"SGS1";
pub const ANCHOR_MAGIC: &[u8; 4] = b"SGA1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    State,
    Anchor,
}

impl FileKind {
    fn magic(self) -> &'static [u8; 4] {
        match self {
            Self::State => STATE_MAGIC,
            Self::Anchor => ANCHOR_MAGIC,
        }
    }

    fn enc_label(self) -> &'static [u8] {
        match self {
            Self::State => b"sigil/v1/state-enc",
            Self::Anchor => b"sigil/v1/anchor-enc",
        }
    }

    fn mac_label(self) -> &'static [u8] {
        match self {
            Self::State => b"sigil/v1/state-mac",
            Self::Anchor => b"sigil/v1/anchor-mac",
        }
    }

    fn nonce_label(self) -> &'static [u8] {
        match self {
            Self::State => b"sigil/v1/state-nonce",
            Self::Anchor => b"sigil/v1/anchor-nonce",
        }
    }
}

struct Keys {
    enc: [u8; 32],
    mac: [u8; 32],
    nonce: [u8; 32],
}

fn keys(kind: FileKind, license_id: &str, machine_id: &str, device_secret: &[u8]) -> Keys {
    let master = master_key(license_id, machine_id, device_secret);
    Keys {
        enc: derive(&master, kind.enc_label()),
        mac: derive(&master, kind.mac_label()),
        nonce: derive(&master, kind.nonce_label()),
    }
}

pub fn encode_file<T: Serialize>(
    kind: FileKind,
    value: &T,
    license_id: &str,
    machine_id: &str,
    device_secret: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let keys = keys(kind, license_id, machine_id, device_secret);
    let plaintext = serde_json::to_vec(value).map_err(|e| CryptoError::Serialize(e.to_string()))?;
    let nonce = seeded_nonce(&keys.nonce, &plaintext);
    let license_hash = sm3_bytes(license_id.as_bytes());

    let mut aad = Vec::with_capacity(AAD_LEN);
    aad.extend_from_slice(kind.magic());
    aad.push(FILE_VERSION);
    aad.push(0); // flags
    aad.extend_from_slice(&0u16.to_le_bytes()); // reserved
    aad.extend_from_slice(&license_hash);
    debug_assert_eq!(aad.len(), AAD_LEN);

    let ciphertext = seal(&keys.enc[..16], &nonce, &aad, &plaintext)?;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&aad);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    debug_assert_eq!(header.len(), HEADER_LEN);

    let mac = hmac_sm3(&keys.mac, &[header.as_slice(), ciphertext.as_slice()]);

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len() + MAC_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&mac);
    Ok(out)
}

pub fn decode_file<T: DeserializeOwned>(
    kind: FileKind,
    bytes: &[u8],
    license_id: &str,
    machine_id: &str,
    device_secret: &[u8],
) -> Result<T, CryptoError> {
    if bytes.len() < HEADER_LEN + TAG_LEN + MAC_LEN {
        return Err(CryptoError::Format("file too short".into()));
    }
    if &bytes[0..4] != kind.magic() {
        return Err(CryptoError::Format("bad magic".into()));
    }
    if bytes[4] != FILE_VERSION {
        return Err(CryptoError::Format(format!(
            "unsupported file version {}",
            bytes[4]
        )));
    }
    if bytes[5] != 0 || bytes[6] != 0 || bytes[7] != 0 {
        return Err(CryptoError::Format("unsupported flags".into()));
    }

    let expected_hash = sm3_bytes(license_id.as_bytes());
    if bytes[8..40] != expected_hash {
        return Err(CryptoError::BindingMismatch);
    }

    let ct_len = u32::from_le_bytes([bytes[52], bytes[53], bytes[54], bytes[55]]) as usize;
    if !(TAG_LEN..=MAX_STATE_SIZE).contains(&ct_len) {
        return Err(CryptoError::Format("ciphertext length out of range".into()));
    }
    let expected_len = HEADER_LEN
        .checked_add(ct_len)
        .and_then(|value| value.checked_add(MAC_LEN))
        .ok_or_else(|| CryptoError::Format("file length overflow".into()))?;
    if bytes.len() != expected_len {
        return Err(CryptoError::Format("file length mismatch".into()));
    }

    let header = &bytes[..HEADER_LEN];
    let ciphertext = &bytes[HEADER_LEN..HEADER_LEN + ct_len];
    let mac = &bytes[HEADER_LEN + ct_len..];

    let keys = keys(kind, license_id, machine_id, device_secret);
    if !hmac_sm3_verify(&keys.mac, &[header, ciphertext], mac) {
        return Err(CryptoError::Format("hmac mismatch".into()));
    }

    let aad = &header[..AAD_LEN];
    let nonce: [u8; NONCE_LEN] = header[40..52]
        .try_into()
        .map_err(|_| CryptoError::Format("bad nonce".into()))?;
    let plaintext = open(&keys.enc[..16], &nonce, aad, ciphertext)?;

    // Verify the deterministic nonce matches the recovered plaintext. This
    // binds the nonce to the content even if a caller reuses a header.
    if seeded_nonce(&keys.nonce, &plaintext) != nonce {
        return Err(CryptoError::Format("nonce mismatch".into()));
    }

    serde_json::from_slice(&plaintext).map_err(|e| CryptoError::Format(format!("json error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_format::{Anchor, State};

    const SECRET: [u8; 32] = [9u8; 32];

    #[test]
    fn state_roundtrip() {
        let state = State::new("LIC-1", "mid", 1_000, 1);
        let bytes = encode_file(FileKind::State, &state, "LIC-1", "mid", &SECRET).unwrap();
        let decoded: State = decode_file(FileKind::State, &bytes, "LIC-1", "mid", &SECRET).unwrap();
        assert_eq!(decoded.license_id, "LIC-1");
        assert_eq!(decoded.reset_count, 1);
    }

    #[test]
    fn anchor_roundtrip() {
        let anchor = Anchor {
            fmt: 1,
            license_id: "LIC-1".into(),
            machine_id: "mid".into(),
            reset_count: 2,
            global_tick: 9,
            last_seen: 100,
        };
        let bytes = encode_file(FileKind::Anchor, &anchor, "LIC-1", "mid", &SECRET).unwrap();
        let decoded: Anchor =
            decode_file(FileKind::Anchor, &bytes, "LIC-1", "mid", &SECRET).unwrap();
        assert_eq!(decoded.reset_count, 2);
    }

    #[test]
    fn rejects_wrong_license_binding() {
        let state = State::new("LIC-1", "mid", 1_000, 1);
        let bytes = encode_file(FileKind::State, &state, "LIC-1", "mid", &SECRET).unwrap();
        assert!(matches!(
            decode_file::<State>(FileKind::State, &bytes, "LIC-2", "mid", &SECRET),
            Err(CryptoError::BindingMismatch)
        ));
    }

    #[test]
    fn rejects_wrong_machine_binding() {
        let state = State::new("LIC-1", "mid", 1_000, 1);
        let bytes = encode_file(FileKind::State, &state, "LIC-1", "mid", &SECRET).unwrap();
        assert!(decode_file::<State>(FileKind::State, &bytes, "LIC-1", "other", &SECRET).is_err());
    }

    #[test]
    fn rejects_tampering() {
        let state = State::new("LIC-1", "mid", 1_000, 1);
        let mut bytes = encode_file(FileKind::State, &state, "LIC-1", "mid", &SECRET).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(decode_file::<State>(FileKind::State, &bytes, "LIC-1", "mid", &SECRET).is_err());
    }

    #[test]
    fn state_and_anchor_cannot_be_swapped() {
        let state = State::new("LIC-1", "mid", 1_000, 1);
        let bytes = encode_file(FileKind::State, &state, "LIC-1", "mid", &SECRET).unwrap();
        assert!(decode_file::<Anchor>(FileKind::Anchor, &bytes, "LIC-1", "mid", &SECRET).is_err());
    }
}
