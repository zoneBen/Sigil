//! Thin, pure-Rust wrappers around SM2 / SM3 / SM4-GCM.
//!
//! Everything in this crate is deterministic and I/O-free so it can run
//! inside `wasm32-unknown-unknown`.

pub mod kdf;
pub mod obfuscate;
pub mod seal;
pub mod sign;
pub mod statefile;

pub use kdf::{derive, hmac_sm3, master_key, KDF_SALT};
pub use obfuscate::{deobfuscate, obfuscate};
pub use seal::{open, seal, seeded_nonce, NONCE_LEN, TAG_LEN};
#[cfg(feature = "keygen")]
pub use sign::generate_keypair;
pub use sign::{key_id, public_from_secret, sign_message, verify_message, DEFAULT_DIST_ID};
pub use statefile::{decode_file, encode_file, FileKind};

use sm3::{Digest, Sm3};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key material")]
    InvalidKey,
    #[error("signing failed")]
    Sign,
    #[error("signature verification failed")]
    Verify,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
    #[error("random source failed: {0}")]
    Random(String),
    #[error("serialization failed: {0}")]
    Serialize(String),
    #[error("file format error: {0}")]
    Format(String),
    #[error("file is bound to another license")]
    BindingMismatch,
}

/// SM3 digest of arbitrary bytes.
pub fn sm3_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sm3::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

/// Lowercase hex SM3 digest.
pub fn sm3_hex(data: &[u8]) -> String {
    hex_encode(&sm3_bytes(data))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(TABLE[(byte >> 4) as usize] as char);
        out.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sm3_matches_standard_vector() {
        // GM/T 0004-2012 appendix A.1: SM3("abc")
        assert_eq!(
            sm3_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn sm3_empty() {
        // SM3("") from the same standard.
        assert_eq!(
            sm3_hex(b""),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
        );
    }
}
