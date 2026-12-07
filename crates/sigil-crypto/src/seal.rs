use sm4_gcm::{sm4_gcm_aad_decrypt, sm4_gcm_aad_encrypt, Sm4Key};

use crate::kdf::hmac_sm3;
use crate::CryptoError;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 16;

/// Deterministic nonce derived from the plaintext.
///
/// The core has no RNG. Deriving the nonce from the plaintext avoids GCM
/// nonce reuse: different plaintexts get different nonces, and identical
/// plaintexts produce identical ciphertexts (which leaks nothing new).
pub fn seeded_nonce(nonce_key: &[u8; 32], plaintext: &[u8]) -> [u8; NONCE_LEN] {
    let digest = hmac_sm3(nonce_key, &[b"sigil/v1/nonce", plaintext]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&digest[..NONCE_LEN]);
    nonce
}

pub fn seal(
    enc_key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if enc_key.len() != KEY_LEN || nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let key = Sm4Key::from_slice(enc_key).map_err(|_| CryptoError::InvalidKey)?;
    Ok(sm4_gcm_aad_encrypt(&key, nonce, aad, plaintext))
}

pub fn open(
    enc_key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if enc_key.len() != KEY_LEN || nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidKey);
    }
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Decrypt);
    }
    let key = Sm4Key::from_slice(enc_key).map_err(|_| CryptoError::InvalidKey)?;
    sm4_gcm_aad_decrypt(&key, nonce, aad, ciphertext).map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_aad() {
        let key = [1u8; 16];
        let nonce = [2u8; 12];
        let sealed = seal(&key, &nonce, b"header", b"secret state").unwrap();
        assert_eq!(sealed.len(), b"secret state".len() + TAG_LEN);
        assert_eq!(
            open(&key, &nonce, b"header", &sealed).unwrap(),
            b"secret state"
        );
    }

    #[test]
    fn rejects_wrong_aad() {
        let key = [1u8; 16];
        let nonce = [2u8; 12];
        let sealed = seal(&key, &nonce, b"header", b"secret").unwrap();
        assert!(open(&key, &nonce, b"other", &sealed).is_err());
    }

    #[test]
    fn rejects_tampering() {
        let key = [1u8; 16];
        let nonce = [2u8; 12];
        let mut sealed = seal(&key, &nonce, b"h", b"secret").unwrap();
        sealed[0] ^= 1;
        assert!(open(&key, &nonce, b"h", &sealed).is_err());
    }

    #[test]
    fn nonce_depends_on_plaintext() {
        let key = [3u8; 32];
        assert_ne!(seeded_nonce(&key, b"a"), seeded_nonce(&key, b"b"));
        assert_eq!(seeded_nonce(&key, b"a"), seeded_nonce(&key, b"a"));
    }
}
