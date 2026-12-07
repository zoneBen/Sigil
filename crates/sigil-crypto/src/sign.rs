use sm2::dsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};

use crate::{sm3_bytes, CryptoError};

/// GM/T 0003 default distinguishing identifier.
pub const DEFAULT_DIST_ID: &str = "1234567812345678";

pub fn sign_message(secret: &[u8], message: &[u8]) -> Result<[u8; 64], CryptoError> {
    let key =
        SigningKey::from_slice(DEFAULT_DIST_ID, secret).map_err(|_| CryptoError::InvalidKey)?;
    let signature: Signature = key.sign(message);
    let mut out = [0u8; 64];
    out.copy_from_slice(&signature.to_bytes());
    Ok(out)
}

pub fn verify_message(
    public_sec1: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    if public_sec1.len() != 65 || public_sec1.first() != Some(&0x04) {
        return Err(CryptoError::InvalidKey);
    }
    let key = VerifyingKey::from_sec1_bytes(DEFAULT_DIST_ID, public_sec1)
        .map_err(|_| CryptoError::InvalidKey)?;
    let signature = Signature::from_slice(signature).map_err(|_| CryptoError::Verify)?;
    Ok(key.verify(message, &signature).is_ok())
}

pub fn public_from_secret(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key =
        SigningKey::from_slice(DEFAULT_DIST_ID, secret).map_err(|_| CryptoError::InvalidKey)?;
    Ok(key.verifying_key().to_sec1_bytes().to_vec())
}

/// `SM3(public_key)[0..8]`
pub fn key_id(public_sec1: &[u8]) -> [u8; 8] {
    let digest = sm3_bytes(public_sec1);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

#[cfg(feature = "keygen")]
pub fn generate_keypair() -> Result<([u8; 32], Vec<u8>), CryptoError> {
    let mut secret = [0u8; 32];
    for _ in 0..64 {
        getrandom::fill(&mut secret).map_err(|e| CryptoError::Random(e.to_string()))?;
        if let Ok(key) = SigningKey::from_slice(DEFAULT_DIST_ID, &secret) {
            return Ok((secret, key.verifying_key().to_sec1_bytes().to_vec()));
        }
    }
    Err(CryptoError::InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev_key() -> ([u8; 32], Vec<u8>) {
        let secret: [u8; 32] =
            hex::decode("3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8")
                .unwrap()
                .try_into()
                .unwrap();
        let public = public_from_secret(&secret).unwrap();
        (secret, public)
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let (secret, public) = dev_key();
        let sig = sign_message(&secret, b"hello sigil").unwrap();
        assert!(verify_message(&public, b"hello sigil", &sig).unwrap());
        assert!(!verify_message(&public, b"hello sigiL", &sig).unwrap());
    }

    #[test]
    fn rejects_short_public_key() {
        let sig = [0u8; 64];
        assert!(matches!(
            verify_message(&[0x04; 10], b"x", &sig),
            Err(CryptoError::InvalidKey)
        ));
    }

    #[test]
    fn key_id_is_stable() {
        let (_, public) = dev_key();
        assert_eq!(key_id(&public), key_id(&public));
    }
}
