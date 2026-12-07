use crate::sm3_bytes;

fn pad(index: usize) -> [u8; 32] {
    let mut input = Vec::with_capacity(19 + 4);
    input.extend_from_slice(b"sigil-pubkey-obf-v1");
    input.extend_from_slice(&(index as u32).to_le_bytes());
    sm3_bytes(&input)
}

/// XOR a public key with a deterministic pad.
///
/// This is obfuscation, not encryption: the public key is not a secret.
pub fn obfuscate(key: &[u8], index: usize) -> Vec<u8> {
    let pad = pad(index);
    key.iter()
        .enumerate()
        .map(|(i, byte)| byte ^ pad[i % pad.len()])
        .collect()
}

pub fn deobfuscate(obfuscated: &[u8], index: usize) -> Vec<u8> {
    obfuscate(obfuscated, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [0x04u8; 65];
        let obf = obfuscate(&key, 0);
        assert_ne!(obf, key);
        assert_eq!(deobfuscate(&obf, 0), key);
    }

    #[test]
    fn index_separates_pads() {
        let key = [0x04u8; 65];
        assert_ne!(obfuscate(&key, 0), obfuscate(&key, 1));
    }
}
