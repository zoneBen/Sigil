use sigil_crypto::{deobfuscate, key_id};

include!(concat!(env!("OUT_DIR"), "/trusted_keys.rs"));

pub fn trusted_keys() -> Vec<Vec<u8>> {
    TRUSTED_KEYS_OBF
        .iter()
        .enumerate()
        .map(|(index, key)| deobfuscate(key, index))
        .collect()
}

pub fn find_by_key_id(id: &[u8; 8]) -> Option<Vec<u8>> {
    trusted_keys()
        .into_iter()
        .find(|key| &key_id(key) == id && key.len() == 65 && key[0] == 0x04)
}

#[allow(dead_code)]
pub fn key_count() -> usize {
    TRUSTED_KEYS_OBF.len()
}
