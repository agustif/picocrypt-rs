use chacha20::{cipher::{KeyIvInit, StreamCipher}, XChaCha20};
use sha3::{Digest, Sha3_256};

pub struct Deniability {
    pub enabled: bool,
}

pub fn wrap<'a>(enabled: bool, nonce24: &[u8; 24], salt16: &[u8; 16], data: &'a mut [u8]) -> &'a mut [u8] {
    if !enabled { return data; }
    let key = Sha3_256::digest(salt16);
    let mut cipher = XChaCha20::new((&key[..32]).into(), (nonce24).into());
    cipher.apply_keystream(data);
    data
}

pub fn unwrap<'a>(enabled: bool, nonce24: &[u8; 24], salt16: &[u8; 16], data: &'a mut [u8]) -> &'a mut [u8] {
    wrap(enabled, nonce24, salt16, data)
}
