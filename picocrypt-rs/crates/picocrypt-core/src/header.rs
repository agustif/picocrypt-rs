#[derive(Debug, Clone)]
pub struct Header {
    pub version: String,
    pub comments: String,
    pub flags: [u8; 5],
    pub argon2_salt: [u8; 16],
    pub hkdf_salt: [u8; 32],
    pub serpent_iv: [u8; 16],
    pub xchacha_nonce: [u8; 24],
    pub key_hash_sha3_512: [u8; 64],
    pub keyfile_hash_sha3_256: [u8; 32],
    pub mac_tag: [u8; 64],
}

impl Default for Header {
    fn default() -> Self {
        Self {
            version: String::new(),
            comments: String::new(),
            flags: [0u8; 5],
            argon2_salt: [0u8; 16],
            hkdf_salt: [0u8; 32],
            serpent_iv: [0u8; 16],
            xchacha_nonce: [0u8; 24],
            key_hash_sha3_512: [0u8; 64],
            keyfile_hash_sha3_256: [0u8; 32],
            mac_tag: [0u8; 64],
        }
    }
}

impl Header {
    pub fn new() -> Self {
        Self::default()
    }
}
