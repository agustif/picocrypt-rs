use std::io::{Read, Result as IoResult};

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
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        // Simple PCV1 header: magic(4) | flags(5) | len(comments u32be) | comments | salts/iv/nonce
        let mut buf = Vec::new();
        buf.extend_from_slice(b"PCV1");
        buf.extend_from_slice(&self.flags);
        let comment_bytes = self.comments.as_bytes();
        let len = u32::try_from(comment_bytes.len()).unwrap_or(u32::MAX).to_be_bytes();
        buf.extend_from_slice(&len);
        buf.extend_from_slice(comment_bytes);
        buf.extend_from_slice(&self.argon2_salt);
        buf.extend_from_slice(&self.hkdf_salt);
        buf.extend_from_slice(&self.serpent_iv);
        buf.extend_from_slice(&self.xchacha_nonce);
        buf.extend_from_slice(&self.key_hash_sha3_512);
        buf.extend_from_slice(&self.keyfile_hash_sha3_256);
        buf
    }

    /// Decode header bytes into a `Header` and return it with bytes consumed.
    ///
    /// # Errors
    /// Returns an error if the buffer does not conform to the expected header
    /// structure or is otherwise malformed.
    /// # Panics
    /// Panics if integer conversions fail; inputs are length-checked first.
    pub fn decode(src: &[u8]) -> Result<(Self, usize), &'static str> {
        let mut off = 0usize;
        if src.len() < 4 { return Err("short header"); }
        if &src[0..4] != b"PCV1" { return Err("bad magic"); }
        off += 4;
        if src.len() < off + 5 + 4 { return Err("short header"); }
        let mut flags = [0u8; 5];
        flags.copy_from_slice(&src[off..off+5]);
        off += 5;
        let len = u32::from_be_bytes(src[off..off+4].try_into().unwrap()) as usize;
        off += 4;
        if src.len() < off + len + 16 + 32 + 16 + 24 + 64 + 32 { return Err("short header"); }
        let comments = String::from_utf8_lossy(&src[off..off+len]).to_string();
        off += len;
        let mut argon2_salt = [0u8; 16];
        argon2_salt.copy_from_slice(&src[off..off+16]);
        off += 16;
        let mut hkdf_salt = [0u8; 32];
        hkdf_salt.copy_from_slice(&src[off..off+32]);
        off += 32;
        let mut serpent_iv = [0u8; 16];
        serpent_iv.copy_from_slice(&src[off..off+16]);
        off += 16;
        let mut xchacha_nonce = [0u8; 24];
        xchacha_nonce.copy_from_slice(&src[off..off+24]);
        off += 24;
        let mut key_hash_sha3_512 = [0u8; 64];
        key_hash_sha3_512.copy_from_slice(&src[off..off+64]);
        off += 64;
        let mut keyfile_hash_sha3_256 = [0u8; 32];
        keyfile_hash_sha3_256.copy_from_slice(&src[off..off+32]);
        off += 32;

        let h = Header {
            version: "PCV1".to_string(),
            flags,
            comments,
            argon2_salt,
            hkdf_salt,
            serpent_iv,
            xchacha_nonce,
            key_hash_sha3_512,
            keyfile_hash_sha3_256,
            ..Default::default()
        };
        Ok((h, off))
    }

    /// Read and decode a header from a reader.
    /// # Errors
    /// Returns `InvalidData` if the header is malformed.
    ///
    /// # Panics
    /// Panics if integer conversions fail; inputs are length-checked first.
    pub fn read_from<R: Read>(mut r: R) -> IoResult<Self> {
        let mut fixed = [0u8; 13]; // magic(4)+flags(5)+len(4)
        r.read_exact(&mut fixed)?;
        if &fixed[0..4] != b"PCV1" { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad magic")); }
        let len = u32::from_be_bytes(fixed[9..13].try_into().unwrap()) as usize;
        let mut rest = vec![0u8; len + 16 + 32 + 16 + 24 + 64 + 32];
        r.read_exact(&mut rest)?;
        let mut buf = Vec::with_capacity(13 + rest.len());
        buf.extend_from_slice(&fixed);
        buf.extend_from_slice(&rest);
        let (h, _consumed) = Self::decode(&buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(h)
    }
}
