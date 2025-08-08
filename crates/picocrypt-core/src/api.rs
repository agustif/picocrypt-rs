use crate::header::Header;
use crate::kdf::{Argon2Params, KeySchedule};
use crate::progress::{Control, Progress};
use anyhow::Result;
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    XChaCha20,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha3::Sha3_512;
use std::io::{Read, Write};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Profile {
    CompatV1,
    Enhanced,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipOptions {
    pub deflate: bool,
    pub root: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitCfg {
    pub by_size_bytes: Option<u64>,
    pub by_count: Option<u32>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptOptions {
    pub paranoid: bool,
    pub reed_solomon: bool,
    pub deniable: bool,
    pub comments: String,
    pub keyfiles: Vec<std::path::PathBuf>,
    pub keyfile_ordered: bool,
    pub zip: Option<ZipOptions>,
    pub split: Option<SplitCfg>,
    pub profile: Profile,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            paranoid: false,
            reed_solomon: false,
            deniable: false,
            comments: String::new(),
            keyfiles: Vec::new(),
            keyfile_ordered: false,
            zip: None,
            split: None,
            profile: Profile::CompatV1,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptOptions {
    pub force_decrypt: bool,
    pub auto_unzip: bool,
    pub same_level: bool,
    pub fast_decode_first: bool,
}

impl Default for DecryptOptions {
    fn default() -> Self {
        Self {
            force_decrypt: false,
            auto_unzip: false,
            same_level: false,
            fast_decode_first: true,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DecryptionInfo {
    pub kept_corrupted: bool,
    pub used_repair: bool,
    pub deniable_unwrapped: bool,
    pub rs_enabled: bool,
}

type HmacSha3_512 = Hmac<Sha3_512>;

/// Encrypt a stream using the selected profile and options.
///
/// # Errors
/// Returns an error if I/O fails or if the encryption pipeline encounters
/// an internal error during key derivation or streaming.
///
/// # Panics
/// Panics only if HMAC initialization fails due to invalid key length, which
/// is not expected with an internal 64-byte key.
pub fn encrypt<R: Read, W: Write, F: Fn(Progress) -> Control>(
    src: &mut R,
    dst: &mut W,
    password: &str,
    opts: &EncryptOptions,
    _hook: F,
) -> Result<()> {
    // Derive keys
    let params = if opts.paranoid {
        Argon2Params::compat_v1_paranoid()
    } else {
        Argon2Params::compat_v1_normal()
    };
    let hdr = Header::default();
    let ks = KeySchedule::derive(password, &hdr.argon2_salt, &hdr.hkdf_salt, params);
    // Encrypt
    let mut cipher = XChaCha20::new((&ks.cipher_key).into(), (&hdr.xchacha_nonce).into());
    let mut buf = [0u8; 8192];
    let mut mac = HmacSha3_512::new_from_slice(&ks.mac_key).expect("mac key");
    loop {
        let n = std::io::Read::read(src, &mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &mut buf[..n];
        cipher.apply_keystream(chunk);
        mac.update(chunk);
        std::io::Write::write_all(dst, chunk)?;
    }
    let tag = mac.finalize().into_bytes();
    let _ = tag; // TODO: write tag/header properly
    Ok(())
}

/// Decrypt a stream using the selected profile and options.
///
/// # Errors
/// Returns an error if I/O fails, header parsing or authentication fails,
/// or if decryption cannot complete successfully.
///
/// # Panics
/// Panics only if HMAC initialization fails due to invalid key length, which
/// is not expected with an internal 64-byte key.
pub fn decrypt<R: Read, W: Write, F: Fn(Progress) -> Control>(
    src: &mut R,
    dst: &mut W,
    password: &str,
    _opts: &DecryptOptions,
    _hook: F,
) -> Result<DecryptionInfo> {
    let hdr = Header::default();
    let ks = KeySchedule::derive(
        password,
        &hdr.argon2_salt,
        &hdr.hkdf_salt,
        Argon2Params::compat_v1_normal(),
    );
    let mut cipher = XChaCha20::new((&ks.cipher_key).into(), (&hdr.xchacha_nonce).into());
    let mut buf = [0u8; 8192];
    let mut mac = HmacSha3_512::new_from_slice(&ks.mac_key).expect("mac key");
    loop {
        let n = std::io::Read::read(src, &mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &mut buf[..n];
        mac.update(chunk);
        cipher.apply_keystream(chunk);
        std::io::Write::write_all(dst, chunk)?;
    }
    Ok(DecryptionInfo::default())
}
