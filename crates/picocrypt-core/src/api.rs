use crate::progress::{Control, Progress};
use anyhow::Result;
use serde::{Deserialize, Serialize};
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

/// Encrypt a stream using the selected profile and options.
///
/// # Errors
/// Returns an error if I/O fails or if the encryption pipeline encounters
/// an internal error during key derivation or streaming.
pub fn encrypt<R: Read, W: Write, F: Fn(Progress) -> Control>(
    _src: &mut R,
    _dst: &mut W,
    _password: &str,
    _opts: &EncryptOptions,
    _hook: F,
) -> Result<()> {
    // Stub: implement pipeline
    Ok(())
}

/// Decrypt a stream using the selected profile and options.
///
/// # Errors
/// Returns an error if I/O fails, header parsing or authentication fails,
/// or if decryption cannot complete successfully.
pub fn decrypt<R: Read, W: Write, F: Fn(Progress) -> Control>(
    _src: &mut R,
    _dst: &mut W,
    _password: &str,
    _opts: &DecryptOptions,
    _hook: F,
) -> Result<DecryptionInfo> {
    // Stub: implement pipeline
    Ok(DecryptionInfo::default())
}
