use crate::header::Header;
use crate::kdf::{Argon2Params, KeySchedule};
use crate::rsdata::{RsCodec, RsConfig};
use crate::progress::{Control, Progress};
use anyhow::Result;
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    XChaCha20,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256, Sha3_512};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::{Read, Write};

const REKEY_INTERVAL_BYTES: u64 = 60 * 1024 * 1024 * 1024; // 60 GiB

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
    let mut hdr = Header { version: "PCV1".to_string(), comments: String::new(), ..Default::default() };
    hdr.comments.clone_from(&opts.comments);
    hdr.flags[0] = u8::from(opts.paranoid)
        | (u8::from(opts.reed_solomon) << 1)
        | (u8::from(opts.deniable) << 2)
        | (u8::from(opts.keyfile_ordered) << 3);
    OsRng.fill_bytes(&mut hdr.argon2_salt);
    OsRng.fill_bytes(&mut hdr.hkdf_salt);
    OsRng.fill_bytes(&mut hdr.serpent_iv);
    OsRng.fill_bytes(&mut hdr.xchacha_nonce);
    let ks = KeySchedule::derive(password, &hdr.argon2_salt, &hdr.hkdf_salt, params);
    // Fill header key hashes
    let mut h512 = Sha3_512::new();
    h512.update(ks.master);
    let kh = h512.finalize();
    hdr.key_hash_sha3_512.copy_from_slice(&kh);
    if !opts.keyfiles.is_empty() {
        if opts.keyfile_ordered {
            let mut hasher = Sha3_256::new();
            for p in &opts.keyfiles {
                let data = std::fs::read(p)?;
                hasher.update(&data);
            }
            let out = hasher.finalize();
            hdr.keyfile_hash_sha3_256.copy_from_slice(&out);
        } else {
            let mut acc = [0u8; 32];
            for p in &opts.keyfiles {
                let data = std::fs::read(p)?;
                let mut h = Sha3_256::new();
                h.update(&data);
                let d = h.finalize();
                for (i, b) in d.iter().enumerate() { acc[i] ^= *b; }
            }
            hdr.keyfile_hash_sha3_256.copy_from_slice(&acc);
        }
    }
    // Encrypt
    let mut cipher = XChaCha20::new((&ks.cipher_key).into(), (&hdr.xchacha_nonce).into());
    let mut buf = [0u8; 8192];
    let mut mac = HmacSha3_512::new_from_slice(&ks.mac_key).expect("mac key");
    // Write provisional header (no MAC/tag yet)
    let head = hdr.encode();
    std::io::Write::write_all(dst, &head)?;
    let rs = RsCodec::new(&RsConfig { enabled: opts.reed_solomon, ..Default::default() });
    let mut total_bytes: u64 = 0;
    loop {
        let n = std::io::Read::read(src, &mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &mut buf[..n];
        cipher.apply_keystream(chunk);
        if let Some(ref rs_codec) = rs {
            let framed = rs_codec.encode_bytes(chunk);
            mac.update(&framed);
            std::io::Write::write_all(dst, &framed)?;
        } else {
            mac.update(chunk);
            std::io::Write::write_all(dst, chunk)?;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes >= REKEY_INTERVAL_BYTES {
            // Rekey: derive a new nonce by hashing the previous nonce
            let mut hasher = Sha3_512::new();
            hasher.update(hdr.xchacha_nonce);
            let digest = hasher.finalize();
            let mut new_nonce = [0u8; 24];
            new_nonce.copy_from_slice(&digest[..24]);
            hdr.xchacha_nonce = new_nonce;
            cipher = XChaCha20::new((&ks.cipher_key).into(), (&hdr.xchacha_nonce).into());
            total_bytes = 0;
        }
    }
    let tag = mac.finalize().into_bytes();
    std::io::Write::write_all(dst, &tag)?;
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
    // Read header
    let mut head_fixed = [0u8; 13];
    std::io::Read::read_exact(src, &mut head_fixed)?;
    if &head_fixed[0..4] != b"PCV1" {
        anyhow::bail!("bad magic");
    }
    let com_len = u32::from_be_bytes(head_fixed[9..13].try_into().unwrap()) as usize;
    let mut rest = vec![0u8; com_len + 16 + 32 + 16 + 24 + 64 + 32];
    std::io::Read::read_exact(src, &mut rest)?;
    let mut all = Vec::with_capacity(13 + rest.len());
    all.extend_from_slice(&head_fixed);
    all.extend_from_slice(&rest);
    let (mut hdr, _) = Header::decode(&all).map_err(|e| anyhow::anyhow!(e))?;
    // Derive and decrypt
    let ks = KeySchedule::derive(password, &hdr.argon2_salt, &hdr.hkdf_salt, Argon2Params::compat_v1_normal());
    let mut cipher = XChaCha20::new((&ks.cipher_key).into(), (&hdr.xchacha_nonce).into());
    let mut buf = [0u8; 8192];
    let mut mac = HmacSha3_512::new_from_slice(&ks.mac_key).expect("mac key");
    // Stream until final 64B tag
    let mut tail = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut rs_parser = RsCodec::new(&RsConfig { enabled: (hdr.flags[0] & (1 << 1)) != 0, ..Default::default() }).map(|c| c.parser());
    loop {
        let n = std::io::Read::read(src, &mut buf)?;
        if n == 0 {
            break;
        }
        tail.extend_from_slice(&buf[..n]);
        if tail.len() > 64 {
            let cutoff = tail.len() - 64;
            let (data, keep) = tail.split_at(cutoff);
            mac.update(data);
            if let Some(ref mut parser) = rs_parser {
                let mut enc = Vec::new();
                parser.push_and_decode(data, &mut enc);
                cipher.apply_keystream(&mut enc);
                std::io::Write::write_all(dst, &enc)?;
                total_bytes = total_bytes.saturating_add(enc.len() as u64);
            } else {
                let mut data_owned = data.to_vec();
                cipher.apply_keystream(&mut data_owned);
                std::io::Write::write_all(dst, &data_owned)?;
                total_bytes = total_bytes.saturating_add(data_owned.len() as u64);
            }
            tail = keep.to_vec();
            if total_bytes >= REKEY_INTERVAL_BYTES {
                let mut hasher = Sha3_512::new();
                hasher.update(hdr.xchacha_nonce);
                let digest = hasher.finalize();
                let mut new_nonce = [0u8; 24];
                new_nonce.copy_from_slice(&digest[..24]);
                hdr.xchacha_nonce = new_nonce;
                cipher = XChaCha20::new((&ks.cipher_key).into(), (&hdr.xchacha_nonce).into());
                total_bytes = 0;
            }
        }
    }
    if tail.len() != 64 { anyhow::bail!("truncated: missing tag"); }
    let calc = mac.finalize().into_bytes();
    if calc.as_slice() != tail.as_slice() { anyhow::bail!("auth failed"); }
    Ok(DecryptionInfo::default())
}
