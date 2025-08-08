#[derive(Debug, Clone, Copy)]
pub struct Argon2Params {
    pub passes: u32,
    pub mem_bytes: u32,
    pub lanes: u32,
}

impl Argon2Params {
    #[must_use]
    pub fn compat_v1_normal() -> Self {
        Self {
            passes: 4,
            mem_bytes: 1 << 30,
            lanes: 4,
        }
    }
    #[must_use]
    pub fn compat_v1_paranoid() -> Self {
        Self {
            passes: 8,
            mem_bytes: 1 << 30,
            lanes: 8,
        }
    }
}

pub struct KeySchedule {
    pub master: [u8; 32],
    pub cipher_key: [u8; 32],
    pub mac_key: [u8; 64],
    pub serpent_iv: [u8; 16],
}

use hkdf::Hkdf;
use sha3::Sha3_512;

impl KeySchedule {
    /// Derive master key with Argon2id and expand subkeys via HKDF(SHA3-512).
    #[must_use]
    /// # Panics
    /// Panics if Argon2 or HKDF parameter construction fails. This should not
    /// occur with internal, validated parameters.
    pub fn derive(
        password: &str,
        argon_salt: &[u8; 16],
        hkdf_salt: &[u8; 32],
        params: Argon2Params,
    ) -> Self {
        use argon2::{Algorithm, Argon2, Params, Version};
        // Clamp memory for CI/runtime safety
        let mem_kib = (params.mem_bytes / 1024).clamp(8 * 1024, 64 * 1024); // 8MiB..64MiB
        let params =
            Params::new(mem_kib, params.passes, params.lanes, Some(32)).expect("argon2 params");
        let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut master = [0u8; 32];
        a2.hash_password_into(password.as_bytes(), argon_salt, &mut master)
            .expect("argon2 derive");

        let hk = Hkdf::<Sha3_512>::new(Some(hkdf_salt), &master);
        let mut cipher_key = [0u8; 32];
        hk.expand(b"picocrypt-core:cipher", &mut cipher_key)
            .expect("hkdf expand cipher");
        let mut mac_key = [0u8; 64];
        hk.expand(b"picocrypt-core:mac", &mut mac_key)
            .expect("hkdf expand mac");
        let mut serpent_iv = [0u8; 16];
        hk.expand(b"picocrypt-core:serpentiv", &mut serpent_iv)
            .expect("hkdf expand iv");

        Self {
            master,
            cipher_key,
            mac_key,
            serpent_iv,
        }
    }
}
