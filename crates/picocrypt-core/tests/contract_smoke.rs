use picocrypt_core::{
    decrypt, encrypt,
    progress::{Control, Progress},
    DecryptOptions, EncryptOptions,
};

#[test]
fn api_smoke_defaults() {
    let mut src: &[u8] = b"hello";
    let mut dst = Vec::new();
    let opts = EncryptOptions::default();
    let hook = |_p: Progress| Control::Continue;
    encrypt(&mut src, &mut dst, "password", &opts, hook).unwrap();
}

#[test]
fn api_smoke_decrypt() {
    // Create a tiny encrypted blob via encrypt, then decrypt
    let mut plain: &[u8] = b"hello";
    let mut enc = Vec::new();
    let enc_opts = EncryptOptions::default();
    let hook = |_p: Progress| Control::Continue;
    encrypt(&mut plain, &mut enc, "password", &enc_opts, hook).unwrap();

    let mut src: &[u8] = &enc;
    let mut dst = Vec::new();
    let opts = DecryptOptions::default();
    let hook = |_p: Progress| Control::Continue;
    let _info = decrypt(&mut src, &mut dst, "password", &opts, hook).unwrap();
}
