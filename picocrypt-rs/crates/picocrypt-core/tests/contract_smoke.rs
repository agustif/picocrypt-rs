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
    let mut src: &[u8] = b"ciphertext";
    let mut dst = Vec::new();
    let opts = DecryptOptions::default();
    let hook = |_p: Progress| Control::Continue;
    let _info = decrypt(&mut src, &mut dst, "password", &opts, hook).unwrap();
}
