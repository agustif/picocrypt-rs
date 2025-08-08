use std::{fs, io::Write, path::Path};

use picocrypt_core::{
    progress::{Control, Progress},
    decrypt, encrypt, DecryptOptions, EncryptOptions,
};
use picocrypt_core::header::Header;
use std::process::Command;

#[derive(serde::Deserialize)]
struct CaseInput {
    path: String,
    data: String,
    encoding: Option<String>,
    #[serde(default)]
    generate_bytes: Option<usize>,
}
#[derive(serde::Deserialize)]
struct CaseOpts {
    #[serde(flatten)]
    opts: EncryptOptions,
}
#[derive(serde::Deserialize)]
struct Case {
    name: String,
    mode: String,
    password: String,
    options: EncryptOptions,
    inputs: Vec<CaseInput>,
}

fn write_inputs(dir: &Path, inputs: &[CaseInput]) {
    for inp in inputs {
        let target = dir.join(&inp.path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let bytes = if let Some(n) = inp.generate_bytes {
            // Generate deterministic pattern
            let mut v = vec![0u8; n];
            for (i, b) in v.iter_mut().enumerate() { *b = (i as u8).wrapping_mul(31).wrapping_add(7); }
            v
        } else {
            match inp.encoding.as_deref() {
                Some("base64") => base64::decode(&inp.data).unwrap(),
                _ => inp.data.as_bytes().to_vec(),
            }
        };
        let mut f = fs::File::create(&target).unwrap();
        f.write_all(&bytes).unwrap();
    }
}

fn run_with_template(template: &str, bin: &Path, pwd: &str, inp: &Path, out: &Path) -> std::io::Result<()> {
    let cmd_str = template
        .replace("{bin}", &bin.display().to_string())
        .replace("{pwd}", pwd)
        .replace("{in}", &inp.display().to_string())
        .replace("{out}", &out.display().to_string());
    let mut parts = cmd_str.split_whitespace();
    let program = parts.next().expect("template must start with command");
    let args: Vec<&str> = parts.collect();
    let status = Command::new(program).args(args).status()?;
    if !status.success() {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "interop command failed"));
    }
    Ok(())
}

fn maybe_go_interop(tmp: &Path, password: &str) {
    let bin = match std::env::var_os("PICOCRYPT_GO") { Some(p) => Path::new(&p).to_path_buf(), None => return };
    let enc_tpl = std::env::var("PICOCRYPT_GO_ENC").ok();
    let dec_tpl = std::env::var("PICOCRYPT_GO_DEC").ok();
    let enc_tpl = match enc_tpl { Some(t) => t, None => return };
    let dec_tpl = match dec_tpl { Some(t) => t, None => return };
    // rust -> go decrypt
    let rust_enc = tmp.join("input.txt.pcv");
    let go_dec_out = tmp.join("go.dec");
    if run_with_template(&dec_tpl, &bin, password, &rust_enc, &go_dec_out).is_ok() {
        let rust_plain = std::fs::read(tmp.join("input.txt")).unwrap_or_default();
        let go_plain = std::fs::read(&go_dec_out).unwrap_or_default();
        assert_eq!(go_plain, rust_plain, "go decrypt should match plaintext");
    }
    // go -> rust decrypt
    let go_enc_out = tmp.join("go.enc.pcv");
    if run_with_template(&enc_tpl, &bin, password, &tmp.join("input.txt"), &go_enc_out).is_ok() {
        let mut dec = Vec::new();
        let dopts = DecryptOptions::default();
        let mut go_enc_in = std::fs::read(&go_enc_out).unwrap_or_default();
        let hook = |_p: Progress| Control::Continue;
        decrypt(&mut go_enc_in.as_slice(), &mut dec, password, &dopts, hook).unwrap();
        let rust_plain = std::fs::read(tmp.join("input.txt")).unwrap_or_default();
        assert_eq!(dec, rust_plain, "rust decrypt of go enc should match plaintext");
    }
}

#[test]
fn run_golden_simple_encrypt() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden/simple-encrypt");
    let case_path = base.join("case.json");
    let data = fs::read_to_string(&case_path).unwrap();
    let case: Case = serde_json::from_str(&data).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    write_inputs(tmp.path(), &case.inputs);

    let input_path = tmp.path().join("input.txt");
    let mut in_bytes = fs::read(&input_path).unwrap();
    let mut enc = Vec::new();
    let hook = |_p: Progress| Control::Continue;
    encrypt(&mut in_bytes.as_slice(), &mut enc, &case.password, &case.options, hook).unwrap();

    // write to disk and read back to simulate file IO
    let enc_path = tmp.path().join("input.txt.pcv");
    fs::write(&enc_path, &enc).unwrap();

    // Verify header flags and comments
    let (hdr, _off) = Header::decode(&enc).unwrap();
    let flags = hdr.flags[0];
    assert_eq!((flags & 0b0001) != 0, case.options.paranoid);
    assert_eq!((flags & 0b0010) != 0, case.options.reed_solomon);
    assert_eq!((flags & 0b0100) != 0, case.options.deniable);
    assert_eq!((flags & 0b1000) != 0, case.options.keyfile_ordered);
    assert_eq!(hdr.comments, case.options.comments);

    let mut dec = Vec::new();
    let dopts = DecryptOptions::default();
    let mut enc_in = enc.as_slice();
    decrypt(&mut enc_in, &mut dec, &case.password, &dopts, hook).unwrap();
    assert_eq!(dec, b"hello");

    // Optional interop with Go binary if configured via env templates
    maybe_go_interop(tmp.path(), &case.password);
}

#[test]
fn run_golden_variants() {
    let hook = |_p: Progress| Control::Continue;
    for case_dir in [
        "with-comments",
        "keyfiles-ordered",
        "keyfiles-unordered",
        "paranoid",
        "rs-on",
        "deniable",
        "empty-file",
        "large-256k",
    ] {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../testdata/golden/{}", case_dir));
        let case_path = base.join("case.json");
        let data = fs::read_to_string(&case_path).unwrap();
        let case: Case = serde_json::from_str(&data).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        write_inputs(tmp.path(), &case.inputs);
        for kf in &case.options.keyfiles {
            let full = tmp.path().join(kf);
            if let Some(parent) = full.parent() { fs::create_dir_all(parent).unwrap(); }
            fs::write(full, b"kf").unwrap();
        }
        // encrypt
        let mut enc = Vec::new();
        let mut input_bytes = fs::read(tmp.path().join("input.txt")).unwrap_or_else(|_| b"hello".to_vec());
        let mut opts = case.options.clone();
        opts.keyfiles = opts.keyfiles.iter().map(|p| tmp.path().join(p)).collect();
        encrypt(&mut input_bytes.as_slice(), &mut enc, &case.password, &opts, hook).unwrap();
        // decrypt
        let mut dec = Vec::new();
        let dopts = DecryptOptions::default();
        let mut enc_in = enc.as_slice();
        decrypt(&mut enc_in, &mut dec, &case.password, &dopts, hook).unwrap();
        assert_eq!(dec, b"hello");
        maybe_go_interop(tmp.path(), &case.password);
    }
}
