use std::{fs, io::Write, path::Path};

use picocrypt_core::{
    progress::{Control, Progress},
    decrypt, encrypt, DecryptOptions, EncryptOptions,
};

#[derive(serde::Deserialize)]
struct CaseInput {
    path: String,
    data: String,
    encoding: Option<String>,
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
        let bytes = match inp.encoding.as_deref() {
            Some("base64") => base64::decode(&inp.data).unwrap(),
            _ => inp.data.as_bytes().to_vec(),
        };
        let mut f = fs::File::create(&target).unwrap();
        f.write_all(&bytes).unwrap();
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

    let mut dec = Vec::new();
    let dopts = DecryptOptions::default();
    let mut enc_in = enc.as_slice();
    decrypt(&mut enc_in, &mut dec, &case.password, &dopts, hook).unwrap();
    assert_eq!(dec, b"hello");
}
