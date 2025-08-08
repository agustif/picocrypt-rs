use std::{fs, io::Write, path::Path};

use picocrypt_core::{
    progress::{Control, Progress},
    DecryptOptions, EncryptOptions,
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
fn run_golden_placeholder() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden/PLACEHOLDER_CASE");
    let case_path = base.join("case.json");
    let data = fs::read_to_string(&case_path).unwrap();
    let case: Case = serde_json::from_str(&data).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    write_inputs(tmp.path(), &case.inputs);

    // For now, only validate harness plumbing
    let _opts = case.options;
    let _pwd = case.password;
    let _hook = |_p: Progress| Control::Continue;

    // TODO: call into APIs once implemented
    assert!(tmp.path().exists());
}
