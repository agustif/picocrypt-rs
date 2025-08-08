## Golden Tests Plan

Purpose: Ensure byte-accurate CompatV1 interoperability between original Picocrypt (Go) and picocrypt-rs.

How it works:
- Testcases defined as JSON descriptors placed under `testdata/golden/**/case.json` with input assets beside them.
- Each case defines: mode (encrypt/decrypt), options, inputs, expected outputs or expected properties.
- Runner executes:
  - rust-only run, validate header/outputs against `expect` section
  - optional cross-run against Go executable if `PICOCRYPT_GO` env var points to the Go binary; compare outputs bitwise

Environment:
- `PICOCRYPT_GO=/path/to/Picocrypt` (CLI or wrapper)

Directory layout
```
testdata/
  golden/
    simple-encrypt/
      case.json
      input.txt
```

Example `case.json`
```json
{
  "name": "simple-encrypt",
  "mode": "encrypt",
  "password": "secret",
  "options": { "paranoid": false, "reed_solomon": false, "deniable": false, "comments": "", "keyfiles": [], "keyfile_ordered": false, "profile": "CompatV1" },
  "inputs": [{ "path": "input.txt" }],
  "expect": { "outputs": [{ "path_suffix": ".pcv", "exists": true }] }
}
```

