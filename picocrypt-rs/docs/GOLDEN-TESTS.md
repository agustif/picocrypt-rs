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

