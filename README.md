## picocrypt-rs

Clean-room, Rust-first library compatible with Picocrypt v1 volumes, with an optional Enhanced profile for future improvements.

### Warning
- This codebase was vibe-coded in roughly 2 hours by ChatGPT‑5 as a proof of concept. It has NOT undergone peer review, security audit, or extensive real-world usage. Do not use it for serious or sensitive data yet. Treat it as a fun side project until it passes community review and rigorous testing.

- Doc-driven: see `docs/` for architecture, status, and roadmap
- Schema-driven: see `schemas/` for JSON schemas of option types
- TDD baseline: workspace builds; test harness scaffold present

Crates:
- `picocrypt-core`: core streaming API and primitives
- `picocrypt`: higher-level facade

Getting started
- Build: `cargo build --locked`
- Run agent plans locally: `./agent run --json tools/plan_master.json`

Status and roadmap
- See `docs/STATUS.md` for what currently works
- See `docs/ROADMAP.md` for milestones and contribution checklist

### Usage (library)
Encrypt/decrypt streaming data:

```rust
use picocrypt_core::{encrypt, decrypt, EncryptOptions, DecryptOptions, progress::{Progress, Control}};

let mut plaintext: &[u8] = b"hello";
let mut ciphertext = Vec::new();
let opts = EncryptOptions::default();
let hook = |_p: Progress| Control::Continue;
encrypt(&mut plaintext, &mut ciphertext, "password", &opts, hook)?;

// Later, decrypt
let mut enc_in: &[u8] = &ciphertext;
let mut recovered = Vec::new();
let dopts = DecryptOptions::default();
decrypt(&mut enc_in, &mut recovered, "password", &dopts, hook)?;
assert_eq!(recovered, b"hello");
```
