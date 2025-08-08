## picocrypt-rs Architecture

Goals
- CompatV1 on-disk compatibility; Rust-first streaming APIs; optional Enhanced profile.

Crates
- `picocrypt-core`: header codec, key schedule, cipher/MAC pipeline, RS path, deniable wrapper, split/combine, progress hooks.
- `picocrypt`: high-level file helpers (paths, guarded unzip), and potential CLI/FFI facades.

Data flow (encrypt)
1. Derive master key from password (+keyfiles) via Argon2id
2. HKDF(SHA3) expand subkeys (cipher, mac, rs, rekey)
3. Optional ZIP packaging, then stream through cipher cascade
4. MAC over ciphertext; optional RS redundancy; optional splitting

Data flow (decrypt)
1. Detect deniable wrapper; unwrap if present
2. Parse header; derive subkeys; verify MAC
3. RS fast decode, then slow repair if needed
4. Optional combine/same-level handling; optional unzip

Contracts
- See `schemas/` for JSON contracts and `picocrypt-core` public types
