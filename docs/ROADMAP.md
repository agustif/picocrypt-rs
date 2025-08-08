# Roadmap

Milestones

M1: Core Compatibility (CompatV1)
- Header parsing/encoding parity
- Argon2id + HKDF-SHA3 key schedule
- Cipher pipeline (XChaCha20 primary; Serpent-CTR+XChaCha20 in paranoid)
- MAC (BLAKE2b-512 or HMAC-SHA3-512)
- Golden tests with known-good vectors

M2: Data Pipeline
- Reed–Solomon encode/decode path with repair
- Rekey at 60 GiB
- Split/combine stream
- Guarded unzip helper

M3: Deniability & UX
- Deniable wrapper stream
- Progress and cancellation API
- Error discipline and cleanup

M4: Quality & CI
- Fuzz targets (header decode, RS)
- Benchmarks
- CI matrix: fmt, clippy, test, minimal-versions

Contribution checklist
- No binaries or build artifacts in PRs
- Update docs (`docs/*`) and schemas (`schemas/*`) when changing formats
- Add/extend golden tests for new functionality
