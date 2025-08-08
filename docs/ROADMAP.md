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

Beyond v1: Enhanced Profiles and Ecosystem

V2 Format and Crypto
- Self-describing header (CBOR/protobuf) with canonical encoding and versioned extensions
- Chunked AEAD (XChaCha20-Poly1305 or AES-GCM-SIV) for random access, parallelism, and misuse resistance
- Optional nonce-misuse-resistant SIV profiles; per-chunk HKDF ratcheting keys
- Merkle/BLAKE3 integrity tree for fast verify and bit-rot detection
- Length-hiding padding and magic-less mode for indistinguishability

Key Management
- HPKE/X25519 recipients for passwordless sharing; multi-recipient support
- Hardware-backed keys (YubiKey PIV/PGP, WebAuthn/Passkeys, TPM/Keychain)
- Threshold recovery (Shamir/SLIP-39) and envelope encryption for KMS

KDF & Passphrase UX
- Device-adaptive Argon2id autotuning (latency targets) and profile-based defaults
- Strong passphrase guidance with zxcvbn meters and secure generation

Durability & RS
- Configurable parity rates/stripe sizes; scheduled scrub/verify to detect bit-rot
- Future: fountain/RaptorQ coding profile for high-loss transport

Packaging & Compression
- Prefer tar+zstd streaming packaging; ZIP for interop only
- Content-defined chunking (FastCDC) to improve dedup on encrypted backups

Performance & Platforms
- Parallel chunk pipeline with rayon/async-IO; zero-copy ring buffers; SIMD paths
- Async Rust facade; WASM build (WebCrypto fallback); mobile FFI targets

Deniability & Privacy
- Stronger deniable wrapper (uniform padding, randomized length jitter)
- Optional steganographic container profile; plausible dummy headers

API Ergonomics
- First-class async streaming API; cancellation tokens; progress with ETA smoothing
- Policy objects (limits, overwrite, atomic writes); dry-run and verify-only modes
- Rich error taxonomy with actionable remediation tips

Tooling, Safety, and Supply Chain
- AFL/LibFuzzer targets (header, AEAD, RS); differential tests vs reference
- Reproducible builds, SBOM, SLSA provenance; signed releases (cosign)
- CLI JSON outputs; header inspect; quick verify commands

Observability & Benchmarks
- Metrics hooks (throughput, CPU, memory); tracing spans for pipelines
- Stable benchmark datasets and machine profiles for regressions

Ecosystem Integrations
- Import/export with age/Minisign; plugin registry for algorithms (policy-gated)
- Cloud/storage connectors (S3/GCS/rclone) with streaming encryption

User Experience
- Cross-platform GUI with accessibility; pause/resume; resume interrupted jobs
- Internationalization; clear safety rails (no plaintext temp, atomic renames)
