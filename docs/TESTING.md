# Testing Strategy (v1 Compatibility)

Layers
- Unit tests: header encode/decode, KDF vectors, cipher/MAC, RS frames, deniable wrapper
- Property tests: header round-trip, chunk AEAD integrity, RS repair vs corruption model
- Golden tests: end-to-end cases under `testdata/golden/*` (small/large, comments, keyfiles ordered/unordered, paranoid, RS on/off, split/combine, deniable)
- Interop tests: if `PICOCRYPT_GO` is set, cross-run original Picocrypt and compare bytes
- Fuzz targets (future): header decode, RS frame parser, stream decode

Running
- `cargo test` for all unit/property tests
- `cargo test -p picocrypt-core --test golden_runner` to run golden cases
- `PICOCRYPT_GO=/path/to/go-cli cargo test -p picocrypt-core --test golden_runner`

Notes
- Large file/rekey tests simulate crossing the 60 GiB threshold with chunked counters
- Corruption tests flip bits in encoded RS frames and verify repair; beyond parity triggers failure
