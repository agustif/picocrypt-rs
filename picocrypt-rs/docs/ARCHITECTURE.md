## picocrypt-rs Architecture (Doc-driven Design Outline)

- Goals: CompatV1 on-disk compatibility; Rust-first streaming APIs; future Enhanced profile.
- Crates:
  - `picocrypt-core`: header codec, crypto pipeline, RS, deniable, split, zip wrapper, progress.
  - `picocrypt`: high-level file APIs, optional CLI/FFI facades.
- Contracts: See schemas in `schemas/` and public types in `picocrypt-core::api`.
