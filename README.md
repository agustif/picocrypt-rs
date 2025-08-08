## picocrypt-rs

Clean-room, Rust-first library compatible with Picocrypt v1 volumes, with an optional Enhanced profile for future improvements.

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
