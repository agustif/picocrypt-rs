# Project Status

- Language/structure: Rust workspace at repo root; no `src/` Go tree; no tracked `target/` artifacts.
- CI: Build/test via Rust toolchain. Auto-review workflow fixed for root workspace.
- Agent plans: see `tools/*.json` for automation plans. `plan_autoreview_watch.json` drives periodic PR review.

What works today
- Workspace builds with `cargo build --locked`
- Golden test harness skeleton and schemas
- Public API types and scaffolding in crates

Short-term roadmap (1–2 weeks)
- Header codec implementation + tests
- KDF/HKDF implementation + tests
- MAC and cipher cascade + tests
- RS data path and split/combine + tests
- Deniable wrapper + tests
- Wire progress/cancel hooks
- CI: fmt + clippy + tests

Risks/gaps
- CompatV1 fixtures not yet populated
- Cross-check with Go binary pending (optional env `PICOCRYPT_GO`)
