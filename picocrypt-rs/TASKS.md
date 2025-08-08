# TASKS (Workspace)

- [~] Golden tests
  - [x] Harness and schema
  - [ ] Populate real cases (compat v1 fixtures)
  - [ ] Go cross-check wiring (env `PICOCRYPT_GO`)
- [~] Core API
  - [x] Define options/types
  - [ ] Implement header codec (RS) + tests
  - [ ] Implement KDF/HKDF + tests
  - [ ] Implement MACs + tests
  - [ ] Implement cipher cascade + rekey + tests
  - [ ] RS data path (fast/slow) + tests
  - [ ] Deniable wrapper + tests
  - [ ] Split/combine + tests
  - [ ] Guarded unzip + tests
  - [ ] Progress/cancel plumbing
- [ ] Benchmarks
- [ ] Fuzz targets (header decode, RS)
- [ ] CI (fmt, clippy, tests, minimal-versions)
