## Golden Tests (Core)

- [~] Harness
  - [x] JSON schema and loader
  - [ ] Validation against schema (jsonschema crate)
  - [ ] Go cross-impl runner when `PICOCRYPT_GO` set
- [ ] Cases
  - [ ] Single-file encrypt/decrypt (no RS, no paranoid)
  - [ ] With RS enabled
  - [ ] Paranoid mode
  - [ ] Keyfiles unordered
  - [ ] Keyfiles ordered
  - [ ] Deniable wrapper
  - [ ] Split N parts and recombine
  - [ ] Auto-unzip path (zip input)
