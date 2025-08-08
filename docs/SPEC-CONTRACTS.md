### Contracts (CompatV1 profile)
- Header layout, offsets, RS encoding per field (comments unauthenticated).
- Crypto pipeline: Argon2id -> HKDF-SHA3 subkeys -> cipher cascade (XChaCha20; or Serpent-CTR then XChaCha20 in paranoid) -> MAC over ciphertext (BLAKE2b-512 or HMAC-SHA3-512).
- Rekey at 60 GiB: new nonce and Serpent IV (HKDF) in main pipeline; SHA3(nonce)[:24] in deniable wrapper.
- Keyfiles: unordered XOR of SHA3-256 hashes; ordered SHA3-256 over concatenation; zero-vector duplicate detection.
- Reed-Solomon data path: 128->136 per block within 1 MiB; PKCS#7 pad final partial; fast-decode then slow-repair on MAC fail.
- Deniability: wrapper = [16B Argon2 salt][24B XChaCha20 nonce][encrypted stream].
- Split/Combine: `*.pcv.N` numbering; recombine before decrypt.
- Temp discipline: no plaintext temp; if temp zip used, encrypt-at-rest.
- Errors/cleanup: delete incomplete outputs on failure; prompt cancellation with cleanup.

### Public API invariants
- Streaming first (`encrypt/decrypt`) with progress hook and cancellation.
- File helpers for paths, split/combine, guarded unzip.
- Inspect header without password; deniable detection.
- `Profile::CompatV1` default for write; Enhanced optional.
